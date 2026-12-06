//! PreKey counts, prekey uploads, recipient prekey bundle fetching, and delivery certificates.
//!
//! Uses official `libsignal-net-chat` gRPC/WS APIs wherever available (`get_pre_key_count`,
//! `get_pre_keys`), plus `PUT /v2/keys` and `GET /v1/certificate/delivery?includeE164=false`.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use libsignal_core::{DeviceId, ServiceId, ServiceIdKind};
use libsignal_net::chat::ChatConnection;
use libsignal_net_chat::api::keys::{DeviceSpecifier, GetPreKeysFailure};
use libsignal_net_chat::api::{Auth, RequestError, Unauth, UserBasedAuthorization};
use libsignal_net_chat::ws::OverWs;
use libsignal_protocol::{
    IdentityKey, KyberPreKeyRecord, PreKeyBundle, PreKeyRecord, SenderCertificate,
    SignedPreKeyRecord,
};
use serde::{Deserialize, Serialize};

use crate::provisioning::{KyberPreKeyEntity, SignedPreKeyEntity};
use crate::transport::SignalTransport;
use crate::{Result, SignalError};

/// Approximate server-held one-time prekey counts for ACI and PNI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreKeyCounts {
    pub aci_ec: u32,
    pub aci_kem: u32,
    pub pni_ec: u32,
    pub pni_kem: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyPreKeyCountResponse {
    #[serde(default)]
    count: u32,
    #[serde(default)]
    pq_count: u32,
}

/// Fetches server-side one-time prekey counts over gRPC (preferred) with WS JSON fallback.
pub async fn fetch_prekey_counts(auth_ws: &ChatConnection) -> Result<PreKeyCounts> {
    if let Some(h2) = auth_ws.shared_h2_connection()
        && let Ok(counts) = Auth(h2).get_pre_key_count().await
    {
        return Ok(PreKeyCounts {
            aci_ec: counts.aci_ec_pre_key_count,
            aci_kem: counts.aci_kem_pre_key_count,
            pni_ec: counts.pni_ec_pre_key_count,
            pni_kem: counts.pni_kem_pre_key_count,
        });
    }

    let aci_reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v2/keys?identity=aci",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v2/keys?identity=aci")?;
    let aci: LegacyPreKeyCountResponse = serde_json::from_slice(&aci_reply.body)
        .map_err(|e| SignalError::Transport(format!("parse aci prekey count: {e}")))?;

    let (pni_ec, pni_kem) = match SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v2/keys?identity=pni",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await
    {
        Ok(reply) if reply.status.is_success() => {
            let pni: LegacyPreKeyCountResponse =
                serde_json::from_slice(&reply.body).unwrap_or(LegacyPreKeyCountResponse {
                    count: 0,
                    pq_count: 0,
                });
            (pni.count, pni.pq_count)
        }
        _ => (0, 0),
    };

    Ok(PreKeyCounts {
        aci_ec: aci.count,
        aci_kem: aci.pq_count,
        pni_ec,
        pni_kem,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OneTimePreKeyEntity {
    pub key_id: u32,
    pub public_key: String,
}

impl OneTimePreKeyEntity {
    pub fn from_record(record: &PreKeyRecord) -> Result<Self> {
        Ok(Self {
            key_id: record.id()?.into(),
            public_key: BASE64.encode(record.public_key()?.serialize()),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyStateBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_pre_key: Option<SignedPreKeyEntity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_keys: Option<Vec<OneTimePreKeyEntity>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_last_resort_pre_key: Option<KyberPreKeyEntity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_pre_keys: Option<Vec<KyberPreKeyEntity>>,
}

/// Uploads rotated/refreshed prekeys for ACI or PNI via `PUT /v2/keys?identity={aci|pni}`.
pub async fn upload_prekeys(
    auth_ws: &ChatConnection,
    identity: ServiceIdKind,
    signed: Option<&SignedPreKeyRecord>,
    one_time_ec: Option<&[PreKeyRecord]>,
    last_resort_kyber: Option<&KyberPreKeyRecord>,
    one_time_kyber: Option<&[KyberPreKeyRecord]>,
) -> Result<()> {
    let body = PreKeyStateBody {
        signed_pre_key: signed.map(SignedPreKeyEntity::from_record).transpose()?,
        pre_keys: one_time_ec
            .map(|list| {
                list.iter()
                    .map(OneTimePreKeyEntity::from_record)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?,
        pq_last_resort_pre_key: last_resort_kyber
            .map(KyberPreKeyEntity::from_record)
            .transpose()?,
        pq_pre_keys: one_time_kyber
            .map(|list| {
                list.iter()
                    .map(KyberPreKeyEntity::from_record)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?,
    };

    let json = serde_json::to_vec(&body)
        .map_err(|e| SignalError::Transport(format!("serialize prekeys: {e}")))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    let path = match identity {
        ServiceIdKind::Aci => "/v2/keys?identity=aci",
        ServiceIdKind::Pni => "/v2/keys?identity=pni",
    };
    SignalTransport::ws_request(
        auth_ws,
        Method::PUT,
        path,
        headers,
        Some(Bytes::from(json)),
        Duration::from_secs(30),
    )
    .await?
    .ensure_success("/v2/keys")?;
    Ok(())
}

/// Fetches a recipient's identity key and prekey bundles for all devices or one specific device.
///
/// Uses the unauthenticated connection with `access_key` when provided; falls back to the
/// authenticated connection when no access key is available or if unauthenticated auth is rejected.
pub async fn fetch_prekey_bundles(
    auth_ws: &ChatConnection,
    unauth_ws: Option<&ChatConnection>,
    target: ServiceId,
    device: Option<DeviceId>,
    access_key: Option<[u8; zkgroup::ACCESS_KEY_LEN]>,
) -> Result<(IdentityKey, Vec<PreKeyBundle>)> {
    let spec = match device {
        Some(d) => DeviceSpecifier::Specific(d),
        None => DeviceSpecifier::AllDevices,
    };

    if let (Some(uconn), Some(key)) = (unauth_ws, access_key) {
        let res =
            <Unauth<&ChatConnection> as libsignal_net_chat::api::keys::UnauthenticatedChatApi<
                OverWs,
            >>::get_pre_keys(
                &Unauth(uconn),
                UserBasedAuthorization::AccessKey(key),
                target,
                spec,
            )
            .await;
        match res {
            Ok(pair) => return Ok(pair),
            Err(
                RequestError::Other(GetPreKeysFailure::Unauthorized)
                | RequestError::Disconnected(_)
                | RequestError::Timeout,
            ) => {
                // Fall through to authenticated fetch below if unauth access is rejected or
                // the unauthenticated socket went stale.
            }
            Err(e) => return Err(map_prekey_request_error(e)),
        }
    }

    // Authenticated fallback over the same `GET /v2/keys/{target}/{device}` format.
    let device_str = match device {
        Some(d) => u32::from(d).to_string(),
        None => "*".to_owned(),
    };
    let path = format!("/v2/keys/{}/{}", target.service_id_string(), device_str);
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        &path,
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?;
    if reply.status == http::StatusCode::TOO_MANY_REQUESTS {
        let retry_secs = reply
            .headers
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(60);
        return Err(SignalError::RateLimited(Duration::from_secs(retry_secs)));
    }
    let reply = reply.ensure_success("/v2/keys/{target}")?;
    parse_prekey_response(&reply.body)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyBundleResponseJson {
    identity_key: String,
    #[serde(default)]
    devices: Vec<PreKeyDeviceJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyDeviceJson {
    device_id: u32,
    registration_id: u32,
    signed_pre_key: SignedPreKeyJson,
    #[serde(default)]
    pre_key: Option<OneTimeEcJson>,
    pq_pre_key: KyberPreKeyJson,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedPreKeyJson {
    key_id: u32,
    public_key: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OneTimeEcJson {
    key_id: u32,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KyberPreKeyJson {
    key_id: u32,
    public_key: String,
    signature: String,
}

fn decode_b64_flex(s: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    BASE64
        .decode(s)
        .or_else(|_| BASE64_NO_PAD.decode(s.trim_end_matches('=')))
}

fn parse_prekey_response(body: &[u8]) -> Result<(IdentityKey, Vec<PreKeyBundle>)> {
    let parsed: PreKeyBundleResponseJson = serde_json::from_slice(body)
        .map_err(|e| SignalError::Transport(format!("parse prekey response: {e}")))?;
    let id_bytes = decode_b64_flex(&parsed.identity_key)
        .map_err(|_| SignalError::Crypto("invalid identityKey base64"))?;
    let identity_key = IdentityKey::decode(&id_bytes)?;

    let mut bundles = Vec::with_capacity(parsed.devices.len());
    for dev in parsed.devices {
        let Ok(dev_u8) = u8::try_from(dev.device_id) else {
            continue;
        };
        let Ok(device_id) = DeviceId::new(dev_u8) else {
            continue;
        };
        let pre_key = match dev.pre_key {
            Some(pk) => {
                let b = decode_b64_flex(&pk.public_key)
                    .map_err(|_| SignalError::Crypto("invalid preKey base64"))?;
                Some((
                    libsignal_protocol::PreKeyId::from(pk.key_id),
                    libsignal_protocol::PublicKey::deserialize(&b)?,
                ))
            }
            None => None,
        };
        let spk_pub = libsignal_protocol::PublicKey::deserialize(
            &decode_b64_flex(&dev.signed_pre_key.public_key)
                .map_err(|_| SignalError::Crypto("invalid signedPreKey base64"))?,
        )?;
        let spk_sig = decode_b64_flex(&dev.signed_pre_key.signature)
            .map_err(|_| SignalError::Crypto("invalid signedPreKey sig base64"))?;

        let pq_pub = libsignal_protocol::kem::PublicKey::deserialize(
            &decode_b64_flex(&dev.pq_pre_key.public_key)
                .map_err(|_| SignalError::Crypto("invalid pqPreKey base64"))?,
        )?;
        let pq_sig = decode_b64_flex(&dev.pq_pre_key.signature)
            .map_err(|_| SignalError::Crypto("invalid pqPreKey sig base64"))?;

        let bundle = PreKeyBundle::new(
            dev.registration_id,
            device_id,
            pre_key,
            libsignal_protocol::SignedPreKeyId::from(dev.signed_pre_key.key_id),
            spk_pub,
            spk_sig,
            libsignal_protocol::KyberPreKeyId::from(dev.pq_pre_key.key_id),
            pq_pub,
            pq_sig,
            identity_key,
        )?;
        bundles.push(bundle);
    }
    Ok((identity_key, bundles))
}

#[derive(Deserialize)]
struct SenderCertificateResponse {
    certificate: String,
}

/// Fetches a phone-number-privacy Sealed Sender certificate (`GET /v1/certificate/delivery?includeE164=false`).
pub async fn fetch_sender_certificate_privacy(
    auth_ws: &ChatConnection,
) -> Result<SenderCertificate> {
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v1/certificate/delivery?includeE164=false",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/certificate/delivery")?;

    let parsed: SenderCertificateResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse sender cert json: {e}")))?;
    let bytes = BASE64
        .decode(&parsed.certificate)
        .map_err(|_| SignalError::Crypto("invalid sender cert base64"))?;
    Ok(SenderCertificate::deserialize(&bytes)?)
}

fn map_prekey_request_error(err: RequestError<GetPreKeysFailure>) -> SignalError {
    match err {
        RequestError::RetryLater(rl) => {
            SignalError::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
        }
        RequestError::Other(GetPreKeysFailure::NotFound) => SignalError::HttpStatus {
            endpoint: "/v2/keys",
            status: 404,
        },
        RequestError::Other(GetPreKeysFailure::Unauthorized) => SignalError::HttpStatus {
            endpoint: "/v2/keys",
            status: 401,
        },
        other => SignalError::Transport(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;

    #[test]
    fn parse_prekey_response_accepts_empty_devices_and_unpadded_base64() {
        let mut rng = rand::rng();
        let id = IdentityKeyPair::generate(&mut rng);
        let unpadded = BASE64_NO_PAD.encode(id.identity_key().serialize());
        let json = serde_json::json!({
            "identityKey": unpadded,
            "devices": []
        });
        let (parsed_id, bundles) =
            parse_prekey_response(json.to_string().as_bytes()).expect("parse empty devices");
        assert_eq!(parsed_id, *id.identity_key());
        assert!(bundles.is_empty());
    }
}
