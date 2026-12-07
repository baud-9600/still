//! Secondary-device provisioning (QR code URI, `ProvisionEnvelope` decryption,
//! `DeviceNameCipher`, and `PUT /v1/devices/link` registration).
//!
//! Ported from Signal-Android `SecondaryProvisioningCipher.kt`, `DeviceNameCipher.kt`,
//! and `RegistrationApiV2.kt` (matching `LinkingManager.kt`).

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use bytes::Bytes;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use libsignal_core::{Aci, DeviceId};
use libsignal_net::chat::ChatConnection;
use libsignal_net_chat::api::Auth;
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, KeyPair, KyberPreKeyRecord, PublicKey, SignedPreKeyRecord,
};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use signal_crypto::{Aes256Ctr32, aes_256_cbc_decrypt, aes_256_cbc_encrypt};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::env::CHAT_HTTP_HOST;
use crate::proto::signalservice::{DeviceName, ProvisionEnvelope, ProvisionMessage};
use crate::transport::SignalTransport;
use crate::{Result, SignalError};

const PROVISIONING_INFO: &[u8] = b"TextSecure Provisioning Message";
const PROVISION_VERSION: u8 = 1;
const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const SYNTHETIC_IV_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// Builds the Signal device-linking QR URI (`sgnl://linkdevice?...`), matching
/// `ProvisioningSocket.Mode.Link(supportsTransfer = true)`.
pub fn build_link_uri(uuid: &str, ephemeral_pub: &PublicKey, supports_transfer: bool) -> String {
    let pub_b64 = BASE64_NO_PAD.encode(ephemeral_pub.serialize());
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("uuid", uuid);
    serializer.append_pair("pub_key", &pub_b64);
    if supports_transfer {
        serializer.append_pair("capabilities", "transfer");
    }
    format!("sgnl://linkdevice?{}", serializer.finish())
}

/// Decrypts a [`ProvisionEnvelope`] sent by the primary device after scanning our QR code.
pub fn decrypt_provision_envelope(
    secondary_identity: &IdentityKeyPair,
    envelope: &ProvisionEnvelope,
) -> Result<ProvisionMessage> {
    let primary_pub_bytes = envelope
        .public_key
        .as_deref()
        .filter(|b| !b.is_empty())
        .ok_or(SignalError::Crypto(
            "provisioning envelope missing public key",
        ))?;
    let body = envelope
        .body
        .as_deref()
        .filter(|b| b.len() > 1 + IV_LEN + MAC_LEN)
        .ok_or(SignalError::Crypto("provisioning envelope body too short"))?;

    if body[0] != PROVISION_VERSION {
        return Err(SignalError::Crypto(
            "unsupported provisioning envelope version",
        ));
    }

    let iv: [u8; IV_LEN] = body[1..1 + IV_LEN]
        .try_into()
        .map_err(|_| SignalError::Crypto("invalid provisioning iv"))?;
    let msg_without_mac = &body[..body.len() - MAC_LEN];
    let their_mac = &body[body.len() - MAC_LEN..];
    let ciphertext = &body[1 + IV_LEN..body.len() - MAC_LEN];

    let primary_pub = PublicKey::deserialize(primary_pub_bytes)?;
    let shared_secret = Zeroizing::new(
        secondary_identity
            .private_key()
            .calculate_agreement(&primary_pub)?,
    );

    let hk = Hkdf::<Sha256>::new(None, &shared_secret);
    let mut derived = Zeroizing::new([0u8; 64]);
    hk.expand(PROVISIONING_INFO, &mut *derived)
        .map_err(|_| SignalError::Crypto("provisioning HKDF expand failed"))?;

    let aes_key: [u8; 32] = derived[..32].try_into().expect("32 bytes");
    let mac_key: [u8; 32] = derived[32..64].try_into().expect("32 bytes");

    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(&mac_key)
        .map_err(|_| SignalError::Crypto("invalid hmac key"))?;
    mac.update(msg_without_mac);
    let expected_mac = mac.finalize().into_bytes();
    if their_mac.ct_eq(expected_mac.as_slice()).unwrap_u8() != 1 {
        return Err(SignalError::Crypto("provisioning envelope MAC mismatch"));
    }

    let plaintext = Zeroizing::new(
        aes_256_cbc_decrypt(ciphertext, &aes_key, &iv)
            .map_err(|_| SignalError::Crypto("provisioning AES-CBC decrypt failed"))?,
    );
    Ok(ProvisionMessage::decode(plaintext.as_slice())?)
}

/// Encrypts a [`ProvisionMessage`] into a [`ProvisionEnvelope`] (used in tests and primary-side tooling).
pub fn encrypt_provision_envelope(
    secondary_public_key: &PublicKey,
    message: &ProvisionMessage,
) -> Result<ProvisionEnvelope> {
    let mut rng = rand::rng();
    let ephemeral = KeyPair::generate(&mut rng);
    let shared_secret = Zeroizing::new(
        ephemeral
            .private_key
            .calculate_agreement(secondary_public_key)?,
    );

    let hk = Hkdf::<Sha256>::new(None, &shared_secret);
    let mut derived = Zeroizing::new([0u8; 64]);
    hk.expand(PROVISIONING_INFO, &mut *derived)
        .map_err(|_| SignalError::Crypto("provisioning HKDF expand failed"))?;
    let aes_key: [u8; 32] = derived[..32].try_into().expect("32 bytes");
    let mac_key: [u8; 32] = derived[32..64].try_into().expect("32 bytes");

    let mut iv = [0u8; IV_LEN];
    rand::RngCore::fill_bytes(&mut rng, &mut iv);
    let plaintext = Zeroizing::new(message.encode_to_vec());
    let ciphertext = aes_256_cbc_encrypt(&plaintext, &aes_key, &iv)
        .map_err(|_| SignalError::Crypto("provisioning AES-CBC encrypt failed"))?;

    let mut body = Vec::with_capacity(1 + IV_LEN + ciphertext.len() + MAC_LEN);
    body.push(PROVISION_VERSION);
    body.extend_from_slice(&iv);
    body.extend_from_slice(&ciphertext);

    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(&mac_key)
        .map_err(|_| SignalError::Crypto("invalid hmac key"))?;
    mac.update(&body);
    body.extend_from_slice(&mac.finalize().into_bytes());

    Ok(ProvisionEnvelope {
        public_key: Some(ephemeral.public_key.serialize().to_vec()),
        body: Some(body),
    })
}

/// Encrypts a linked device name (e.g. `"Still"`) matching Signal-Android `DeviceNameCipher`.
pub fn encrypt_device_name(name: &[u8], aci_identity: &IdentityKeyPair) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let ephemeral = KeyPair::generate(&mut rng);
    let master_secret = Zeroizing::new(
        ephemeral
            .private_key
            .calculate_agreement(aci_identity.public_key())?,
    );
    let synthetic_iv = compute_synthetic_iv(&master_secret, name);
    let cipher_key = Zeroizing::new(compute_device_name_cipher_key(
        &master_secret,
        &synthetic_iv,
    ));

    let mut ciphertext = name.to_vec();
    let mut ctr = Aes256Ctr32::from_key(&*cipher_key, &[0u8; 12], 0)
        .map_err(|_| SignalError::Crypto("AES-256-CTR init failed"))?;
    ctr.process(&mut ciphertext);

    let proto = DeviceName {
        ephemeral_public: Some(ephemeral.public_key.serialize().to_vec()),
        synthetic_iv: Some(synthetic_iv.to_vec()),
        ciphertext: Some(ciphertext),
    };
    Ok(proto.encode_to_vec())
}

/// Decrypts a Signal `DeviceName` protobuf blob (matches `DeviceNameCipher.decryptDeviceName`).
pub fn decrypt_device_name(
    encoded: &[u8],
    aci_identity: &IdentityKeyPair,
) -> Result<Zeroizing<Vec<u8>>> {
    let proto = DeviceName::decode(encoded)?;
    let ephemeral_pub = PublicKey::deserialize(
        proto
            .ephemeral_public
            .as_deref()
            .ok_or(SignalError::Crypto("DeviceName missing ephemeralPublic"))?,
    )?;
    let synthetic_iv: [u8; SYNTHETIC_IV_LEN] = proto
        .synthetic_iv
        .as_deref()
        .ok_or(SignalError::Crypto("DeviceName missing syntheticIv"))?
        .try_into()
        .map_err(|_| SignalError::Crypto("DeviceName invalid syntheticIv length"))?;
    let ciphertext = proto
        .ciphertext
        .as_deref()
        .ok_or(SignalError::Crypto("DeviceName missing ciphertext"))?;

    let master_secret = Zeroizing::new(
        aci_identity
            .private_key()
            .calculate_agreement(&ephemeral_pub)?,
    );
    let cipher_key = Zeroizing::new(compute_device_name_cipher_key(
        &master_secret,
        &synthetic_iv,
    ));

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let mut ctr = Aes256Ctr32::from_key(&*cipher_key, &[0u8; 12], 0)
        .map_err(|_| SignalError::Crypto("AES-256-CTR init failed"))?;
    ctr.process(&mut plaintext);

    let expected_iv = compute_synthetic_iv(&master_secret, &plaintext);
    if synthetic_iv.ct_eq(&expected_iv).unwrap_u8() != 1 {
        return Err(SignalError::Crypto("DeviceName syntheticIv mismatch"));
    }
    Ok(plaintext)
}

fn compute_synthetic_iv(master_secret: &[u8], plaintext: &[u8]) -> [u8; SYNTHETIC_IV_LEN] {
    let mut key_mac = HmacSha256::new_from_slice(master_secret).expect("valid key");
    key_mac.update(b"auth");
    let iv_key = Zeroizing::new(key_mac.finalize().into_bytes());

    let mut iv_mac = HmacSha256::new_from_slice(iv_key.as_slice()).expect("valid key");
    iv_mac.update(plaintext);
    let digest = iv_mac.finalize().into_bytes();
    let mut out = [0u8; SYNTHETIC_IV_LEN];
    out.copy_from_slice(&digest[..SYNTHETIC_IV_LEN]);
    out
}

fn compute_device_name_cipher_key(
    master_secret: &[u8],
    synthetic_iv: &[u8; SYNTHETIC_IV_LEN],
) -> [u8; 32] {
    let mut key_mac = HmacSha256::new_from_slice(master_secret).expect("valid key");
    key_mac.update(b"cipher");
    let cipher_key_key = Zeroizing::new(key_mac.finalize().into_bytes());

    let mut cipher_mac = HmacSha256::new_from_slice(cipher_key_key.as_slice()).expect("valid key");
    cipher_mac.update(synthetic_iv);
    let digest = cipher_mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// --- `PUT /v1/devices/link` JSON wire types (matches `RegistrationApiV2.kt`) ---

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCapabilities {
    pub storage: bool,
    pub versioned_expiration_timer: bool,
    pub attachment_backfill: bool,
    pub spqr: bool,
    pub username_change_sync_message: bool,
    pub optional_phone_number: bool,
}

impl Default for DeviceCapabilities {
    fn default() -> Self {
        Self {
            storage: true,
            versioned_expiration_timer: true,
            attachment_backfill: true,
            spqr: true,
            username_change_sync_message: true,
            optional_phone_number: true,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAttributes {
    pub fetches_messages: bool,
    pub registration_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_registration_id: Option<u32>,
    pub name: String,
    pub capabilities: DeviceCapabilities,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPreKeyEntity {
    pub key_id: u32,
    pub public_key: String,
    pub signature: String,
}

impl SignedPreKeyEntity {
    pub fn from_record(record: &SignedPreKeyRecord) -> Result<Self> {
        Ok(Self {
            key_id: record.id()?.into(),
            public_key: BASE64.encode(record.public_key()?.serialize()),
            signature: BASE64.encode(record.signature()?),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KyberPreKeyEntity {
    pub key_id: u32,
    pub public_key: String,
    pub signature: String,
}

impl KyberPreKeyEntity {
    pub fn from_record(record: &KyberPreKeyRecord) -> Result<Self> {
        Ok(Self {
            key_id: record.id()?.into(),
            public_key: BASE64.encode(record.public_key()?.serialize()),
            signature: BASE64.encode(record.signature()?),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterSecondaryRequest {
    pub verification_code: String,
    pub account_attributes: DeviceAttributes,
    pub aci_signed_pre_key: SignedPreKeyEntity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_signed_pre_key: Option<SignedPreKeyEntity>,
    pub aci_pq_last_resort_pre_key: KyberPreKeyEntity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_pq_last_resort_pre_key: Option<KyberPreKeyEntity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkDeviceResponse {
    pub device_id: u32,
}

/// Registers this secondary device via `PUT /v1/devices/link` using Signal's pinned HTTPS client.
pub async fn register_secondary_device(
    transport: &SignalTransport,
    aci: Aci,
    password: &str,
    request: &RegisterSecondaryRequest,
) -> Result<u32> {
    let basic = Zeroizing::new(format!(
        "Basic {}",
        BASE64.encode(format!("{}:{password}", aci.service_id_string()))
    ));
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&basic).map_err(|_| SignalError::Config("invalid auth header"))?,
    );
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    let json = serde_json::to_vec(request)
        .map_err(|e| SignalError::Transport(format!("serialize link request: {e}")))?;

    let reply = transport
        .https_request(
            CHAT_HTTP_HOST,
            Method::PUT,
            "/v1/devices/link",
            headers,
            Some(Bytes::from(json)),
            Duration::from_secs(30),
        )
        .await?
        .ensure_success("/v1/devices/link")?;

    let parsed: LinkDeviceResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse link response: {e}")))?;
    Ok(parsed.device_id)
}

// --- Primary-side linked device management & Signal Desktop linking ---

/// One device entry returned by the Signal server for this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteLinkedDevice {
    pub id: u8,
    pub encrypted_name: Vec<u8>,
    pub last_seen_ms: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyDeviceListResponse {
    #[serde(default)]
    devices: Vec<LegacyDeviceEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyDeviceEntry {
    id: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    last_seen: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProvisioningCodeResponse {
    verification_code: String,
    /// Absent on servers older than the long-poll endpoint; the link still works.
    #[serde(default)]
    token_identifier: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProvisioningEnvelopeBody<'a> {
    body: &'a str,
}

/// Parses a Signal `sgnl://linkdevice?uuid=...&pub_key=...` QR URI shown by Signal Desktop or
/// another secondary device.
pub fn parse_link_uri(uri: &str) -> Result<(String, PublicKey)> {
    let parsed =
        url::Url::parse(uri.trim()).map_err(|_| SignalError::Crypto("invalid link URI"))?;
    if parsed.scheme() != "sgnl" || parsed.host_str() != Some("linkdevice") {
        return Err(SignalError::Crypto("not a Signal linkdevice URI"));
    }
    let mut uuid: Option<String> = None;
    let mut pub_key_b64: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "uuid" if !v.trim().is_empty() => uuid = Some(v.into_owned()),
            "pub_key" if !v.trim().is_empty() => pub_key_b64 = Some(v.into_owned()),
            _ => {}
        }
    }
    let device_id = uuid.ok_or(SignalError::Crypto("link URI missing uuid"))?;
    let pub_key_raw = pub_key_b64.ok_or(SignalError::Crypto("link URI missing pub_key"))?;
    let key_bytes = decode_flexible_b64(pub_key_raw.trim())
        .ok_or(SignalError::Crypto("link URI invalid base64 pub_key"))?;
    let pub_key = PublicKey::deserialize(&key_bytes)?;
    Ok((device_id, pub_key))
}

fn decode_flexible_b64(s: &str) -> Option<Vec<u8>> {
    BASE64
        .decode(s)
        .or_else(|_| BASE64_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .ok()
}

fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Lists all devices on the current account via gRPC (`Devices/GetDevices`) with WS REST fallback.
pub async fn fetch_linked_devices(auth_ws: &ChatConnection) -> Result<Vec<RemoteLinkedDevice>> {
    if let Some(h2) = auth_ws.shared_h2_connection()
        && let Ok(devices) = Auth(h2).get_devices().await
    {
        return Ok(devices
            .into_iter()
            .map(|d| RemoteLinkedDevice {
                id: u8::from(d.id),
                encrypted_name: d.encrypted_name,
                last_seen_ms: d.last_seen.epoch_millis() as i64,
            })
            .collect());
    }

    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v1/devices",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/devices")?;
    let parsed: LegacyDeviceListResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse devices list: {e}")))?;
    Ok(parsed
        .devices
        .into_iter()
        .filter_map(|d| {
            let id = u8::try_from(d.id).ok()?;
            let encrypted_name = d
                .name
                .as_deref()
                .and_then(decode_flexible_b64)
                .unwrap_or_default();
            Some(RemoteLinkedDevice {
                id,
                encrypted_name,
                last_seen_ms: d.last_seen,
            })
        })
        .collect())
}

/// Removes a linked device from the account via gRPC (`Devices/RemoveDevice`) with WS REST fallback.
pub async fn remove_linked_device(auth_ws: &ChatConnection, device_id: DeviceId) -> Result<()> {
    if let Some(h2) = auth_ws.shared_h2_connection()
        && Auth(h2).remove_device(device_id).await.is_ok()
    {
        return Ok(());
    }
    let path = format!("/v1/devices/{}", u8::from(device_id));
    SignalTransport::ws_request(
        auth_ws,
        Method::DELETE,
        &path,
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/devices")?;
    Ok(())
}

/// A provisioning code and the identifier used to wait for the new device.
pub struct ProvisioningCode {
    pub code: String,
    pub token_identifier: Option<String>,
}

/// Requests a one-time provisioning verification code from the primary device (`GET /v1/devices/provisioning/code`).
pub async fn fetch_provisioning_code(auth_ws: &ChatConnection) -> Result<ProvisioningCode> {
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v1/devices/provisioning/code",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/devices/provisioning/code")?;
    let parsed: ProvisioningCodeResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse provisioning code: {e}")))?;
    if parsed.verification_code.is_empty() {
        return Err(SignalError::Transport(
            "empty provisioning verification code".into(),
        ));
    }
    Ok(ProvisioningCode {
        code: parsed.verification_code,
        token_identifier: parsed.token_identifier,
    })
}

/// Waits until the new device has finished linking (`GET /v1/devices/wait_for_linked_device/{id}`).
/// The server answers 204 when the timeout passes without a device, 200 once one is linked.
pub async fn wait_for_linked_device(
    auth_ws: &ChatConnection,
    token_identifier: &str,
    timeout_secs: u64,
) -> Result<bool> {
    let path = format!(
        "/v1/devices/wait_for_linked_device/{}?timeout={}",
        encode_path_segment(token_identifier),
        timeout_secs
    );
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        &path,
        HeaderMap::new(),
        None,
        Duration::from_secs(timeout_secs + 15),
    )
    .await?;
    if reply.status == StatusCode::NO_CONTENT {
        return Ok(false);
    }
    reply.ensure_success("/v1/devices/wait_for_linked_device")?;
    Ok(true)
}

/// Delivers an encrypted [`ProvisionEnvelope`] to a waiting secondary device (`PUT /v1/provisioning/{id}`).
pub async fn send_provisioning_message(
    auth_ws: &ChatConnection,
    device_identifier: &str,
    envelope: &ProvisionEnvelope,
) -> Result<()> {
    let b64 = BASE64.encode(envelope.encode_to_vec());
    let json = serde_json::to_vec(&ProvisioningEnvelopeBody { body: &b64 })
        .map_err(|e| SignalError::Transport(format!("serialize provisioning body: {e}")))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let path = format!(
        "/v1/provisioning/{}",
        encode_path_segment(device_identifier)
    );
    SignalTransport::ws_request(
        auth_ws,
        Method::PUT,
        &path,
        headers,
        Some(Bytes::from(json)),
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/provisioning")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_envelope_and_device_name_roundtrip() {
        let mut rng = rand::rng();
        let secondary = IdentityKeyPair::generate(&mut rng);
        let msg = ProvisionMessage {
            aci: Some("11111111-2222-3333-4444-555555555555".into()),
            provisioning_code: Some("123456".into()),
            read_receipts: Some(true),
            ..Default::default()
        };
        let env = encrypt_provision_envelope(secondary.public_key(), &msg).unwrap();
        let decoded = decrypt_provision_envelope(&secondary, &env).unwrap();
        assert_eq!(decoded.aci, msg.aci);
        assert_eq!(decoded.provisioning_code, msg.provisioning_code);
        assert_eq!(decoded.read_receipts, Some(true));

        let uri = build_link_uri("abc+123==", secondary.public_key(), true);
        assert!(uri.starts_with("sgnl://linkdevice?uuid=abc%2B123%3D%3D&pub_key="));
        assert!(uri.ends_with("&capabilities=transfer"));

        let (parsed_uuid, parsed_key) = parse_link_uri(&uri).unwrap();
        assert_eq!(parsed_uuid, "abc+123==");
        assert_eq!(parsed_key, *secondary.public_key());

        assert!(parse_link_uri("https://example.com").is_err());
        assert!(parse_link_uri("sgnl://linkdevice?uuid=abc&pub_key=not_a_key").is_err());
        assert_eq!(encode_path_segment("abc+123/=="), "abc%2B123%2F%3D%3D");

        let enc_name = encrypt_device_name(b"Still", &secondary).unwrap();
        let dec_name = decrypt_device_name(&enc_name, &secondary).unwrap();
        assert_eq!(dec_name.as_slice(), b"Still");
    }
}
