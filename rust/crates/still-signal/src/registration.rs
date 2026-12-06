//! Account registration, primary-device promotion, SGX-attested SVR2 PIN restore,
//! and versioned profile write (`PUT /v1/profile`).
//!
//! Built directly on official `libsignal-net-chat::registration` and `libsignal-net::svr2`.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use attest::svr2::lookup_groupid;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures::future::BoxFuture;
use http::{HeaderMap, HeaderValue, Method};
use libsignal_account_keys::PinHash;
use libsignal_core::Aci;
use libsignal_net::auth::Auth as SvrAuth;
use libsignal_net::chat::{ChatConnection, ConnectError as ChatConnectError};
use libsignal_net::svr2::ops::do_restore;
use libsignal_net::svr2::{Error as Svr2Error, RestoreResult as Svr2RestoreResult};
use libsignal_net_chat::api::Unauth;
use libsignal_net_chat::registration::ConnectUnauthChat;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zkgroup::profiles::ProfileKey;

use crate::directory::aes_256_gcm_encrypt_signal;
use crate::transport::SignalTransport;
use crate::{Result, SignalError};

/// Adapter exposing [`SignalTransport`] as `libsignal-net-chat`'s [`ConnectUnauthChat`].
#[derive(Clone)]
pub struct TransportRegistrationConnector {
    transport: Arc<SignalTransport>,
}

impl std::panic::RefUnwindSafe for TransportRegistrationConnector {}
impl std::panic::UnwindSafe for TransportRegistrationConnector {}

impl TransportRegistrationConnector {
    pub fn new(transport: Arc<SignalTransport>) -> Self {
        Self { transport }
    }

    pub fn boxed(
        transport: Arc<SignalTransport>,
    ) -> Box<dyn ConnectUnauthChat + Send + Sync + std::panic::UnwindSafe> {
        Box::new(Self::new(transport))
    }
}

impl ConnectUnauthChat for TransportRegistrationConnector {
    fn connect_chat(
        &self,
        on_disconnect: tokio::sync::oneshot::Sender<Infallible>,
    ) -> BoxFuture<'_, std::result::Result<Unauth<ChatConnection>, ChatConnectError>> {
        Box::pin(async move {
            self.transport
                .connect_unauthenticated_for_registration(on_disconnect)
                .await
        })
    }
}

/// Standard capability strings Still advertises on primary registration / sign-up.
pub fn default_registration_capabilities() -> HashSet<&'static str> {
    HashSet::from([
        "storage",
        "versionedExpirationTimer",
        "attachmentBackfill",
        "spqr",
        "usernameChangeSyncMessage",
        "optionalPhoneNumber",
    ])
}

// --- SGX-attested SVR2 PIN Restore (Pre-registration & Post-registration) ---

#[derive(Debug)]
pub enum Svr2RestoreOutcome {
    Restored(Zeroizing<[u8; 32]>),
    PinMismatch { tries_remaining: u32 },
    Missing,
    NetworkError(String),
    OtherError(String),
}

#[derive(Debug, Deserialize)]
struct SvrAuthResponse {
    username: String,
    password: String,
}

/// Fetches SVR2 enclave credentials over an authenticated connection (`GET /v2/svr/auth`).
pub async fn fetch_svr2_auth(auth_ws: &ChatConnection) -> Result<SvrAuth> {
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v2/svr/auth",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v2/svr/auth")?;
    let parsed: SvrAuthResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse svr2 auth json: {e}")))?;
    Ok(SvrAuth {
        username: parsed.username,
        password: parsed.password,
    })
}

/// Normalizes a Signal PIN (trims surrounding whitespace, strips ASCII whitespace for numeric PINs).
pub fn normalize_pin(pin: &str) -> Zeroizing<Vec<u8>> {
    let trimmed = pin.trim();
    if trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || c.is_ascii_whitespace())
    {
        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        return Zeroizing::new(compact.into_bytes());
    }
    Zeroizing::new(trimmed.as_bytes().to_vec())
}

/// Restores a 32-byte account master key from Signal's SGX-attested SVR2 enclaves
/// (tries the current enclave first, then previous if configured).
pub async fn restore_master_key_svr2(
    transport: &SignalTransport,
    auth: &SvrAuth,
    pin: &str,
) -> Svr2RestoreOutcome {
    let normalized = normalize_pin(pin);
    for endpoint in transport.svr2_endpoints() {
        let mr_bytes = endpoint.params.mr_enclave.as_ref();
        let Some(group_id) = lookup_groupid(mr_bytes) else {
            continue;
        };
        let salt = PinHash::make_salt(&auth.username, group_id);
        let pin_hash = match PinHash::create(&normalized, &salt) {
            Ok(h) => h,
            Err(e) => return Svr2RestoreOutcome::OtherError(format!("pin hash failed: {e}")),
        };

        let mut conn = match transport.connect_svr2(endpoint, auth).await {
            Ok(c) => c,
            Err(e) if e.is_enclave_not_found() => continue,
            Err(Svr2Error::Connect(e)) => return Svr2RestoreOutcome::NetworkError(e.to_string()),
            Err(Svr2Error::AllConnectionAttemptsFailed) => {
                return Svr2RestoreOutcome::NetworkError(
                    "all SVR2 connection attempts failed".into(),
                );
            }
            Err(e) => return Svr2RestoreOutcome::OtherError(e.to_string()),
        };

        match do_restore(&mut conn, &pin_hash.access_key).await {
            Ok(Svr2RestoreResult { data, .. }) => {
                let Ok(blob): std::result::Result<[u8; 48], _> = data.try_into() else {
                    return Svr2RestoreOutcome::OtherError("invalid SVR2 ciphertext length".into());
                };
                match pin_hash.decode_master_key(&blob) {
                    Some(master_key) => {
                        return Svr2RestoreOutcome::Restored(Zeroizing::new(master_key));
                    }
                    None => {
                        return Svr2RestoreOutcome::OtherError(
                            "SVR2 master key decryption failed".into(),
                        );
                    }
                }
            }
            Err(Svr2Error::RestoreFailed { tries_left }) => {
                return Svr2RestoreOutcome::PinMismatch {
                    tries_remaining: tries_left,
                };
            }
            Err(Svr2Error::DataMissing) => continue,
            Err(e) if e.is_enclave_not_found() => continue,
            Err(Svr2Error::Service(e)) => return Svr2RestoreOutcome::NetworkError(e.to_string()),
            Err(e) => return Svr2RestoreOutcome::OtherError(e.to_string()),
        }
    }
    Svr2RestoreOutcome::Missing
}

// --- Versioned Profile Write (`PUT /v1/profile`, matching `SignUp.kt` / `ProfileApi.kt`) ---

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileWriteBody {
    version: String,
    name: String,
    about: String,
    about_emoji: String,
    avatar: bool,
    same_avatar: bool,
    commitment: String,
    badge_ids: Vec<String>,
}

/// Encrypts a Signal profile string field with zero-padding to `padded_len` bytes.
pub fn encrypt_profile_field(
    profile_key: &[u8; 32],
    value: &str,
    padded_len: usize,
) -> Result<String> {
    let raw = value.as_bytes();
    let target_len = if raw.len() <= padded_len {
        padded_len
    } else {
        raw.len()
    };
    let mut padded = Zeroizing::new(vec![0u8; target_len]);
    padded[..raw.len()].copy_from_slice(raw);
    let ct = aes_256_gcm_encrypt_signal(profile_key, &padded)?;
    Ok(BASE64.encode(ct))
}

/// Sets the account's versioned encrypted profile name (`PUT /v1/profile`).
pub async fn set_versioned_profile_name(
    auth_ws: &ChatConnection,
    aci: Aci,
    profile_key_bytes: [u8; 32],
    given_name: &str,
) -> Result<()> {
    let pk = ProfileKey::create(profile_key_bytes);
    let version = pk.get_profile_key_version(aci);
    let commitment = pk.get_commitment(aci);

    let name_padded_len = if given_name.len() <= 53 { 53 } else { 257 };
    let body = ProfileWriteBody {
        version: hex::encode(version.as_ref()),
        name: encrypt_profile_field(&profile_key_bytes, given_name, name_padded_len)?,
        about: encrypt_profile_field(&profile_key_bytes, "", 128)?,
        about_emoji: encrypt_profile_field(&profile_key_bytes, "", 32)?,
        avatar: false,
        same_avatar: true,
        commitment: BASE64.encode(zkgroup::serialize(&commitment)),
        badge_ids: Vec::new(),
    };

    let json = serde_json::to_vec(&body)
        .map_err(|e| SignalError::Transport(format!("serialize profile write: {e}")))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    SignalTransport::ws_request(
        auth_ws,
        Method::PUT,
        "/v1/profile",
        headers,
        Some(Bytes::from(json)),
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v1/profile")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::decrypt_profile_name;

    #[test]
    fn profile_field_encryption_roundtrips_with_decrypt_profile_name() {
        let key = [0x44u8; 32];
        let enc = encrypt_profile_field(&key, "Ada", 53).unwrap();
        let dec = decrypt_profile_name(&key, &enc).unwrap();
        assert_eq!(dec.as_deref(), Some("Ada"));
    }

    #[test]
    fn normalize_pin_strips_whitespace_only_for_numeric_pins() {
        assert_eq!(normalize_pin(" 12 34 56 ").as_slice(), b"123456");
        assert_eq!(normalize_pin("  abc def  ").as_slice(), b"abc def");
    }
}
