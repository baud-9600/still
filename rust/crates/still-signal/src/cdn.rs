//! Signal CDN attachment encryption/decryption (`AttachmentCipher` + `PaddingInputStream`),
//! pinned HTTPS CDN download/upload (CDN0/2/3), and link-and-sync history transfer archive endpoints.

use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use libsignal_net::chat::ChatConnection;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use signal_crypto::{aes_256_cbc_decrypt, aes_256_cbc_encrypt};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::env::cdn_host;
use crate::messages::get_attachment_upload_form;
use crate::transport::SignalTransport;
use crate::{Result, SignalError};

type HmacSha256 = Hmac<Sha256>;

const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const KEY_LEN: usize = 64;

/// Output of Signal wire-format attachment encryption (AES-256-CBC + HMAC-SHA256 + SHA-256 digest).
pub struct EncryptedAttachment {
    pub ciphertext: Vec<u8>,
    pub key: Zeroizing<[u8; KEY_LEN]>,
    pub digest: [u8; 32],
    pub plaintext_len: usize,
}

/// Signal's exponential attachment padding size (`PaddingInputStream.getPaddedSize`).
pub fn padded_attachment_size(size: usize) -> usize {
    if size == 0 {
        return 541;
    }
    let exp = ((size as f64).ln() / 1.05_f64.ln()).ceil();
    (1.05_f64.powf(exp).floor().max(541.0)) as usize
}

/// Encrypts attachment bytes into Signal's CDN wire format: `IV (16) || AES-256-CBC(padded) || HMAC-SHA256(32)`.
pub fn encrypt_attachment(plaintext: &[u8]) -> Result<EncryptedAttachment> {
    let mut rng = rand::rng();
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let mut iv = [0u8; IV_LEN];
    rand::RngCore::fill_bytes(&mut rng, &mut *key);
    rand::RngCore::fill_bytes(&mut rng, &mut iv);

    let aes_key: [u8; 32] = key[..32].try_into().expect("32 bytes");
    let mac_key: [u8; 32] = key[32..64].try_into().expect("32 bytes");

    let padded_len = padded_attachment_size(plaintext.len()).max(plaintext.len());
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    padded[..plaintext.len()].copy_from_slice(plaintext);

    let ct = aes_256_cbc_encrypt(&padded, &aes_key, &iv)
        .map_err(|_| SignalError::Crypto("attachment AES-CBC encrypt failed"))?;

    let mut wire = Vec::with_capacity(IV_LEN + ct.len() + MAC_LEN);
    wire.extend_from_slice(&iv);
    wire.extend_from_slice(&ct);

    let mut mac = HmacSha256::new_from_slice(&mac_key).expect("valid key");
    mac.update(&wire);
    wire.extend_from_slice(&mac.finalize().into_bytes());

    let digest: [u8; 32] = Sha256::digest(&wire).into();

    Ok(EncryptedAttachment {
        ciphertext: wire,
        key,
        digest,
        plaintext_len: plaintext.len(),
    })
}

/// Verifies SHA-256 digest and HMAC-SHA256, then decrypts a Signal CDN attachment blob.
/// If `unpadded_size` is provided (> 0 and <= decrypted length), trims trailing zero padding.
pub fn decrypt_attachment(
    wire: &[u8],
    key: &[u8],
    expected_digest: &[u8],
    unpadded_size: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != KEY_LEN {
        return Err(SignalError::Crypto("attachment key must be 64 bytes"));
    }
    if wire.len() <= IV_LEN + MAC_LEN {
        return Err(SignalError::Crypto("attachment ciphertext too short"));
    }

    let actual_digest = Sha256::digest(wire);
    if expected_digest.len() != 32
        || actual_digest.as_slice().ct_eq(expected_digest).unwrap_u8() != 1
    {
        return Err(SignalError::Crypto("attachment SHA-256 digest mismatch"));
    }

    let aes_key: [u8; 32] = key[..32].try_into().expect("32 bytes");
    let mac_key: [u8; 32] = key[32..64].try_into().expect("32 bytes");

    let split = wire.len() - MAC_LEN;
    let iv_and_ct = &wire[..split];
    let their_mac = &wire[split..];

    let mut mac = HmacSha256::new_from_slice(&mac_key).expect("valid key");
    mac.update(iv_and_ct);
    let expected_mac = mac.finalize().into_bytes();
    if their_mac.ct_eq(expected_mac.as_slice()).unwrap_u8() != 1 {
        return Err(SignalError::Crypto("attachment HMAC mismatch"));
    }

    let iv: [u8; IV_LEN] = iv_and_ct[..IV_LEN].try_into().expect("16 bytes");
    let ct = &iv_and_ct[IV_LEN..];
    let mut plain = Zeroizing::new(
        aes_256_cbc_decrypt(ct, &aes_key, &iv)
            .map_err(|_| SignalError::Crypto("attachment AES-CBC decrypt failed"))?,
    );

    if let Some(size) = unpadded_size
        && size > 0
        && size <= plain.len()
    {
        plain.truncate(size);
    }
    Ok(plain)
}

/// Identifies an attachment object on Signal's CDN.
#[derive(Debug, Clone)]
pub enum CdnRemoteId {
    Numeric(u64),
    StringKey(String),
}

impl CdnRemoteId {
    fn path(&self) -> String {
        match self {
            Self::Numeric(id) => format!("/attachments/{id}"),
            Self::StringKey(key) => format!("/attachments/{key}"),
        }
    }
}

/// Downloads a raw encrypted attachment blob from Signal CDN (`cdn.signal.org`, `cdn2`, `cdn3`).
pub async fn download_cdn_object(
    transport: &SignalTransport,
    cdn_number: u32,
    remote_id: &CdnRemoteId,
    max_bytes: usize,
) -> Result<Bytes> {
    let host = cdn_host(cdn_number).ok_or(SignalError::Config("unsupported CDN number"))?;
    let path = remote_id.path();
    let reply = transport
        .https_request_bounded(
            host,
            Method::GET,
            &path,
            HeaderMap::new(),
            None,
            Duration::from_secs(120),
            max_bytes,
        )
        .await?
        .ensure_success("/attachments/{id}")?;
    if reply.body.len() > max_bytes {
        return Err(SignalError::Transport(
            "downloaded attachment exceeds limit".into(),
        ));
    }
    Ok(reply.body)
}

/// Result of uploading an encrypted attachment blob to Signal's CDN.
#[derive(Debug, Clone)]
pub struct UploadedCdnObject {
    pub cdn_number: u32,
    pub cdn_key: String,
    pub upload_timestamp_ms: u64,
}

/// Uploads an already-encrypted attachment ciphertext to Signal's CDN (CDN2 or CDN3).
pub async fn upload_cdn_object(
    transport: &SignalTransport,
    auth_ws: &ChatConnection,
    ciphertext: Bytes,
) -> Result<UploadedCdnObject> {
    let total_len = ciphertext.len() as u64;
    let form = get_attachment_upload_form(auth_ws, total_len).await?;
    let host = cdn_host(form.cdn).ok_or(SignalError::Config("unsupported upload CDN number"))?;
    let upload_path = path_from_location(&form.signed_upload_url);

    let mut form_headers = HeaderMap::new();
    for (k, v) in &form.headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        if let (Ok(name), Ok(val)) = (HeaderName::try_from(k.as_str()), HeaderValue::from_str(v)) {
            form_headers.insert(name, val);
        }
    }

    match form.cdn {
        3 => {
            // CDN3 (Tus protocol): POST signedUploadLocation with body directly (single-shot creation-with-upload).
            let mut headers = form_headers;
            headers.insert(
                HeaderName::from_static("tus-resumable"),
                HeaderValue::from_static("1.0.0"),
            );
            headers.insert(
                HeaderName::from_static("upload-length"),
                HeaderValue::from_str(&total_len.to_string()).expect("digits"),
            );
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/offset+octet-stream"),
            );
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&total_len.to_string()).expect("digits"),
            );
            let reply = transport
                .https_request(
                    host,
                    Method::POST,
                    &upload_path,
                    headers,
                    Some(ciphertext),
                    Duration::from_secs(120),
                )
                .await?;
            if reply.status == http::StatusCode::TOO_MANY_REQUESTS {
                return Err(SignalError::RateLimited(retry_after_from_headers(
                    &reply.headers,
                )));
            }
            reply.ensure_success("cdn3 upload")?;
        }
        2 => {
            // CDN2 (GCS resumable): POST empty to obtain Location, then PUT bytes.
            let mut start_headers = form_headers;
            start_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            start_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            let init = transport
                .https_request(
                    host,
                    Method::POST,
                    &upload_path,
                    start_headers,
                    None,
                    Duration::from_secs(30),
                )
                .await?
                .ensure_success("cdn2 resumable init")?;
            let location = init
                .headers
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(SignalError::Transport(
                    "cdn2 missing Location header".into(),
                ))?;
            let put_path = path_from_location(location);

            let mut put_headers = HeaderMap::new();
            put_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            put_headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&total_len.to_string()).expect("digits"),
            );
            if total_len > 0 {
                let range = format!("bytes 0-{}/{total_len}", total_len - 1);
                put_headers.insert(
                    http::header::CONTENT_RANGE,
                    HeaderValue::from_str(&range).expect("valid range"),
                );
            }
            let reply = transport
                .https_request(
                    host,
                    Method::PUT,
                    &put_path,
                    put_headers,
                    Some(ciphertext),
                    Duration::from_secs(120),
                )
                .await?;
            if reply.status == http::StatusCode::TOO_MANY_REQUESTS {
                return Err(SignalError::RateLimited(retry_after_from_headers(
                    &reply.headers,
                )));
            }
            reply.ensure_success("cdn2 upload")?;
        }
        _ => return Err(SignalError::Config("unsupported upload CDN number")),
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    Ok(UploadedCdnObject {
        cdn_number: form.cdn,
        cdn_key: form.key,
        upload_timestamp_ms: now_ms,
    })
}

fn retry_after_from_headers(headers: &HeaderMap) -> Duration {
    let secs = headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(60)
        .clamp(5, 3600);
    Duration::from_secs(secs)
}

fn path_from_location(location: &str) -> String {
    if location.starts_with('/') {
        return location.to_owned();
    }
    if let Ok(parsed) = url::Url::parse(location) {
        let mut s = parsed.path().to_owned();
        if let Some(q) = parsed.query() {
            s.push('?');
            s.push_str(q);
        }
        return s;
    }
    format!("/{location}")
}

// --- Link & Sync history transfer archive endpoints ---

#[derive(Debug, Clone, Deserialize)]
pub struct TransferArchiveResponse {
    pub cdn: Option<u32>,
    pub key: Option<String>,
    pub error: Option<String>,
}

/// Long-polls Signal for the primary device's uploaded link-and-sync history archive
/// (`GET /v1/devices/transfer_archive?timeout={timeout_secs}`).
/// Returns `Ok(None)` on 204 No Content (still waiting).
pub async fn wait_for_transfer_archive(
    auth_ws: &ChatConnection,
    timeout_secs: u64,
) -> Result<Option<TransferArchiveResponse>> {
    let path = format!("/v1/devices/transfer_archive?timeout={timeout_secs}");
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        &path,
        HeaderMap::new(),
        None,
        Duration::from_secs(timeout_secs + 15),
    )
    .await?;
    if reply.status == http::StatusCode::NO_CONTENT || reply.body.is_empty() {
        return Ok(None);
    }
    let reply = reply.ensure_success("/v1/devices/transfer_archive")?;
    let parsed: TransferArchiveResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse transfer archive json: {e}")))?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_cipher_roundtrip_padding_and_tamper_rejection() {
        assert_eq!(padded_attachment_size(0), 541);
        assert_eq!(padded_attachment_size(10), 541);
        assert!(padded_attachment_size(10_000) >= 10_000);

        let payload = b"Post-quantum safe Still attachment test payload 1234567890!";
        let enc = encrypt_attachment(payload).unwrap();
        let dec = decrypt_attachment(&enc.ciphertext, &*enc.key, &enc.digest, Some(payload.len()))
            .unwrap();
        assert_eq!(dec.as_slice(), payload);

        // Tampered ciphertext rejected via SHA-256 digest check.
        let mut bad = enc.ciphertext.clone();
        bad[20] ^= 0x01;
        assert!(decrypt_attachment(&bad, &*enc.key, &enc.digest, Some(payload.len())).is_err());

        // Valid digest for tampered ciphertext still rejected via HMAC-SHA256 check.
        let bad_digest: [u8; 32] = Sha256::digest(&bad).into();
        assert!(decrypt_attachment(&bad, &*enc.key, &bad_digest, Some(payload.len())).is_err());
    }
}
