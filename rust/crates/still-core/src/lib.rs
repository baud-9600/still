//! Platform-agnostic Still engine core.
//!
//! Shared across Android (via `still-ffi` / BoltFFI) and future Rust frontends
//! (desktop GPUI, CLI) without leaking platform or FFI details.

use std::path::Path;

use still_store::{CIPHER_SUITE_ID, DB_KEY_LEN, EncryptedStore};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("store error: {0}")]
    Store(#[from] still_store::StoreError),
    #[error("signal error: {0}")]
    Signal(#[from] still_signal::SignalError),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// Diagnostic report produced by [`run_self_check`].
#[derive(Debug, Clone)]
pub struct CoreDiagnostics {
    pub sqlite_version: String,
    pub codec_version: String,
    pub cipher_suite: String,
    pub signal_chat_host: String,
    pub kyber1024_pub_bytes: u32,
    pub db_roundtrip_ok: bool,
    pub wrong_key_rejected: bool,
}

/// Runs a full end-to-end Phase 0 self-check against an encrypted database at `db_path`:
/// 1. Opens/creates the DB encrypted with AES-256 + HMAC-SHA512 using `raw_key` (32 bytes).
/// 2. Verifies round-trip read/write and confirms reopening with a wrong key fails.
/// 3. Exercises `libsignal-protocol` (Curve25519 + ML-KEM-1024), `libsignal-account-keys`,
///    and `libsignal-net` (BoringSSL).
pub fn run_self_check(db_path: impl AsRef<Path>, raw_key: &[u8]) -> Result<CoreDiagnostics> {
    let db_path = db_path.as_ref();
    let mut key = Zeroizing::new([0u8; DB_KEY_LEN]);
    if raw_key.len() != DB_KEY_LEN {
        return Err(still_store::StoreError::InvalidKeyLength(raw_key.len()).into());
    }
    key.copy_from_slice(raw_key);

    let (sqlite_version, codec_version, db_roundtrip_ok) = {
        let store = EncryptedStore::open(db_path, &*key)?;
        store.put_kv("still.rust.phase0", "ok")?;
        let val = store.get_kv("still.rust.phase0")?;
        let att_path = db_path.with_extension("stla.check");
        let vault = store.attachment_vault();
        vault.write_encrypted(&att_path, b"still-vault-ok")?;
        let decrypted = vault.read_decrypted(&att_path)?;
        let _ = std::fs::remove_file(&att_path);
        (
            store.sqlite_version()?,
            store.codec_version()?,
            val.as_deref() == Some("ok") && decrypted.as_slice() == b"still-vault-ok",
        )
    };

    let mut wrong = Zeroizing::new(*key);
    wrong[0] ^= 0xFF;
    let wrong_key_rejected = EncryptedStore::open(db_path, &*wrong).is_err();

    let sig = still_signal::verify_crypto_and_net()?;

    Ok(CoreDiagnostics {
        sqlite_version,
        codec_version,
        cipher_suite: CIPHER_SUITE_ID.to_string(),
        signal_chat_host: sig.chat_host,
        kyber1024_pub_bytes: sig.kyber_pub_len as u32,
        db_roundtrip_ok,
        wrong_key_rejected,
    })
}
