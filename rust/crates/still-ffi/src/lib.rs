//! BoltFFI boundary for Still's Rust core.
//!
//! Installs `1Password/zeroizing-alloc` as the global Rust allocator so every heap allocation
//! inside this shared library is scrubbed to zeros immediately upon deallocation.

use boltffi::*;
use zeroize::Zeroizing;
use zeroizing_alloc::ZeroAlloc;

#[global_allocator]
static ALLOC: ZeroAlloc<std::alloc::System> = ZeroAlloc(std::alloc::System);

boltffi::scaffolding!();

#[data]
#[derive(Clone, Debug)]
pub struct CoreDiagnostics {
    pub sqlite_version: String,
    pub codec_version: String,
    pub cipher_suite: String,
    pub signal_chat_host: String,
    pub kyber1024_pub_bytes: u32,
    pub db_roundtrip_ok: bool,
    pub wrong_key_rejected: bool,
    pub zeroizing_alloc_active: bool,
}

#[data]
#[derive(Clone, Debug)]
pub struct StillFfiError {
    pub message: String,
}

/// Runs the Phase 0 core self-check (encrypted AES-256/HMAC-SHA512 SQLite + ML-KEM-1024 +
/// libsignal-net/BoringSSL + ZeroAlloc) against `db_path` using the 32-byte `db_key`.
#[export]
pub fn run_core_self_check(db_path: String, db_key: Vec<u8>) -> Result<CoreDiagnostics, StillFfiError> {
    let key = Zeroizing::new(db_key);
    let report = still_core::run_self_check(&db_path, &key).map_err(|e| StillFfiError {
        message: e.to_string(),
    })?;

    Ok(CoreDiagnostics {
        sqlite_version: report.sqlite_version,
        codec_version: report.codec_version,
        cipher_suite: report.cipher_suite,
        signal_chat_host: report.signal_chat_host,
        kyber1024_pub_bytes: report.kyber1024_pub_bytes,
        db_roundtrip_ok: report.db_roundtrip_ok,
        wrong_key_rejected: report.wrong_key_rejected,
        zeroizing_alloc_active: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn ffi_self_check_runs_under_zeroizing_alloc() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("still-ffi-selfcheck-{nanos}.db"));
        let key = vec![0x42u8; 32];

        let diag = run_core_self_check(path.to_string_lossy().into_owned(), key)
            .expect("ffi self-check");
        assert!(diag.db_roundtrip_ok);
        assert!(diag.wrong_key_rejected);
        assert!(diag.zeroizing_alloc_active);
        assert_eq!(diag.cipher_suite, "sqlcipher-v4-aes256-hmac-sha512");
        assert!(diag.kyber1024_pub_bytes > 1500);
        assert!(!diag.signal_chat_host.is_empty());

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
