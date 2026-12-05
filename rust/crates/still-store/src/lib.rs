//! Encrypted SQLite storage for Still.
//!
//! Uses SQLite3MultipleCiphers (`still-sqlite3mc`, pure C, zero OpenSSL) configured in
//! SQLCipher v4 mode:
//! - Page cipher: AES-256-CBC (256-bit raw key -> CNSA 2.0 / post-quantum symmetric strength)
//! - Page authentication: HMAC-SHA512
//! - KDF (when passphrase-derived): PBKDF2-HMAC-SHA512
//! - Hardening: `SQLITE_SECURE_DELETE=1`, `SQLITE_TEMP_STORE=3` (RAM only), WAL mode.
//!
//! Keys are wrapped in [`zeroize::Zeroizing`] and never logged.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;
use zeroize::Zeroizing;

/// Exact raw symmetric key length (256 bits) required for post-quantum symmetric security.
pub const DB_KEY_LEN: usize = 32;

/// Identifier of the active on-disk cipher suite (for crypto-agile metadata headers).
pub const CIPHER_SUITE_ID: &str = "sqlcipher-v4-aes256-hmac-sha512";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database key must be exactly {DB_KEY_LEN} bytes (got {0})")]
    InvalidKeyLength(usize),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("encrypted database verification failed: {0}")]
    Verification(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// An open encrypted Still SQLite store.
pub struct EncryptedStore {
    conn: Connection,
}

impl EncryptedStore {
    /// Opens or creates an encrypted SQLite database at `path` using a raw 256-bit key.
    ///
    /// On Android, `raw_key` should be a 32-byte CSPRNG key wrapped at rest by an
    /// Android Keystore hardware-backed **AES-256-GCM** key (no RSA/EC wrapping).
    pub fn open(path: impl AsRef<Path>, raw_key: &[u8]) -> Result<Self> {
        if raw_key.len() != DB_KEY_LEN {
            return Err(StoreError::InvalidKeyLength(raw_key.len()));
        }
        // Keep the sqlite3mc static archive linked into the binary.
        let _ = still_sqlite3mc::sqlite_version_number();

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        apply_pq_symmetric_key(&conn, raw_key)?;

        // Verify the key works immediately (fails fast with SQLITE_NOTADB if wrong key).
        let cipher_ok: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
        let _ = cipher_ok;

        conn.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;",
        )?;

        Ok(Self { conn })
    }

    /// Returns the underlying `sqlite3mc` version string reported by SQLite.
    pub fn codec_version(&self) -> Result<String> {
        Ok(self
            .conn
            .query_row("SELECT sqlite3mc_version()", [], |r| r.get(0))?)
    }

    /// Returns the active cipher name reported by `sqlite3mc`.
    pub fn cipher_name(&self) -> Result<String> {
        Ok(self.conn.query_row("PRAGMA cipher", [], |r| r.get(0))?)
    }

    /// Returns the underlying SQLite version string.
    pub fn sqlite_version(&self) -> Result<String> {
        Ok(self
            .conn
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))?)
    }

    /// Ensures the minimal `key_value` table from Still's v12 schema exists.
    pub fn ensure_key_value_table(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS `key_value` (
                `key` TEXT NOT NULL,
                `value` TEXT NOT NULL,
                PRIMARY KEY(`key`)
            );",
        )?;
        Ok(())
    }

    pub fn put_kv(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO key_value (`key`, `value`) VALUES (?1, ?2)",
            [key, value],
        )?;
        Ok(())
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM key_value WHERE `key` = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }
}

/// Configures SQLite3MultipleCiphers in SQLCipher v4 mode (AES-256-CBC + HMAC-SHA512)
/// with a raw 256-bit key (`x'<64 hex chars>'`), zeroizing all key buffers on drop.
fn apply_pq_symmetric_key(conn: &Connection, raw_key: &[u8]) -> Result<()> {
    let mut key_copy = Zeroizing::new([0u8; DB_KEY_LEN]);
    key_copy.copy_from_slice(raw_key);

    let hex_key = Zeroizing::new(hex::encode(&*key_copy));
    // Raw 32-byte key in SQLCipher v4 format (`hmac_algorithm = 2` = SHA-512,
    // `kdf_algorithm = 2` = PBKDF2-HMAC-SHA512, `hmac_use = 1`, 256-bit AES key).
    let pragma = Zeroizing::new(format!(
        "PRAGMA cipher = 'sqlcipher';
         PRAGMA legacy = 4;
         PRAGMA hmac_use = 1;
         PRAGMA hmac_algorithm = 2;
         PRAGMA kdf_algorithm = 2;
         PRAGMA key = \"x'{hex}'\";",
        hex = hex_key.as_str(),
    ));
    conn.execute_batch(pragma.as_str())?;
    Ok(())
}

/// Migrates a plaintext SQLite database at `plaintext_path` into a new encrypted database
/// at `encrypted_path` using AES-256 + HMAC-SHA512 (`sqlite3mc` in-place `PRAGMA rekey`
/// on a fresh copy).
///
/// The original plaintext database is never modified or deleted; callers verify the new
/// encrypted database before swapping files.
pub fn migrate_plaintext_to_encrypted(
    plaintext_path: impl AsRef<Path>,
    encrypted_path: impl AsRef<Path>,
    raw_key: &[u8],
) -> Result<()> {
    if raw_key.len() != DB_KEY_LEN {
        return Err(StoreError::InvalidKeyLength(raw_key.len()));
    }
    let _ = still_sqlite3mc::sqlite_version_number();

    let plaintext_path = plaintext_path.as_ref();
    let encrypted_path = encrypted_path.as_ref();

    // First produce a consistent, self-contained plaintext copy (flushing any WAL from the source)
    // via SQLite's online backup API while opening the original strictly read-only.
    {
        let src = Connection::open_with_flags(plaintext_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut copy = Connection::open(encrypted_path)?;
        let backup = rusqlite::backup::Backup::new(&src, &mut copy)?;
        backup.step(-1)?;
    }

    // Encrypt the copy in place with SQLCipher v4 (AES-256-CBC + HMAC-SHA512).
    let conn = Connection::open(encrypted_path)?;
    let mut key_copy = Zeroizing::new([0u8; DB_KEY_LEN]);
    key_copy.copy_from_slice(raw_key);
    let hex_key = Zeroizing::new(hex::encode(&*key_copy));

    let rekey = Zeroizing::new(format!(
        "PRAGMA journal_mode = DELETE;
         PRAGMA cipher = 'sqlcipher';
         PRAGMA legacy = 4;
         PRAGMA hmac_use = 1;
         PRAGMA hmac_algorithm = 2;
         PRAGMA kdf_algorithm = 2;
         PRAGMA rekey = \"x'{hex}'\";",
        hex = hex_key.as_str(),
    ));
    conn.execute_batch(rekey.as_str())?;
    drop(conn);

    // Re-open with the key and verify readability.
    let _verified = EncryptedStore::open(encrypted_path, raw_key)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("still-store-{label}-{nanos}.db"))
    }

    #[test]
    fn encrypted_db_hides_plaintext_and_rejects_wrong_key() {
        let path = temp_path("enc");
        let mut key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut key);

        let secret_marker = "TOP_SECRET_SIGNAL_MESSAGE_MARKER_948271";
        {
            let store = EncryptedStore::open(&path, &key).expect("open encrypted store");
            assert_eq!(store.cipher_name().unwrap(), "sqlcipher");
            store.ensure_key_value_table().unwrap();
            store.put_kv("test.secret", secret_marker).unwrap();
            assert_eq!(
                store.get_kv("test.secret").unwrap().as_deref(),
                Some(secret_marker)
            );
        }

        // Raw file bytes on disk must NOT contain the plaintext marker or SQLite magic header.
        let disk_bytes = fs::read(&path).expect("read raw db bytes");
        assert!(!disk_bytes.starts_with(b"SQLite format 3\0"));
        assert!(
            !disk_bytes
                .windows(secret_marker.len())
                .any(|w| w == secret_marker.as_bytes()),
            "plaintext leaked to disk!"
        );

        // Wrong key must fail.
        let mut wrong_key = key;
        wrong_key[0] ^= 0xFF;
        assert!(EncryptedStore::open(&path, &wrong_key).is_err());

        // Correct key reopens and reads back cleanly.
        {
            let store = EncryptedStore::open(&path, &key).expect("reopen with right key");
            assert_eq!(
                store.get_kv("test.secret").unwrap().as_deref(),
                Some(secret_marker)
            );
        }

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("db-wal"));
        let _ = fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn migrates_plaintext_room_v12_db_to_encrypted() {
        let plain_path = temp_path("plain");
        let enc_path = temp_path("migrated");

        {
            let _ = still_sqlite3mc::sqlite_version_number();
            let plain = Connection::open(&plain_path).unwrap();
            plain
                .execute_batch(
                    "PRAGMA user_version = 12;
                     CREATE TABLE `key_value` (`key` TEXT NOT NULL, `value` TEXT NOT NULL, PRIMARY KEY(`key`));
                     INSERT INTO key_value VALUES ('account.aci', '11111111-2222-3333-4444-555555555555');",
                )
                .unwrap();
        }

        let mut key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut key);
        migrate_plaintext_to_encrypted(&plain_path, &enc_path, &key).expect("migrate to encrypted");

        let enc_bytes = fs::read(&enc_path).unwrap();
        assert!(!enc_bytes.starts_with(b"SQLite format 3\0"));

        let store = EncryptedStore::open(&enc_path, &key).expect("open migrated db");
        let user_version: i64 = store
            .conn()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_version, 12);
        assert_eq!(
            store.get_kv("account.aci").unwrap().as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );

        let _ = fs::remove_file(&plain_path);
        let _ = fs::remove_file(&enc_path);
        let _ = fs::remove_file(enc_path.with_extension("db-wal"));
        let _ = fs::remove_file(enc_path.with_extension("db-shm"));
    }
}
