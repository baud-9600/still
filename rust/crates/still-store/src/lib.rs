//! Post-quantum-safe encrypted local persistence for Still.
//!
//! - **Database encryption:** SQLite3MultipleCiphers (`still-sqlite3mc`, pure C, zero OpenSSL)
//!   configured in SQLCipher v4 mode (AES-256-CBC + HMAC-SHA512 + PBKDF2-HMAC-SHA512) with a
//!   raw 256-bit CSPRNG key (`Zeroizing<[u8; 32]>`) wrapped at rest by Android Keystore
//!   `AES-256-GCM` (zero classical public-key wrapping).
//! - **Room v12 compatibility:** Exact 17-table schema matching Kotlin `StillDatabase` v12,
//!   supporting safe read-only migration from an existing plaintext Room database.
//! - **Signal protocol stores:** Full `libsignal-protocol` async store traits for ACI & PNI.
//! - **Encrypted attachments:** Per-file HKDF-SHA-512 + chunked AES-256-GCM-SIV vault.

pub mod account;
pub mod attachments;
pub mod chats;
pub mod protocol;
pub mod schema;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;
use zeroize::Zeroizing;

pub use account::AccountDao;
pub use attachments::AttachmentVault;
pub use chats::{ChatDao, EnvelopeDao};
pub use protocol::{PreKeyDao, SignalProtocolStore};

/// Exact raw symmetric key length (256 bits) required for post-quantum symmetric security.
pub const DB_KEY_LEN: usize = 32;

/// Identifier of the active on-disk cipher suite (for crypto-agile metadata headers).
pub const CIPHER_SUITE_ID: &str = "sqlcipher-v4-aes256-hmac-sha512";

/// Selects between the ACI (0) and PNI (1) protocol keyspaces (matches Room `ACCOUNT_ACI`/`ACCOUNT_PNI`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum AccountKind {
    Aci = 0,
    Pni = 1,
}

impl AccountKind {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database key must be exactly {DB_KEY_LEN} bytes (got {0})")]
    InvalidKeyLength(usize),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("schema error: {0}")]
    Schema(String),
    #[error("invalid stored data: {0}")]
    InvalidData(String),
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("database mutex poisoned")]
    Poisoned,
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Thread-safe handle to Still's encrypted SQLite database and attachment vault.
#[derive(Clone)]
pub struct StillStore {
    conn: Arc<Mutex<Connection>>,
    /// Serializes multi-step `libsignal-protocol` session/ratchet operations across tasks
    /// (lock order is strictly `session_lock` before `conn`).
    session_lock: Arc<Mutex<()>>,
    root_key: Zeroizing<[u8; DB_KEY_LEN]>,
}

/// Backwards-compatible alias kept for callers expecting the Phase 0 name.
pub type EncryptedStore = StillStore;

impl StillStore {
    /// Opens or creates an encrypted SQLite database at `path` using a raw 256-bit key,
    /// and initializes or validates Still's 17-table v12 schema.
    pub fn open(path: impl AsRef<Path>, raw_key: &[u8]) -> Result<Self> {
        if raw_key.len() != DB_KEY_LEN {
            return Err(StoreError::InvalidKeyLength(raw_key.len()));
        }
        let _ = still_sqlite3mc::sqlite_version_number();

        let mut root_key = Zeroizing::new([0u8; DB_KEY_LEN]);
        root_key.copy_from_slice(raw_key);

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;

        apply_pq_symmetric_key(&conn, &root_key)?;

        // Fail fast with SQLITE_NOTADB if the key is wrong.
        let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;

        conn.execute_batch(
            "PRAGMA memory_security = 1;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;",
        )?;

        schema::ensure_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            session_lock: Arc::new(Mutex::new(())),
            root_key,
        })
    }

    /// Acquires the process-wide Signal session lock to serialize multi-step `libsignal-protocol`
    /// encrypt/decrypt/prekey/archive operations and prevent Double Ratchet state races.
    pub fn session_lock(&self) -> Result<MutexGuard<'_, ()>> {
        self.session_lock.lock().map_err(|_| StoreError::Poisoned)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::Poisoned)
    }

    /// Runs a closure with a borrowed SQLite connection under the store lock.
    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.lock()?;
        f(&conn)
    }

    /// Runs a closure inside an atomic SQLite `IMMEDIATE` transaction.
    pub fn transaction<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Returns a `libsignal-protocol` store handle for ACI or PNI.
    pub fn protocol_store(&self, account: AccountKind) -> SignalProtocolStore {
        SignalProtocolStore::new(Arc::clone(&self.conn), account)
    }

    /// Returns an [`AttachmentVault`] whose 256-bit subkey is derived from the DB root key via HKDF-SHA-512.
    pub fn attachment_vault(&self) -> AttachmentVault {
        AttachmentVault::from_root_key(&self.root_key)
    }

    pub fn codec_version(&self) -> Result<String> {
        self.with_conn(|c| Ok(c.query_row("SELECT sqlite3mc_version()", [], |r| r.get(0))?))
    }

    pub fn cipher_name(&self) -> Result<String> {
        self.with_conn(|c| Ok(c.query_row("PRAGMA cipher", [], |r| r.get(0))?))
    }

    pub fn sqlite_version(&self) -> Result<String> {
        self.with_conn(|c| Ok(c.query_row("SELECT sqlite_version()", [], |r| r.get(0))?))
    }

    pub fn put_kv(&self, key: &str, value: &str) -> Result<()> {
        self.with_conn(|c| AccountDao::new(c).put_str(key, value))
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>> {
        self.with_conn(|c| AccountDao::new(c).get_string(key))
    }
}

/// Configures SQLite3MultipleCiphers in SQLCipher v4 mode (AES-256-CBC + HMAC-SHA512)
/// with a raw 256-bit key (`x'<64 hex chars>'`), zeroizing all key buffers on drop.
fn apply_pq_symmetric_key(conn: &Connection, raw_key: &[u8; DB_KEY_LEN]) -> Result<()> {
    let hex_key = Zeroizing::new(hex::encode(raw_key));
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

/// Returns `true` if `path` exists and begins with the standard plaintext SQLite 3 magic header.
pub fn is_plaintext_sqlite(path: impl AsRef<Path>) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    std::io::Read::read_exact(&mut f, &mut header).is_ok() && &header == b"SQLite format 3\0"
}

/// Migrates a plaintext Room v12 SQLite database at `plaintext_path` into a new encrypted database
/// at `encrypted_path` using AES-256 + HMAC-SHA512 (`sqlite3mc` `PRAGMA rekey` on a consistent copy).
///
/// The original plaintext database is opened strictly read-only and is never modified or deleted;
/// the encrypted copy is built in a sibling `.migrating` file, verified, and atomically renamed
/// into `encrypted_path` so an interrupted migration never leaves a corrupt target.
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
    if let Some(parent) = encrypted_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = encrypted_path.with_extension("db.migrating");
    let remove_tmp_files = |p: &Path| {
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(format!("{}-wal", p.display()));
        let _ = std::fs::remove_file(format!("{}-shm", p.display()));
        let _ = std::fs::remove_file(format!("{}-journal", p.display()));
    };
    remove_tmp_files(&tmp_path);

    struct TmpCleanup<'a>(&'a Path, bool);
    impl Drop for TmpCleanup<'_> {
        fn drop(&mut self) {
            if !self.1 {
                let _ = std::fs::remove_file(self.0);
                let _ = std::fs::remove_file(format!("{}-wal", self.0.display()));
                let _ = std::fs::remove_file(format!("{}-shm", self.0.display()));
                let _ = std::fs::remove_file(format!("{}-journal", self.0.display()));
            }
        }
    }
    let mut cleanup_guard = TmpCleanup(&tmp_path, false);

    // Create a consistent, WAL-consolidated copy while keeping the original strictly read-only.
    {
        let src = Connection::open_with_flags(plaintext_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        src.busy_timeout(std::time::Duration::from_secs(5))?;
        let src_ver: i32 = src.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if src_ver <= 0 {
            return Err(StoreError::Schema(format!(
                "refusing to migrate uninitialized plaintext database (user_version={src_ver})"
            )));
        }
        let mut copy = Connection::open(&tmp_path)?;
        copy.busy_timeout(std::time::Duration::from_secs(5))?;
        let backup = rusqlite::backup::Backup::new(&src, &mut copy)?;
        backup.run_to_completion(100, std::time::Duration::from_millis(50), None)?;
        if backup.progress().remaining != 0 {
            return Err(StoreError::Schema(
                "incomplete plaintext database backup".into(),
            ));
        }
    }

    // Normalize page size to 4096 (required by SQLCipher v4 `legacy = 4`) and encrypt in place.
    let conn = Connection::open(&tmp_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let mut key_copy = Zeroizing::new([0u8; DB_KEY_LEN]);
    key_copy.copy_from_slice(raw_key);
    let hex_key = Zeroizing::new(hex::encode(*key_copy));

    let rekey = Zeroizing::new(format!(
        "PRAGMA memory_security = 1;
         PRAGMA journal_mode = DELETE;
         PRAGMA page_size = 4096;
         VACUUM;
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

    // Re-open and validate both encryption and v12 schema, then switch back to DELETE journal
    // before atomic rename so no sibling -wal/-shm files are left behind.
    {
        let verified = StillStore::open(&tmp_path, raw_key)?;
        verified.with_conn(|c| {
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")?;
            Ok(())
        })?;
    }
    let _ = std::fs::remove_file(format!("{}-wal", tmp_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp_path.display()));
    let _ = std::fs::remove_file(format!("{}-journal", tmp_path.display()));

    std::fs::rename(&tmp_path, encrypted_path)?;
    cleanup_guard.1 = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chats::{
        AttachmentRow, MESSAGE_KIND_NORMAL, MESSAGE_STATUS_DELIVERED, MessageRow, RecipientRow,
        SendLogRow, ThreadRow,
    };
    use futures::executor::block_on;
    use libsignal_account_keys::AccountEntropyPool;
    use libsignal_protocol::{
        DeviceId, GenericSignedPreKey, IdentityKeyPair, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
        PreKeyBundle, PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress,
        SenderKeyDistributionMessage, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
        Timestamp, create_sender_key_distribution_message, group_decrypt, group_encrypt, kem,
        message_decrypt, message_encrypt, process_prekey_bundle,
        process_sender_key_distribution_message,
    };
    use rand::RngCore;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use uuid::Uuid;

    fn temp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("still-store-{label}-{nanos}.db"))
    }

    fn cleanup_db(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(format!("{}-wal", path.display()));
        let _ = fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn encrypted_db_hides_plaintext_and_rejects_wrong_key() {
        let path = temp_path("enc");
        let mut key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut key);

        let secret_marker = "TOP_SECRET_SIGNAL_MESSAGE_MARKER_948271";
        {
            let store = StillStore::open(&path, &key).expect("open encrypted store");
            assert_eq!(store.cipher_name().unwrap(), "sqlcipher");
            store.put_kv("test.secret", secret_marker).unwrap();
            assert_eq!(
                store.get_kv("test.secret").unwrap().as_deref(),
                Some(secret_marker)
            );
        }

        let disk_bytes = fs::read(&path).expect("read raw db bytes");
        assert!(!disk_bytes.starts_with(b"SQLite format 3\0"));
        assert!(
            !disk_bytes
                .windows(secret_marker.len())
                .any(|w| w == secret_marker.as_bytes()),
            "plaintext leaked to disk!"
        );

        let mut wrong_key = key;
        wrong_key[0] ^= 0xFF;
        assert!(StillStore::open(&path, &wrong_key).is_err());

        {
            let store = StillStore::open(&path, &key).expect("reopen with right key");
            assert_eq!(
                store.get_kv("test.secret").unwrap().as_deref(),
                Some(secret_marker)
            );
        }

        cleanup_db(&path);
    }

    #[test]
    fn migrates_plaintext_room_v12_db_to_encrypted_with_all_tables() {
        let plain_path = temp_path("room-v12-plain");
        let enc_path = temp_path("room-v12-enc");

        // Build a plaintext Room v12 DB using our exact v12 DDL and populate real account + chat data.
        let mut rng = rand::rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let pool = AccountEntropyPool::generate(&mut rng);
        let expected_master = pool.derive_svr_key();

        {
            let _ = still_sqlite3mc::sqlite_version_number();
            let plain = Connection::open(&plain_path).unwrap();
            schema::ensure_schema(&plain).unwrap();
            let acct = AccountDao::new(&plain);
            acct.put_str(account::keys::ACI, "11111111-2222-3333-4444-555555555555")
                .unwrap();
            acct.put_u32(account::keys::DEVICE_ID, 1).unwrap();
            acct.put_str(account::keys::ACCOUNT_ENTROPY_POOL, &pool.to_string())
                .unwrap();
            acct.set_identity_key_pair(AccountKind::Aci, &identity)
                .unwrap();
            acct.set_registration_id(AccountKind::Aci, 4242).unwrap();
        }

        let mut key = [0u8; DB_KEY_LEN];
        rng.fill_bytes(&mut key);
        migrate_plaintext_to_encrypted(&plain_path, &enc_path, &key).expect("migrate");

        let enc_bytes = fs::read(&enc_path).unwrap();
        assert!(!enc_bytes.starts_with(b"SQLite format 3\0"));

        let store = StillStore::open(&enc_path, &key).expect("open migrated db");
        store
            .with_conn(|c| {
                let acct = AccountDao::new(c);
                assert!(acct.is_linked()?);
                assert_eq!(acct.device_id()?, 1);
                assert_eq!(
                    acct.aci()?.as_deref(),
                    Some("11111111-2222-3333-4444-555555555555")
                );
                let loaded_id = acct.identity_key_pair(AccountKind::Aci)?.unwrap();
                assert_eq!(
                    loaded_id.identity_key().serialize(),
                    identity.identity_key().serialize()
                );
                assert_eq!(
                    loaded_id.private_key().serialize(),
                    identity.private_key().serialize()
                );
                assert_eq!(&*acct.master_key()?.unwrap(), &expected_master);
                Ok(())
            })
            .unwrap();

        cleanup_db(&plain_path);
        cleanup_db(&enc_path);
    }

    #[test]
    fn pqxdh_double_ratchet_sender_keys_and_kyber_replay_guard_end_to_end() {
        block_on(async {
            let alice_path = temp_path("alice");
            let bob_path = temp_path("bob");
            let mut rng = rand::rng();

            let mut alice_key = [0u8; DB_KEY_LEN];
            let mut bob_key = [0u8; DB_KEY_LEN];
            rng.fill_bytes(&mut alice_key);
            rng.fill_bytes(&mut bob_key);

            let alice_db = StillStore::open(&alice_path, &alice_key).unwrap();
            let bob_db = StillStore::open(&bob_path, &bob_key).unwrap();

            let alice_id = IdentityKeyPair::generate(&mut rng);
            let bob_id = IdentityKeyPair::generate(&mut rng);

            alice_db
                .with_conn(|c| {
                    let a = AccountDao::new(c);
                    a.set_identity_key_pair(AccountKind::Aci, &alice_id)?;
                    a.set_registration_id(AccountKind::Aci, 1001)
                })
                .unwrap();
            bob_db
                .with_conn(|c| {
                    let a = AccountDao::new(c);
                    a.set_identity_key_pair(AccountKind::Aci, &bob_id)?;
                    a.set_registration_id(AccountKind::Aci, 2002)
                })
                .unwrap();

            let mut alice = alice_db.protocol_store(AccountKind::Aci);
            let mut bob = bob_db.protocol_store(AccountKind::Aci);

            let alice_addr = ProtocolAddress::new(
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into(),
                DeviceId::new(1).unwrap(),
            );
            let bob_addr = ProtocolAddress::new(
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".into(),
                DeviceId::new(1).unwrap(),
            );

            // Publish Bob's PQXDH prekey bundle (EC prekey + signed prekey + last-resort Kyber-1024).
            let bob_ec_prekey_id = PreKeyId::from(10u32);
            let bob_ec_prekey = PreKeyRecord::new(bob_ec_prekey_id, &KeyPair::generate(&mut rng));
            bob.save_pre_key(bob_ec_prekey_id, &bob_ec_prekey)
                .await
                .unwrap();

            let bob_spk_id = SignedPreKeyId::from(20u32);
            let bob_spk_kp = KeyPair::generate(&mut rng);
            let bob_spk_sig = bob_id
                .private_key()
                .calculate_signature(&bob_spk_kp.public_key.serialize(), &mut rng)
                .unwrap();
            let bob_spk = SignedPreKeyRecord::new(
                bob_spk_id,
                Timestamp::from_epoch_millis(1_700_000_000_000),
                &bob_spk_kp,
                &bob_spk_sig,
            );
            bob.save_signed_pre_key(bob_spk_id, &bob_spk).await.unwrap();

            let bob_kyber_id = KyberPreKeyId::from(30u32);
            let bob_kyber = KyberPreKeyRecord::generate(
                kem::KeyType::Kyber1024,
                bob_kyber_id,
                bob_id.private_key(),
            )
            .unwrap();
            // Store as last-resort Kyber prekey to also verify `kyber_used` replay protection.
            bob.store_last_resort_kyber_pre_key(bob_kyber_id, &bob_kyber)
                .unwrap();

            let bundle = PreKeyBundle::new(
                2002,
                DeviceId::new(1).unwrap(),
                Some((bob_ec_prekey_id, bob_ec_prekey.public_key().unwrap())),
                bob_spk_id,
                bob_spk.public_key().unwrap(),
                bob_spk.signature().unwrap(),
                bob_kyber_id,
                bob_kyber.public_key().unwrap(),
                bob_kyber.signature().unwrap(),
                *bob_id.identity_key(),
            )
            .unwrap();

            // Alice initiates a PQXDH + SPQR session with Bob and sends an encrypted PreKeySignalMessage.
            let mut alice_id_store = alice.clone();
            process_prekey_bundle(
                &bob_addr,
                &alice_addr,
                &mut alice,
                &mut alice_id_store,
                &bundle,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .unwrap();

            let msg1 = message_encrypt(
                b"hello bob over PQXDH + SPQR + encrypted SQLite",
                &bob_addr,
                &alice_addr,
                &mut alice,
                &mut alice_id_store,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .unwrap();

            // Bob decrypts msg1, persisting the new Triple Ratchet session + recording kyber_used.
            let mut bob_id_store = bob.clone();
            let mut bob_pk = bob.clone();
            let bob_spk_store = bob.clone();
            let mut bob_kyber_store = bob.clone();
            let plain1 = message_decrypt(
                &msg1,
                &alice_addr,
                &bob_addr,
                &mut bob,
                &mut bob_id_store,
                &mut bob_pk,
                &bob_spk_store,
                &mut bob_kyber_store,
                &mut rng,
            )
            .await
            .unwrap();
            assert_eq!(plain1, b"hello bob over PQXDH + SPQR + encrypted SQLite");

            // Replaying the same last-resort Kyber prekey + base key must fail!
            let replay = message_decrypt(
                &msg1,
                &alice_addr,
                &bob_addr,
                &mut bob,
                &mut bob_id_store,
                &mut bob_pk,
                &bob_spk_store,
                &mut bob_kyber_store,
                &mut rng,
            )
            .await;
            assert!(
                replay.is_err(),
                "replaying last-resort Kyber prekey must fail"
            );

            // Bob replies back over the established Triple Ratchet.
            let msg2 = message_encrypt(
                b"reply from bob",
                &alice_addr,
                &bob_addr,
                &mut bob,
                &mut bob_id_store,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .unwrap();
            let mut alice_pk = alice.clone();
            let alice_spk = alice.clone();
            let mut alice_kyber = alice.clone();
            let plain2 = message_decrypt(
                &msg2,
                &bob_addr,
                &alice_addr,
                &mut alice,
                &mut alice_id_store,
                &mut alice_pk,
                &alice_spk,
                &mut alice_kyber,
                &mut rng,
            )
            .await
            .unwrap();
            assert_eq!(plain2, b"reply from bob");

            // Group Sender Key encrypt/decrypt round-trip.
            let mut dist_bytes = [0u8; 16];
            rng.fill_bytes(&mut dist_bytes);
            let dist_id = Uuid::from_bytes(dist_bytes);
            let skdm =
                create_sender_key_distribution_message(&alice_addr, dist_id, &mut alice, &mut rng)
                    .await
                    .unwrap();
            let skdm_roundtrip = SenderKeyDistributionMessage::try_from(skdm.serialized()).unwrap();
            process_sender_key_distribution_message(&alice_addr, &skdm_roundtrip, &mut bob)
                .await
                .unwrap();
            let group_ct = group_encrypt(
                &mut alice,
                &alice_addr,
                dist_id,
                b"group message via sender key",
                &mut rng,
            )
            .await
            .unwrap();
            let group_pt = group_decrypt(group_ct.serialized(), &mut bob, &alice_addr)
                .await
                .unwrap();
            assert_eq!(group_pt, b"group message via sender key");

            // Active session is reported by `all_device_sessions`; archiving excludes it.
            assert_eq!(
                alice.all_device_sessions(bob_addr.name()).unwrap(),
                vec![DeviceId::new(1).unwrap()]
            );
            alice.archive_session(&bob_addr).unwrap();
            assert!(!alice.has_session(&bob_addr).unwrap());
            assert!(
                alice
                    .all_device_sessions(bob_addr.name())
                    .unwrap()
                    .is_empty()
            );

            cleanup_db(&alice_path);
            cleanup_db(&bob_path);
        });
    }

    #[test]
    fn chat_dao_and_encrypted_attachment_vault_roundtrip() {
        let db_path = temp_path("chat-and-vault");
        let att_path = db_path.with_extension("stla");
        let mut key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut key);

        let store = StillStore::open(&db_path, &key).unwrap();

        // Exercise ChatDao + EnvelopeDao + SendLog in a transaction.
        store
            .transaction(|c| {
                let chats = ChatDao::new(c);
                let rid = chats.insert_recipient(&RecipientRow {
                    id: 0,
                    aci: Some("22222222-2222-2222-2222-222222222222".into()),
                    pni: None,
                    e164: Some("+15550100".into()),
                    name: Some("Ada Lovelace".into()),
                    profile_key: None,
                    profile_name: None,
                    profile_fetched_at: 0,
                    expire_timer_version: 1,
                })?;
                let tid = chats.insert_thread(&ThreadRow {
                    id: 0,
                    recipient_id: Some(rid),
                    group_id: None,
                    group_master_key: None,
                    title: None,
                    last_message_at: 1000,
                    snippet: Some("Hi".into()),
                    unread: 1,
                    expire_timer: 60,
                    group_revision: -1,
                    can_edit: false,
                    muted: false,
                    pinned: true,
                    blocked: false,
                    archived: false,
                })?;
                let mid = chats.insert_message(&MessageRow {
                    id: 0,
                    thread_id: tid,
                    sender_id: Some(rid),
                    sent_at: 1000,
                    received_at: 1001,
                    body: Some("Quantum-safe hello".into()),
                    attachment_count: 1,
                    status: MESSAGE_STATUS_DELIVERED,
                    expires_in: 60,
                    expire_started_at: None,
                    unread: true,
                    quote_text: None,
                    quote_author_id: None,
                    edited: false,
                    quote_sent_at: None,
                    kind: MESSAGE_KIND_NORMAL,
                    revision_at: None,
                })?;
                chats.put_reaction(mid, 0, "👍")?;
                chats.insert_attachment(&AttachmentRow {
                    id: 0,
                    message_id: mid,
                    pointer: None,
                    content_type: "image/jpeg".into(),
                    file_name: Some("photo.jpg".into()),
                    size: 1234,
                    voice_note: false,
                    local_path: Some(att_path.to_string_lossy().into_owned()),
                })?;
                chats.put_send_log(&SendLogRow {
                    recipient_aci: "22222222-2222-2222-2222-222222222222".into(),
                    sent_at: 1000,
                    content: vec![1, 2, 3],
                    group_id: None,
                    created_at: 1001,
                })?;

                let env = EnvelopeDao::new(c);
                let eid = env.put(&[9, 8, 7], 1001)?;
                assert_eq!(env.oldest(10)?.len(), 1);
                env.remove(eid)?;

                assert_eq!(chats.threads(false)?.len(), 1);
                let msgs = chats.messages(tid, 60)?;
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].reactions.as_deref(), Some("👍"));
                assert_eq!(chats.search("Quantum")?.len(), 1);
                assert_eq!(chats.attachments_for_thread(tid)?.len(), 1);
                assert!(
                    chats
                        .send_log("22222222-2222-2222-2222-222222222222", 1000)?
                        .is_some()
                );

                // Marking read starts disappearing timer, then expiry deletes it.
                let unread = chats.mark_thread_read(tid, 2000)?;
                assert_eq!(unread.len(), 1);
                assert_eq!(chats.delete_expired(62_000)?, 1);
                Ok(())
            })
            .unwrap();

        // Exercise AttachmentVault across multi-chunk (>128 KiB), empty (0 B), and tamper rejection.
        let vault = store.attachment_vault();
        let mut big = vec![0u8; 150_000];
        rand::rng().fill_bytes(&mut big);
        big[1000..1020].copy_from_slice(b"SECRET_IMAGE_PAYLOAD");

        vault.write_encrypted(&att_path, &big).unwrap();
        let on_disk = fs::read(&att_path).unwrap();
        assert!(on_disk.starts_with(b"STLA"));
        assert!(
            !on_disk.windows(20).any(|w| w == b"SECRET_IMAGE_PAYLOAD"),
            "attachment plaintext leaked to disk!"
        );
        assert_eq!(&*vault.read_decrypted(&att_path).unwrap(), &big);

        // Tampering with any ciphertext byte must fail authentication.
        let mut tampered = on_disk.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&att_path, &tampered).unwrap();
        assert!(vault.read_decrypted(&att_path).is_err());

        // Truncating a multi-chunk file after chunk 0 must fail final-chunk AAD verification.
        let truncated = &on_disk[..46 + 4 + 65536 + 16];
        fs::write(&att_path, truncated).unwrap();
        assert!(vault.read_decrypted(&att_path).is_err());

        // Empty (0-byte) attachment round-trip.
        vault.write_encrypted(&att_path, b"").unwrap();
        assert_eq!(&*vault.read_decrypted(&att_path).unwrap(), b"");

        let _ = fs::remove_file(&att_path);
        cleanup_db(&db_path);
    }

    #[test]
    fn identity_key_change_requires_approval_before_sending_and_touch_thread_is_monotonic() {
        use libsignal_protocol::{Direction, IdentityChange, IdentityKeyStore};
        block_on(async {
            let db_path = temp_path("trust_monotonic");
            let mut key = [0u8; DB_KEY_LEN];
            rand::rng().fill_bytes(&mut key);
            let store = StillStore::open(&db_path, &key).unwrap();
            let mut proto = store.protocol_store(AccountKind::Aci);
            let mut rng = rand::rng();

            let peer = ProtocolAddress::new(
                "cccccccc-cccc-cccc-cccc-cccccccccccc".into(),
                DeviceId::new(1).unwrap(),
            );
            let id1 = IdentityKeyPair::generate(&mut rng);
            let id2 = IdentityKeyPair::generate(&mut rng);

            // First-seen key is trusted on save.
            assert_eq!(
                proto
                    .save_identity(&peer, id1.identity_key())
                    .await
                    .unwrap(),
                IdentityChange::NewOrUnchanged
            );
            assert!(
                proto
                    .is_trusted_identity(&peer, id1.identity_key(), Direction::Sending)
                    .await
                    .unwrap()
            );

            // A changed identity key is persisted as untrusted (trust = 1) and rejected for Sending.
            assert_eq!(
                proto
                    .save_identity(&peer, id2.identity_key())
                    .await
                    .unwrap(),
                IdentityChange::ReplacedExisting
            );
            assert!(
                !proto
                    .is_trusted_identity(&peer, id2.identity_key(), Direction::Sending)
                    .await
                    .unwrap()
            );
            assert!(
                proto
                    .is_trusted_identity(&peer, id2.identity_key(), Direction::Receiving)
                    .await
                    .unwrap()
            );

            // Explicit approval restores Sending trust.
            proto
                .force_save_identity(peer.name(), id2.identity_key())
                .unwrap();
            assert!(
                proto
                    .is_trusted_identity(&peer, id2.identity_key(), Direction::Sending)
                    .await
                    .unwrap()
            );

            // touch_thread must never overwrite a newer snippet/timestamp with an out-of-order older one.
            store
                .transaction(|conn| {
                    let dao = ChatDao::new(conn);
                    let rid = dao.insert_recipient(&RecipientRow {
                        id: 0,
                        aci: Some("dddddddd-dddd-dddd-dddd-dddddddddddd".into()),
                        pni: None,
                        e164: None,
                        name: None,
                        profile_name: Some("Peer".into()),
                        profile_key: None,
                        profile_fetched_at: 0,
                        expire_timer_version: 1,
                    })?;
                    let tid = dao.insert_thread(&ThreadRow {
                        id: 0,
                        recipient_id: Some(rid),
                        group_id: None,
                        group_master_key: None,
                        title: None,
                        last_message_at: 0,
                        snippet: None,
                        unread: 0,
                        expire_timer: 0,
                        group_revision: -1,
                        can_edit: false,
                        muted: false,
                        pinned: false,
                        blocked: false,
                        archived: false,
                    })?;
                    dao.touch_thread(tid, 5000, Some("Newest"), 1)?;
                    dao.touch_thread(tid, 2000, Some("Older"), 1)?;
                    let t = dao.thread(tid)?.unwrap();
                    assert_eq!(t.last_message_at, 5000);
                    assert_eq!(t.snippet.as_deref(), Some("Newest"));
                    assert_eq!(t.unread, 2);
                    Ok(())
                })
                .unwrap();

            drop(proto);
            drop(store);
            cleanup_db(&db_path);
        });
    }
}
