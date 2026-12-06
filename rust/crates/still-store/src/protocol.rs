//! `libsignal-protocol` persistent store traits backed by encrypted SQLite (`still.db` v12 schema).
//!
//! Port of Kotlin `ProtocolStore.kt` and `PreKeyDao` / `SessionDao` in `StillDatabase.kt`:
//! - One [`SignalProtocolStore`] per identity ([`AccountKind::Aci`] = 0, [`AccountKind::Pni`] = 1).
//! - Sender keys are shared across ACI and PNI, matching Signal and Room v12.
//! - Last-resort Kyber prekeys record `(account, kyberId, signedPreKeyId, baseKey)` in `kyber_used`
//!   and reject reused base keys with `SignalProtocolError::InvalidMessage`.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, DeviceId, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey, SenderKeyRecord,
    SenderKeyStore, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore,
};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::account::AccountDao;
use crate::{AccountKind, Result, StoreError};

type ProtoResult<T> = std::result::Result<T, SignalProtocolError>;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct CallbackError(String);

fn db_err(method: &'static str, err: impl std::fmt::Display) -> SignalProtocolError {
    SignalProtocolError::ApplicationCallbackError(method, Box::new(CallbackError(err.to_string())))
}

/// Borrowed-connection prekey helper for atomic multi-table transactions (e.g. device linking).
pub struct PreKeyDao<'a> {
    conn: &'a Connection,
}

impl<'a> PreKeyDao<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn put_ec_pre_key(
        &self,
        account: AccountKind,
        id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<()> {
        let bytes = Zeroizing::new(
            record
                .serialize()
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
        self.conn.execute(
            "INSERT OR REPLACE INTO prekey (account, id, record, staleAt)
             VALUES (?1, ?2, ?3, NULL)",
            params![account.as_i32(), u32::from(id) as i64, bytes.as_slice()],
        )?;
        Ok(())
    }

    pub fn put_signed_pre_key(
        &self,
        account: AccountKind,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        let bytes = Zeroizing::new(
            record
                .serialize()
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
        let ts = record
            .timestamp()
            .map_err(|e| StoreError::InvalidData(e.to_string()))?
            .epoch_millis() as i64;
        self.conn.execute(
            "INSERT OR REPLACE INTO signed_prekey (account, id, record, timestamp)
             VALUES (?1, ?2, ?3, ?4)",
            params![account.as_i32(), u32::from(id) as i64, bytes.as_slice(), ts],
        )?;
        Ok(())
    }

    pub fn put_kyber_pre_key(
        &self,
        account: AccountKind,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
        last_resort: bool,
    ) -> Result<()> {
        let bytes = Zeroizing::new(
            record
                .serialize()
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
        let ts = record
            .timestamp()
            .map_err(|e| StoreError::InvalidData(e.to_string()))?
            .epoch_millis() as i64;
        self.conn.execute(
            "INSERT OR REPLACE INTO kyber_prekey (account, id, record, timestamp, lastResort, staleAt)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![
                account.as_i32(),
                u32::from(id) as i64,
                bytes.as_slice(),
                ts,
                last_resort as i32
            ],
        )?;
        Ok(())
    }
}

/// Persistent implementation of all `libsignal-protocol` storage traits for one identity (ACI or PNI).
#[derive(Clone)]
pub struct SignalProtocolStore {
    conn: Arc<Mutex<Connection>>,
    account: AccountKind,
}

impl SignalProtocolStore {
    pub(crate) fn new(conn: Arc<Mutex<Connection>>, account: AccountKind) -> Self {
        Self { conn, account }
    }

    pub fn account(&self) -> AccountKind {
        self.account
    }

    fn lock(&self, method: &'static str) -> ProtoResult<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| db_err(method, StoreError::Poisoned))
    }

    fn lock_store(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::Poisoned)
    }

    // --- PreKey rotation / management helpers (matching Room PreKeyDao) ---

    pub fn store_last_resort_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        let conn = self.lock_store()?;
        let bytes = Zeroizing::new(
            record
                .serialize()
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
        let ts = record
            .timestamp()
            .map_err(|e| StoreError::InvalidData(e.to_string()))?
            .epoch_millis() as i64;
        conn.execute(
            "INSERT OR REPLACE INTO kyber_prekey (account, id, record, timestamp, lastResort, staleAt)
             VALUES (?1, ?2, ?3, ?4, 1, NULL)",
            params![self.account.as_i32(), u32::from(id) as i64, bytes.as_slice(), ts],
        )?;
        Ok(())
    }

    pub fn load_all_signed_pre_keys(&self) -> Result<Vec<SignedPreKeyRecord>> {
        let conn = self.lock_store()?;
        let mut stmt = conn.prepare("SELECT record FROM signed_prekey WHERE account = ?1")?;
        let blobs = stmt
            .query_map([self.account.as_i32()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        blobs
            .into_iter()
            .map(|b| {
                let b = Zeroizing::new(b);
                SignedPreKeyRecord::deserialize(&b)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))
            })
            .collect()
    }

    pub fn remove_signed_pre_key(&self, id: SignedPreKeyId) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "DELETE FROM signed_prekey WHERE account = ?1 AND id = ?2",
            params![self.account.as_i32(), u32::from(id) as i64],
        )?;
        Ok(())
    }

    pub fn load_all_kyber_pre_keys(&self) -> Result<Vec<KyberPreKeyRecord>> {
        self.query_kyber("SELECT record FROM kyber_prekey WHERE account = ?1")
    }

    pub fn load_last_resort_kyber_pre_keys(&self) -> Result<Vec<KyberPreKeyRecord>> {
        self.query_kyber("SELECT record FROM kyber_prekey WHERE account = ?1 AND lastResort = 1")
    }

    fn query_kyber(&self, sql: &str) -> Result<Vec<KyberPreKeyRecord>> {
        let conn = self.lock_store()?;
        let mut stmt = conn.prepare(sql)?;
        let blobs = stmt
            .query_map([self.account.as_i32()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        blobs
            .into_iter()
            .map(|b| {
                let b = Zeroizing::new(b);
                KyberPreKeyRecord::deserialize(&b)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))
            })
            .collect()
    }

    pub fn remove_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<()> {
        let conn = self.lock_store()?;
        let kyber_id = u32::from(id) as i64;
        conn.execute(
            "DELETE FROM kyber_prekey WHERE account = ?1 AND id = ?2",
            params![self.account.as_i32(), kyber_id],
        )?;
        conn.execute(
            "DELETE FROM kyber_used WHERE account = ?1 AND kyberId = ?2",
            params![self.account.as_i32(), kyber_id],
        )?;
        Ok(())
    }

    pub fn mark_all_one_time_ec_pre_keys_stale(&self, stale_time_ms: i64) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "UPDATE prekey SET staleAt = ?1 WHERE account = ?2 AND staleAt IS NULL",
            params![stale_time_ms, self.account.as_i32()],
        )?;
        Ok(())
    }

    pub fn delete_stale_ec_pre_keys(&self, threshold_ms: i64, keep: i64) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "DELETE FROM prekey
             WHERE account = ?1 AND staleAt IS NOT NULL AND staleAt < ?2
               AND id NOT IN (
                   SELECT id FROM prekey WHERE account = ?1 ORDER BY staleAt DESC LIMIT ?3
               )",
            params![self.account.as_i32(), threshold_ms, keep],
        )?;
        Ok(())
    }

    pub fn mark_all_one_time_kyber_pre_keys_stale(&self, stale_time_ms: i64) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "UPDATE kyber_prekey SET staleAt = ?1
             WHERE account = ?2 AND lastResort = 0 AND staleAt IS NULL",
            params![stale_time_ms, self.account.as_i32()],
        )?;
        Ok(())
    }

    pub fn delete_stale_kyber_pre_keys(&self, threshold_ms: i64, keep: i64) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "DELETE FROM kyber_prekey
             WHERE account = ?1 AND lastResort = 0 AND staleAt IS NOT NULL AND staleAt < ?2
               AND id NOT IN (
                   SELECT id FROM kyber_prekey
                   WHERE account = ?1 AND lastResort = 0
                   ORDER BY staleAt DESC LIMIT ?3
               )",
            params![self.account.as_i32(), threshold_ms, keep],
        )?;
        Ok(())
    }

    // --- Session & SenderKey management helpers (matching Room SessionDao) ---

    pub fn sub_device_sessions(&self, address_name: &str) -> Result<Vec<u32>> {
        let conn = self.lock_store()?;
        let mut stmt = conn.prepare(
            "SELECT deviceId FROM session WHERE account = ?1 AND address = ?2 AND deviceId != 1",
        )?;
        let ids = stmt
            .query_map(params![self.account.as_i32(), address_name], |r| {
                r.get::<_, u32>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    /// Returns all active (non-archived, usable sender chain) session device IDs
    /// (including device 1) for `address_name`.
    pub fn all_device_sessions(&self, address_name: &str) -> Result<Vec<DeviceId>> {
        let conn = self.lock_store()?;
        let mut stmt = conn.prepare(
            "SELECT deviceId, record FROM session WHERE account = ?1 AND address = ?2 ORDER BY deviceId",
        )?;
        let rows = stmt
            .query_map(params![self.account.as_i32(), address_name], |r| {
                Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let now = std::time::SystemTime::now();
        let reqs = libsignal_protocol::SessionUsabilityRequirements::empty();
        let mut active = Vec::with_capacity(rows.len());
        for (dev_u32, blob) in rows {
            let Ok(dev_u8) = u8::try_from(dev_u32) else {
                continue;
            };
            let Ok(dev_id) = DeviceId::new(dev_u8) else {
                continue;
            };
            let blob = Zeroizing::new(blob);
            if let Ok(rec) = SessionRecord::deserialize(&blob)
                && rec.has_usable_sender_chain(now, reqs).unwrap_or(false)
            {
                active.push(dev_id);
            }
        }
        Ok(active)
    }

    pub fn has_session(&self, address: &ProtocolAddress) -> Result<bool> {
        let conn = self.lock_store()?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM session WHERE account = ?1 AND address = ?2 AND deviceId = ?3",
                params![
                    self.account.as_i32(),
                    address.name(),
                    u32::from(address.device_id()) as i64
                ],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(blob) => {
                let blob = Zeroizing::new(blob);
                let rec = SessionRecord::deserialize(&blob)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))?;
                Ok(rec
                    .has_usable_sender_chain(
                        std::time::SystemTime::now(),
                        libsignal_protocol::SessionUsabilityRequirements::empty(),
                    )
                    .unwrap_or(false))
            }
            None => Ok(false),
        }
    }

    pub fn load_session_record(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        let conn = self.lock_store()?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM session WHERE account = ?1 AND address = ?2 AND deviceId = ?3",
                params![
                    self.account.as_i32(),
                    address.name(),
                    u32::from(address.device_id()) as i64
                ],
                |r| r.get(0),
            )
            .optional()?;
        existing
            .map(|blob| {
                let blob = Zeroizing::new(blob);
                SessionRecord::deserialize(&blob)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))
            })
            .transpose()
    }

    pub fn stored_identity_key(&self, address_name: &str) -> Result<Option<IdentityKey>> {
        let conn = self.lock_store()?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT identityKey FROM identity WHERE account = ?1 AND address = ?2",
                params![self.account.as_i32(), address_name],
                |r| r.get(0),
            )
            .optional()?;
        blob.map(|b| IdentityKey::decode(&b).map_err(|e| StoreError::InvalidData(e.to_string())))
            .transpose()
    }

    /// Explicitly accepts and overwrites a remote identity key (e.g., when user retries after a
    /// safety number change), marking it trusted (`trust = 0`) and archiving stale sessions.
    pub fn force_save_identity(&self, address_name: &str, key: &IdentityKey) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "INSERT OR REPLACE INTO identity (account, address, identityKey, addedAt, trust)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![
                self.account.as_i32(),
                address_name,
                key.serialize().as_ref(),
                now_millis()
            ],
        )?;
        archive_sessions_on_conn(&conn, self.account, address_name)?;
        Ok(())
    }

    pub fn delete_session(&self, address: &ProtocolAddress) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "DELETE FROM session WHERE account = ?1 AND address = ?2 AND deviceId = ?3",
            params![
                self.account.as_i32(),
                address.name(),
                u32::from(address.device_id()) as i64
            ],
        )?;
        Ok(())
    }

    pub fn delete_all_sessions(&self, address_name: &str) -> Result<()> {
        let conn = self.lock_store()?;
        conn.execute(
            "DELETE FROM session WHERE account = ?1 AND address = ?2",
            params![self.account.as_i32(), address_name],
        )?;
        Ok(())
    }

    pub fn archive_session(&self, address: &ProtocolAddress) -> Result<()> {
        let conn = self.lock_store()?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM session WHERE account = ?1 AND address = ?2 AND deviceId = ?3",
                params![
                    self.account.as_i32(),
                    address.name(),
                    u32::from(address.device_id()) as i64
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(blob) = existing else {
            return Ok(());
        };
        let blob = Zeroizing::new(blob);
        let mut record = SessionRecord::deserialize(&blob)
            .map_err(|e| StoreError::InvalidData(e.to_string()))?;
        record
            .archive_current_state()
            .map_err(|e| StoreError::InvalidData(e.to_string()))?;
        let updated = Zeroizing::new(
            record
                .serialize()
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
        conn.execute(
            "INSERT OR REPLACE INTO session (account, address, deviceId, record) VALUES (?1, ?2, ?3, ?4)",
            params![
                self.account.as_i32(),
                address.name(),
                u32::from(address.device_id()) as i64,
                updated.as_slice()
            ],
        )?;
        Ok(())
    }

    pub fn sender_key_shared_with(&self, distribution_id: Uuid) -> Result<Vec<ProtocolAddress>> {
        let conn = self.lock_store()?;
        let mut stmt = conn
            .prepare("SELECT address, deviceId FROM sender_key_shared WHERE distributionId = ?1")?;
        let rows = stmt
            .query_map([distribution_id.to_string()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(name, dev)| {
                let dev_u8 = u8::try_from(dev).map_err(|_| {
                    StoreError::InvalidData(format!("device id out of range: {dev}"))
                })?;
                let device_id = DeviceId::new(dev_u8).map_err(|e| {
                    StoreError::InvalidData(format!("invalid device id {dev}: {e}"))
                })?;
                Ok(ProtocolAddress::new(name, device_id))
            })
            .collect()
    }

    pub fn mark_sender_key_shared_with(
        &self,
        distribution_id: Uuid,
        addresses: &[ProtocolAddress],
    ) -> Result<()> {
        let conn = self.lock_store()?;
        let dist = distribution_id.to_string();
        let mut stmt = conn.prepare(
            "INSERT OR REPLACE INTO sender_key_shared (distributionId, address, deviceId)
             VALUES (?1, ?2, ?3)",
        )?;
        for addr in addresses {
            stmt.execute(params![
                &dist,
                addr.name(),
                u32::from(addr.device_id()) as i64
            ])?;
        }
        Ok(())
    }

    pub fn clear_sender_key_shared_with(&self, addresses: &[ProtocolAddress]) -> Result<()> {
        let conn = self.lock_store()?;
        let mut stmt =
            conn.prepare("DELETE FROM sender_key_shared WHERE address = ?1 AND deviceId = ?2")?;
        for addr in addresses {
            stmt.execute(params![addr.name(), u32::from(addr.device_id()) as i64])?;
        }
        Ok(())
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for SignalProtocolStore {
    async fn get_identity_key_pair(&self) -> ProtoResult<IdentityKeyPair> {
        let conn = self.lock("get_identity_key_pair")?;
        AccountDao::new(&conn)
            .identity_key_pair(self.account)
            .map_err(|e| db_err("get_identity_key_pair", e))?
            .ok_or_else(|| {
                SignalProtocolError::InvalidState(
                    "get_identity_key_pair",
                    format!("missing identity keypair for account {:?}", self.account),
                )
            })
    }

    async fn get_local_registration_id(&self) -> ProtoResult<u32> {
        let conn = self.lock("get_local_registration_id")?;
        let reg_id = AccountDao::new(&conn)
            .registration_id(self.account)
            .map_err(|e| db_err("get_local_registration_id", e))?;
        if reg_id == 0 {
            return Err(SignalProtocolError::InvalidState(
                "get_local_registration_id",
                format!("missing registration_id for account {:?}", self.account),
            ));
        }
        Ok(reg_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> ProtoResult<IdentityChange> {
        let conn = self.lock("save_identity")?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT identityKey FROM identity WHERE account = ?1 AND address = ?2",
                params![self.account.as_i32(), address.name()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("save_identity", e))?;
        let serialized = identity.serialize();
        if let Some(ref prev) = existing
            && prev.as_slice() == serialized.as_ref()
        {
            return Ok(IdentityChange::NewOrUnchanged);
        }
        let replaced = existing.is_some();
        // Trust on first use (`trust = 0`); if replacing an existing differing identity key,
        // mark untrusted (`trust = 1`) so future sends require explicit user approval.
        let trust = if replaced { 1 } else { 0 };
        conn.execute(
            "INSERT OR REPLACE INTO identity (account, address, identityKey, addedAt, trust)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                self.account.as_i32(),
                address.name(),
                serialized.as_ref(),
                now_millis(),
                trust
            ],
        )
        .map_err(|e| db_err("save_identity", e))?;
        if replaced {
            let _ = archive_sessions_on_conn(&conn, self.account, address.name());
        }
        Ok(IdentityChange::from_changed(replaced))
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> ProtoResult<bool> {
        if direction == Direction::Receiving {
            return Ok(true);
        }
        let conn = self.lock("is_trusted_identity")?;
        let existing: Option<(Vec<u8>, i32)> = conn
            .query_row(
                "SELECT identityKey, trust FROM identity WHERE account = ?1 AND address = ?2",
                params![self.account.as_i32(), address.name()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| db_err("is_trusted_identity", e))?;
        match existing {
            None => Ok(true),
            Some((prev, trust)) => {
                Ok(trust == 0 && prev.as_slice() == identity.serialize().as_ref())
            }
        }
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> ProtoResult<Option<IdentityKey>> {
        let conn = self.lock("get_identity")?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT identityKey FROM identity WHERE account = ?1 AND address = ?2",
                params![self.account.as_i32(), address.name()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("get_identity", e))?;
        match existing {
            None => Ok(None),
            Some(bytes) => Ok(Some(IdentityKey::decode(&bytes)?)),
        }
    }
}

#[async_trait(?Send)]
impl SessionStore for SignalProtocolStore {
    async fn load_session(&self, address: &ProtocolAddress) -> ProtoResult<Option<SessionRecord>> {
        let conn = self.lock("load_session")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM session WHERE account = ?1 AND address = ?2 AND deviceId = ?3",
                params![
                    self.account.as_i32(),
                    address.name(),
                    u32::from(address.device_id()) as i64
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("load_session", e))?;
        match blob {
            None => Ok(None),
            Some(bytes) => {
                let bytes = Zeroizing::new(bytes);
                Ok(Some(SessionRecord::deserialize(&bytes)?))
            }
        }
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> ProtoResult<()> {
        let conn = self.lock("store_session")?;
        let bytes = Zeroizing::new(record.serialize()?);
        conn.execute(
            "INSERT OR REPLACE INTO session (account, address, deviceId, record)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                self.account.as_i32(),
                address.name(),
                u32::from(address.device_id()) as i64,
                bytes.as_slice()
            ],
        )
        .map_err(|e| db_err("store_session", e))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl PreKeyStore for SignalProtocolStore {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> ProtoResult<PreKeyRecord> {
        let conn = self.lock("get_pre_key")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM prekey WHERE account = ?1 AND id = ?2",
                params![self.account.as_i32(), u32::from(prekey_id) as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("get_pre_key", e))?;
        let Some(bytes) = blob else {
            return Err(SignalProtocolError::InvalidPreKeyId);
        };
        let bytes = Zeroizing::new(bytes);
        PreKeyRecord::deserialize(&bytes)
    }

    async fn save_pre_key(
        &mut self,
        prekey_id: PreKeyId,
        record: &PreKeyRecord,
    ) -> ProtoResult<()> {
        let conn = self.lock("save_pre_key")?;
        let bytes = Zeroizing::new(record.serialize()?);
        conn.execute(
            "INSERT OR REPLACE INTO prekey (account, id, record, staleAt)
             VALUES (?1, ?2, ?3, NULL)",
            params![
                self.account.as_i32(),
                u32::from(prekey_id) as i64,
                bytes.as_slice()
            ],
        )
        .map_err(|e| db_err("save_pre_key", e))?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> ProtoResult<()> {
        let conn = self.lock("remove_pre_key")?;
        conn.execute(
            "DELETE FROM prekey WHERE account = ?1 AND id = ?2",
            params![self.account.as_i32(), u32::from(prekey_id) as i64],
        )
        .map_err(|e| db_err("remove_pre_key", e))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SignalProtocolStore {
    async fn get_signed_pre_key(
        &self,
        signed_prekey_id: SignedPreKeyId,
    ) -> ProtoResult<SignedPreKeyRecord> {
        let conn = self.lock("get_signed_pre_key")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM signed_prekey WHERE account = ?1 AND id = ?2",
                params![self.account.as_i32(), u32::from(signed_prekey_id) as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("get_signed_pre_key", e))?;
        let Some(bytes) = blob else {
            return Err(SignalProtocolError::InvalidSignedPreKeyId);
        };
        let bytes = Zeroizing::new(bytes);
        SignedPreKeyRecord::deserialize(&bytes)
    }

    async fn save_signed_pre_key(
        &mut self,
        signed_prekey_id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> ProtoResult<()> {
        let conn = self.lock("save_signed_pre_key")?;
        let bytes = Zeroizing::new(record.serialize()?);
        let ts = record.timestamp()?.epoch_millis() as i64;
        conn.execute(
            "INSERT OR REPLACE INTO signed_prekey (account, id, record, timestamp)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                self.account.as_i32(),
                u32::from(signed_prekey_id) as i64,
                bytes.as_slice(),
                ts
            ],
        )
        .map_err(|e| db_err("save_signed_pre_key", e))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for SignalProtocolStore {
    async fn get_kyber_pre_key(
        &self,
        kyber_prekey_id: KyberPreKeyId,
    ) -> ProtoResult<KyberPreKeyRecord> {
        let conn = self.lock("get_kyber_pre_key")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM kyber_prekey WHERE account = ?1 AND id = ?2",
                params![self.account.as_i32(), u32::from(kyber_prekey_id) as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("get_kyber_pre_key", e))?;
        let Some(bytes) = blob else {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        };
        let bytes = Zeroizing::new(bytes);
        KyberPreKeyRecord::deserialize(&bytes)
    }

    async fn save_kyber_pre_key(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> ProtoResult<()> {
        let conn = self.lock("save_kyber_pre_key")?;
        let bytes = Zeroizing::new(record.serialize()?);
        let ts = record.timestamp()?.epoch_millis() as i64;
        conn.execute(
            "INSERT OR REPLACE INTO kyber_prekey (account, id, record, timestamp, lastResort, staleAt)
             VALUES (?1, ?2, ?3, ?4, 0, NULL)",
            params![
                self.account.as_i32(),
                u32::from(kyber_prekey_id) as i64,
                bytes.as_slice(),
                ts
            ],
        )
        .map_err(|e| db_err("save_kyber_pre_key", e))?;
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> ProtoResult<()> {
        let conn = self.lock("mark_kyber_pre_key_used")?;
        let kyber_id = u32::from(kyber_prekey_id) as i64;
        let last_resort: Option<i32> = conn
            .query_row(
                "SELECT lastResort FROM kyber_prekey WHERE account = ?1 AND id = ?2",
                params![self.account.as_i32(), kyber_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("mark_kyber_pre_key_used", e))?;

        let Some(last_resort) = last_resort else {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        };

        if last_resort == 0 {
            conn.execute(
                "DELETE FROM kyber_prekey WHERE account = ?1 AND id = ?2",
                params![self.account.as_i32(), kyber_id],
            )
            .map_err(|e| db_err("mark_kyber_pre_key_used", e))?;
            return Ok(());
        }

        let base_bytes = base_key.serialize();
        match conn.execute(
            "INSERT INTO kyber_used (account, kyberId, signedPreKeyId, baseKey)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                self.account.as_i32(),
                kyber_id,
                u32::from(ec_prekey_id) as i64,
                base_bytes.as_ref()
            ],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                Err(SignalProtocolError::InvalidMessage(
                    CiphertextMessageType::PreKey,
                    "reused base key".to_owned(),
                ))
            }
            Err(e) => Err(db_err("mark_kyber_pre_key_used", e)),
        }
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for SignalProtocolStore {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> ProtoResult<()> {
        let conn = self.lock("store_sender_key")?;
        let bytes = Zeroizing::new(record.serialize()?);
        conn.execute(
            "INSERT INTO sender_key (address, deviceId, distributionId, record, createdAt)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(address, deviceId, distributionId) DO UPDATE SET record = excluded.record",
            params![
                sender.name(),
                u32::from(sender.device_id()) as i64,
                distribution_id.to_string(),
                bytes.as_slice(),
                now_millis()
            ],
        )
        .map_err(|e| db_err("store_sender_key", e))?;
        Ok(())
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> ProtoResult<Option<SenderKeyRecord>> {
        let conn = self.lock("load_sender_key")?;
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM sender_key
                 WHERE address = ?1 AND deviceId = ?2 AND distributionId = ?3",
                params![
                    sender.name(),
                    u32::from(sender.device_id()) as i64,
                    distribution_id.to_string()
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| db_err("load_sender_key", e))?;
        match blob {
            None => Ok(None),
            Some(bytes) => {
                let bytes = Zeroizing::new(bytes);
                Ok(Some(SenderKeyRecord::deserialize(&bytes)?))
            }
        }
    }
}

impl libsignal_protocol::ProtocolStore for SignalProtocolStore {}

fn archive_sessions_on_conn(
    conn: &Connection,
    account: AccountKind,
    address_name: &str,
) -> Result<()> {
    let mut stmt =
        conn.prepare("SELECT deviceId, record FROM session WHERE account = ?1 AND address = ?2")?;
    let rows = stmt
        .query_map(params![account.as_i32(), address_name], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    for (dev_id, blob) in rows {
        let blob = Zeroizing::new(blob);
        if let Ok(mut rec) = SessionRecord::deserialize(&blob)
            && rec.archive_current_state().is_ok()
            && let Ok(updated) = rec.serialize()
        {
            let updated = Zeroizing::new(updated);
            conn.execute(
                "INSERT OR REPLACE INTO session (account, address, deviceId, record)
                 VALUES (?1, ?2, ?3, ?4)",
                params![account.as_i32(), address_name, dev_id, updated.as_slice()],
            )?;
        }
    }
    Ok(())
}
