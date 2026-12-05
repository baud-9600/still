//! Account credentials, long-term keys, and settings in the `key_value` table.
//!
//! Port of Kotlin `AccountStore.kt` (supporting both `main` and `registration` branch keys),
//! with all secret material wrapped in [`zeroize::Zeroizing`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use libsignal_account_keys::AccountEntropyPool;
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PrivateKey};
use rusqlite::{Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::{AccountKind, Result, StoreError};

pub mod keys {
    pub const ACI: &str = "aci";
    pub const PNI: &str = "pni";
    pub const NUMBER: &str = "number";
    pub const PASSWORD: &str = "password";
    pub const DEVICE_ID: &str = "device_id";
    pub const DEVICE_NAME: &str = "device_name.encrypted";
    pub const PROFILE_KEY: &str = "profile_key";
    pub const ACCOUNT_ENTROPY_POOL: &str = "account_entropy_pool";
    /// Present only for an account recovered via Signal PIN (SVR2) without an entropy pool.
    pub const MASTER_KEY: &str = "master_key";
    pub const PIN_RESTORE_OFFERED: &str = "pin.restore_offered";
    pub const MEDIA_ROOT_BACKUP_KEY: &str = "media_root_backup_key";
    pub const AUTH_CREDENTIAL_SALT: &str = "auth_credential_salt";
    pub const READ_RECEIPTS: &str = "read_receipts";
    pub const ACI_IDENTITY_PUBLIC: &str = "aci.identity.public";
    pub const ACI_IDENTITY_PRIVATE: &str = "aci.identity.private";
    pub const PNI_IDENTITY_PUBLIC: &str = "pni.identity.public";
    pub const PNI_IDENTITY_PRIVATE: &str = "pni.identity.private";
    pub const ACI_REGISTRATION_ID: &str = "aci.registration_id";
    pub const PNI_REGISTRATION_ID: &str = "pni.registration_id";
    pub const ACI_NEXT_PREKEY_ID: &str = "aci.next_prekey_id";
    pub const PNI_NEXT_PREKEY_ID: &str = "pni.next_prekey_id";
    pub const ACI_NEXT_SIGNED_PREKEY_ID: &str = "aci.next_signed_prekey_id";
    pub const PNI_NEXT_SIGNED_PREKEY_ID: &str = "pni.next_signed_prekey_id";
    pub const ACI_NEXT_KYBER_PREKEY_ID: &str = "aci.next_kyber_prekey_id";
    pub const PNI_NEXT_KYBER_PREKEY_ID: &str = "pni.next_kyber_prekey_id";
    pub const ACI_ACTIVE_SIGNED_PREKEY_ID: &str = "aci.active_signed_prekey_id";
    pub const PNI_ACTIVE_SIGNED_PREKEY_ID: &str = "pni.active_signed_prekey_id";
    pub const ACI_LAST_RESORT_KYBER_PREKEY_ID: &str = "aci.last_resort_kyber_prekey_id";
    pub const PNI_LAST_RESORT_KYBER_PREKEY_ID: &str = "pni.last_resort_kyber_prekey_id";
    pub const HISTORY_EPHEMERAL_KEY: &str = "history.ephemeral_key";
    pub const STORAGE_VERSION: &str = "storage.version";
    pub const CONTACTS_REQUESTED_AT: &str = "contacts.requested_at";
    pub const PENDING_NAME: &str = "profile.pending_name";
    pub const SETTING_READ_RECEIPTS: &str = "setting.read_receipts";
    pub const SETTING_TYPING: &str = "setting.typing";
    pub const PENDING_IDENTITY_PREFIX: &str = "identity.pending.";
}

/// Low-level `key_value` accessors over a borrowed SQLite connection.
pub struct AccountDao<'a> {
    conn: &'a Connection,
}

impl<'a> AccountDao<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn get_string(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM key_value WHERE `key` = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn get_secret_string(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.get_string(key)?.map(Zeroizing::new))
    }

    pub fn get_bytes(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(encoded) = self.get_secret_string(key)? else {
            return Ok(None);
        };
        let decoded = BASE64
            .decode(encoded.as_bytes())
            .map_err(|e| StoreError::InvalidData(format!("invalid base64 for `{key}`: {e}")))?;
        Ok(Some(Zeroizing::new(decoded)))
    }

    pub fn get_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.get_string(key)?.and_then(|s| s.parse::<i64>().ok()))
    }

    pub fn get_u32(&self, key: &str) -> Result<Option<u32>> {
        Ok(self.get_string(key)?.and_then(|s| s.parse::<u32>().ok()))
    }

    pub fn put_str(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO key_value (`key`, `value`) VALUES (?1, ?2)",
            [key, value],
        )?;
        Ok(())
    }

    pub fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let encoded = Zeroizing::new(BASE64.encode(bytes));
        self.put_str(key, encoded.as_str())
    }

    pub fn put_u32(&self, key: &str, value: u32) -> Result<()> {
        self.put_str(key, &value.to_string())
    }

    pub fn put_i64(&self, key: &str, value: i64) -> Result<()> {
        self.put_str(key, &value.to_string())
    }

    pub fn remove(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM key_value WHERE `key` = ?1", [key])?;
        Ok(())
    }

    pub fn is_linked(&self) -> Result<bool> {
        Ok(self.device_id()? > 0)
    }

    pub fn aci(&self) -> Result<Option<String>> {
        self.get_string(keys::ACI)
    }

    pub fn pni(&self) -> Result<Option<String>> {
        self.get_string(keys::PNI)
    }

    pub fn number(&self) -> Result<Option<String>> {
        self.get_string(keys::NUMBER)
    }

    pub fn device_id(&self) -> Result<u32> {
        Ok(self.get_u32(keys::DEVICE_ID)?.unwrap_or(0))
    }

    pub fn password(&self) -> Result<Option<Zeroizing<String>>> {
        self.get_secret_string(keys::PASSWORD)
    }

    pub fn registration_id(&self, account: AccountKind) -> Result<u32> {
        let key = match account {
            AccountKind::Aci => keys::ACI_REGISTRATION_ID,
            AccountKind::Pni => keys::PNI_REGISTRATION_ID,
        };
        Ok(self.get_u32(key)?.unwrap_or(0))
    }

    pub fn set_registration_id(&self, account: AccountKind, id: u32) -> Result<()> {
        let key = match account {
            AccountKind::Aci => keys::ACI_REGISTRATION_ID,
            AccountKind::Pni => keys::PNI_REGISTRATION_ID,
        };
        self.put_u32(key, id)
    }

    /// Reads the long-term Curve25519 identity keypair for ACI or PNI.
    ///
    /// Byte-for-byte compatible with Room/Kotlin `AccountStore.identity(account)`:
    /// `<prefix>.identity.public` = Base64(`IdentityKey::serialize()`),
    /// `<prefix>.identity.private` = Base64(`PrivateKey::serialize()`).
    pub fn identity_key_pair(&self, account: AccountKind) -> Result<Option<IdentityKeyPair>> {
        let (pub_key_name, priv_key_name) = match account {
            AccountKind::Aci => (keys::ACI_IDENTITY_PUBLIC, keys::ACI_IDENTITY_PRIVATE),
            AccountKind::Pni => (keys::PNI_IDENTITY_PUBLIC, keys::PNI_IDENTITY_PRIVATE),
        };
        let Some(pub_bytes) = self.get_bytes(pub_key_name)? else {
            return Ok(None);
        };
        let Some(priv_bytes) = self.get_bytes(priv_key_name)? else {
            return Ok(None);
        };
        let public = IdentityKey::decode(&pub_bytes)
            .map_err(|e| StoreError::InvalidData(format!("invalid identity public key: {e}")))?;
        let private = PrivateKey::deserialize(&priv_bytes)
            .map_err(|e| StoreError::InvalidData(format!("invalid identity private key: {e}")))?;
        Ok(Some(IdentityKeyPair::new(public, private)))
    }

    /// Stores the long-term Curve25519 identity keypair in the exact Room v12 format.
    pub fn set_identity_key_pair(
        &self,
        account: AccountKind,
        pair: &IdentityKeyPair,
    ) -> Result<()> {
        let (pub_key_name, priv_key_name) = match account {
            AccountKind::Aci => (keys::ACI_IDENTITY_PUBLIC, keys::ACI_IDENTITY_PRIVATE),
            AccountKind::Pni => (keys::PNI_IDENTITY_PUBLIC, keys::PNI_IDENTITY_PRIVATE),
        };
        let pub_bytes = pair.identity_key().serialize();
        let priv_bytes = Zeroizing::new(pair.private_key().serialize());
        self.put_bytes(pub_key_name, &pub_bytes)?;
        self.put_bytes(priv_key_name, &priv_bytes)?;
        Ok(())
    }

    /// Derives the 32-byte SVR/master key from `account_entropy_pool` when present,
    /// falling back to `master_key` (accounts recovered via SVR2 PIN).
    pub fn master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        if let Some(pool_str) = self.get_secret_string(keys::ACCOUNT_ENTROPY_POOL)? {
            let pool: AccountEntropyPool = pool_str
                .as_str()
                .parse()
                .map_err(|_| StoreError::InvalidData("invalid account_entropy_pool".into()))?;
            return Ok(Some(Zeroizing::new(pool.derive_svr_key())));
        }
        if let Some(bytes) = self.get_bytes(keys::MASTER_KEY)? {
            if bytes.len() != 32 {
                return Err(StoreError::InvalidData(format!(
                    "master_key must be 32 bytes (got {})",
                    bytes.len()
                )));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(Some(key));
        }
        Ok(None)
    }

    /// Clears all per-device protocol tables before linking a new device or promoting
    /// to primary device, leaving conversations and messages intact (matches `LinkingManager`
    /// and `PrimaryRegistration`).
    pub fn clear_device_protocol_tables(&self) -> Result<()> {
        for table in [
            "session",
            "sender_key",
            "sender_key_shared",
            "prekey",
            "signed_prekey",
            "kyber_prekey",
            "kyber_used",
            "envelope_cache",
        ] {
            self.conn.execute(&format!("DELETE FROM `{table}`"), [])?;
        }
        self.conn
            .execute("DELETE FROM key_value WHERE `key` LIKE '%prekey_id'", [])?;
        Ok(())
    }
}
