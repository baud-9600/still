//! Automatic EC + ML-KEM-1024 prekey replenishment, signed prekey rotation, and cleanup.
//!
//! Port of Kotlin `PreKeyManager.kt`:
//! - Tops up 100 one-time EC prekeys and 100 one-time ML-KEM-1024 prekeys whenever server counts < 10
//! - Rotates Curve25519 signed prekey and last-resort ML-KEM-1024 prekey every 48 hours
//! - Keeps rotated signing/last-resort keys for 30 days to decrypt in-flight messages, never deleting active keys
//! - Tolerates HTTP 422 for PNI uploads (matching signal-cli / Kotlin `PreKeyManager`).

use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_core::ServiceIdKind;
use libsignal_net::chat::ChatConnection;
use libsignal_protocol::{
    GenericSignedPreKey as _, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore as _,
    PreKeyId, PreKeyRecord, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore as _,
};
use rand::Rng as _;
use still_signal::SignalError;
use still_signal::keys::{PreKeyCounts, fetch_prekey_counts, upload_prekeys};
use still_store::account::{AccountDao, keys};
use still_store::{AccountKind, PreKeyDao, StillStore};

use crate::Result;
use crate::linking::{PREKEY_MAXIMUM_ID, generate_kyber_prekey, generate_signed_prekey};

pub const PREKEY_BATCH_SIZE: u32 = 100;
pub const MINIMUM_PREKEY_COUNT: u32 = 10;
pub const ROTATE_AGE_MS: i64 = 2 * 24 * 3600 * 1000;
pub const KEEP_ROTATED_MS: i64 = 30 * 24 * 3600 * 1000;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn wrap_id(id: u32) -> u32 {
    let wrapped = id % PREKEY_MAXIMUM_ID;
    if wrapped == 0 { 1 } else { wrapped }
}

/// Generated prekey refresh batch ready to upload and commit atomically.
pub struct PreKeyRefreshPlan {
    pub account: AccountKind,
    pub pre_key_offset: u32,
    pub one_time_ec: Option<Vec<PreKeyRecord>>,
    pub signed: Option<SignedPreKeyRecord>,
    pub kyber_offset: u32,
    pub one_time_kyber: Option<Vec<KyberPreKeyRecord>>,
    pub last_resort_kyber: Option<KyberPreKeyRecord>,
}

impl PreKeyRefreshPlan {
    pub fn is_empty(&self) -> bool {
        self.one_time_ec.is_none()
            && self.signed.is_none()
            && self.one_time_kyber.is_none()
            && self.last_resort_kyber.is_none()
    }
}

/// Manages prekey counts, rotation, upload, and stale key cleanup for ACI and PNI.
pub struct PreKeyManager {
    store: StillStore,
}

impl PreKeyManager {
    pub fn new(store: StillStore) -> Self {
        Self { store }
    }

    /// Queries Signal for current prekey counts and uploads/rotates ACI & PNI prekeys as needed.
    pub async fn refresh_if_necessary(&self, auth_ws: &ChatConnection) -> Result<()> {
        let counts: PreKeyCounts = match fetch_prekey_counts(auth_ws).await {
            Ok(c) => c,
            Err(e) => {
                log::warn!("Could not read prekey counts: {e}");
                return Ok(());
            }
        };
        log::info!(
            "Server holds {}/{} ACI and {}/{} PNI prekeys",
            counts.aci_ec,
            counts.aci_kem,
            counts.pni_ec,
            counts.pni_kem
        );

        self.refresh_account(auth_ws, AccountKind::Aci, counts.aci_ec, counts.aci_kem)
            .await?;

        let has_pni = self
            .store
            .with_conn(|conn| Ok(AccountDao::new(conn).pni()?.is_some()))?;
        if has_pni {
            self.refresh_account(auth_ws, AccountKind::Pni, counts.pni_ec, counts.pni_kem)
                .await?;
        }
        Ok(())
    }

    async fn refresh_account(
        &self,
        auth_ws: &ChatConnection,
        account: AccountKind,
        ec_count: u32,
        kyber_count: u32,
    ) -> Result<()> {
        let now = now_millis();
        self.clean_up_rotated(account, now)?;

        let Some(plan) = self
            .plan_refresh(account, ec_count, kyber_count, now)
            .await?
        else {
            return Ok(());
        };
        if plan.is_empty() {
            log::info!("{:?} prekeys are current", account);
            return Ok(());
        }

        let kind = match account {
            AccountKind::Aci => ServiceIdKind::Aci,
            AccountKind::Pni => ServiceIdKind::Pni,
        };

        // Persist the generated private key material BEFORE uploading public keys to Signal so a
        // crash or network timeout after server acceptance can never leave the server serving
        // prekeys whose private halves were never committed locally.
        self.stage_plan_keys(&plan)?;

        let upload_res = upload_prekeys(
            auth_ws,
            kind,
            plan.signed.as_ref(),
            plan.one_time_ec.as_deref(),
            plan.last_resort_kyber.as_ref(),
            plan.one_time_kyber.as_deref(),
        )
        .await;

        match upload_res {
            Ok(()) => {}
            Err(SignalError::HttpStatus { status: 422, .. }) if account == AccountKind::Pni => {
                log::warn!("Server declined PNI prekeys (422); continuing");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }

        self.commit_plan(&plan)?;
        log::info!(
            "Uploaded {:?} prekeys: {} one-time EC, {} one-time Kyber, signed={}, lastResort={}",
            account,
            plan.one_time_ec.as_ref().map_or(0, Vec::len),
            plan.one_time_kyber.as_ref().map_or(0, Vec::len),
            plan.signed.is_some(),
            plan.last_resort_kyber.is_some()
        );
        Ok(())
    }

    /// Computes which prekeys need replenishing or rotating for `account` at `now_ms`.
    pub async fn plan_refresh(
        &self,
        account: AccountKind,
        ec_count: u32,
        kyber_count: u32,
        now_ms: i64,
    ) -> Result<Option<PreKeyRefreshPlan>> {
        let key_names = account_key_names(account);
        let (identity, pre_key_offset, signed_id, active_signed, kyber_offset, active_last_resort) =
            self.store.with_conn(|conn| {
                let acct = AccountDao::new(conn);
                let mut rng = rand::rng();
                let rand_id =
                    |rng: &mut rand::rngs::ThreadRng| rng.random_range(1u32..PREKEY_MAXIMUM_ID);
                Ok((
                    acct.identity_key_pair(account)?,
                    acct.get_u32(key_names.next_ec)?
                        .unwrap_or_else(|| rand_id(&mut rng)),
                    acct.get_u32(key_names.next_signed)?
                        .unwrap_or_else(|| rand_id(&mut rng)),
                    acct.get_u32(key_names.active_signed)?,
                    acct.get_u32(key_names.next_kyber)?
                        .unwrap_or_else(|| rand_id(&mut rng)),
                    acct.get_u32(key_names.last_resort_kyber)?,
                ))
            })?;

        let Some(identity) = identity else {
            return Ok(None);
        };
        let proto_store = self.store.protocol_store(account);

        let one_time_ec = if ec_count < MINIMUM_PREKEY_COUNT {
            let mut rng = rand::rng();
            let list = (0..PREKEY_BATCH_SIZE)
                .map(|i| {
                    let id = wrap_id(pre_key_offset.wrapping_add(i));
                    PreKeyRecord::new(PreKeyId::from(id), &KeyPair::generate(&mut rng))
                })
                .collect();
            Some(list)
        } else {
            None
        };

        let signed_stale = match active_signed {
            Some(id) => match futures::executor::block_on(
                proto_store.get_signed_pre_key(SignedPreKeyId::from(id)),
            ) {
                Ok(rec) => {
                    let ts = rec
                        .timestamp()
                        .map(|t| t.epoch_millis() as i64)
                        .unwrap_or(0);
                    ts < now_ms.saturating_sub(ROTATE_AGE_MS)
                }
                Err(_) => true,
            },
            None => true,
        };
        let signed = if signed_stale {
            Some(generate_signed_prekey(
                wrap_id(signed_id),
                identity.private_key(),
            )?)
        } else {
            None
        };

        let one_time_kyber = if kyber_count < MINIMUM_PREKEY_COUNT {
            let mut list = Vec::with_capacity(PREKEY_BATCH_SIZE as usize);
            for i in 0..PREKEY_BATCH_SIZE {
                let id = wrap_id(kyber_offset.wrapping_add(i));
                list.push(generate_kyber_prekey(id, identity.private_key())?);
            }
            Some(list)
        } else {
            None
        };

        let last_resort_stale = match active_last_resort {
            Some(id) => match futures::executor::block_on(
                proto_store.get_kyber_pre_key(KyberPreKeyId::from(id)),
            ) {
                Ok(rec) => {
                    let ts = rec
                        .timestamp()
                        .map(|t| t.epoch_millis() as i64)
                        .unwrap_or(0);
                    ts < now_ms.saturating_sub(ROTATE_AGE_MS)
                }
                Err(_) => true,
            },
            None => true,
        };
        let last_resort_id = wrap_id(
            kyber_offset.wrapping_add(one_time_kyber.as_ref().map_or(0, |v| v.len() as u32)),
        );
        let last_resort_kyber = if last_resort_stale {
            Some(generate_kyber_prekey(
                last_resort_id,
                identity.private_key(),
            )?)
        } else {
            None
        };

        Ok(Some(PreKeyRefreshPlan {
            account,
            pre_key_offset,
            one_time_ec,
            signed,
            kyber_offset,
            one_time_kyber,
            last_resort_kyber,
        }))
    }

    /// Persists only the newly generated private prekey records (without advancing active/next
    /// pointers yet) so that if the server accepts the upload before `commit_plan` completes,
    /// incoming PreKeyMessages encrypted to those public keys can still be decrypted.
    fn stage_plan_keys(&self, plan: &PreKeyRefreshPlan) -> Result<()> {
        self.store.transaction(|conn| {
            let prekeys = PreKeyDao::new(conn);
            if let Some(list) = plan.one_time_ec.as_ref() {
                for rec in list {
                    let id = rec
                        .id()
                        .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                    prekeys.put_ec_pre_key(plan.account, id, rec)?;
                }
            }
            if let Some(sp) = plan.signed.as_ref() {
                let id = sp
                    .id()
                    .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                prekeys.put_signed_pre_key(plan.account, id, sp)?;
            }
            if let Some(list) = plan.one_time_kyber.as_ref() {
                for rec in list {
                    let id = rec
                        .id()
                        .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                    prekeys.put_kyber_pre_key(plan.account, id, rec, false)?;
                }
            }
            if let Some(lr) = plan.last_resort_kyber.as_ref() {
                let id = lr
                    .id()
                    .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                prekeys.put_kyber_pre_key(plan.account, id, lr, true)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Atomically persists an uploaded [`PreKeyRefreshPlan`] into the encrypted DB.
    pub fn commit_plan(&self, plan: &PreKeyRefreshPlan) -> Result<()> {
        let key_names = account_key_names(plan.account);
        self.store.transaction(|conn| {
            let acct = AccountDao::new(conn);
            let prekeys = PreKeyDao::new(conn);

            if let Some(list) = plan.one_time_ec.as_ref() {
                for rec in list {
                    let id = rec
                        .id()
                        .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                    prekeys.put_ec_pre_key(plan.account, id, rec)?;
                }
                acct.put_u32(
                    key_names.next_ec,
                    wrap_id(plan.pre_key_offset.wrapping_add(list.len() as u32)),
                )?;
            }

            if let Some(sp) = plan.signed.as_ref() {
                let id = sp
                    .id()
                    .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                prekeys.put_signed_pre_key(plan.account, id, sp)?;
                let raw_id = u32::from(id);
                acct.put_u32(key_names.active_signed, raw_id)?;
                acct.put_u32(key_names.next_signed, wrap_id(raw_id.wrapping_add(1)))?;
            }

            let mut next_kyber = plan.kyber_offset;
            if let Some(list) = plan.one_time_kyber.as_ref() {
                for rec in list {
                    let id = rec
                        .id()
                        .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                    prekeys.put_kyber_pre_key(plan.account, id, rec, false)?;
                }
                next_kyber = wrap_id(plan.kyber_offset.wrapping_add(list.len() as u32));
            }

            if let Some(lr) = plan.last_resort_kyber.as_ref() {
                let id = lr
                    .id()
                    .map_err(|e| still_store::StoreError::InvalidData(e.to_string()))?;
                prekeys.put_kyber_pre_key(plan.account, id, lr, true)?;
                let raw_id = u32::from(id);
                acct.put_u32(key_names.last_resort_kyber, raw_id)?;
                next_kyber = wrap_id(raw_id.wrapping_add(1));
            }

            acct.put_u32(key_names.next_kyber, next_kyber)?;
            Ok(())
        })?;
        Ok(())
    }

    /// Removes rotated signed EC and last-resort Kyber prekeys older than 30 days,
    /// strictly preserving the currently active keys.
    pub fn clean_up_rotated(&self, account: AccountKind, now_ms: i64) -> Result<usize> {
        let key_names = account_key_names(account);
        let (active_signed, active_last_resort) = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((
                acct.get_u32(key_names.active_signed)?,
                acct.get_u32(key_names.last_resort_kyber)?,
            ))
        })?;

        let proto_store = self.store.protocol_store(account);
        let cutoff = now_ms.saturating_sub(KEEP_ROTATED_MS);
        let mut removed = 0usize;

        for rec in proto_store.load_all_signed_pre_keys()? {
            let Ok(id) = rec.id() else { continue };
            let raw_id = u32::from(id);
            let ts = rec
                .timestamp()
                .map(|t| t.epoch_millis() as i64)
                .unwrap_or(0);
            if ts < cutoff && Some(raw_id) != active_signed {
                proto_store.remove_signed_pre_key(id)?;
                removed += 1;
            }
        }

        for rec in proto_store.load_last_resort_kyber_pre_keys()? {
            let Ok(id) = rec.id() else { continue };
            let raw_id = u32::from(id);
            let ts = rec
                .timestamp()
                .map(|t| t.epoch_millis() as i64)
                .unwrap_or(0);
            if ts < cutoff && Some(raw_id) != active_last_resort {
                proto_store.remove_kyber_pre_key(id)?;
                removed += 1;
            }
        }

        if removed > 0 {
            log::info!(
                "Deleted {removed} expired {:?} signing/last-resort keys",
                account
            );
        }
        Ok(removed)
    }
}

struct AccountKeyNames {
    next_ec: &'static str,
    next_signed: &'static str,
    active_signed: &'static str,
    next_kyber: &'static str,
    last_resort_kyber: &'static str,
}

fn account_key_names(account: AccountKind) -> AccountKeyNames {
    match account {
        AccountKind::Aci => AccountKeyNames {
            next_ec: keys::ACI_NEXT_PREKEY_ID,
            next_signed: keys::ACI_NEXT_SIGNED_PREKEY_ID,
            active_signed: keys::ACI_ACTIVE_SIGNED_PREKEY_ID,
            next_kyber: keys::ACI_NEXT_KYBER_PREKEY_ID,
            last_resort_kyber: keys::ACI_LAST_RESORT_KYBER_PREKEY_ID,
        },
        AccountKind::Pni => AccountKeyNames {
            next_ec: keys::PNI_NEXT_PREKEY_ID,
            next_signed: keys::PNI_NEXT_SIGNED_PREKEY_ID,
            active_signed: keys::PNI_ACTIVE_SIGNED_PREKEY_ID,
            next_kyber: keys::PNI_NEXT_KYBER_PREKEY_ID,
            last_resort_kyber: keys::PNI_LAST_RESORT_KYBER_PREKEY_ID,
        },
    }
}
