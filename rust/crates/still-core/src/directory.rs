//! Contact, profile, and group metadata synchronization (read-only toward Signal's servers).
//!
//! Port of Kotlin `Names.kt`:
//! - Read-only Storage Service sync (contacts, Groups v2 master keys, blocked/archived/pinned state)
//! - Profile name fetch & decryption (using contact `ProfileKey`s, 30-day refresh cadence)
//! - Groups v2 state fetch & decryption (daily ZK credentials, title, members, timer, `canEdit`)

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_core::{Aci, Pni};
use libsignal_net::chat::ChatConnection;
use still_signal::SignalError;
use still_signal::cipher::{parse_aci, parse_pni};
use still_signal::directory::{
    DecryptedGroupState, StorageKey, build_groups_v2_auth_header, fetch_group_auth_credentials,
    fetch_group_state, fetch_profile_name, fetch_storage_auth, fetch_storage_manifest,
    group_id_b64_from_master_key, read_storage_records, today_redemption_seconds,
};
use still_signal::proto::signalservice::{StorageRecord, account_record, storage_record};
use still_signal::transport::SignalTransport;
use still_store::StillStore;
use still_store::account::{AccountDao, keys};
use still_store::chats::{ChatDao, RecipientRow, ThreadRow};
use tokio::sync::Mutex;
use zkgroup::auth::AuthCredentialWithPniResponse;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use crate::{CoreError, Result};

const PROFILE_MAX_AGE_MS: i64 = 30 * 24 * 3600 * 1000;
const STORAGE_CHECK_EVERY_MS: i64 = 6 * 3600 * 1000;
// ManifestRecord.Identifier.Type
const TYPE_CONTACT: i32 = 1;
const TYPE_GROUP_V2: i32 = 3;
const TYPE_ACCOUNT: i32 = 4;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Manages read-only Storage Service, Profile, and Groups v2 synchronization.
pub struct Directory {
    store: StillStore,
    transport: Arc<SignalTransport>,
    last_storage_check_ms: AtomicI64,
    credentials: Mutex<Option<HashMap<u64, AuthCredentialWithPniResponse>>>,
}

impl Directory {
    pub fn new(store: StillStore, transport: Arc<SignalTransport>) -> Self {
        Self {
            store,
            transport,
            last_storage_check_ms: AtomicI64::new(0),
            credentials: Mutex::new(None),
        }
    }

    /// Runs a best-effort refresh pass: read-only Storage Service (if due), unfetched Groups v2,
    /// and stale/missing Profiles. Logs categories/counts only — never contact PII.
    pub async fn refresh(&self, auth_ws: &ChatConnection) {
        if let Err(e) = self.refresh_storage_if_due(auth_ws).await {
            log::warn!("storage sync failed: {}", error_category(&e));
        }
        if let Err(e) = self.refresh_groups(auth_ws).await {
            log::warn!("group refresh failed: {}", error_category(&e));
        }
        if let Err(e) = self.refresh_profiles(auth_ws).await {
            log::warn!("profile refresh failed: {}", error_category(&e));
        }
    }

    /// Reads Signal's Storage Service if at least 6 hours have elapsed since the last check.
    ///
    /// **Strictly read-only:** Still never writes back to Storage Service.
    pub async fn refresh_storage_if_due(&self, auth_ws: &ChatConnection) -> Result<()> {
        let now = now_millis();
        let last = self.last_storage_check_ms.load(Ordering::Relaxed);
        if last > 0 && now.saturating_sub(last) < STORAGE_CHECK_EVERY_MS {
            return Ok(());
        }

        let (master_key, stored_version) = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((acct.master_key()?, acct.get_i64(keys::STORAGE_VERSION)?))
        })?;

        let Some(master_key) = master_key else {
            log::warn!("No account entropy pool or master key; cannot read storage service");
            self.last_storage_check_ms.store(now, Ordering::Relaxed);
            return Ok(());
        };

        let storage_key = StorageKey::from_master_key(*master_key);
        let auth = fetch_storage_auth(auth_ws).await?;
        let Some(manifest) = fetch_storage_manifest(&self.transport, &auth, &storage_key).await?
        else {
            self.last_storage_check_ms.store(now, Ordering::Relaxed);
            return Ok(());
        };
        self.last_storage_check_ms.store(now, Ordering::Relaxed);

        if stored_version == Some(manifest.version as i64) {
            return Ok(());
        }

        let raw_keys: Vec<Vec<u8>> = manifest
            .identifiers
            .iter()
            .filter(|id| matches!(id.r#type, TYPE_CONTACT | TYPE_GROUP_V2 | TYPE_ACCOUNT))
            .map(|id| id.raw.clone())
            .collect();

        let record_ikm = (!manifest.record_ikm.is_empty()).then_some(manifest.record_ikm.as_slice());
        let records =
            read_storage_records(&self.transport, &auth, &storage_key, record_ikm, raw_keys)
                .await?;

        let (contacts, groups) = apply_storage_records(&self.store, &records, manifest.version)?;
        log::info!(
            "Read {contacts} contacts and {groups} groups from storage service (v{})",
            manifest.version
        );
        Ok(())
    }

    /// Fetches profile display names for recipients whose profile key is known and stale (>30d).
    pub async fn refresh_profiles(&self, auth_ws: &ChatConnection) -> Result<usize> {
        let before = now_millis().saturating_sub(PROFILE_MAX_AGE_MS);
        let candidates = self
            .store
            .with_conn(|conn| ChatDao::new(conn).recipients_needing_profile(before, 200))?;

        let mut updated = 0usize;
        for recipient in candidates {
            let Some(aci_str) = recipient.aci.as_deref() else {
                continue;
            };
            let Some(aci) = Aci::parse_from_service_id_string(aci_str) else {
                continue;
            };
            let Some(pk_bytes) = recipient
                .profile_key
                .as_deref()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            else {
                continue;
            };

            let fetched = match fetch_profile_name(auth_ws, aci, pk_bytes).await {
                Ok(name) => name,
                Err(e) => {
                    log::debug!("profile fetch error: {}", signal_error_category(&e));
                    None
                }
            };
            // Always stamp profileFetchedAt so unreadable profiles are not re-polled every message.
            let final_name = fetched.as_deref().or(recipient.profile_name.as_deref());
            self.store.with_conn(|conn| {
                ChatDao::new(conn).set_profile(recipient.id, final_name, now_millis())
            })?;
            updated += 1;
        }
        Ok(updated)
    }

    /// Fetches state for every Groups v2 thread with `groupRevision < 0`.
    pub async fn refresh_groups(&self, auth_ws: &ChatConnection) -> Result<usize> {
        let (self_aci, self_pni, groups) = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            let aci = acct.aci()?;
            let pni = acct.pni()?;
            let groups = ChatDao::new(conn).groups_never_fetched()?;
            Ok((aci, pni, groups))
        })?;
        if groups.is_empty() {
            return Ok(0);
        }
        let Some(aci) = parse_aci(self_aci.as_deref(), None) else {
            return Ok(0);
        };
        let Some(pni) = parse_pni(self_pni.as_deref(), None) else {
            log::warn!("Cannot fetch Groups v2 without PNI credential");
            return Ok(0);
        };

        let mut fetched = 0usize;
        for thread in groups {
            match self.fetch_group(auth_ws, &thread, aci, pni).await {
                Ok(()) => fetched += 1,
                Err(e) => log::warn!("group fetch failed: {}", error_category(&e)),
            }
        }
        Ok(fetched)
    }

    /// Fetches and stores one Groups v2 thread's title, members, profile keys, and editability.
    pub async fn fetch_group(
        &self,
        auth_ws: &ChatConnection,
        thread: &ThreadRow,
        self_aci: Aci,
        self_pni: Pni,
    ) -> Result<()> {
        let Some(master_key) = thread
            .group_master_key
            .as_deref()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            return Ok(());
        };
        let params = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
        let auth = self
            .group_authorization(auth_ws, self_aci, self_pni, &params)
            .await?;

        let state = match fetch_group_state(&self.transport, master_key, &auth).await {
            Ok(state) => state,
            Err(SignalError::HttpStatus {
                status: 403 | 404, ..
            }) => {
                // No longer a member or group gone: pin revision to 0 so we stop asking.
                self.store.with_conn(|conn| {
                    ChatDao::new(conn).set_group(
                        thread.id,
                        thread.title.as_deref(),
                        0,
                        thread.expire_timer,
                        false,
                    )
                })?;
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };

        let member_count = state.members.len();
        apply_group_state(&self.store, thread.id, &self_aci.service_id_string(), &state)?;
        log::info!("Fetched group state ({member_count} members)");
        Ok(())
    }

    async fn group_authorization(
        &self,
        auth_ws: &ChatConnection,
        self_aci: Aci,
        self_pni: Pni,
        params: &GroupSecretParams,
    ) -> Result<zeroize::Zeroizing<String>> {
        let today = today_redemption_seconds();
        let cred = {
            let mut guard = self.credentials.lock().await;
            let cached = guard.as_ref().and_then(|map| map.get(&today).cloned());
            match cached {
                Some(c) => c,
                None => {
                    let fresh = fetch_group_auth_credentials(auth_ws, today).await?;
                    let c = fresh
                        .get(&today)
                        .cloned()
                        .ok_or(SignalError::Crypto("missing group credential for today"))?;
                    *guard = Some(fresh);
                    c
                }
            }
        };
        Ok(build_groups_v2_auth_header(
            self_aci, self_pni, today, params, &cred,
        )?)
    }
}

/// Applies decrypted read-only Storage Service records atomically into the local database
/// (contacts, Groups v2 threads, blocked/archived flags, pinned conversations, and `storage.version`).
pub fn apply_storage_records(
    store: &StillStore,
    records: &[StorageRecord],
    version: u64,
) -> Result<(usize, usize)> {
    let mut contacts = 0usize;
    let mut groups = 0usize;

    store.transaction(|conn| {
        let dao = ChatDao::new(conn);

        for rec in records {
            match rec.record.as_ref() {
                Some(storage_record::Record::Contact(c)) => {
                    let Some(aci) = parse_aci(Some(&c.aci), Some(&c.aci_binary)) else {
                        continue;
                    };
                    let aci_str = aci.service_id_string();
                    let e164 = (!c.e164.is_empty()).then_some(c.e164.as_str());
                    let id = upsert_recipient(&dao, &aci_str, e164)?;

                    if c.profile_key.len() == 32 {
                        dao.set_recipient_profile_key(id, &c.profile_key)?;
                    }

                    // What the user calls them wins: nickname, else system address-book name.
                    let nick = c
                        .nickname
                        .as_ref()
                        .and_then(|n| join_name(&n.given, &n.family));
                    let sys = join_name(&c.system_given_name, &c.system_family_name);
                    if let Some(display) = nick.or(sys) {
                        dao.set_recipient_name(id, Some(&display))?;
                    }
                    if let Some(profile) = join_name(&c.given_name, &c.family_name) {
                        dao.set_profile_name_if_missing(id, &profile)?;
                    }

                    if let Some(thread) = dao.thread_by_recipient(id)? {
                        dao.set_blocked(thread.id, c.blocked)?;
                        dao.set_archived(thread.id, c.archived)?;
                    } else if c.blocked {
                        dao.insert_thread(&ThreadRow {
                            id: 0,
                            recipient_id: Some(id),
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
                            blocked: true,
                            archived: c.archived,
                        })?;
                    }
                    contacts += 1;
                }
                Some(storage_record::Record::GroupV2(g)) => {
                    let Ok(master_key) = <[u8; 32]>::try_from(g.master_key.as_slice()) else {
                        continue;
                    };
                    let group_id = group_id_b64_from_master_key(master_key);
                    if let Some(existing) = dao.thread_by_group(&group_id)? {
                        dao.set_blocked(existing.id, g.blocked)?;
                        dao.set_archived(existing.id, g.archived)?;
                    } else {
                        dao.insert_thread(&ThreadRow {
                            id: 0,
                            recipient_id: None,
                            group_id: Some(group_id),
                            group_master_key: Some(master_key.to_vec()),
                            title: None,
                            last_message_at: 0,
                            snippet: None,
                            unread: 0,
                            expire_timer: 0,
                            group_revision: -1,
                            can_edit: false,
                            muted: false,
                            pinned: false,
                            blocked: g.blocked,
                            archived: g.archived,
                        })?;
                    }
                    groups += 1;
                }
                _ => {}
            }
        }

        // Pins come last, once every conversation they can reference exists.
        if let Some(account) = records.iter().find_map(|r| match r.record.as_ref() {
            Some(storage_record::Record::Account(a)) => Some(a),
            _ => None,
        }) {
            dao.clear_pins()?;
            for pin in &account.pinned_conversations {
                let tid = match pin.identifier.as_ref() {
                    Some(account_record::pinned_conversation::Identifier::GroupMasterKey(mk)) => {
                        <[u8; 32]>::try_from(mk.as_slice())
                            .ok()
                            .map(group_id_b64_from_master_key)
                            .and_then(|gid| dao.thread_by_group(&gid).ok().flatten())
                            .map(|t| t.id)
                    }
                    Some(account_record::pinned_conversation::Identifier::Contact(c)) => {
                        if let Some(aci) =
                            parse_aci(Some(&c.service_id), Some(&c.service_id_binary))
                        {
                            let id = upsert_recipient(&dao, &aci.service_id_string(), None)?;
                            match dao.thread_by_recipient(id)? {
                                Some(t) => Some(t.id),
                                None => Some(dao.insert_thread(&ThreadRow {
                                    id: 0,
                                    recipient_id: Some(id),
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
                                })?),
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(tid) = tid {
                    dao.set_pinned(tid, true)?;
                }
            }
        }

        AccountDao::new(conn).put_i64(keys::STORAGE_VERSION, version as i64)?;
        Ok(())
    })?;

    Ok((contacts, groups))
}

/// Persists a decrypted Groups v2 state atomically (members, profile keys, title, revision, timer, editability).
pub fn apply_group_state(
    store: &StillStore,
    thread_id: i64,
    self_aci: &str,
    state: &DecryptedGroupState,
) -> Result<()> {
    store.transaction(|conn| {
        let dao = ChatDao::new(conn);
        let mut member_ids = Vec::with_capacity(state.members.len());
        let mut is_admin = false;

        for m in &state.members {
            let aci_str = m.aci.service_id_string();
            if aci_str == self_aci && m.is_admin {
                is_admin = true;
            }
            let rid = upsert_recipient(&dao, &aci_str, None)?;
            if let Some(pk) = m.profile_key {
                dao.set_recipient_profile_key(rid, &pk)?;
            }
            member_ids.push(rid);
        }

        dao.set_group_members(thread_id, &member_ids)?;
        dao.set_group(
            thread_id,
            state.title.as_deref().filter(|s| !s.trim().is_empty()),
            state.revision as i32,
            state.expire_timer_secs as i32,
            is_admin || state.attributes_open_to_members,
        )?;
        Ok(())
    })?;
    Ok(())
}

fn upsert_recipient(dao: &ChatDao<'_>, aci: &str, e164: Option<&str>) -> still_store::Result<i64> {
    if let Some(existing) = dao.recipient_by_aci(aci)? {
        if let Some(num) = e164
            && existing.e164.as_deref() != Some(num)
        {
            dao.set_recipient_number(existing.id, num)?;
        }
        return Ok(existing.id);
    }
    dao.insert_recipient(&RecipientRow {
        id: 0,
        aci: Some(aci.to_owned()),
        pni: None,
        e164: e164.map(ToOwned::to_owned),
        name: None,
        profile_key: None,
        profile_name: None,
        profile_fetched_at: 0,
        expire_timer_version: 0,
    })
}

fn join_name(given: &str, family: &str) -> Option<String> {
    let g = given.trim();
    let f = family.trim();
    match (g.is_empty(), f.is_empty()) {
        (true, true) => None,
        (false, true) => Some(g.to_owned()),
        (true, false) => Some(f.to_owned()),
        (false, false) => Some(format!("{g} {f}")),
    }
}

fn signal_error_category(e: &SignalError) -> &'static str {
    match e {
        SignalError::HttpStatus { .. } => "http_status",
        SignalError::Transport(_) => "transport",
        SignalError::Connect(_) => "connect",
        SignalError::Crypto(_) => "crypto",
        SignalError::ProtoDecode(_) => "proto_decode",
        SignalError::Protocol(_) => "protocol",
        SignalError::Curve(_) => "curve",
        SignalError::AuthFailed => "auth_failed",
        SignalError::ClientDeprecated => "client_deprecated",
        SignalError::Config(_) => "config",
        SignalError::InvalidEnvelope(_) => "invalid_envelope",
        SignalError::RateLimited(_) => "rate_limited",
        SignalError::Verification(_) => "verification",
    }
}

fn error_category(e: &CoreError) -> &'static str {
    match e {
        CoreError::Store(_) => "store",
        CoreError::Signal(se) => signal_error_category(se),
    }
}
