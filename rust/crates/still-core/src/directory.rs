//! Contact, profile, and group metadata synchronization (read-only toward Signal's servers).
//!
//! Port of Kotlin `Names.kt`:
//! - Read-only Storage Service sync (contacts, Groups v2 master keys, blocked/archived/pinned state)
//! - Profile name fetch & decryption (using contact `ProfileKey`s, 30-day refresh cadence)
//! - Groups v2 state fetch & decryption (daily ZK credentials, title, members, timer, `canEdit`)

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_core::{Aci, Pni};
use libsignal_net::chat::ChatConnection;
use prost::Message as _;
use still_signal::SignalError;
use still_signal::cdn::{CdnRemoteId, decrypt_attachment, download_cdn_object};
use still_signal::cipher::{parse_aci, parse_pni};
use still_signal::directory::{
    DecryptedGroupState, GroupCandidate, StorageKey, build_add_members_actions,
    build_groups_v2_auth_header, build_modify_timer_actions, build_modify_title_actions,
    build_new_group, build_remove_members_actions, fetch_group_auth_credentials, fetch_group_state,
    fetch_profile_credential, fetch_profile_name, fetch_storage_auth, fetch_storage_manifest,
    group_id_b64_from_master_key, parse_device_contacts_stream, patch_group, put_new_group,
    read_storage_records, today_redemption_seconds,
};
use still_signal::proto::groups as gp;
use still_signal::proto::signalservice::{
    AttachmentPointer, StorageRecord, account_record, attachment_pointer, storage_record,
};
use still_signal::transport::SignalTransport;
use still_store::StillStore;
use still_store::account::{AccountDao, keys};
use still_store::chats::{ChatDao, RecipientRow, ThreadRow};
use tokio::sync::Mutex;
use zkgroup::auth::AuthCredentialWithPniResponse;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use crate::sender::SendQueue;
use crate::{CoreError, Result};

const CONTACTS_REQUESTED_AT_KEY: &str = "contacts.requested_at";
const CONTACTS_MAX_AGE_MS: i64 = 7 * 24 * 3600 * 1000;
const MAX_CONTACTS_SIZE: usize = 50 * 1024 * 1024;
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
    refresh_in_flight: AtomicBool,
    refresh_pending: AtomicBool,
    credentials: Mutex<Option<HashMap<u64, AuthCredentialWithPniResponse>>>,
}

impl Directory {
    pub fn new(store: StillStore, transport: Arc<SignalTransport>) -> Self {
        Self {
            store,
            transport,
            last_storage_check_ms: AtomicI64::new(0),
            refresh_in_flight: AtomicBool::new(false),
            refresh_pending: AtomicBool::new(false),
            credentials: Mutex::new(None),
        }
    }

    /// Runs a single-flight best-effort refresh pass: read-only Storage Service (if due),
    /// unfetched Groups v2, and stale/missing Profiles. Logs categories/counts only — never PII.
    pub async fn refresh(&self, auth_ws: &ChatConnection) {
        if self
            .refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.refresh_pending.store(true, Ordering::Release);
            return;
        }
        struct InFlightGuard<'a>(&'a AtomicBool);
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = InFlightGuard(&self.refresh_in_flight);

        loop {
            self.refresh_pending.store(false, Ordering::Release);
            if let Err(e) = self.refresh_storage_if_due(auth_ws).await {
                log::warn!("storage sync failed: {}", error_category(&e));
            }
            if let Err(e) = self.refresh_groups(auth_ws).await {
                log::warn!("group refresh failed: {}", error_category(&e));
            }
            if let Err(e) = self.refresh_profiles(auth_ws).await {
                log::warn!("profile refresh failed: {}", error_category(&e));
            }
            if !self.refresh_pending.swap(false, Ordering::AcqRel) {
                break;
            }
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

        let record_ikm =
            (!manifest.record_ikm.is_empty()).then_some(manifest.record_ikm.as_slice());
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

            let (fetched, should_stamp) = match fetch_profile_name(auth_ws, aci, pk_bytes).await {
                Ok(name) => (name, true),
                Err(
                    ref e @ (SignalError::RateLimited(_)
                    | SignalError::Transport(_)
                    | SignalError::Connect(_)),
                ) => {
                    log::debug!(
                        "transient profile fetch error: {}",
                        signal_error_category(e)
                    );
                    // Do not stamp profileFetchedAt for transient network/429 failures.
                    if matches!(e, SignalError::RateLimited(_)) {
                        break;
                    }
                    (None, false)
                }
                Err(e) => {
                    log::debug!("profile fetch error: {}", signal_error_category(&e));
                    (None, true)
                }
            };
            if should_stamp {
                let final_name = fetched.as_deref().or(recipient.profile_name.as_deref());
                self.store.with_conn(|conn| {
                    ChatDao::new(conn).set_profile(recipient.id, final_name, now_millis())
                })?;
                updated += 1;
            }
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
        apply_group_state(
            &self.store,
            thread.id,
            &self_aci.service_id_string(),
            &state,
        )?;
        log::info!("Fetched group state ({member_count} members)");
        Ok(())
    }

    /// Requests a contacts sync from the primary device (at most once per week, linked devices only).
    pub async fn request_contacts_if_due(
        &self,
        send_queue: &SendQueue,
        auth_ws: &ChatConnection,
    ) -> Result<()> {
        let (device_id, last) = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((
                acct.device_id()?,
                acct.get_i64(CONTACTS_REQUESTED_AT_KEY)?.unwrap_or(0),
            ))
        })?;
        if device_id <= 1 || now_millis().saturating_sub(last) < CONTACTS_MAX_AGE_MS {
            return Ok(());
        }
        if send_queue.send_contacts_sync_request(auth_ws).await {
            self.store.with_conn(|conn| {
                AccountDao::new(conn).put_i64(CONTACTS_REQUESTED_AT_KEY, now_millis())
            })?;
            log::info!("Requested contacts sync from primary device");
        }
        Ok(())
    }

    /// Downloads, decrypts, and imports a `SyncMessage.Contacts` attachment into `recipient`.
    pub async fn import_contacts_attachment(&self, pointer_proto: &[u8]) -> Result<usize> {
        let pointer = AttachmentPointer::decode(pointer_proto).map_err(SignalError::from)?;
        let remote_id = match pointer.attachment_identifier.as_ref() {
            Some(attachment_pointer::AttachmentIdentifier::CdnId(id)) => CdnRemoteId::Numeric(*id),
            Some(attachment_pointer::AttachmentIdentifier::CdnKey(key)) => {
                CdnRemoteId::StringKey(key.clone())
            }
            None => return Ok(0),
        };
        let cdn_number = pointer.cdn_number.unwrap_or(0);
        let key_material = pointer
            .key
            .as_deref()
            .ok_or(SignalError::Crypto("contacts pointer missing key"))?;
        let digest = pointer
            .digest
            .as_deref()
            .ok_or(SignalError::Crypto("contacts pointer missing digest"))?;
        let ciphertext =
            download_cdn_object(&self.transport, cdn_number, &remote_id, MAX_CONTACTS_SIZE).await?;
        let plaintext = decrypt_attachment(
            &ciphertext,
            key_material,
            digest,
            pointer.size.map(|s| s as usize),
        )?;
        let contacts = parse_device_contacts_stream(&plaintext)?;
        let mut count = 0usize;
        self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            for c in &contacts {
                let Some(aci) = parse_aci(c.aci.as_deref(), c.aci_binary.as_deref()) else {
                    continue;
                };
                let id = upsert_recipient(&dao, &aci.service_id_string(), c.number.as_deref())?;
                if let Some(name) = c.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    dao.set_recipient_name(id, Some(name))?;
                }
                count += 1;
            }
            Ok(())
        })?;
        log::info!("Imported {count} contacts from primary sync");
        Ok(count)
    }

    /// Creates a new Groups v2 group on Signal's server, stores its thread locally, and returns `thread_id`.
    pub async fn create_group(
        &self,
        auth_ws: &ChatConnection,
        name: &str,
        contact_ids: &[i64],
    ) -> Result<i64> {
        let (self_aci, self_pni, own_pk) = self.self_group_creds()?;
        let own_cred = fetch_profile_credential(auth_ws, self_aci, own_pk).await?;
        let creator = GroupCandidate {
            aci: self_aci,
            credential: Some(own_cred),
        };
        let mut members = Vec::with_capacity(contact_ids.len());
        for &cid in contact_ids {
            if let Some(cand) = self.candidate_for(auth_ws, cid).await {
                members.push(cand);
            }
        }

        let mut randomness = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut randomness);
        let params = GroupSecretParams::generate(randomness);
        let group = build_new_group(&params, name, &creator, &members, 0)?;
        let auth = self
            .group_authorization(auth_ws, self_aci, self_pni, &params)
            .await?;
        put_new_group(&self.transport, &auth, &group).await?;

        let master_key_bytes = zkgroup::serialize(&params.get_master_key());
        let master_key: [u8; 32] = master_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignalError::Crypto("master key length"))?;
        let group_id = group_id_b64_from_master_key(master_key);
        let thread_id = self.store.with_conn(|conn| {
            ChatDao::new(conn).insert_thread(&ThreadRow {
                id: 0,
                recipient_id: None,
                group_id: Some(group_id),
                group_master_key: Some(master_key.to_vec()),
                title: Some(name.to_owned()),
                last_message_at: 0,
                snippet: None,
                unread: 0,
                expire_timer: 0,
                group_revision: -1,
                can_edit: true,
                muted: false,
                pinned: false,
                blocked: false,
                archived: false,
            })
        })?;
        if let Some(thread) = self
            .store
            .with_conn(|c| ChatDao::new(c).thread(thread_id))?
        {
            let _ = self.fetch_group(auth_ws, &thread, self_aci, self_pni).await;
        }
        log::info!("Created group v2");
        Ok(thread_id)
    }

    /// Renames a Groups v2 group and returns `(signed_change_bytes, former_member_acis)`.
    pub async fn change_group_title(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
        title: &str,
    ) -> Result<(Vec<u8>, Vec<String>)> {
        let title = title.to_owned();
        self.patch_group_with(auth_ws, thread_id, move |params, version, _| {
            Ok(build_modify_title_actions(params, version, &title))
        })
        .await
    }

    /// Updates a Groups v2 disappearing-messages timer and returns `(signed_change_bytes, former_member_acis)`.
    pub async fn change_group_timer(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
        seconds: u32,
    ) -> Result<(Vec<u8>, Vec<String>)> {
        self.patch_group_with(auth_ws, thread_id, move |params, version, _| {
            Ok(build_modify_timer_actions(params, version, seconds))
        })
        .await
    }

    /// Adds or invites a contact to a Groups v2 group and returns `(signed_change_bytes, former_member_acis)`.
    pub async fn add_group_member(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
        contact_id: i64,
    ) -> Result<(Vec<u8>, Vec<String>)> {
        let candidate = self
            .candidate_for(auth_ws, contact_id)
            .await
            .ok_or(SignalError::Config("contact has no ACI"))?;
        self.patch_group_with(auth_ws, thread_id, move |params, version, self_aci| {
            build_add_members_actions(params, version, self_aci, &[candidate])
        })
        .await
    }

    /// Removes a member from a Groups v2 group and returns `(signed_change_bytes, former_member_acis)`.
    pub async fn remove_group_member(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
        member_id: i64,
    ) -> Result<(Vec<u8>, Vec<String>)> {
        let aci_str = self
            .store
            .with_conn(|conn| Ok(ChatDao::new(conn).recipient(member_id)?.and_then(|r| r.aci)))?
            .ok_or(SignalError::Config("member has no ACI"))?;
        let aci =
            parse_aci(Some(&aci_str), None).ok_or(SignalError::Config("invalid member ACI"))?;
        self.patch_group_with(auth_ws, thread_id, move |params, version, _| {
            Ok(build_remove_members_actions(params, version, &[aci]))
        })
        .await
    }

    /// Leaves a Groups v2 group and returns `(signed_change_bytes, former_member_acis)`.
    pub async fn leave_group(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
    ) -> Result<(Vec<u8>, Vec<String>)> {
        let res = self
            .patch_group_with(auth_ws, thread_id, move |params, version, self_aci| {
                Ok(build_remove_members_actions(params, version, &[self_aci]))
            })
            .await?;
        self.store
            .with_conn(|conn| ChatDao::new(conn).set_group_members(thread_id, &[]))?;
        Ok(res)
    }

    async fn patch_group_with<F>(
        &self,
        auth_ws: &ChatConnection,
        thread_id: i64,
        build: F,
    ) -> Result<(Vec<u8>, Vec<String>)>
    where
        F: FnOnce(&GroupSecretParams, u32, Aci) -> still_signal::Result<gp::group_change::Actions>,
    {
        let (self_aci, self_pni, _) = self.self_group_creds()?;
        if let Some(t) = self
            .store
            .with_conn(|c| ChatDao::new(c).thread(thread_id))?
        {
            let _ = self.fetch_group(auth_ws, &t, self_aci, self_pni).await;
        }
        let (thread, former_members) = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            Ok((dao.thread(thread_id)?, dao.member_acis(thread_id)?))
        })?;
        let thread = thread.ok_or(SignalError::Config("group thread missing"))?;
        let master_key: [u8; 32] = thread
            .group_master_key
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or(SignalError::Config("group missing master key"))?;
        let params = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
        let next_version = (thread.group_revision.max(0) as u32).saturating_add(1);
        let actions = build(&params, next_version, self_aci)?;
        let auth = self
            .group_authorization(auth_ws, self_aci, self_pni, &params)
            .await?;
        let signed = patch_group(&self.transport, &auth, &actions).await?;
        // After leaving, the server returns 403 on fetch; ignore failure.
        let _ = self.fetch_group(auth_ws, &thread, self_aci, self_pni).await;
        log::info!("Patched group v2 to revision {next_version}");
        Ok((signed.encode_to_vec(), former_members))
    }

    async fn candidate_for(
        &self,
        auth_ws: &ChatConnection,
        recipient_id: i64,
    ) -> Option<GroupCandidate> {
        let recipient = self
            .store
            .with_conn(|conn| ChatDao::new(conn).recipient(recipient_id))
            .ok()??;
        let aci = parse_aci(recipient.aci.as_deref(), None)?;
        let credential = match recipient
            .profile_key
            .as_deref()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        {
            Some(pk) => fetch_profile_credential(auth_ws, aci, pk).await.ok(),
            None => None,
        };
        Some(GroupCandidate { aci, credential })
    }

    fn self_group_creds(&self) -> Result<(Aci, Pni, [u8; 32])> {
        let (aci_s, pni_s, pk_b) = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((acct.aci()?, acct.pni()?, acct.get_bytes(keys::PROFILE_KEY)?))
        })?;
        let aci =
            parse_aci(aci_s.as_deref(), None).ok_or(SignalError::Config("account missing ACI"))?;
        let pni =
            parse_pni(pni_s.as_deref(), None).ok_or(SignalError::Config("account missing PNI"))?;
        let pk: [u8; 32] = pk_b
            .as_deref()
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or(SignalError::Config("account missing profile key"))?;
        Ok((aci, pni, pk))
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
        SignalError::Protocol(_) | SignalError::Undecryptable { .. } => "protocol",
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
