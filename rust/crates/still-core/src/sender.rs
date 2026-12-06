//! Outgoing message encryption, Sealed Sender with unsealed fallback, 409/410 session
//! reconciliation, group fan-out, Note to Self, receipts, typing, resends, and call signaling.
//!
//! Port of Kotlin `MessageSender.kt` (`SendQueue`).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_core::{Aci, DeviceId, ServiceId};
use libsignal_net::chat::ChatConnection;
use libsignal_net_chat::api::messages::{MismatchedDeviceError, SingleOutboundUnsealedMessage};
use libsignal_protocol::{
    CiphertextMessageType, DecryptionErrorMessage, IdentityKey, PlaintextContent, ProtocolAddress,
    SenderCertificate, SessionStore as _, SignalProtocolError, Timestamp, message_encrypt,
    process_prekey_bundle, sealed_sender_encrypt,
};
use prost::Message as _;
use still_signal::SignalError;
use still_signal::cipher::{UndecryptableEnvelope, add_padding, parse_aci};
use still_signal::keys::{fetch_prekey_bundles, fetch_sender_certificate_privacy};
use still_signal::messages::{
    SendApiOutcome, derive_unidentified_access_key, sealed_outbound, send_sealed_message,
    send_sync_message, send_unsealed_message,
};
use still_signal::proto::signalservice::{
    CallMessage, Content, DataMessage, EditMessage, GroupContextV2, ReceiptMessage, SyncMessage,
    TypingMessage, content, data_message, receipt_message, sync_message, typing_message,
};
use still_store::account::{AccountDao, keys};
use still_store::chats::{
    ChatDao, MESSAGE_STATUS_FAILED, MESSAGE_STATUS_SENT, MessageRow, SendLogRow, ThreadRow,
    UnreadRow,
};
use still_store::{AccountKind, StillStore};
use tokio::sync::Mutex;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use crate::Result;
use crate::attachments::AttachmentManager;
use crate::platform::{PlatformPower, WakeLockGuard};

const GIVE_UP_AFTER_MS: i64 = 24 * 3600 * 1000;
const FLAG_TIMER_UPDATE: u32 = 2;
const SEND_WAKELOCK_MS: u64 = 60_000;
const MAX_MISMATCH_RETRIES: usize = 3;
const NO_LINKED_DEVICES_CACHE_MS: i64 = 10 * 60 * 1000;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Result of attempting to send one message row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAttempt {
    Sent,
    Failed,
    /// Network or rate-limit condition: keep queued and retry after backoff.
    RetryLater,
}

/// Encrypted send queue & immediate-action sender (reactions, edits, deletes, receipts, typing, calls).
pub struct SendQueue {
    store: StillStore,
    attachments: Arc<AttachmentManager>,
    power: Arc<dyn PlatformPower>,
    self_aci: Aci,
    self_e164: Option<String>,
    self_device_id: DeviceId,
    sender_cert: Mutex<Option<SenderCertificate>>,
    failures: AtomicU32,
    not_before_ms: AtomicI64,
    asked_wait_secs: AtomicI64,
    no_linked_devices_until_ms: AtomicI64,
}

impl SendQueue {
    pub fn from_store(
        store: StillStore,
        attachments: Arc<AttachmentManager>,
        power: Arc<dyn PlatformPower>,
    ) -> Result<Self> {
        let (aci_str, e164, dev_u32) = store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((acct.aci()?, acct.number()?, acct.device_id()?))
        })?;
        let self_aci = parse_aci(aci_str.as_deref(), None)
            .ok_or(SignalError::Config("SendQueue: store missing ACI"))?;
        let dev_u8 = u8::try_from(dev_u32)
            .map_err(|_| SignalError::Config("SendQueue: device_id out of range"))?;
        let self_device_id = DeviceId::new(dev_u8)
            .map_err(|_| SignalError::Config("SendQueue: invalid device_id"))?;

        Ok(Self {
            store,
            attachments,
            power,
            self_aci,
            self_e164: e164,
            self_device_id,
            sender_cert: Mutex::new(None),
            failures: AtomicU32::new(0),
            not_before_ms: AtomicI64::new(0),
            asked_wait_secs: AtomicI64::new(0),
            no_linked_devices_until_ms: AtomicI64::new(0),
        })
    }

    /// Clears the cached "0 linked devices" fast-path (e.g. right after linking a companion device).
    pub fn clear_no_linked_devices_cache(&self) {
        self.no_linked_devices_until_ms.store(0, Ordering::Relaxed);
    }

    /// Drains all `STATUS_SENDING` rows oldest-first. Returns `Some(wait_duration)` if rate-limited
    /// or offline so the caller can schedule the next retry.
    pub async fn drain(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
    ) -> Result<Option<Duration>> {
        let now = now_millis();
        if now < self.not_before_ms.load(Ordering::Relaxed) {
            let rem = (self.not_before_ms.load(Ordering::Relaxed) - now).max(1000) as u64;
            return Ok(Some(Duration::from_millis(rem)));
        }

        let cutoff = now.saturating_sub(GIVE_UP_AFTER_MS);
        let pending = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            dao.fail_old_sends(cutoff)?;
            dao.prune_send_log(cutoff)?;
            dao.pending_sends()
        })?;

        if !pending.is_empty() {
            log::info!("Send queue: draining {} pending message(s)", pending.len());
        }

        for row in pending {
            let outcome = {
                let _wl = WakeLockGuard::acquire(self.power.as_ref(), SEND_WAKELOCK_MS);
                self.send_message_row(auth_ws, unauth_ws, &row).await
            };

            log::info!("Send queue: outcome={outcome:?}");
            match outcome {
                SendAttempt::Sent => {
                    self.failures.store(0, Ordering::Relaxed);
                    self.store.with_conn(|conn| {
                        ChatDao::new(conn).set_status(row.id, MESSAGE_STATUS_SENT)
                    })?;
                }
                SendAttempt::Failed => {
                    self.failures.store(0, Ordering::Relaxed);
                    self.store.with_conn(|conn| {
                        ChatDao::new(conn).set_status(row.id, MESSAGE_STATUS_FAILED)
                    })?;
                }
                SendAttempt::RetryLater => {
                    let fails = self.failures.fetch_add(1, Ordering::Relaxed);
                    let exp_secs = (15u64 << fails.min(5)).min(600);
                    let asked = self.asked_wait_secs.swap(0, Ordering::Relaxed).max(0) as u64;
                    let wait_secs = exp_secs.max(asked);
                    if asked > 0 {
                        self.not_before_ms.store(
                            now_millis() + (wait_secs as i64) * 1000 - 500,
                            Ordering::Relaxed,
                        );
                    }
                    return Ok(Some(Duration::from_secs(wait_secs)));
                }
            }
        }
        Ok(None)
    }

    async fn send_message_row(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        row: &MessageRow,
    ) -> SendAttempt {
        let thread = match self
            .store
            .with_conn(|conn| ChatDao::new(conn).thread(row.thread_id))
        {
            Ok(Some(t)) => t,
            Ok(None) => {
                log::warn!("Send failed: missing thread row");
                return SendAttempt::Failed;
            }
            Err(e) => {
                log::warn!("Send failed: store error reading thread ({e})");
                return SendAttempt::Failed;
            }
        };
        let dm = match self.build_text_data_message(auth_ws, row).await {
            Ok(dm) => dm,
            Err(crate::CoreError::Signal(SignalError::RateLimited(d))) => {
                self.record_rate_limit(d);
                return SendAttempt::RetryLater;
            }
            Err(crate::CoreError::Signal(SignalError::Transport(ref msg))) => {
                log::warn!("Send deferred: attachment/message transport error ({msg})");
                return SendAttempt::RetryLater;
            }
            Err(ref e) => {
                log::warn!("Send failed: build_text_data_message error ({e})");
                return SendAttempt::Failed;
            }
        };
        self.deliver(auth_ws, unauth_ws, &thread, dm, None, None, &[])
            .await
    }

    async fn build_text_data_message(
        &self,
        auth_ws: &ChatConnection,
        row: &MessageRow,
    ) -> Result<DataMessage> {
        let mut dm = self.base_data_message(row.sent_at as u64, row.expires_in.max(0) as u32)?;
        dm.body = row.body.clone();

        let (files, quote_author_aci) = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let files = dao.attachments_of(row.id)?;
            let quote_aci = match row.quote_author_id {
                Some(rid) => dao.recipient(rid)?.and_then(|r| r.aci),
                None => None,
            };
            Ok((files, quote_aci))
        })?;

        for file in files {
            let ptr = self
                .attachments
                .ensure_uploaded_pointer(auth_ws, &file)
                .await?;
            dm.attachments.push(ptr);
        }

        if let (Some(q_ts), Some(q_aci)) = (row.quote_sent_at, quote_author_aci) {
            let aci_parsed = parse_aci(Some(&q_aci), None);
            dm.quote = Some(data_message::Quote {
                id: Some(q_ts as u64),
                author_aci: Some(q_aci),
                author_aci_binary: aci_parsed.map(|a| a.service_id_binary()),
                text: Some(row.quote_text.clone().unwrap_or_default()),
                r#type: Some(data_message::quote::Type::Normal as i32),
                ..Default::default()
            });
        }

        Ok(dm)
    }

    fn base_data_message(&self, timestamp_ms: u64, expires_in_secs: u32) -> Result<DataMessage> {
        let profile_key = self
            .store
            .with_conn(|conn| AccountDao::new(conn).get_bytes(keys::PROFILE_KEY))?;
        Ok(DataMessage {
            timestamp: Some(timestamp_ms),
            expire_timer: Some(expires_in_secs),
            profile_key: profile_key.map(|pk| pk.to_vec()),
            ..Default::default()
        })
    }

    /// Sends one `DataMessage` (or `EditMessage` when `edit_of` is `Some`) to Note to Self,
    /// one contact, or all members of a Groups v2 thread.
    #[allow(clippy::too_many_arguments)]
    pub async fn deliver(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread: &ThreadRow,
        mut dm: DataMessage,
        signed_change: Option<Vec<u8>>,
        edit_of: Option<u64>,
        former_members: &[String],
    ) -> SendAttempt {
        if let Some(master_key) = thread.group_master_key.as_deref() {
            return self
                .deliver_group(
                    auth_ws,
                    unauth_ws,
                    thread.id,
                    master_key,
                    thread.group_revision,
                    dm,
                    signed_change,
                    edit_of,
                    former_members,
                )
                .await;
        }

        let recipient_aci = match thread.recipient_id.and_then(|rid| {
            self.store
                .with_conn(|conn| Ok(ChatDao::new(conn).recipient(rid)?.and_then(|r| r.aci)))
                .ok()
                .flatten()
        }) {
            Some(a) => a,
            None => {
                log::warn!("Send failed: thread recipient has no ACI");
                return SendAttempt::Failed;
            }
        };

        let Some(target_aci) = parse_aci(Some(&recipient_aci), None) else {
            log::warn!("Send failed: recipient ACI could not be parsed");
            return SendAttempt::Failed;
        };

        if target_aci == self.self_aci {
            return self.deliver_note_to_self(auth_ws, dm, edit_of).await;
        }

        let sent_ts = dm.timestamp.unwrap_or_else(|| now_millis() as u64);
        let content = wrap_data_or_edit(dm.take_or_clone(), edit_of);
        let outcome = self
            .send_to_recipient(
                auth_ws, unauth_ws, target_aci, sent_ts, &content, false, true,
            )
            .await;

        if outcome == SendAttempt::Sent {
            self.record_send_log(&target_aci.service_id_string(), sent_ts, &content, None);
            // Mirror to our own other devices (best-effort SentTranscript sync).
            let _ = self
                .send_sent_transcript_sync(auth_ws, Some(target_aci), dm, edit_of)
                .await;
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_group(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread_id: i64,
        master_key: &[u8],
        revision: i32,
        mut dm: DataMessage,
        signed_change: Option<Vec<u8>>,
        edit_of: Option<u64>,
        former_members: &[String],
    ) -> SendAttempt {
        if master_key.len() != 32 {
            log::warn!("Group send failed: invalid group master key length");
            return SendAttempt::Failed;
        }
        if revision < 0 {
            log::info!("Group send deferred: group state not yet fetched");
            return SendAttempt::RetryLater;
        }
        let self_str = self.self_aci.service_id_string();
        let mut members = self
            .store
            .with_conn(|conn| ChatDao::new(conn).member_acis(thread_id))
            .unwrap_or_default();
        members.extend(former_members.iter().cloned());
        let mut seen = HashSet::new();
        let recipients: Vec<Aci> = members
            .into_iter()
            .filter(|a| *a != self_str && seen.insert(a.clone()))
            .filter_map(|a| parse_aci(Some(&a), None))
            .collect();
        if recipients.is_empty() {
            return SendAttempt::Failed;
        }

        dm.group_v2 = Some(GroupContextV2 {
            master_key: Some(master_key.to_vec()),
            revision: Some(revision as u32),
            group_change: signed_change,
        });

        let group_id = <[u8; 32]>::try_from(master_key).ok().map(|mk| {
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(mk))
                .get_group_identifier()
                .to_vec()
        });

        let sent_ts = dm.timestamp.unwrap_or_else(|| now_millis() as u64);
        let content = wrap_data_or_edit(dm.clone(), edit_of);
        let mut sent_count = 0usize;
        let mut all_retryable = true;

        for aci in &recipients {
            match self
                .send_to_recipient(auth_ws, unauth_ws, *aci, sent_ts, &content, false, true)
                .await
            {
                SendAttempt::Sent => {
                    sent_count += 1;
                    all_retryable = false;
                    self.record_send_log(
                        &aci.service_id_string(),
                        sent_ts,
                        &content,
                        group_id.as_deref(),
                    );
                }
                SendAttempt::RetryLater => {}
                SendAttempt::Failed => {
                    all_retryable = false;
                }
            }
        }

        log::info!(
            "Group message: {sent_count} of {} members reached",
            recipients.len()
        );
        if sent_count > 0 {
            let _ = self
                .send_sent_transcript_sync(auth_ws, None, dm, edit_of)
                .await;
            SendAttempt::Sent
        } else if all_retryable {
            SendAttempt::RetryLater
        } else {
            SendAttempt::Failed
        }
    }

    async fn deliver_note_to_self(
        &self,
        auth_ws: &ChatConnection,
        dm: DataMessage,
        edit_of: Option<u64>,
    ) -> SendAttempt {
        self.send_sent_transcript_sync(auth_ws, Some(self.self_aci), dm, edit_of)
            .await
    }

    async fn send_sent_transcript_sync(
        &self,
        auth_ws: &ChatConnection,
        destination: Option<Aci>,
        dm: DataMessage,
        edit_of: Option<u64>,
    ) -> SendAttempt {
        let ts = dm.timestamp.unwrap_or_else(|| now_millis() as u64);
        let exp_start = if dm.expire_timer.unwrap_or(0) > 0 {
            Some(ts)
        } else {
            None
        };
        let (message, edit_message) = match edit_of {
            Some(target_ts) => (
                None,
                Some(EditMessage {
                    target_sent_timestamp: Some(target_ts),
                    data_message: Some(dm),
                }),
            ),
            None => (Some(dm), None),
        };
        let sent = sync_message::Sent {
            destination_e164: destination
                .filter(|a| *a == self.self_aci)
                .and_then(|_| self.self_e164.clone()),
            destination_service_id: destination.map(|a| a.service_id_string()),
            destination_service_id_binary: destination.map(|a| a.service_id_binary()),
            timestamp: Some(ts),
            message,
            expiration_start_timestamp: exp_start,
            edit_message,
            ..Default::default()
        };
        let content = Content {
            content: Some(content::Content::SyncMessage(SyncMessage {
                content: Some(sync_message::Content::Sent(sent)),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.send_sync_content(auth_ws, ts, &content, false).await
    }

    // --- Immediate user & protocol actions ---

    /// Sends a reaction (toggle/replace) for `message_id`.
    pub async fn react(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        message_id: i64,
        emoji: &str,
    ) -> Result<()> {
        let info = self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let Some(target) = dao.message(message_id)? else {
                return Ok(None);
            };
            let Some(thread) = dao.thread(target.thread_id)? else {
                return Ok(None);
            };
            let author_aci = match target.sender_id {
                Some(rid) => dao.recipient(rid)?.and_then(|r| r.aci),
                None => Some(self.self_aci.service_id_string()),
            };
            let Some(author_aci) = author_aci else {
                return Ok(None);
            };
            let remove = dao.own_reaction(message_id)?.as_deref() == Some(emoji);
            if remove {
                dao.remove_reaction(message_id, 0)?;
            } else {
                dao.put_reaction(message_id, 0, emoji)?;
            }
            Ok(Some((thread, target.sent_at, author_aci, remove)))
        })?;

        let Some((thread, target_ts, author_aci, remove)) = info else {
            return Ok(());
        };
        let mut dm =
            self.base_data_message(now_millis() as u64, thread.expire_timer.max(0) as u32)?;
        let author_parsed = parse_aci(Some(&author_aci), None);
        dm.reaction = Some(data_message::Reaction {
            emoji: Some(emoji.to_owned()),
            remove: Some(remove),
            target_author_aci: Some(author_aci),
            target_author_aci_binary: author_parsed.map(|a| a.service_id_binary()),
            target_sent_timestamp: Some(target_ts as u64),
        });
        let _ = self
            .deliver(auth_ws, unauth_ws, &thread, dm, None, None, &[])
            .await;
        Ok(())
    }

    /// Sends a delete-for-everyone command for one of our own messages.
    /// Returns `Ok(true)` only when Signal accepted the remote delete.
    pub async fn delete_for_everyone(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread: &ThreadRow,
        target_sent_at: i64,
    ) -> Result<bool> {
        let mut dm =
            self.base_data_message(now_millis() as u64, thread.expire_timer.max(0) as u32)?;
        dm.delete = Some(data_message::Delete {
            target_sent_timestamp: Some(target_sent_at as u64),
        });
        let outcome = self
            .deliver(auth_ws, unauth_ws, thread, dm, None, None, &[])
            .await;
        Ok(outcome == SendAttempt::Sent)
    }

    /// Sends an edit for one of our own messages.
    /// Returns `Ok(true)` only when Signal accepted the edit.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_edit(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread: &ThreadRow,
        edit_of_sent_at: i64,
        expires_in: i32,
        new_body: &str,
        edited_at_ms: i64,
    ) -> Result<bool> {
        let mut dm = self.base_data_message(edited_at_ms as u64, expires_in.max(0) as u32)?;
        dm.body = Some(new_body.to_owned());
        let outcome = self
            .deliver(
                auth_ws,
                unauth_ws,
                thread,
                dm,
                None,
                Some(edit_of_sent_at as u64),
                &[],
            )
            .await;
        Ok(outcome == SendAttempt::Sent)
    }

    /// Updates a 1:1 thread's disappearing-message timer and notifies the peer.
    pub async fn set_timer(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread_id: i64,
        seconds: i32,
    ) -> Result<()> {
        let info = self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let Some(thread) = dao.thread(thread_id)? else {
                return Ok(None);
            };
            let Some(rid) = thread.recipient_id else {
                return Ok(None);
            };
            let Some(recipient) = dao.recipient(rid)? else {
                return Ok(None);
            };
            let version = recipient.expire_timer_version + 1;
            dao.raise_timer_version(rid, version)?;
            dao.set_expire_timer(thread_id, seconds)?;
            Ok(Some((thread, version)))
        })?;

        let Some((thread, version)) = info else {
            return Ok(());
        };
        let mut dm = self.base_data_message(now_millis() as u64, seconds.max(0) as u32)?;
        dm.flags = Some(FLAG_TIMER_UPDATE);
        dm.expire_timer_version = Some(version as u32);
        let _ = self
            .deliver(auth_ws, unauth_ws, &thread, dm, None, None, &[])
            .await;
        Ok(())
    }

    /// Sends a delivery receipt for a received message (second tick).
    pub async fn send_delivered(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        sender_aci: &str,
        sent_at: i64,
    ) {
        let blocked = self
            .store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                Ok(dao
                    .thread_id_by_aci(sender_aci)?
                    .and_then(|tid| dao.thread(tid).ok().flatten())
                    .is_some_and(|t| t.blocked))
            })
            .unwrap_or(false);
        if blocked {
            return;
        }
        let Some(aci) = parse_aci(Some(sender_aci), None) else {
            return;
        };
        let content = Content {
            content: Some(content::Content::ReceiptMessage(ReceiptMessage {
                r#type: Some(receipt_message::Type::Delivery as i32),
                timestamp: vec![sent_at as u64],
            })),
            ..Default::default()
        };
        let _ = self
            .send_to_recipient(
                auth_ws,
                unauth_ws,
                aci,
                now_millis() as u64,
                &content,
                false,
                false,
            )
            .await;
    }

    /// Sends read sync to our other devices, plus read receipts to senders if enabled.
    pub async fn send_read(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        messages: &[UnreadRow],
    ) {
        let pairs: Vec<(Aci, i64)> = messages
            .iter()
            .filter_map(|m| {
                m.sender_aci
                    .as_deref()
                    .and_then(|a| parse_aci(Some(a), None))
                    .map(|aci| (aci, m.sent_at))
            })
            .collect();
        if pairs.is_empty() {
            return;
        }

        let now = now_millis() as u64;
        let read_entries = pairs
            .iter()
            .map(|(aci, ts)| sync_message::Read {
                sender_aci: Some(aci.service_id_string()),
                sender_aci_binary: Some(aci.service_id_binary()),
                timestamp: Some(*ts as u64),
            })
            .collect();
        let sync_content = Content {
            content: Some(content::Content::SyncMessage(SyncMessage {
                read: read_entries,
                ..Default::default()
            })),
            ..Default::default()
        };
        let _ = self
            .send_sync_content(auth_ws, now, &sync_content, false)
            .await;

        let receipts_on = self
            .store
            .with_conn(|conn| {
                let acct = AccountDao::new(conn);
                Ok(acct
                    .get_string(keys::SETTING_READ_RECEIPTS)?
                    .or(acct.get_string(keys::READ_RECEIPTS)?)
                    .as_deref()
                    == Some("true"))
            })
            .unwrap_or(false);
        if !receipts_on {
            return;
        }

        let mut by_sender: std::collections::HashMap<Aci, Vec<u64>> =
            std::collections::HashMap::new();
        for (aci, ts) in pairs {
            by_sender.entry(aci).or_default().push(ts as u64);
        }
        for (aci, timestamps) in by_sender {
            let receipt = Content {
                content: Some(content::Content::ReceiptMessage(ReceiptMessage {
                    r#type: Some(receipt_message::Type::Read as i32),
                    timestamp: timestamps,
                })),
                ..Default::default()
            };
            let _ = self
                .send_to_recipient(auth_ws, unauth_ws, aci, now, &receipt, false, false)
                .await;
        }
    }

    /// Sends a 1:1 typing indicator (best-effort, online-only, never sent to groups).
    pub async fn send_typing(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread_id: i64,
        started: bool,
    ) {
        let info = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            if acct.get_string(keys::SETTING_TYPING)?.as_deref() == Some("false") {
                return Ok(None);
            }
            let dao = ChatDao::new(conn);
            let Some(thread) = dao.thread(thread_id)? else {
                return Ok(None);
            };
            let Some(rid) = thread.recipient_id else {
                return Ok(None);
            };
            Ok(dao.recipient(rid)?.and_then(|r| r.aci))
        });
        let Ok(Some(aci_str)) = info else { return };
        let Some(aci) = parse_aci(Some(&aci_str), None) else {
            return;
        };
        if aci == self.self_aci {
            return;
        }
        let now = now_millis() as u64;
        let content = Content {
            content: Some(content::Content::TypingMessage(TypingMessage {
                timestamp: Some(now),
                action: Some(if started {
                    typing_message::Action::Started as i32
                } else {
                    typing_message::Action::Stopped as i32
                }),
                group_id: None,
            })),
            ..Default::default()
        };
        let _ = self
            .send_to_recipient(auth_ws, unauth_ws, aci, now, &content, true, false)
            .await;
    }

    /// Announces a newly created or modified Groups v2 state to all current and former members
    /// (plus our own linked devices). Mirrors `SendQueue.announceGroupChange` in `MessageSender.kt`.
    pub async fn announce_group_change(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        thread_id: i64,
        signed_change: Option<Vec<u8>>,
        former_member_acis: &[String],
    ) {
        let info = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let Some(thread) = dao.thread(thread_id)? else {
                return Ok(None);
            };
            let current = dao.member_acis(thread_id)?;
            Ok(Some((thread, current)))
        });
        let Ok(Some((thread, current))) = info else {
            return;
        };
        let Some(master_key) = thread.group_master_key.clone() else {
            return;
        };
        let now = now_millis() as u64;
        let dm = DataMessage {
            timestamp: Some(now),
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key),
                revision: Some(thread.group_revision.max(0) as u32),
                group_change: signed_change,
            }),
            ..Default::default()
        };
        let content = Content {
            content: Some(content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };

        let mut recipients: HashSet<String> = current.into_iter().collect();
        recipients.extend(former_member_acis.iter().cloned());
        let self_str = self.self_aci.service_id_string();
        recipients.remove(&self_str);

        for aci_str in recipients {
            let Some(aci) = parse_aci(Some(&aci_str), None) else {
                continue;
            };
            let _ = self
                .send_to_recipient(auth_ws, unauth_ws, aci, now, &content, false, false)
                .await;
        }
        let sync = Content {
            content: Some(content::Content::SyncMessage(SyncMessage {
                content: Some(sync_message::Content::Sent(sync_message::Sent {
                    timestamp: Some(now),
                    message: Some(dm),
                    ..Default::default()
                })),
                ..Default::default()
            })),
            ..Default::default()
        };
        let _ = self.send_sync_content(auth_ws, now, &sync, false).await;
    }

    /// Sends a `SyncMessage.Request(CONTACTS)` to our primary device. Returns `true` if sent.
    pub async fn send_contacts_sync_request(&self, auth_ws: &ChatConnection) -> bool {
        let now = now_millis() as u64;
        let sync = Content {
            content: Some(content::Content::SyncMessage(SyncMessage {
                content: Some(sync_message::Content::Request(sync_message::Request {
                    r#type: Some(sync_message::request::Type::Contacts as i32),
                })),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.send_sync_content(auth_ws, now, &sync, false).await == SendAttempt::Sent
    }

    /// Sends a 1:1 RingRTC call signaling message (`CallMessage`) to `remote_aci`.
    pub async fn send_call_message(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        remote_aci: &str,
        call_message: CallMessage,
    ) -> bool {
        let Some(aci) = parse_aci(Some(remote_aci), None) else {
            return false;
        };
        let urgent = call_message.offer.is_some();
        let content = Content {
            content: Some(content::Content::CallMessage(call_message)),
            ..Default::default()
        };
        self.send_to_recipient(
            auth_ws,
            unauth_ws,
            aci,
            now_millis() as u64,
            &content,
            false,
            urgent,
        )
        .await
            == SendAttempt::Sent
    }

    /// Archives a broken session and sends a `PlaintextContent(DecryptionErrorMessage)` retry receipt
    /// asking the sender to resend an undecryptable envelope (works for both Sealed Sender and
    /// unsealed envelopes).
    pub async fn request_resend(&self, auth_ws: &ChatConnection, info: &UndecryptableEnvelope) {
        let ServiceId::Aci(sender_aci) = info.sender_service_id else {
            return;
        };
        let sender_device = info.sender_device_id;
        if sender_aci == self.self_aci && sender_device == self.self_device_id {
            return;
        }
        if info.ciphertext_type == CiphertextMessageType::Plaintext {
            return;
        }
        let sender_str = sender_aci.service_id_string();
        let blocked = self
            .store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                Ok(dao
                    .thread_id_by_aci(&sender_str)?
                    .and_then(|tid| dao.thread(tid).ok().flatten())
                    .is_some_and(|t| t.blocked))
            })
            .unwrap_or(false);
        if blocked {
            return;
        }

        let addr = ProtocolAddress::new(sender_str.clone(), sender_device);
        let proto_store = self.store.protocol_store(AccountKind::Aci);
        let reg_id = {
            let Ok(_guard) = self.store.session_lock() else {
                return;
            };
            let _ = proto_store.archive_session(&addr);
            proto_store
                .load_session_record(&addr)
                .ok()
                .flatten()
                .and_then(|s| s.remote_registration_id().ok())
                .unwrap_or(0)
        };

        let Ok(dem) = DecryptionErrorMessage::for_original(
            &info.ciphertext,
            info.ciphertext_type,
            Timestamp::from_epoch_millis(info.timestamp),
            u32::from(sender_device),
        ) else {
            return;
        };
        let pt = PlaintextContent::from(dem);
        let msg = SingleOutboundUnsealedMessage {
            device_id: sender_device,
            registration_id: reg_id,
            contents: libsignal_protocol::CiphertextMessage::PlaintextContent(pt),
        };
        let _ = send_unsealed_message(
            auth_ws,
            ServiceId::Aci(sender_aci),
            now_millis() as u64,
            &[msg],
            false,
            false,
        )
        .await;
    }

    /// Answers an incoming `DecryptionErrorMessage` by archiving any mismatched ratchet session
    /// and resending the saved protobuf `Content` from `send_log`.
    pub async fn answer_resend_request(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        sender_aci: &str,
        sender_device_id: u32,
        request_bytes: &[u8],
    ) {
        let Ok(dem) = DecryptionErrorMessage::try_from(request_bytes) else {
            return;
        };
        if dem.device_id() != u32::from(self.self_device_id) {
            return;
        }
        let Some(target_aci) = parse_aci(Some(sender_aci), None) else {
            return;
        };
        let Ok(dev_u8) = u8::try_from(sender_device_id) else {
            return;
        };
        let Ok(dev_id) = DeviceId::new(dev_u8) else {
            return;
        };
        let addr = ProtocolAddress::new(sender_aci.to_owned(), dev_id);
        let proto_store = self.store.protocol_store(AccountKind::Aci);

        if let Some(ratchet_key) = dem.ratchet_key()
            && let Ok(_guard) = self.store.session_lock()
            && let Ok(Some(rec)) = proto_store.load_session_record(&addr)
            && rec
                .current_ratchet_key_matches(ratchet_key)
                .unwrap_or(false)
        {
            let _ = proto_store.archive_session(&addr);
        }

        let orig_ts = dem.timestamp().epoch_millis();
        let entry = self
            .store
            .with_conn(|conn| ChatDao::new(conn).send_log(sender_aci, orig_ts as i64))
            .ok()
            .flatten();
        let Some(entry) = entry else {
            log::info!("Resend asked for a message no longer in send_log");
            return;
        };
        let Ok(content) = Content::decode(entry.content.as_slice()) else {
            return;
        };
        let res = self
            .send_to_recipient(
                auth_ws, unauth_ws, target_aci, orig_ts, &content, false, true,
            )
            .await;
        log::info!("Answered resend request: {res:?}");
    }

    /// Re-queues a failed message, accepting any pending safety number change for its recipient
    /// (or group members if `thread_id` is a group conversation).
    pub fn approve_identity_and_retry(&self, message_id: i64, thread_id: i64) -> Result<()> {
        let pending_keys = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let acct = AccountDao::new(conn);
            let mut acis = Vec::new();
            if let Some(thread) = dao.thread(thread_id)? {
                if let Some(rid) = thread.recipient_id {
                    if let Some(aci) = dao.recipient(rid)?.and_then(|r| r.aci) {
                        acis.push(aci);
                    }
                } else {
                    acis.extend(dao.member_acis(thread_id)?);
                }
            }
            let mut out = Vec::new();
            for aci in acis {
                let k = format!("{}{}", keys::PENDING_IDENTITY_PREFIX, aci);
                if let Some(bytes) = acct.get_bytes(&k)? {
                    out.push((aci, k, bytes));
                }
            }
            Ok(out)
        })?;

        if !pending_keys.is_empty() {
            let _session_guard = self.store.session_lock()?;
            let proto = self.store.protocol_store(AccountKind::Aci);
            for (aci, kv_key, key_bytes) in pending_keys {
                if let Ok(identity) = IdentityKey::decode(&key_bytes) {
                    proto.force_save_identity(&aci, &identity)?;
                }
                self.store
                    .with_conn(|conn| AccountDao::new(conn).remove(&kv_key))?;
            }
        }

        self.store
            .with_conn(|conn| ChatDao::new(conn).retry(message_id))?;
        Ok(())
    }

    // --- Core per-recipient encryption & 409/410 device reconciliation ---

    #[allow(clippy::too_many_arguments)]
    async fn send_to_recipient(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        target_aci: Aci,
        timestamp_ms: u64,
        content: &Content,
        online_only: bool,
        urgent: bool,
    ) -> SendAttempt {
        let target_str = target_aci.service_id_string();
        let target_sid = ServiceId::Aci(target_aci);
        let padded = add_padding(&content.encode_to_vec());

        // Sealed Sender materials (access key from recipient's profile key + cached sender cert).
        let mut try_sealed = match unauth_ws {
            Some(_) => self.sealed_access_for(auth_ws, &target_str).await,
            None => None,
        };

        for _attempt in 0..=MAX_MISMATCH_RETRIES {
            let mut devices = match self
                .store
                .protocol_store(AccountKind::Aci)
                .all_device_sessions(&target_str)
            {
                Ok(d) => d,
                Err(e) => {
                    log::warn!("Send failed: session lookup error ({e})");
                    return SendAttempt::Failed;
                }
            };

            if devices.is_empty() {
                match self
                    .establish_sessions(
                        auth_ws,
                        unauth_ws,
                        target_sid,
                        None,
                        try_sealed.as_ref().map(|(k, _)| *k),
                    )
                    .await
                {
                    Ok(established) => devices = established,
                    Err(SessionSetupError::UntrustedIdentity(key)) => {
                        self.remember_pending_identity(&target_str, &key);
                        return SendAttempt::Failed;
                    }
                    Err(SessionSetupError::RateLimited(d)) => {
                        self.record_rate_limit(d);
                        return SendAttempt::RetryLater;
                    }
                    Err(SessionSetupError::Network) => return SendAttempt::RetryLater,
                    Err(SessionSetupError::NotFound) => {
                        log::warn!("Send failed: recipient has no prekeys on server (404)");
                        return SendAttempt::Failed;
                    }
                    Err(SessionSetupError::SessionMissing | SessionSetupError::Fatal) => {
                        return SendAttempt::Failed;
                    }
                }
                if devices.is_empty() {
                    log::warn!("Send failed: prekey fetch returned 0 usable devices");
                    return SendAttempt::Failed;
                }
            }

            let outcome =
                if let (Some(uconn), Some((access_key, cert))) = (unauth_ws, try_sealed.as_ref()) {
                    match self.encrypt_sealed_for_devices(&target_str, &devices, cert, &padded) {
                        Ok(batch) => {
                            send_sealed_message(
                                uconn,
                                target_sid,
                                timestamp_ms,
                                batch,
                                *access_key,
                                online_only,
                                urgent,
                            )
                            .await
                        }
                        Err(SessionSetupError::UntrustedIdentity(key)) => {
                            self.remember_pending_identity(&target_str, &key);
                            return SendAttempt::Failed;
                        }
                        Err(SessionSetupError::SessionMissing) => continue,
                        Err(err) => {
                            log::warn!("Sealed encrypt failed: {}", setup_err_kind(&err));
                            return SendAttempt::Failed;
                        }
                    }
                } else {
                    match self.encrypt_unsealed_for_devices(&target_str, &devices, &padded) {
                        Ok(batch) => {
                            send_unsealed_message(
                                auth_ws,
                                target_sid,
                                timestamp_ms,
                                &batch,
                                online_only,
                                urgent,
                            )
                            .await
                        }
                        Err(SessionSetupError::UntrustedIdentity(key)) => {
                            self.remember_pending_identity(&target_str, &key);
                            return SendAttempt::Failed;
                        }
                        Err(SessionSetupError::SessionMissing) => continue,
                        Err(err) => {
                            log::warn!("Unsealed encrypt failed: {}", setup_err_kind(&err));
                            return SendAttempt::Failed;
                        }
                    }
                };

            match outcome {
                SendApiOutcome::Accepted => return SendAttempt::Sent,
                SendApiOutcome::SealedUnauthorized => {
                    // Retry unsealed over the authenticated socket.
                    log::info!("Sealed sender rejected (401); retrying unsealed");
                    try_sealed = None;
                    continue;
                }
                SendApiOutcome::MismatchedDevices(mismatch) => {
                    log::info!(
                        "Device mismatch on 1:1 send: missing={}, extra={}, stale={}",
                        mismatch.missing_devices.len(),
                        mismatch.extra_devices.len(),
                        mismatch.stale_devices.len(),
                    );
                    if let Err(err) = self
                        .reconcile_devices(
                            auth_ws,
                            unauth_ws,
                            target_sid,
                            &mismatch,
                            try_sealed.as_ref().map(|(k, _)| *k),
                        )
                        .await
                    {
                        match err {
                            SessionSetupError::UntrustedIdentity(key) => {
                                self.remember_pending_identity(&target_str, &key);
                                return SendAttempt::Failed;
                            }
                            SessionSetupError::RateLimited(d) => {
                                self.record_rate_limit(d);
                                return SendAttempt::RetryLater;
                            }
                            SessionSetupError::Network => return SendAttempt::RetryLater,
                            other => {
                                log::warn!(
                                    "Device reconciliation failed: {}",
                                    setup_err_kind(&other)
                                );
                                return SendAttempt::Failed;
                            }
                        }
                    }
                    continue;
                }
                SendApiOutcome::Disconnected => {
                    if try_sealed.is_some() {
                        log::info!("Unauthenticated socket disconnected; falling back to unsealed");
                        try_sealed = None;
                        continue;
                    }
                    log::warn!("1:1 send deferred: authenticated socket disconnected");
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::RateLimited(d) => {
                    self.record_rate_limit(d);
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::RetryableNetwork(_) => {
                    log::warn!("1:1 send deferred: retryable network error");
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::NotFound => {
                    log::warn!("1:1 send failed: server returned 404 NotFound");
                    return SendAttempt::Failed;
                }
            }
        }
        log::warn!("1:1 send failed: exceeded max device mismatch retries");
        SendAttempt::Failed
    }

    async fn send_sync_content(
        &self,
        auth_ws: &ChatConnection,
        timestamp_ms: u64,
        content: &Content,
        urgent: bool,
    ) -> SendAttempt {
        let self_str = self.self_aci.service_id_string();
        let self_sid = ServiceId::Aci(self.self_aci);
        let padded = add_padding(&content.encode_to_vec());

        for _attempt in 0..=MAX_MISMATCH_RETRIES {
            let mut devices: Vec<DeviceId> = self
                .store
                .protocol_store(AccountKind::Aci)
                .all_device_sessions(&self_str)
                .unwrap_or_default()
                .into_iter()
                .filter(|d| *d != self.self_device_id)
                .collect();

            if devices.is_empty() {
                if now_millis() < self.no_linked_devices_until_ms.load(Ordering::Relaxed) {
                    return SendAttempt::Sent;
                }
                match self
                    .establish_sessions(auth_ws, None, self_sid, None, None)
                    .await
                {
                    Ok(established) => {
                        devices = established
                            .into_iter()
                            .filter(|d| *d != self.self_device_id)
                            .collect();
                    }
                    Err(SessionSetupError::NotFound) => {
                        // Signal's `/v2/keys/{self}/*` excludes the caller's own device and
                        // returns 404 when no other linked devices exist on the account.
                        self.no_linked_devices_until_ms
                            .store(now_millis() + NO_LINKED_DEVICES_CACHE_MS, Ordering::Relaxed);
                        log::info!(
                            "Sync message: no linked devices on account (404); marking sent locally"
                        );
                        return SendAttempt::Sent;
                    }
                    Err(SessionSetupError::RateLimited(d)) => {
                        // Never let best-effort self-sync prekey checks stall 1:1 messages or calls.
                        let wait_ms = (d.as_millis() as i64).max(NO_LINKED_DEVICES_CACHE_MS);
                        self.no_linked_devices_until_ms
                            .store(now_millis() + wait_ms, Ordering::Relaxed);
                        return SendAttempt::Sent;
                    }
                    Err(SessionSetupError::Network) => return SendAttempt::RetryLater,
                    Err(other) => {
                        log::warn!(
                            "Sync message failed during session setup: {}",
                            setup_err_kind(&other)
                        );
                        return SendAttempt::Failed;
                    }
                }
                // Primary-only device with no linked peers: Note to Self succeeds locally!
                if devices.is_empty() {
                    self.no_linked_devices_until_ms
                        .store(now_millis() + NO_LINKED_DEVICES_CACHE_MS, Ordering::Relaxed);
                    log::info!("Sync message: 0 linked devices on account; marking sent locally");
                    return SendAttempt::Sent;
                }
            }

            let batch = match self.encrypt_unsealed_for_devices(&self_str, &devices, &padded) {
                Ok(b) => b,
                Err(SessionSetupError::SessionMissing) => continue,
                Err(err) => {
                    log::warn!("Sync message encrypt failed: {}", setup_err_kind(&err));
                    return SendAttempt::Failed;
                }
            };

            match send_sync_message(auth_ws, timestamp_ms, &batch, urgent).await {
                SendApiOutcome::Accepted => {
                    log::info!(
                        "Sync message accepted for {} linked device(s)",
                        devices.len()
                    );
                    return SendAttempt::Sent;
                }
                SendApiOutcome::MismatchedDevices(mismatch) => {
                    log::info!(
                        "Sync message device mismatch: missing={}, extra={}, stale={}",
                        mismatch.missing_devices.len(),
                        mismatch.extra_devices.len(),
                        mismatch.stale_devices.len(),
                    );
                    if let Err(err) = self
                        .reconcile_devices(auth_ws, None, self_sid, &mismatch, None)
                        .await
                    {
                        match err {
                            SessionSetupError::RateLimited(d) => {
                                self.record_rate_limit(d);
                                return SendAttempt::RetryLater;
                            }
                            SessionSetupError::Network => return SendAttempt::RetryLater,
                            other => {
                                log::warn!(
                                    "Sync message reconcile failed: {}",
                                    setup_err_kind(&other)
                                );
                                return SendAttempt::Failed;
                            }
                        }
                    }
                    if mismatch.missing_devices.is_empty() && mismatch.stale_devices.is_empty() {
                        let remaining: Vec<DeviceId> = self
                            .store
                            .protocol_store(AccountKind::Aci)
                            .all_device_sessions(&self_str)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|d| *d != self.self_device_id)
                            .collect();
                        if remaining.is_empty() {
                            log::info!(
                                "Sync message: all extra linked devices cleared; marking sent locally"
                            );
                            return SendAttempt::Sent;
                        }
                    }
                    continue;
                }
                SendApiOutcome::RateLimited(d) => {
                    self.record_rate_limit(d);
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::Disconnected => {
                    log::warn!("Sync message deferred: socket disconnected");
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::RetryableNetwork(_) => {
                    log::warn!("Sync message deferred: retryable network error");
                    return SendAttempt::RetryLater;
                }
                SendApiOutcome::NotFound | SendApiOutcome::SealedUnauthorized => {
                    log::warn!("Sync message rejected by server");
                    return SendAttempt::Failed;
                }
            }
        }
        log::warn!("Sync message failed: exceeded max device mismatch retries");
        SendAttempt::Failed
    }

    async fn sealed_access_for(
        &self,
        auth_ws: &ChatConnection,
        recipient_aci: &str,
    ) -> Option<([u8; zkgroup::ACCESS_KEY_LEN], SenderCertificate)> {
        let pk_bytes = self
            .store
            .with_conn(|conn| {
                Ok(ChatDao::new(conn)
                    .recipient_by_aci(recipient_aci)?
                    .and_then(|r| r.profile_key))
            })
            .ok()
            .flatten()?;
        let pk_arr: [u8; 32] = pk_bytes.try_into().ok()?;
        let access_key = derive_unidentified_access_key(&pk_arr);

        let cert = {
            let mut guard = self.sender_cert.lock().await;
            let now_ms = now_millis() as u64;
            let valid_cached = guard.as_ref().and_then(|c| {
                let exp = c.expiration().ok()?.epoch_millis();
                (now_ms + 3_600_000 < exp).then(|| c.clone())
            });
            match valid_cached {
                Some(c) => c,
                None => {
                    let fresh = fetch_sender_certificate_privacy(auth_ws).await.ok()?;
                    *guard = Some(fresh.clone());
                    fresh
                }
            }
        };
        Some((access_key, cert))
    }

    async fn establish_sessions(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        target: ServiceId,
        device: Option<DeviceId>,
        access_key: Option<[u8; zkgroup::ACCESS_KEY_LEN]>,
    ) -> std::result::Result<Vec<DeviceId>, SessionSetupError> {
        let (_id_key, bundles) =
            fetch_prekey_bundles(auth_ws, unauth_ws, target, device, access_key)
                .await
                .map_err(|e| match e {
                    SignalError::RateLimited(d) => {
                        log::warn!("Prekey fetch rate-limited ({}s)", d.as_secs());
                        SessionSetupError::RateLimited(d)
                    }
                    SignalError::HttpStatus { status: 404, .. } => {
                        log::info!("Prekey fetch returned HTTP 404");
                        SessionSetupError::NotFound
                    }
                    SignalError::HttpStatus { status, .. } => {
                        log::warn!("Prekey fetch failed with HTTP {status}");
                        SessionSetupError::Fatal
                    }
                    SignalError::Transport(ref msg) | SignalError::Connect(ref msg) => {
                        log::warn!("Prekey fetch transport error: {msg}");
                        SessionSetupError::Network
                    }
                    SignalError::Crypto(msg) => {
                        log::warn!("Prekey fetch crypto error: {msg}");
                        SessionSetupError::Fatal
                    }
                    SignalError::Protocol(ref pe) => {
                        log::warn!("Prekey fetch protocol error: {}", protocol_err_kind(pe));
                        SessionSetupError::Fatal
                    }
                    _ => {
                        log::warn!("Prekey fetch failed");
                        SessionSetupError::Fatal
                    }
                })?;

        let local_addr =
            ProtocolAddress::new(self.self_aci.service_id_string(), self.self_device_id);
        let mut sess_store = self.store.protocol_store(AccountKind::Aci);
        let mut id_store = self.store.protocol_store(AccountKind::Aci);
        let mut rng = rand::rng();
        let mut device_ids = Vec::with_capacity(bundles.len());

        let _session_guard = self
            .store
            .session_lock()
            .map_err(|_| SessionSetupError::Fatal)?;
        for bundle in bundles {
            let Ok(dev_id) = bundle.device_id() else {
                continue;
            };
            if target == ServiceId::Aci(self.self_aci) && dev_id == self.self_device_id {
                continue;
            }
            let remote = ProtocolAddress::new(target.service_id_string(), dev_id);
            match futures::executor::block_on(process_prekey_bundle(
                &remote,
                &local_addr,
                &mut sess_store,
                &mut id_store,
                &bundle,
                SystemTime::now(),
                &mut rng,
            )) {
                Ok(()) => device_ids.push(dev_id),
                Err(SignalProtocolError::UntrustedIdentity(_)) => {
                    log::info!("Session setup held back: untrusted identity");
                    if let Ok(key) = bundle.identity_key() {
                        return Err(SessionSetupError::UntrustedIdentity(*key));
                    }
                    return Err(SessionSetupError::Fatal);
                }
                Err(ref e) => {
                    log::warn!("process_prekey_bundle failed: {}", protocol_err_kind(e));
                    return Err(SessionSetupError::Fatal);
                }
            }
        }
        Ok(device_ids)
    }

    async fn reconcile_devices(
        &self,
        auth_ws: &ChatConnection,
        unauth_ws: Option<&ChatConnection>,
        target: ServiceId,
        mismatch: &MismatchedDeviceError,
        access_key: Option<[u8; zkgroup::ACCESS_KEY_LEN]>,
    ) -> std::result::Result<(), SessionSetupError> {
        let proto_store = self.store.protocol_store(AccountKind::Aci);
        let name = target.service_id_string();
        if !mismatch.extra_devices.is_empty() {
            let _session_guard = self
                .store
                .session_lock()
                .map_err(|_| SessionSetupError::Fatal)?;
            for &extra in &mismatch.extra_devices {
                let _ = proto_store.delete_session(&ProtocolAddress::new(name.clone(), extra));
            }
        }
        for &stale in &mismatch.stale_devices {
            let addr = ProtocolAddress::new(name.clone(), stale);
            {
                let _session_guard = self
                    .store
                    .session_lock()
                    .map_err(|_| SessionSetupError::Fatal)?;
                let _ = proto_store.archive_session(&addr);
            }
            match self
                .establish_sessions(auth_ws, unauth_ws, target, Some(stale), access_key)
                .await
            {
                Ok(_) => {}
                Err(SessionSetupError::NotFound) => {
                    if let Ok(_guard) = self.store.session_lock() {
                        let _ = proto_store.delete_session(&addr);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        for &missing in &mismatch.missing_devices {
            let addr = ProtocolAddress::new(name.clone(), missing);
            match self
                .establish_sessions(auth_ws, unauth_ws, target, Some(missing), access_key)
                .await
            {
                Ok(_) => {}
                Err(SessionSetupError::NotFound) => {
                    if let Ok(_guard) = self.store.session_lock() {
                        let _ = proto_store.delete_session(&addr);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn encrypt_sealed_for_devices(
        &self,
        target_str: &str,
        devices: &[DeviceId],
        cert: &SenderCertificate,
        padded: &[u8],
    ) -> std::result::Result<
        Vec<libsignal_net_chat::api::messages::SingleOutboundSealedSenderMessage<'static>>,
        SessionSetupError,
    > {
        let _session_guard = self
            .store
            .session_lock()
            .map_err(|_| SessionSetupError::Fatal)?;
        let mut sess_store = self.store.protocol_store(AccountKind::Aci);
        let mut id_store = self.store.protocol_store(AccountKind::Aci);
        let mut rng = rand::rng();
        let mut out = Vec::with_capacity(devices.len());

        for &dev_id in devices {
            let dest = ProtocolAddress::new(target_str.to_owned(), dev_id);
            let session_rec = futures::executor::block_on(sess_store.load_session(&dest))
                .ok()
                .flatten();
            let reg_id = session_rec
                .as_ref()
                .and_then(|s| s.remote_registration_id().ok())
                .unwrap_or(0);
            let remote_id_key = session_rec
                .as_ref()
                .and_then(|s| s.remote_identity_key_bytes().ok().flatten())
                .and_then(|b| IdentityKey::decode(&b).ok());
            let ct = futures::executor::block_on(sealed_sender_encrypt(
                &dest,
                cert,
                padded,
                &mut sess_store,
                &mut id_store,
                SystemTime::now(),
                &mut rng,
            ))
            .map_err(|e| match e {
                SignalProtocolError::SessionNotFound(_) => {
                    log::info!("Sealed encrypt saw SessionNotFound; clearing stale session");
                    let _ = sess_store.delete_session(&dest);
                    SessionSetupError::SessionMissing
                }
                SignalProtocolError::UntrustedIdentity(_) => {
                    log::info!("Sealed encrypt held back: untrusted identity");
                    if let Some(key) = remote_id_key {
                        SessionSetupError::UntrustedIdentity(key)
                    } else {
                        let _ = sess_store.delete_session(&dest);
                        SessionSetupError::SessionMissing
                    }
                }
                ref other => {
                    log::warn!("Sealed encrypt error: {}", protocol_err_kind(other));
                    SessionSetupError::Fatal
                }
            })?;
            out.push(sealed_outbound(dev_id, reg_id, ct));
        }
        Ok(out)
    }

    fn encrypt_unsealed_for_devices(
        &self,
        target_str: &str,
        devices: &[DeviceId],
        padded: &[u8],
    ) -> std::result::Result<
        Vec<SingleOutboundUnsealedMessage<libsignal_protocol::CiphertextMessage>>,
        SessionSetupError,
    > {
        let _session_guard = self
            .store
            .session_lock()
            .map_err(|_| SessionSetupError::Fatal)?;
        let local_addr =
            ProtocolAddress::new(self.self_aci.service_id_string(), self.self_device_id);
        let mut sess_store = self.store.protocol_store(AccountKind::Aci);
        let mut id_store = self.store.protocol_store(AccountKind::Aci);
        let mut rng = rand::rng();
        let mut out = Vec::with_capacity(devices.len());

        for &dev_id in devices {
            let dest = ProtocolAddress::new(target_str.to_owned(), dev_id);
            let session_rec = futures::executor::block_on(sess_store.load_session(&dest))
                .ok()
                .flatten();
            let reg_id = session_rec
                .as_ref()
                .and_then(|s| s.remote_registration_id().ok())
                .unwrap_or(0);
            let remote_id_key = session_rec
                .as_ref()
                .and_then(|s| s.remote_identity_key_bytes().ok().flatten())
                .and_then(|b| IdentityKey::decode(&b).ok());
            let ct = futures::executor::block_on(message_encrypt(
                padded,
                &dest,
                &local_addr,
                &mut sess_store,
                &mut id_store,
                SystemTime::now(),
                &mut rng,
            ))
            .map_err(|e| match e {
                SignalProtocolError::SessionNotFound(_) => {
                    log::info!("Unsealed encrypt saw SessionNotFound; clearing stale session");
                    let _ = sess_store.delete_session(&dest);
                    SessionSetupError::SessionMissing
                }
                SignalProtocolError::UntrustedIdentity(_) => {
                    log::info!("Unsealed encrypt held back: untrusted identity");
                    if let Some(key) = remote_id_key {
                        SessionSetupError::UntrustedIdentity(key)
                    } else {
                        let _ = sess_store.delete_session(&dest);
                        SessionSetupError::SessionMissing
                    }
                }
                ref other => {
                    log::warn!("Unsealed encrypt error: {}", protocol_err_kind(other));
                    SessionSetupError::Fatal
                }
            })?;
            out.push(SingleOutboundUnsealedMessage {
                device_id: dev_id,
                registration_id: reg_id,
                contents: ct,
            });
        }
        Ok(out)
    }

    fn record_send_log(
        &self,
        recipient_aci: &str,
        sent_at: u64,
        content: &Content,
        group_id: Option<&[u8]>,
    ) {
        let _ = self.store.with_conn(|conn| {
            ChatDao::new(conn).put_send_log(&SendLogRow {
                recipient_aci: recipient_aci.to_owned(),
                sent_at: sent_at as i64,
                content: content.encode_to_vec(),
                group_id: group_id.map(ToOwned::to_owned),
                created_at: now_millis(),
            })
        });
    }

    fn remember_pending_identity(&self, aci: &str, key: &IdentityKey) {
        let kv_key = format!("{}{}", keys::PENDING_IDENTITY_PREFIX, aci);
        let _ = self
            .store
            .with_conn(|conn| AccountDao::new(conn).put_bytes(&kv_key, &key.serialize()));
    }

    fn record_rate_limit(&self, retry_after: Duration) {
        let secs = (retry_after.as_secs() + 1).clamp(30, 3600) as i64;
        self.asked_wait_secs.store(secs, Ordering::Relaxed);
        log::warn!("Rate limited by Signal; holding sends for {secs}s");
    }
}

enum SessionSetupError {
    UntrustedIdentity(IdentityKey),
    RateLimited(Duration),
    Network,
    NotFound,
    SessionMissing,
    Fatal,
}

fn setup_err_kind(err: &SessionSetupError) -> &'static str {
    match err {
        SessionSetupError::UntrustedIdentity(_) => "untrusted_identity",
        SessionSetupError::RateLimited(_) => "rate_limited",
        SessionSetupError::Network => "network",
        SessionSetupError::NotFound => "not_found",
        SessionSetupError::SessionMissing => "session_missing",
        SessionSetupError::Fatal => "fatal",
    }
}

/// Maps `SignalProtocolError` to a privacy-safe category label without any `ProtocolAddress` / ACI.
fn protocol_err_kind(err: &SignalProtocolError) -> &'static str {
    match err {
        SignalProtocolError::UntrustedIdentity(_) => "untrusted_identity",
        SignalProtocolError::SessionNotFound(_) => "session_not_found",
        SignalProtocolError::InvalidSessionStructure(_) => "invalid_session_structure",
        SignalProtocolError::InvalidKeyAgreement => "invalid_key_agreement",
        SignalProtocolError::SignatureValidationFailed => "signature_validation_failed",
        SignalProtocolError::InvalidPreKeyId => "invalid_prekey_id",
        SignalProtocolError::InvalidSignedPreKeyId => "invalid_signed_prekey_id",
        SignalProtocolError::InvalidKyberPreKeyId => "invalid_kyber_prekey_id",
        SignalProtocolError::InvalidMessage(_, _) => "invalid_message",
        SignalProtocolError::DuplicatedMessage(_, _) => "duplicated_message",
        SignalProtocolError::InvalidRegistrationId(_, _) => "invalid_registration_id",
        SignalProtocolError::InvalidState(_, _) => "invalid_state",
        _ => "protocol_error",
    }
}

trait CloneDataMessage {
    fn take_or_clone(&mut self) -> DataMessage;
}

impl CloneDataMessage for DataMessage {
    fn take_or_clone(&mut self) -> DataMessage {
        self.clone()
    }
}

fn wrap_data_or_edit(dm: DataMessage, edit_of: Option<u64>) -> Content {
    match edit_of {
        Some(target_ts) => Content {
            content: Some(content::Content::EditMessage(EditMessage {
                target_sent_timestamp: Some(target_ts),
                data_message: Some(dm),
            })),
            ..Default::default()
        },
        None => Content {
            content: Some(content::Content::DataMessage(dm)),
            ..Default::default()
        },
    }
}
