//! Unified, OS-agnostic Still engine facade.
//!
//! Owns the encrypted [`StillStore`], pinned [`SignalTransport`], Tokio runtime, background
//! receive/send/prekey/expiry/history tasks, and provides the complete query and command API
//! consumed by Android (`still-ffi` / BoltFFI) and future desktop/CLI frontends.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_net::chat::ChatConnection;
use libsignal_net::chat::server_requests::ServerEvent;
use libsignal_protocol::Fingerprint;
use prost::Message as _;
use still_signal::SignalError;
use still_signal::calling::TurnServerInfo;
use still_signal::cipher::{UndecryptableEnvelope, parse_aci};
use still_signal::env::LIBRARIES_UPDATED;
use still_signal::proto::signalservice::{CallMessage, call_message};
use still_signal::transport::SignalTransport;
use still_store::account::{AccountDao, keys};
use still_store::chats::{AttachmentRow, ChatDao, ThreadListRow};
use still_store::{
    AccountKind, DB_KEY_LEN, StillStore, is_plaintext_sqlite, migrate_plaintext_to_encrypted,
};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::attachments::AttachmentManager;
use crate::calls::{
    CallHangupKind, CallIdentityKeys, OutgoingCallMessage, fetch_turn_servers, peer_call_keys,
    send_call_signaling,
};
use crate::directory::Directory;
use crate::history;
use crate::linking;
use crate::platform::{
    ConnectionState, EventSink, IncomingCallSignaling, LinkState, NewMessage, PlatformPower,
};
use crate::prekeys::PreKeyManager;
use crate::processor::EnvelopeProcessor;
use crate::receive::ReceiveLoop;
use crate::registration;
use crate::sender::SendQueue;
use crate::{CoreError, Result};

const SETTING_NOTIFICATIONS: &str = "setting.notifications";
const SETTING_PREVIEW: &str = "setting.preview";
const SETTING_ENTER_SENDS: &str = "setting.enter_sends";
const SETTING_LARGE_TEXT: &str = "setting.large_text";

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// --- Domain view models shared across Android (BoltFFI) and desktop/CLI ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub number: Option<String>,
    pub device_id: i32,
    pub aci: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    pub read_receipts: bool,
    pub typing_indicators: bool,
    pub notifications: bool,
    /// 0 = NameAndMessage, 1 = NameOnly, 2 = Nothing
    pub preview: i32,
    pub enter_sends: bool,
    pub large_text: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            read_receipts: true,
            typing_indicators: true,
            notifications: true,
            preview: 0,
            enter_sends: false,
            large_text: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadSummary {
    pub id: i64,
    pub title: String,
    pub snippet: String,
    pub time: i64,
    pub unread: i32,
    pub is_group: bool,
    pub is_self: bool,
    pub expire_timer: i32,
    pub can_edit: bool,
    pub muted: bool,
    pub pinned: bool,
    pub blocked: bool,
    pub archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub id: i64,
    pub name: String,
    pub number: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentKind {
    Photo,
    Voice,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatAttachment {
    pub id: i64,
    pub kind: AttachmentKind,
    pub path: Option<String>,
    pub name: String,
    pub size: i64,
    pub content_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: i64,
    pub outgoing: bool,
    pub sender: Option<String>,
    pub body: String,
    pub sent_at: i64,
    /// 0=Sending, 1=Sent, 2=Delivered, 3=Read, 4=Failed
    pub status: i32,
    pub edited: bool,
    pub quote: Option<String>,
    pub reactions: Option<String>,
    pub attachments: Vec<ChatAttachment>,
    pub is_event: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub message_id: i64,
    pub thread_id: i64,
    pub title: String,
    pub body: String,
    pub time: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallPeerInfo {
    pub aci: String,
    pub thread_id: i64,
    pub name: String,
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageNotification {
    pub thread_id: i64,
    pub title: String,
    pub sender: String,
    pub is_group: bool,
    pub body: String,
    pub time_ms: i64,
    pub preview_mode: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCallOffer {
    pub call_id: i64,
    pub video: bool,
    pub opaque: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCallAnswer {
    pub call_id: i64,
    pub opaque: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCallIceUpdate {
    pub call_id: i64,
    pub opaque: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCallHangup {
    pub call_id: i64,
    pub kind: CallHangupKind,
    pub device_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCallSignaling {
    pub sender_aci: String,
    pub sender_device_id: i32,
    pub age_seconds: i64,
    pub offer: Option<DecodedCallOffer>,
    pub answer: Option<DecodedCallAnswer>,
    pub ice_updates: Vec<DecodedCallIceUpdate>,
    pub hangup: Option<DecodedCallHangup>,
    pub busy_call_id: Option<i64>,
}

/// High-level events pushed from [`StillEngine`] up to Android (`SignalClient` / `Notifier` / `Calls`)
/// or desktop UI.
pub trait EngineEventSink: Send + Sync {
    fn on_connection_state(&self, _label: String) {}
    fn on_data_changed(&self) {}
    fn on_new_message(&self, _notification: MessageNotification) {}
    fn on_read_elsewhere(&self, _thread_id: i64) {}
    fn on_typing(&self, _thread_id: i64, _started: bool) {}
    fn on_history_status(&self, _status: Option<String>) {}
    fn on_link_state(&self, _state: LinkState) {}
    fn on_incoming_call(&self, _call: DecodedCallSignaling) {}
}

#[derive(Debug, Default)]
pub struct NoopEngineEventSink;
impl EngineEventSink for NoopEngineEventSink {}

// --- Internal running session state ---

struct RunningSession {
    aci: String,
    device_id: i32,
    processor: Arc<EnvelopeProcessor>,
    attachments: Arc<AttachmentManager>,
    directory: Arc<Directory>,
    send_queue: Arc<SendQueue>,
    receive_loop: Arc<ReceiveLoop>,
    unauth_ws: Arc<AsyncMutex<Option<Arc<ChatConnection>>>>,
    send_notify: Arc<Notify>,
    expiry_notify: Arc<Notify>,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    bridge_slot: Arc<StdMutex<Option<Weak<RunningSession>>>>,
}

/// Unified Still client engine.
pub struct StillEngine {
    store: StillStore,
    transport: Arc<SignalTransport>,
    attachments_dir: PathBuf,
    legacy_db_pending_purge: Arc<StdMutex<Option<PathBuf>>>,
    power: Arc<dyn PlatformPower>,
    events: Arc<dyn EngineEventSink>,
    runtime: Runtime,
    session: StdMutex<Option<Arc<RunningSession>>>,
    link_task: StdMutex<Option<JoinHandle<()>>>,
}

impl StillEngine {
    /// Opens the post-quantum-encrypted database at `db_path`, migrating any legacy plaintext
    /// Room v12 SQLite database at `legacy_plaintext_path` atomically on first launch and
    /// encrypting any legacy plaintext attachments into `AttachmentVault`.
    pub fn open_or_migrate(
        db_path: impl AsRef<Path>,
        legacy_plaintext_path: Option<&Path>,
        attachments_dir: impl AsRef<Path>,
        raw_key: &[u8],
        power: Arc<dyn PlatformPower>,
        events: Arc<dyn EngineEventSink>,
    ) -> Result<Self> {
        if raw_key.len() != DB_KEY_LEN {
            return Err(still_store::StoreError::InvalidKeyLength(raw_key.len()).into());
        }
        let key = Zeroizing::new({
            let mut k = [0u8; DB_KEY_LEN];
            k.copy_from_slice(raw_key);
            k
        });

        let db_path = db_path.as_ref();
        let attachments_dir = attachments_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&attachments_dir).map_err(still_store::StoreError::from)?;

        if !db_path.exists()
            && let Some(legacy) = legacy_plaintext_path
            && is_plaintext_sqlite(legacy)
        {
            log::info!("Migrating legacy plaintext Room v12 database to PQ encrypted store");
            migrate_plaintext_to_encrypted(legacy, db_path, &*key)?;
            log::info!(
                "Encrypted store created; legacy plaintext DB retained until first live Signal connection"
            );
        }

        let store = StillStore::open(db_path, &*key)?;

        // Retain any legacy plaintext DB and legacy plaintext attachments until Signal accepts our
        // migrated credentials live (`ConnectionState::Connected` triggers async purge + vaulting).
        let legacy_pending = legacy_plaintext_path
            .filter(|p| p.exists())
            .map(Path::to_path_buf);

        let transport = Arc::new(SignalTransport::production()?);
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("still-rt")
            .build()
            .map_err(|_| SignalError::Config("failed to create tokio runtime"))?;

        Ok(Self {
            store,
            transport,
            attachments_dir,
            legacy_db_pending_purge: Arc::new(StdMutex::new(legacy_pending)),
            power,
            events,
            runtime,
            session: StdMutex::new(None),
            link_task: StdMutex::new(None),
        })
    }

    /// Removes the migrated plaintext `still.db` (`-wal`, `-shm`, `-journal`) and encrypts any
    /// remaining legacy plaintext attachments into `AttachmentVault` (`.stla`).
    pub fn purge_legacy_plaintext(&self) {
        purge_legacy_db_slot(&self.legacy_db_pending_purge);
        migrate_legacy_attachments(&self.store, &self.attachments_dir);
    }

    /// Notifies `libsignal-net` and `ReceiveLoop` of an Android network change (Wi-Fi / cellular),
    /// flushing DNS caches, evicting any stale unauthenticated socket, and cancelling backoff sleep.
    pub fn notify_network_changed(&self) {
        self.transport.on_network_change();
        if let Some(sess) = self.running_session() {
            let unauth_slot = Arc::clone(&sess.unauth_ws);
            self.runtime.spawn(async move {
                evict_unauth_ws(&unauth_slot).await;
            });
            sess.receive_loop.notify_network_changed();
        }
    }

    pub fn libraries_updated() -> &'static str {
        LIBRARIES_UPDATED
    }

    /// Returns signed-in account metadata, or `None` if not linked/registered yet.
    pub fn account_info(&self) -> Result<Option<AccountInfo>> {
        self.store
            .with_conn(|conn| {
                let acct = AccountDao::new(conn);
                if !acct.is_linked()? {
                    return Ok(None);
                }
                let Some(aci) = acct.aci()? else {
                    return Ok(None);
                };
                Ok(Some(AccountInfo {
                    number: acct.number()?,
                    device_id: acct.device_id()? as i32,
                    aci,
                }))
            })
            .map_err(Into::into)
    }

    /// Starts the persistent receive loop, send queue, prekey refresh, disappearing-message
    /// expiry loop, and pending history import if linked. Restarts cleanly if credentials changed
    /// (e.g. re-link) or if the previous session stopped (e.g. after `AuthFailed`).
    pub fn start_receiving(&self) -> Result<bool> {
        let mut guard = self.session.lock().unwrap();
        let Some(info) = self.account_info()? else {
            return Ok(false);
        };
        if let Some(existing) = guard.as_ref() {
            if existing.aci == info.aci
                && existing.device_id == info.device_id
                && !*existing.stop_rx.borrow()
            {
                return Ok(true);
            }
            // Previous session exited or credentials changed: tear it down cleanly first.
            let _ = existing.stop_tx.send(true);
            *existing.bridge_slot.lock().unwrap() = None;
            let unauth_slot = Arc::clone(&existing.unauth_ws);
            self.runtime.spawn(async move {
                evict_unauth_ws(&unauth_slot).await;
            });
            self.power.cancel_sleep();
            *guard = None;
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let send_notify = Arc::new(Notify::new());
        let expiry_notify = Arc::new(Notify::new());
        let unauth_ws: Arc<AsyncMutex<Option<Arc<ChatConnection>>>> =
            Arc::new(AsyncMutex::new(None));

        let attachments = Arc::new(AttachmentManager::new(
            self.store.clone(),
            Arc::clone(&self.transport),
            self.attachments_dir.clone(),
        ));
        let directory = Arc::new(Directory::new(
            self.store.clone(),
            Arc::clone(&self.transport),
        ));
        let send_queue = Arc::new(SendQueue::from_store(
            self.store.clone(),
            Arc::clone(&attachments),
            Arc::clone(&self.power),
        )?);

        // BridgeSink holds a `Weak<RunningSession>` to avoid any strong reference cycle on shutdown.
        let bridge_slot: Arc<StdMutex<Option<Weak<RunningSession>>>> =
            Arc::new(StdMutex::new(None));
        let bridge = Arc::new(EngineBridgeSink {
            store: self.store.clone(),
            transport: Arc::clone(&self.transport),
            attachments_dir: self.attachments_dir.clone(),
            events: Arc::clone(&self.events),
            runtime_handle: self.runtime.handle().clone(),
            session_slot: Arc::clone(&bridge_slot),
            legacy_db_pending_purge: Arc::clone(&self.legacy_db_pending_purge),
            last_prekey_check_ms: AtomicI64::new(0),
            prekey_loop_started: StdMutex::new(false),
        });

        let processor = Arc::new(EnvelopeProcessor::new(
            self.store.clone(),
            info.aci.clone(),
            bridge.clone(),
        ));
        let receive_loop = Arc::new(ReceiveLoop::from_store(
            Arc::clone(&self.transport),
            self.store.clone(),
            Arc::clone(&processor),
            Arc::clone(&self.power),
            bridge,
        )?);

        let session = Arc::new(RunningSession {
            aci: info.aci,
            device_id: info.device_id,
            processor,
            attachments,
            directory,
            send_queue,
            receive_loop,
            unauth_ws,
            send_notify,
            expiry_notify,
            stop_tx,
            stop_rx: stop_rx.clone(),
            bridge_slot: Arc::clone(&bridge_slot),
        });
        *bridge_slot.lock().unwrap() = Some(Arc::downgrade(&session));
        *guard = Some(Arc::clone(&session));
        drop(guard);

        // 1. Authenticated WebSocket receive loop
        {
            let sess = Arc::clone(&session);
            let rx = stop_rx.clone();
            self.runtime.spawn(async move {
                sess.receive_loop.run(rx).await;
                // Mark session stopped so a subsequent `start_receiving()` (e.g. after re-link)
                // cleanly spins up a fresh session instead of thinking this one is still live.
                let _ = sess.stop_tx.send(true);
            });
        }

        // 2. Outgoing SendQueue worker
        {
            let sess = Arc::clone(&session);
            let transport = Arc::clone(&self.transport);
            let events = Arc::clone(&self.events);
            let mut rx = stop_rx.clone();
            self.runtime.spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    let mut next_wait: Option<Duration> = None;
                    if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                        let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                        match sess.send_queue.drain(&auth_ws, unauth.as_deref()).await {
                            Ok(wait) => {
                                next_wait = wait;
                                events.on_data_changed();
                            }
                            Err(e) => {
                                log::warn!("send queue drain error: {e}");
                                next_wait = Some(Duration::from_secs(10));
                            }
                        }
                    }
                    match next_wait {
                        Some(wait) => {
                            tokio::select! {
                                _ = sess.send_notify.notified() => {}
                                _ = tokio::time::sleep(wait) => {}
                                _ = rx.changed() => {}
                            }
                        }
                        None => {
                            tokio::select! {
                                _ = sess.send_notify.notified() => {}
                                _ = rx.changed() => {}
                            }
                        }
                    }
                }
            });
        }

        // 3. Disappearing-message expiry worker
        {
            let store = self.store.clone();
            let sess = Arc::clone(&session);
            let events = Arc::clone(&self.events);
            let mut rx = stop_rx.clone();
            self.runtime.spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    let now = now_millis();
                    let expired_threads = store
                        .with_conn(|c| ChatDao::new(c).threads_with_expired(now))
                        .unwrap_or_default();
                    if !expired_threads.is_empty() {
                        let _ = store.transaction(|conn| {
                            let dao = ChatDao::new(conn);
                            dao.delete_expired(now)?;
                            Ok(())
                        });
                        let _ = sess.processor.clean_up();
                        let _ = store.transaction(|conn| {
                            let dao = ChatDao::new(conn);
                            for tid in &expired_threads {
                                let last = dao.last_message(*tid)?;
                                let snippet = last.as_ref().and_then(|m| {
                                    m.body
                                        .as_deref()
                                        .map(|b| b.chars().take(120).collect::<String>())
                                        .or_else(|| {
                                            (m.attachment_count > 0)
                                                .then(|| "Attachment".to_owned())
                                        })
                                });
                                dao.set_snippet(*tid, snippet.as_deref())?;
                            }
                            Ok(())
                        });
                        events.on_data_changed();
                    }
                    let next_ms = store
                        .with_conn(|c| ChatDao::new(c).next_expiry())
                        .ok()
                        .flatten()
                        .unwrap_or(i64::MAX);
                    let wait_ms =
                        next_ms.saturating_sub(now_millis()).clamp(1_000, 3_600_000) as u64;
                    tokio::select! {
                        _ = sess.expiry_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                        _ = rx.changed() => {}
                    }
                }
            });
        }

        // 4. Pending link-and-sync history import (no-op unless `history.ephemeral_key` exists)
        {
            let store = self.store.clone();
            let transport = Arc::clone(&self.transport);
            let sess = Arc::clone(&session);
            let events = Arc::clone(&self.events);
            let rx = stop_rx.clone();
            self.runtime.spawn(async move {
                let has_pending = store
                    .with_conn(|c| {
                        Ok(AccountDao::new(c)
                            .get_bytes(keys::HISTORY_EPHEMERAL_KEY)?
                            .is_some())
                    })
                    .unwrap_or(false);
                if !has_pending {
                    return;
                }
                history::run_if_pending(&transport, &sess.receive_loop, rx, &store, |status| {
                    events.on_history_status(status.map(ToOwned::to_owned));
                    events.on_data_changed();
                })
                .await;
                if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                    sess.directory.refresh(&auth_ws).await;
                    events.on_data_changed();
                }
            });
        }

        Ok(true)
    }

    pub fn shutdown(&self) {
        if let Some(sess) = self.session.lock().unwrap().take() {
            let _ = sess.stop_tx.send(true);
            *sess.bridge_slot.lock().unwrap() = None;
            let unauth_slot = Arc::clone(&sess.unauth_ws);
            self.runtime.spawn(async move {
                evict_unauth_ws(&unauth_slot).await;
            });
        }
        self.power.cancel_sleep();
        self.cancel_linking();
    }

    fn running_session(&self) -> Option<Arc<RunningSession>> {
        self.session.lock().unwrap().clone()
    }

    fn processor_or_adhoc(&self) -> Result<Arc<EnvelopeProcessor>> {
        if let Some(sess) = self.running_session() {
            return Ok(Arc::clone(&sess.processor));
        }
        let aci = self
            .store
            .with_conn(|c| AccountDao::new(c).aci())?
            .unwrap_or_default();
        Ok(Arc::new(EnvelopeProcessor::new(
            self.store.clone(),
            aci,
            Arc::new(crate::platform::NoopEventSink),
        )))
    }

    // --- Queries ---

    pub fn settings(&self) -> Result<AppSettings> {
        read_settings(&self.store)
    }

    pub fn update_settings(&self, next: AppSettings) -> Result<()> {
        self.store.transaction(|conn| {
            let acct = AccountDao::new(conn);
            acct.put_str(
                keys::SETTING_READ_RECEIPTS,
                if next.read_receipts { "true" } else { "false" },
            )?;
            acct.put_str(
                keys::SETTING_TYPING,
                if next.typing_indicators {
                    "true"
                } else {
                    "false"
                },
            )?;
            acct.put_str(
                SETTING_NOTIFICATIONS,
                if next.notifications { "true" } else { "false" },
            )?;
            acct.put_i64(SETTING_PREVIEW, next.preview.clamp(0, 2) as i64)?;
            acct.put_str(
                SETTING_ENTER_SENDS,
                if next.enter_sends { "true" } else { "false" },
            )?;
            acct.put_str(
                SETTING_LARGE_TEXT,
                if next.large_text { "true" } else { "false" },
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn threads(&self, archived: bool) -> Result<Vec<ThreadSummary>> {
        let (self_aci, rows) = self.store.with_conn(|conn| {
            let aci = AccountDao::new(conn).aci()?;
            let rows = ChatDao::new(conn).threads(archived)?;
            Ok((aci, rows))
        })?;
        Ok(rows
            .into_iter()
            .map(|r| map_thread_summary(r, self_aci.as_deref()))
            .collect())
    }

    pub fn archived_count(&self) -> Result<i32> {
        Ok(self.store.with_conn(|c| ChatDao::new(c).archived_count())?)
    }

    pub fn thread(&self, id: i64) -> Result<Option<ThreadSummary>> {
        let (self_aci, row) = self.store.with_conn(|conn| {
            let aci = AccountDao::new(conn).aci()?;
            let row = ChatDao::new(conn).thread_summary(id)?;
            Ok((aci, row))
        })?;
        Ok(row.map(|r| map_thread_summary(r, self_aci.as_deref())))
    }

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let rows = self.store.with_conn(|conn| {
            let self_aci = AccountDao::new(conn).aci()?.unwrap_or_default();
            ChatDao::new(conn).contacts(&self_aci)
        })?;
        Ok(rows
            .into_iter()
            .map(|r| Contact {
                id: r.id,
                name: r.name.unwrap_or_default(),
                number: r.e164,
            })
            .collect())
    }

    pub fn thread_with(&self, contact_id: i64) -> Result<i64> {
        let tid = self.processor_or_adhoc()?.thread_with(contact_id)?;
        self.events.on_data_changed();
        Ok(tid)
    }

    pub fn group_members(&self, thread_id: i64) -> Result<Vec<Member>> {
        let rows = self
            .store
            .with_conn(|c| ChatDao::new(c).group_members(thread_id))?;
        Ok(rows
            .into_iter()
            .map(|r| Member {
                id: r.id,
                name: r.name.or(r.e164).unwrap_or_else(|| "Unknown".to_owned()),
            })
            .collect())
    }

    pub fn messages(&self, thread_id: i64, limit: i32) -> Result<Vec<ChatMessage>> {
        let (self_aci, rows, files) = self.store.with_conn(|conn| {
            let aci = AccountDao::new(conn).aci()?;
            let dao = ChatDao::new(conn);
            let rows = dao.messages(thread_id, limit.max(1) as i64)?;
            let files = dao.attachments_for_thread(thread_id)?;
            Ok((aci, rows, files))
        })?;

        let mut by_msg: std::collections::HashMap<i64, Vec<ChatAttachment>> =
            std::collections::HashMap::new();
        for f in files {
            let kind = if f.voice_note {
                AttachmentKind::Voice
            } else if f.content_type.starts_with("image/") {
                AttachmentKind::Photo
            } else {
                AttachmentKind::File
            };
            let default_name = match kind {
                AttachmentKind::Photo => "Photo",
                AttachmentKind::Voice => "Voice",
                AttachmentKind::File => "File",
            };
            by_msg
                .entry(f.message_id)
                .or_default()
                .push(ChatAttachment {
                    id: f.id,
                    kind,
                    path: f.local_path,
                    name: f.file_name.unwrap_or_else(|| default_name.to_owned()),
                    size: f.size,
                    content_type: f.content_type,
                });
        }

        Ok(rows
            .into_iter()
            .map(|row| {
                let outgoing = row.sender_id.is_none();
                let sender = if outgoing {
                    None
                } else {
                    Some(
                        row.sender_name
                            .or(row.sender_e164)
                            .unwrap_or_else(|| "Unknown".to_owned()),
                    )
                };
                let quote = row.quote_text.map(|qt| {
                    let author = if row.quote_author_aci.as_deref() == self_aci.as_deref()
                        && self_aci.is_some()
                    {
                        "You"
                    } else {
                        row.quote_author_name.as_deref().unwrap_or("Unknown")
                    };
                    format!("{author}: {qt}")
                });
                let attachments = by_msg.remove(&row.id).unwrap_or_default();
                ChatMessage {
                    id: row.id,
                    outgoing,
                    sender,
                    body: row.body.unwrap_or_default(),
                    sent_at: row.sent_at,
                    status: row.status.clamp(0, 4),
                    edited: row.edited,
                    quote,
                    reactions: row.reactions,
                    attachments,
                    is_event: row.kind == 1,
                }
            })
            .collect())
    }

    /// Returns a single message by ID (works for messages older than the default chat page window).
    pub fn message(&self, message_id: i64) -> Result<Option<ChatMessage>> {
        let lookup = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let Some(row) = dao.message(message_id)? else {
                return Ok(None);
            };
            let self_aci = AccountDao::new(conn).aci()?;
            let sender = match row.sender_id {
                None => None,
                Some(sid) => {
                    let rec = dao.recipient(sid)?;
                    Some(
                        rec.and_then(|r| r.name.or(r.profile_name).or(r.e164))
                            .unwrap_or_else(|| "Unknown".to_owned()),
                    )
                }
            };
            let quote = match row.quote_text {
                Some(qt) => {
                    let author = match row.quote_author_id {
                        Some(qid) => match dao.recipient(qid)? {
                            Some(r)
                                if r.aci.is_some() && r.aci.as_deref() == self_aci.as_deref() =>
                            {
                                "You".to_owned()
                            }
                            Some(r) => r
                                .name
                                .or(r.profile_name)
                                .or(r.e164)
                                .unwrap_or_else(|| "Unknown".to_owned()),
                            None => "Unknown".to_owned(),
                        },
                        None => "Unknown".to_owned(),
                    };
                    Some(format!("{author}: {qt}"))
                }
                None => None,
            };
            let files = dao.attachments_of(message_id)?;
            let attachments = files
                .into_iter()
                .map(|f| {
                    let kind = if f.voice_note {
                        AttachmentKind::Voice
                    } else if f.content_type.starts_with("image/") {
                        AttachmentKind::Photo
                    } else {
                        AttachmentKind::File
                    };
                    let default_name = match kind {
                        AttachmentKind::Photo => "Photo",
                        AttachmentKind::Voice => "Voice",
                        AttachmentKind::File => "File",
                    };
                    ChatAttachment {
                        id: f.id,
                        kind,
                        path: f.local_path,
                        name: f.file_name.unwrap_or_else(|| default_name.to_owned()),
                        size: f.size,
                        content_type: f.content_type,
                    }
                })
                .collect();
            let mut reactions_stmt =
                conn.prepare("SELECT emoji FROM reaction WHERE messageId = ?1 ORDER BY rowid")?;
            let reaction_list: Vec<String> = reactions_stmt
                .query_map([message_id], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let reactions = if reaction_list.is_empty() {
                None
            } else {
                Some(reaction_list.join(" "))
            };
            Ok(Some(ChatMessage {
                id: row.id,
                outgoing: row.sender_id.is_none(),
                sender,
                body: row.body.unwrap_or_default(),
                sent_at: row.sent_at,
                status: row.status.clamp(0, 4),
                edited: row.edited,
                quote,
                reactions,
                attachments,
                is_event: row.kind == 1,
            }))
        })?;
        Ok(lookup)
    }

    pub fn search(&self, query: &str) -> Result<Vec<SearchHit>> {
        let trimmed = query.trim();
        if trimmed.chars().count() < 2 {
            return Ok(Vec::new());
        }
        let (self_aci, rows) = self.store.with_conn(|conn| {
            let aci = AccountDao::new(conn).aci()?;
            let rows = ChatDao::new(conn).search(trimmed)?;
            Ok((aci, rows))
        })?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let title = if r.group_id.is_some() {
                    r.title.unwrap_or_else(|| "Group".to_owned())
                } else if r.aci.is_some() && r.aci == self_aci {
                    "Note to Self".to_owned()
                } else {
                    r.name.unwrap_or_else(|| "Unknown contact".to_owned())
                };
                SearchHit {
                    message_id: r.message_id,
                    thread_id: r.thread_id,
                    title,
                    body: r.body,
                    time: r.sent_at,
                }
            })
            .collect())
    }

    /// Computes Signal's 60-digit safety number for a 1:1 thread using `libsignal-protocol`.
    pub fn safety_number(&self, thread_id: i64) -> Result<Option<String>> {
        let data = self.store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            let Some(self_aci_str) = acct.aci()? else {
                return Ok(None);
            };
            let Some(ours) = acct.identity_key_pair(AccountKind::Aci)? else {
                return Ok(None);
            };
            let dao = ChatDao::new(conn);
            let Some(rid) = dao.thread(thread_id)?.and_then(|t| t.recipient_id) else {
                return Ok(None);
            };
            let Some(their_aci_str) = dao.recipient(rid)?.and_then(|r| r.aci) else {
                return Ok(None);
            };
            Ok(Some((self_aci_str, ours, their_aci_str)))
        })?;
        let Some((self_aci_str, ours, their_aci_str)) = data else {
            return Ok(None);
        };
        let Some(self_aci) = parse_aci(Some(&self_aci_str), None) else {
            return Ok(None);
        };
        let Some(their_aci) = parse_aci(Some(&their_aci_str), None) else {
            return Ok(None);
        };
        let Some(theirs) = self
            .store
            .protocol_store(AccountKind::Aci)
            .stored_identity_key(&their_aci_str)?
        else {
            return Ok(None);
        };
        let local_id = libsignal_core::ServiceId::Aci(self_aci).service_id_binary();
        let remote_id = libsignal_core::ServiceId::Aci(their_aci).service_id_binary();
        let fp = Fingerprint::new(2, 5200, &local_id, ours.identity_key(), &remote_id, &theirs)
            .map_err(|_| SignalError::Crypto("fingerprint computation failed"))?;
        Ok(Some(fp.display.to_string()))
    }

    /// Decrypts a local attachment file from `AttachmentVault` (with fallback for legacy plaintext).
    pub fn read_attachment_bytes(&self, local_path: &str) -> Result<Vec<u8>> {
        let manager = AttachmentManager::new(
            self.store.clone(),
            Arc::clone(&self.transport),
            self.attachments_dir.clone(),
        );
        Ok(manager
            .read_attachment_bytes(Path::new(local_path))?
            .to_vec())
    }

    /// Streams decryption of a local attachment file into `dest_path` without buffering the whole
    /// attachment in RAM (for launching external file viewers safely on large attachments).
    pub fn decrypt_attachment_to_file(&self, local_path: &str, dest_path: &str) -> Result<()> {
        let manager = AttachmentManager::new(
            self.store.clone(),
            Arc::clone(&self.transport),
            self.attachments_dir.clone(),
        );
        manager.decrypt_attachment_to_file(Path::new(local_path), Path::new(dest_path))
    }

    // --- Commands ---

    pub fn send_text(&self, thread_id: i64, text: &str, reply_to: Option<i64>) -> Result<()> {
        self.processor_or_adhoc()?
            .outgoing(thread_id, Some(text), reply_to, None)?;
        if let Some(sess) = self.running_session() {
            sess.expiry_notify.notify_one();
            sess.send_notify.notify_one();
        }
        self.events.on_data_changed();
        Ok(())
    }

    /// Streams encryption of a picked or recorded file into `AttachmentVault` (`.stla`), queues
    /// the outgoing message, deletes the plaintext source file only after DB commit, and wakes
    /// the send and expiry queues.
    pub fn send_file(
        &self,
        thread_id: i64,
        source_path: &str,
        content_type: &str,
        file_name: Option<&str>,
        voice_note: bool,
    ) -> Result<()> {
        const MAX_OUTGOING_FILE_BYTES: u64 = 100 * 1024 * 1024;
        let src = Path::new(source_path);
        let file_len = std::fs::metadata(src)
            .map_err(still_store::StoreError::from)?
            .len();
        if file_len > MAX_OUTGOING_FILE_BYTES {
            return Err(SignalError::Config("attachment exceeds 100 MiB Signal limit").into());
        }
        let manager = AttachmentManager::new(
            self.store.clone(),
            Arc::clone(&self.transport),
            self.attachments_dir.clone(),
        );
        let mut suffix = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut suffix);
        let stem = format!("out-{}-{}", now_millis(), hex::encode(suffix));
        let (vault_path, size_u64) = manager.vault_outgoing_file(&stem, src)?;
        let size = size_u64 as i64;

        let commit = self.processor_or_adhoc()?.outgoing(
            thread_id,
            None,
            None,
            Some(AttachmentRow {
                id: 0,
                message_id: 0,
                pointer: None,
                content_type: content_type.to_owned(),
                file_name: file_name.map(ToOwned::to_owned),
                size,
                voice_note,
                local_path: Some(vault_path.to_string_lossy().into_owned()),
            }),
        );
        if let Err(err) = commit {
            let _ = std::fs::remove_file(&vault_path);
            return Err(err);
        }
        // Delete the plaintext staging file only after the encrypted vault copy is committed in DB.
        let _ = std::fs::remove_file(src);

        if let Some(sess) = self.running_session() {
            sess.expiry_notify.notify_one();
            sess.send_notify.notify_one();
        }
        self.events.on_data_changed();
        Ok(())
    }

    pub fn retry_message(&self, message_id: i64, thread_id: i64) -> Result<()> {
        if let Some(sess) = self.running_session() {
            log::info!("Retry requested for failed message");
            sess.send_queue
                .approve_identity_and_retry(message_id, thread_id)?;
            sess.send_notify.notify_one();
            self.events.on_data_changed();
        } else {
            log::warn!("Retry requested while session is not running");
        }
        Ok(())
    }

    pub fn download_attachment(&self, attachment_id: i64) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if sess
                .attachments
                .fetch_by_id(attachment_id)
                .await
                .unwrap_or(false)
            {
                events.on_data_changed();
            }
        });
    }

    pub fn mark_read(&self, thread_id: i64) -> Result<()> {
        let unread = self
            .store
            .transaction(|conn| ChatDao::new(conn).mark_thread_read(thread_id, now_millis()))?;
        self.events.on_data_changed();
        if !unread.is_empty()
            && let Some(sess) = self.running_session()
        {
            sess.expiry_notify.notify_one();
            let transport = Arc::clone(&self.transport);
            self.runtime.spawn(async move {
                if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                    let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                    sess.send_queue
                        .send_read(&auth_ws, unauth.as_deref(), &unread)
                        .await;
                }
            });
        }
        Ok(())
    }

    pub fn react(&self, message_id: i64, emoji: &str) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let emoji = emoji.to_owned();
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                let _ = sess
                    .send_queue
                    .react(&auth_ws, unauth.as_deref(), message_id, &emoji)
                    .await;
                events.on_data_changed();
            }
        });
    }

    pub fn edit_message(&self, message_id: i64, text: &str) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let lookup = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let Some(msg) = dao.message(message_id)? else {
                return Ok(None);
            };
            if msg.sender_id.is_some() {
                return Ok(None);
            }
            let Some(thread) = dao.thread(msg.thread_id)? else {
                return Ok(None);
            };
            Ok(Some((msg, thread)))
        });
        let Ok(Some((msg, thread))) = lookup else {
            return;
        };
        let text = text.to_owned();
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                let rev_ts = now_millis();
                if matches!(
                    sess.send_queue
                        .send_edit(
                            &auth_ws,
                            unauth.as_deref(),
                            &thread,
                            msg.sent_at,
                            msg.expires_in,
                            &text,
                            rev_ts,
                        )
                        .await,
                    Ok(true)
                ) {
                    let _ = sess.processor.edit_locally(message_id, &text, rev_ts);
                    events.on_data_changed();
                }
            }
        });
    }

    pub fn delete_for_me(&self, message_id: i64) -> Result<()> {
        self.processor_or_adhoc()?.delete_locally(message_id)?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn delete_for_everyone(&self, message_id: i64) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let lookup = self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            let Some(msg) = dao.message(message_id)? else {
                return Ok(None);
            };
            if msg.sender_id.is_some() {
                return Ok(None);
            }
            let Some(thread) = dao.thread(msg.thread_id)? else {
                return Ok(None);
            };
            Ok(Some((msg, thread)))
        });
        let Ok(Some((msg, thread))) = lookup else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                if matches!(
                    sess.send_queue
                        .delete_for_everyone(&auth_ws, unauth.as_deref(), &thread, msg.sent_at)
                        .await,
                    Ok(true)
                ) {
                    let _ = sess.processor.delete_locally(message_id);
                    events.on_data_changed();
                }
            }
        });
    }

    pub fn clear_conversation(&self, thread_id: i64) -> Result<()> {
        self.processor_or_adhoc()?.clear_conversation(thread_id)?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn set_muted(&self, thread_id: i64, muted: bool) -> Result<()> {
        self.store
            .with_conn(|c| ChatDao::new(c).set_muted(thread_id, muted))?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn set_pinned(&self, thread_id: i64, pinned: bool) -> Result<()> {
        self.store
            .with_conn(|c| ChatDao::new(c).set_pinned(thread_id, pinned))?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn set_blocked(&self, thread_id: i64, blocked: bool) -> Result<()> {
        self.store
            .with_conn(|c| ChatDao::new(c).set_blocked(thread_id, blocked))?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn set_archived(&self, thread_id: i64, archived: bool) -> Result<()> {
        self.store
            .with_conn(|c| ChatDao::new(c).set_archived(thread_id, archived))?;
        self.events.on_data_changed();
        Ok(())
    }

    pub fn set_timer(&self, thread_id: i64, seconds: i32) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let is_group = self
            .store
            .with_conn(|c| {
                Ok(ChatDao::new(c)
                    .thread(thread_id)?
                    .and_then(|t| t.group_master_key)
                    .is_some())
            })
            .unwrap_or(false);
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            let Some(auth_ws) = sess.receive_loop.active_connection().await else {
                return;
            };
            let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
            if is_group {
                if let Ok((signed, former)) = sess
                    .directory
                    .change_group_timer(&auth_ws, thread_id, seconds.max(0) as u32)
                    .await
                {
                    sess.send_queue
                        .announce_group_change(
                            &auth_ws,
                            unauth.as_deref(),
                            thread_id,
                            Some(signed),
                            &former,
                        )
                        .await;
                    events.on_data_changed();
                }
            } else {
                let _ = sess
                    .send_queue
                    .set_timer(&auth_ws, unauth.as_deref(), thread_id, seconds.max(0))
                    .await;
                events.on_data_changed();
            }
        });
    }

    pub fn typing(&self, thread_id: i64, started: bool) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .send_typing(&auth_ws, unauth.as_deref(), thread_id, started)
                    .await;
            }
        });
    }

    pub fn create_group(&self, name: &str, contact_ids: &[i64]) -> Result<Option<i64>> {
        let Some(sess) = self.running_session() else {
            return Ok(None);
        };
        let name = name.to_owned();
        let ids = contact_ids.to_vec();
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        let created = self.runtime.block_on(async move {
            let auth_ws = sess.receive_loop.active_connection().await?;
            let tid = sess
                .directory
                .create_group(&auth_ws, &name, &ids)
                .await
                .ok()?;
            let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
            sess.send_queue
                .announce_group_change(&auth_ws, unauth.as_deref(), tid, None, &[])
                .await;
            events.on_data_changed();
            Some(tid)
        });
        Ok(created)
    }

    pub fn rename_group(&self, thread_id: i64, name: &str) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let name = name.to_owned();
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await
                && let Ok((signed, former)) = sess
                    .directory
                    .change_group_title(&auth_ws, thread_id, &name)
                    .await
            {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .announce_group_change(
                        &auth_ws,
                        unauth.as_deref(),
                        thread_id,
                        Some(signed),
                        &former,
                    )
                    .await;
                events.on_data_changed();
            }
        });
    }

    pub fn add_group_member(&self, thread_id: i64, contact_id: i64) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await
                && let Ok((signed, former)) = sess
                    .directory
                    .add_group_member(&auth_ws, thread_id, contact_id)
                    .await
            {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .announce_group_change(
                        &auth_ws,
                        unauth.as_deref(),
                        thread_id,
                        Some(signed),
                        &former,
                    )
                    .await;
                events.on_data_changed();
            }
        });
    }

    pub fn remove_group_member(&self, thread_id: i64, member_id: i64) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await
                && let Ok((signed, former)) = sess
                    .directory
                    .remove_group_member(&auth_ws, thread_id, member_id)
                    .await
            {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .announce_group_change(
                        &auth_ws,
                        unauth.as_deref(),
                        thread_id,
                        Some(signed),
                        &former,
                    )
                    .await;
                events.on_data_changed();
            }
        });
    }

    pub fn leave_group(&self, thread_id: i64) {
        let Some(sess) = self.running_session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        let events = Arc::clone(&self.events);
        self.runtime.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await
                && let Ok((signed, former)) = sess.directory.leave_group(&auth_ws, thread_id).await
            {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .announce_group_change(
                        &auth_ws,
                        unauth.as_deref(),
                        thread_id,
                        Some(signed),
                        &former,
                    )
                    .await;
                let _ = sess.processor.note(thread_id, "You left the group");
                events.on_data_changed();
            }
        });
    }

    // --- Linking & Primary Device Promotion ---

    pub fn start_linking(&self, device_name: &str) {
        let mut slot = self.link_task.lock().unwrap();
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let transport = Arc::clone(&self.transport);
        let store = self.store.clone();
        let events = Arc::clone(&self.events);
        let name = device_name.to_owned();
        *slot = Some(self.runtime.spawn(async move {
            linking::link_secondary_device(&transport, &store, &name, |state| {
                events.on_link_state(state);
            })
            .await;
        }));
    }

    pub fn cancel_linking(&self) {
        if let Some(handle) = self.link_task.lock().unwrap().take() {
            handle.abort();
        }
    }

    /// Promotes this linked device to device 1 (primary). Returns `None` on success or `Some(reason)`.
    pub fn become_main_device(&self) -> Option<String> {
        let transport = Arc::clone(&self.transport);
        let store = self.store.clone();
        self.runtime
            .block_on(async move { registration::promote_to_primary(transport, &store).await })
            .err()
    }

    /// Lists other devices attached to this account, or `None` if disconnected / server error.
    pub fn linked_devices(&self) -> Option<Vec<linking::LinkedDeviceInfo>> {
        let sess = self.running_session()?;
        let store = self.store.clone();
        self.runtime.block_on(async move {
            let auth_ws = sess.receive_loop.active_connection().await?;
            linking::list_linked_devices(&auth_ws, &store).await.ok()
        })
    }

    /// Removes another device from this account (only allowed from device 1).
    pub fn remove_linked_device(&self, device_id: i32) -> bool {
        let Some(sess) = self.running_session() else {
            return false;
        };
        let store = self.store.clone();
        self.runtime.block_on(async move {
            let Some(auth_ws) = sess.receive_loop.active_connection().await else {
                return false;
            };
            linking::unlink_device(&auth_ws, &store, device_id)
                .await
                .unwrap_or(false)
        })
    }

    /// Links another device (such as Signal Desktop) from this primary device using a scanned QR URI.
    pub fn link_other_device(&self, qr_text: &str) -> linking::LinkDeviceOutcome {
        let Some(sess) = self.running_session() else {
            return linking::LinkDeviceOutcome::NotConnected;
        };
        let store = self.store.clone();
        let qr = qr_text.to_owned();
        self.runtime.block_on(async move {
            let Some(auth_ws) = sess.receive_loop.active_connection().await else {
                return linking::LinkDeviceOutcome::NotConnected;
            };
            let outcome = linking::link_other_device(&auth_ws, &store, &qr).await;
            if outcome == linking::LinkDeviceOutcome::Linked {
                sess.send_queue.clear_no_linked_devices_cache();
            }
            outcome
        })
    }

    // --- RingRTC Calling Bridge ---

    pub fn call_peer_for_thread(&self, thread_id: i64) -> Result<Option<CallPeerInfo>> {
        self.store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let Some(thread) = dao.thread(thread_id)? else {
                    return Ok(None);
                };
                let Some(rid) = thread.recipient_id else {
                    return Ok(None);
                };
                let Some(rec) = dao.recipient(rid)? else {
                    return Ok(None);
                };
                let Some(aci) = rec.aci else {
                    return Ok(None);
                };
                let name = rec
                    .name
                    .or(rec.profile_name)
                    .or(rec.e164)
                    .unwrap_or_else(|| "Unknown".to_owned());
                Ok(Some(CallPeerInfo {
                    aci,
                    thread_id,
                    name,
                    blocked: thread.blocked,
                }))
            })
            .map_err(Into::into)
    }

    pub fn call_peer_for_aci(&self, aci: &str) -> Result<Option<CallPeerInfo>> {
        self.store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let Some(rec) = dao.recipient_by_aci(aci)? else {
                    return Ok(None);
                };
                let Some(thread) = dao.thread_by_recipient(rec.id)? else {
                    return Ok(None);
                };
                let name = rec
                    .name
                    .or(rec.profile_name)
                    .or(rec.e164)
                    .unwrap_or_else(|| "Unknown".to_owned());
                Ok(Some(CallPeerInfo {
                    aci: aci.to_owned(),
                    thread_id: thread.id,
                    name,
                    blocked: thread.blocked,
                }))
            })
            .map_err(Into::into)
    }

    pub fn call_identity_keys(&self, remote_aci: &str) -> Result<Option<CallIdentityKeys>> {
        peer_call_keys(&self.store, remote_aci)
    }

    pub fn fetch_turn_servers(&self) -> Result<Vec<TurnServerInfo>> {
        let Some(sess) = self.running_session() else {
            return Err(CoreError::Signal(SignalError::Config("not connected")));
        };
        self.runtime.block_on(async move {
            let auth_ws = sess
                .receive_loop
                .active_connection()
                .await
                .ok_or(SignalError::Config("no active connection"))?;
            fetch_turn_servers(&auth_ws).await
        })
    }

    pub fn send_call_signaling(&self, remote_aci: &str, msg: OutgoingCallMessage) -> bool {
        let Some(sess) = self.running_session() else {
            return false;
        };
        let remote_aci = remote_aci.to_owned();
        let transport = Arc::clone(&self.transport);
        self.runtime.block_on(async move {
            let Some(auth_ws) = sess.receive_loop.active_connection().await else {
                return false;
            };
            let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
            send_call_signaling(
                &sess.send_queue,
                &auth_ws,
                unauth.as_deref(),
                &remote_aci,
                msg,
            )
            .await
        })
    }
}

/// Connects an unauthenticated Signal WebSocket via `libsignal-net` (BoringSSL hybrid PQ TLS 1.3),
/// inspects connection info, and disconnects cleanly. Used by the on-device `Spike` checks screen.
pub fn run_live_connect_check() -> Result<String> {
    let transport = SignalTransport::production()?;
    let rt = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| SignalError::Config("failed to create tokio runtime"))?;
    rt.block_on(async move {
        let (conn, _events) =
            tokio::time::timeout(Duration::from_secs(30), transport.connect_unauthenticated())
                .await
                .map_err(|_| SignalError::Transport("unauth connect timed out".into()))??;
        let info = format!("{:?}", conn.connection_info());
        let _ = tokio::time::timeout(Duration::from_secs(10), conn.disconnect()).await;
        Ok(format!("connected: {info}"))
    })
}

// --- Internal BridgeSink & Helpers ---

struct EngineBridgeSink {
    store: StillStore,
    transport: Arc<SignalTransport>,
    attachments_dir: PathBuf,
    events: Arc<dyn EngineEventSink>,
    runtime_handle: tokio::runtime::Handle,
    session_slot: Arc<StdMutex<Option<Weak<RunningSession>>>>,
    legacy_db_pending_purge: Arc<StdMutex<Option<PathBuf>>>,
    last_prekey_check_ms: AtomicI64,
    prekey_loop_started: StdMutex<bool>,
}

impl EngineBridgeSink {
    fn session(&self) -> Option<Arc<RunningSession>> {
        self.session_slot
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

impl EventSink for EngineBridgeSink {
    fn on_connection_state(&self, state: ConnectionState) {
        self.events.on_connection_state(state.label().to_owned());
        if state == ConnectionState::Connected {
            let legacy_slot = Arc::clone(&self.legacy_db_pending_purge);
            let store = self.store.clone();
            let att_dir = self.attachments_dir.clone();
            self.runtime_handle.spawn_blocking(move || {
                purge_legacy_db_slot(&legacy_slot);
                migrate_legacy_attachments(&store, &att_dir);
            });
            if let Some(sess) = self.session() {
                sess.send_notify.notify_one();
                // Wall-clock prekey check (survives Android Doze pausing monotonic timers).
                const PREKEY_CHECK_INTERVAL_MS: i64 = 12 * 3600 * 1000;
                let now = now_millis();
                let last = self.last_prekey_check_ms.load(Ordering::Relaxed);
                if last > 0 && now.saturating_sub(last) >= PREKEY_CHECK_INTERVAL_MS {
                    self.last_prekey_check_ms.store(now, Ordering::Relaxed);
                    let store = self.store.clone();
                    let sess = Arc::clone(&sess);
                    self.runtime_handle.spawn(async move {
                        if let Some(auth_ws) = sess.receive_loop.active_connection().await
                            && let Err(e) = PreKeyManager::new(store)
                                .refresh_if_necessary(&auth_ws)
                                .await
                        {
                            log::warn!("prekey refresh failed: {e}");
                        }
                    });
                }
            }
        } else if state == ConnectionState::Disconnected
            && let Some(sess) = self.session()
        {
            let unauth_slot = Arc::clone(&sess.unauth_ws);
            self.runtime_handle.spawn(async move {
                evict_unauth_ws(&unauth_slot).await;
            });
        }
    }

    fn on_caught_up(&self) {
        let Some(sess) = self.session() else {
            return;
        };
        let events = Arc::clone(&self.events);
        self.runtime_handle.spawn({
            let sess = Arc::clone(&sess);
            async move {
                if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                    let _ = sess
                        .directory
                        .request_contacts_if_due(&sess.send_queue, &auth_ws)
                        .await;
                    sess.directory.refresh(&auth_ws).await;
                    events.on_data_changed();
                }
            }
        });

        let mut started = self.prekey_loop_started.lock().unwrap();
        if !*started {
            *started = true;
            self.last_prekey_check_ms
                .store(now_millis(), Ordering::Relaxed);
            let store = self.store.clone();
            let sess = Arc::clone(&sess);
            let mut rx = sess.stop_rx.clone();
            self.runtime_handle.spawn(async move {
                let manager = PreKeyManager::new(store);
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    let wait = if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                        if let Err(e) = manager.refresh_if_necessary(&auth_ws).await {
                            log::warn!("prekey refresh failed: {e}");
                            Duration::from_secs(300)
                        } else {
                            Duration::from_secs(12 * 3600)
                        }
                    } else {
                        Duration::from_secs(60)
                    };
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = rx.changed() => break,
                    }
                }
            });
        }
    }

    fn on_new_message(&self, msg: NewMessage) {
        self.events.on_data_changed();
        if let Ok(settings) = read_settings(&self.store)
            && settings.notifications
            && let Ok(Some((thread, sender))) = self.store.with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let Some(t) = dao.thread(msg.thread_id)? else {
                    return Ok(None);
                };
                if t.muted {
                    return Ok(None);
                }
                let sender = dao
                    .last_sender_name(msg.thread_id)?
                    .unwrap_or_else(|| "Unknown contact".to_owned());
                Ok(Some((t, sender)))
            })
        {
            let is_group = thread.group_id.is_some();
            let title = if is_group {
                thread.title.unwrap_or_else(|| "Group".to_owned())
            } else {
                sender.clone()
            };
            self.events.on_new_message(MessageNotification {
                thread_id: msg.thread_id,
                title,
                sender,
                is_group,
                body: msg.body,
                time_ms: now_millis(),
                preview_mode: settings.preview,
            });
        }

        if let Some(sess) = self.session() {
            let events = Arc::clone(&self.events);
            self.runtime_handle.spawn(async move {
                if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                    sess.directory.refresh(&auth_ws).await;
                    events.on_data_changed();
                }
            });
        }
    }

    fn on_read_elsewhere(&self, thread_id: i64) {
        if let Some(sess) = self.session() {
            sess.expiry_notify.notify_one();
        }
        self.events.on_read_elsewhere(thread_id);
        self.events.on_data_changed();
    }

    fn on_typing(&self, thread_id: i64, started: bool) {
        self.events.on_typing(thread_id, started);
    }

    fn on_undecryptable(&self, info: UndecryptableEnvelope) {
        let Some(sess) = self.session() else {
            return;
        };
        self.runtime_handle.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                sess.send_queue.request_resend(&auth_ws, &info).await;
            }
        });
    }

    fn on_delivered(&self, sender_aci: String, sent_at: i64) {
        let Some(sess) = self.session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        self.runtime_handle.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .send_delivered(&auth_ws, unauth.as_deref(), &sender_aci, sent_at)
                    .await;
            }
        });
    }

    fn on_call_signaling(&self, call: IncomingCallSignaling) {
        if let Ok(decoded) = decode_call_signaling(&call) {
            self.events.on_incoming_call(decoded);
        }
    }

    fn on_resend_request(
        &self,
        sender_aci: String,
        device_id: u32,
        decryption_error_proto: Vec<u8>,
    ) {
        let Some(sess) = self.session() else {
            return;
        };
        let transport = Arc::clone(&self.transport);
        self.runtime_handle.spawn(async move {
            if let Some(auth_ws) = sess.receive_loop.active_connection().await {
                let unauth = get_or_connect_unauth(&transport, &sess.unauth_ws).await;
                sess.send_queue
                    .answer_resend_request(
                        &auth_ws,
                        unauth.as_deref(),
                        &sender_aci,
                        device_id,
                        &decryption_error_proto,
                    )
                    .await;
            }
        });
    }

    fn on_contacts_sync(&self, attachment_pointer_proto: Vec<u8>) {
        let Some(sess) = self.session() else {
            return;
        };
        let events = Arc::clone(&self.events);
        self.runtime_handle.spawn(async move {
            if sess
                .directory
                .import_contacts_attachment(&attachment_pointer_proto)
                .await
                .is_ok()
            {
                events.on_data_changed();
            }
        });
    }

    fn on_messages_filed(&self) {
        self.events.on_data_changed();
        let Some(sess) = self.session() else {
            return;
        };
        sess.expiry_notify.notify_one();
        let events = Arc::clone(&self.events);
        self.runtime_handle.spawn(async move {
            if sess.attachments.fetch_new().await.unwrap_or(0) > 0 {
                events.on_data_changed();
            }
        });
    }
}

async fn evict_unauth_ws(slot: &Arc<AsyncMutex<Option<Arc<ChatConnection>>>>) {
    let conn = slot.lock().await.take();
    if let Some(conn) = conn {
        conn.disconnect().await;
    }
}

async fn get_or_connect_unauth(
    transport: &SignalTransport,
    slot: &Arc<AsyncMutex<Option<Arc<ChatConnection>>>>,
) -> Option<Arc<ChatConnection>> {
    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref() {
        return Some(Arc::clone(existing));
    }
    match tokio::time::timeout(Duration::from_secs(15), transport.connect_unauthenticated()).await {
        Ok(Ok((conn, mut events))) => {
            let conn = Arc::new(conn);
            *guard = Some(Arc::clone(&conn));
            let watched = Arc::clone(&conn);
            let slot_clone = Arc::clone(slot);
            tokio::spawn(async move {
                while let Some(evt) = events.recv().await {
                    if matches!(evt, ServerEvent::Stopped(_)) {
                        break;
                    }
                }
                let mut g = slot_clone.lock().await;
                if g.as_ref().is_some_and(|c| Arc::ptr_eq(c, &watched)) {
                    *g = None;
                }
            });
            Some(conn)
        }
        _ => None,
    }
}

fn decode_call_signaling(call: &IncomingCallSignaling) -> Result<DecodedCallSignaling> {
    let msg = CallMessage::decode(call.call_message_proto.as_slice()).map_err(SignalError::from)?;
    let offer = msg.offer.and_then(|o| {
        Some(DecodedCallOffer {
            call_id: o.id? as i64,
            video: o.r#type == Some(call_message::offer::Type::OfferVideoCall as i32),
            opaque: o.opaque?,
        })
    });
    let answer = msg.answer.and_then(|a| {
        Some(DecodedCallAnswer {
            call_id: a.id? as i64,
            opaque: a.opaque?,
        })
    });
    let ice_updates = msg
        .ice_update
        .into_iter()
        .filter_map(|u| {
            Some(DecodedCallIceUpdate {
                call_id: u.id? as i64,
                opaque: u.opaque?,
            })
        })
        .collect();
    let hangup = msg.hangup.and_then(|h| {
        let kind = match h.r#type {
            Some(x) if x == call_message::hangup::Type::HangupAccepted as i32 => {
                CallHangupKind::Accepted
            }
            Some(x) if x == call_message::hangup::Type::HangupDeclined as i32 => {
                CallHangupKind::Declined
            }
            Some(x) if x == call_message::hangup::Type::HangupBusy as i32 => CallHangupKind::Busy,
            Some(x) if x == call_message::hangup::Type::HangupNeedPermission as i32 => {
                CallHangupKind::NeedPermission
            }
            _ => CallHangupKind::Normal,
        };
        Some(DecodedCallHangup {
            call_id: h.id? as i64,
            kind,
            device_id: h.device_id.unwrap_or(0) as i32,
        })
    });
    let busy_call_id = msg.busy.and_then(|b| b.id).map(|id| id as i64);

    Ok(DecodedCallSignaling {
        sender_aci: call.sender_aci.clone(),
        sender_device_id: call.sender_device_id as i32,
        age_seconds: call.age_seconds as i64,
        offer,
        answer,
        ice_updates,
        hangup,
        busy_call_id,
    })
}

fn read_settings(store: &StillStore) -> Result<AppSettings> {
    store
        .with_conn(|conn| {
            let acct = AccountDao::new(conn);
            let rr = acct
                .get_string(keys::SETTING_READ_RECEIPTS)?
                .or(acct.get_string(keys::READ_RECEIPTS)?)
                .as_deref()
                == Some("true");
            let typing = acct.get_string(keys::SETTING_TYPING)?.as_deref() != Some("false");
            let notifications = acct.get_string(SETTING_NOTIFICATIONS)?.as_deref() != Some("false");
            let preview = acct.get_i64(SETTING_PREVIEW)?.unwrap_or(0).clamp(0, 2) as i32;
            let enter_sends = acct.get_string(SETTING_ENTER_SENDS)?.as_deref() == Some("true");
            let large_text = acct.get_string(SETTING_LARGE_TEXT)?.as_deref() == Some("true");
            Ok(AppSettings {
                read_receipts: rr,
                typing_indicators: typing,
                notifications,
                preview,
                enter_sends,
                large_text,
            })
        })
        .map_err(Into::into)
}

fn map_thread_summary(row: ThreadListRow, self_aci: Option<&str>) -> ThreadSummary {
    let is_self = row.aci.is_some() && row.aci.as_deref() == self_aci;
    let is_group = row.group_id.is_some();
    let title = if is_group {
        row.title.unwrap_or_else(|| "Group".to_owned())
    } else if is_self {
        "Note to Self".to_owned()
    } else {
        row.name
            .or(row.e164)
            .unwrap_or_else(|| "Unknown contact".to_owned())
    };
    ThreadSummary {
        id: row.id,
        title,
        snippet: row.snippet.unwrap_or_default(),
        time: row.last_message_at,
        unread: row.unread,
        is_group,
        is_self,
        expire_timer: row.expire_timer,
        can_edit: row.can_edit,
        muted: row.muted,
        pinned: row.pinned,
        blocked: row.blocked,
        archived: row.archived,
    }
}

fn purge_legacy_db_slot(slot: &StdMutex<Option<PathBuf>>) {
    let Some(legacy) = slot.lock().unwrap().take() else {
        return;
    };
    if legacy.exists() {
        let _ = std::fs::remove_file(&legacy);
        let _ = std::fs::remove_file(format!("{}-wal", legacy.display()));
        let _ = std::fs::remove_file(format!("{}-shm", legacy.display()));
        let _ = std::fs::remove_file(format!("{}-journal", legacy.display()));
        log::info!("Purged legacy plaintext database after live Signal authentication");
    }
}

fn migrate_legacy_attachments(store: &StillStore, attachments_dir: &Path) {
    let Ok(rows) = store.with_conn(|c| ChatDao::new(c).non_vault_attachments()) else {
        return;
    };
    if rows.is_empty() {
        return;
    }
    let vault = store.attachment_vault();
    let mut migrated = 0usize;
    for row in rows {
        let Some(old_path_str) = row.local_path.as_deref() else {
            continue;
        };
        let old_path = Path::new(old_path_str);
        if !old_path.exists() {
            continue;
        }
        let new_path = attachments_dir.join(format!("mig-{}.stla", row.id));
        if vault.encrypt_file(old_path, &new_path).is_ok() {
            let new_str = new_path.to_string_lossy().into_owned();
            if store
                .with_conn(|c| ChatDao::new(c).set_attachment_path(row.id, &new_str))
                .is_ok()
            {
                let _ = std::fs::remove_file(old_path);
                migrated += 1;
            } else {
                let _ = std::fs::remove_file(&new_path);
            }
        }
    }
    if migrated > 0 {
        log::info!("Encrypted {migrated} legacy plaintext attachments into AttachmentVault");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use libsignal_core::Aci;
    use libsignal_protocol::IdentityKeyPair;
    use still_store::schema::ensure_schema;

    use crate::platform::DesktopPower;

    struct CountingSink {
        data_changes: AtomicUsize,
    }

    impl EngineEventSink for CountingSink {
        fn on_data_changed(&self) {
            self.data_changes.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn engine_migrates_legacy_room_v12_db_and_attachments_and_serves_full_api() {
        let mut rng = rand::rng();
        let suffix: u64 = rand::Rng::random(&mut rng);
        let dir = std::env::temp_dir().join(format!("still-engine-test-{suffix}"));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_db = dir.join("still.db");
        let enc_db = dir.join("still-pq.db");
        let att_dir = dir.join("attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let legacy_att = att_dir.join("legacy-photo.jpg");
        std::fs::write(&legacy_att, b"JPEG_PLAINTEXT_BYTES").unwrap();

        let self_aci = Aci::from_uuid_bytes([0x11; 16]);
        let peer_aci = Aci::from_uuid_bytes([0x22; 16]);
        let self_id = IdentityKeyPair::generate(&mut rng);
        let peer_id = IdentityKeyPair::generate(&mut rng);

        // Seed a realistic plaintext Room v12 SQLite DB (exactly as Android Room creates it).
        {
            let conn = rusqlite::Connection::open(&legacy_db).unwrap();
            ensure_schema(&conn).unwrap();
            conn.execute(
                "INSERT INTO key_value (`key`, value) VALUES (?1, ?2)",
                rusqlite::params![keys::ACI, self_aci.service_id_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO key_value (`key`, value) VALUES (?1, ?2)",
                rusqlite::params![keys::NUMBER, "+15550001111"],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO key_value (`key`, value) VALUES (?1, ?2)",
                rusqlite::params![keys::DEVICE_ID, "1"],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO key_value (`key`, value) VALUES (?1, ?2)",
                rusqlite::params![
                    keys::ACI_IDENTITY_PUBLIC,
                    BASE64.encode(self_id.identity_key().serialize())
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO key_value (`key`, value) VALUES (?1, ?2)",
                rusqlite::params![
                    keys::ACI_IDENTITY_PRIVATE,
                    BASE64.encode(self_id.private_key().serialize())
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO identity (account, address, identityKey, addedAt, trust) VALUES (0, ?1, ?2, 100, 0)",
                rusqlite::params![
                    peer_aci.service_id_string(),
                    peer_id.identity_key().serialize().as_ref()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO recipient (aci, e164, name, profileFetchedAt, expireTimerVersion) VALUES (?1, '+15550002222', 'Ada Lovelace', 0, 0)",
                rusqlite::params![peer_aci.service_id_string()],
            )
            .unwrap();
            let rid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO thread (recipientId, lastMessageAt, snippet, unread, expireTimer, groupRevision, canEdit, muted, pinned, blocked, archived)
                 VALUES (?1, 1700000000000, 'Hello Ada', 1, 0, -1, 0, 0, 1, 0, 0)",
                [rid],
            )
            .unwrap();
            let tid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO message (threadId, senderId, sentAt, receivedAt, body, attachmentCount, status, expiresIn, unread, edited, kind)
                 VALUES (?1, ?2, 1700000000000, 1700000000000, 'Hello Ada', 1, 1, 0, 1, 0, 0)",
                rusqlite::params![tid, rid],
            )
            .unwrap();
            let mid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO attachment (messageId, contentType, fileName, size, voiceNote, localPath)
                 VALUES (?1, 'image/jpeg', 'pic.jpg', 20, 0, ?2)",
                rusqlite::params![mid, legacy_att.to_string_lossy().as_ref()],
            )
            .unwrap();
        }
        assert!(is_plaintext_sqlite(&legacy_db));

        let sink = Arc::new(CountingSink {
            data_changes: AtomicUsize::new(0),
        });
        let key = [0xABu8; 32];
        let engine = StillEngine::open_or_migrate(
            &enc_db,
            Some(&legacy_db),
            &att_dir,
            &key,
            Arc::new(DesktopPower),
            sink.clone(),
        )
        .expect("open_or_migrate");

        // Legacy plaintext DB is retained until live Signal auth (`purge_legacy_plaintext`),
        // while legacy plaintext attachment is immediately vaulted and removed.
        assert!(legacy_db.exists());
        engine.purge_legacy_plaintext();
        assert!(!legacy_db.exists());
        assert!(!legacy_att.exists());
        assert!(enc_db.exists());
        assert!(!is_plaintext_sqlite(&enc_db));

        let acct = engine.account_info().unwrap().expect("linked account");
        assert_eq!(acct.number.as_deref(), Some("+15550001111"));
        assert_eq!(acct.device_id, 1);

        let threads = engine.threads(false).unwrap();
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].title, "Ada Lovelace");
        assert!(threads[0].pinned);
        assert_eq!(threads[0].unread, 1);
        let tid = threads[0].id;

        // Legacy attachment was re-encrypted into .stla and decrypts cleanly back to original bytes.
        let msgs = engine.messages(tid, 60).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].attachments.len(), 1);
        let enc_att_path = msgs[0].attachments[0].path.as_deref().unwrap();
        assert!(enc_att_path.ends_with(".stla"));
        assert_ne!(
            std::fs::read(enc_att_path).unwrap(),
            b"JPEG_PLAINTEXT_BYTES"
        );
        assert_eq!(
            engine.read_attachment_bytes(enc_att_path).unwrap(),
            b"JPEG_PLAINTEXT_BYTES"
        );

        // Safety number (60 digits) computed via libsignal-protocol.
        let sn = engine.safety_number(tid).unwrap().expect("safety number");
        assert_eq!(sn.len(), 60);
        assert!(sn.chars().all(|c| c.is_ascii_digit()));

        // Search, settings, send_text, send_file (encrypts & deletes source), mark_read, archive.
        assert_eq!(engine.search("Ada").unwrap().len(), 1);
        let mut settings = engine.settings().unwrap();
        settings.large_text = true;
        settings.preview = 2;
        engine.update_settings(settings.clone()).unwrap();
        assert_eq!(engine.settings().unwrap(), settings);

        engine.send_text(tid, "Reply text", None).unwrap();
        let tmp_send = dir.join("picked.txt");
        std::fs::write(&tmp_send, b"SECRET_DOC").unwrap();
        engine
            .send_file(
                tid,
                tmp_send.to_str().unwrap(),
                "text/plain",
                Some("note.txt"),
                false,
            )
            .unwrap();
        assert!(
            !tmp_send.exists(),
            "plaintext source file must be removed after vaulting"
        );

        let msgs_after = engine.messages(tid, 60).unwrap();
        assert_eq!(msgs_after.len(), 3);
        let sent_file_path = msgs_after[2].attachments[0].path.as_deref().unwrap();
        assert!(sent_file_path.ends_with(".stla"));
        assert_eq!(
            engine.read_attachment_bytes(sent_file_path).unwrap(),
            b"SECRET_DOC"
        );

        engine.mark_read(tid).unwrap();
        assert_eq!(engine.thread(tid).unwrap().unwrap().unread, 0);
        engine.set_archived(tid, true).unwrap();
        assert_eq!(engine.archived_count().unwrap(), 1);
        assert!(sink.data_changes.load(Ordering::Relaxed) >= 3);

        engine.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
