//! Authenticated WebSocket receive loop, Doze-aware keep-alive monitor, persist-before-ack
//! envelope cache, and decrypted message dispatch.
//!
//! Port of Kotlin `ReceiveLoop.kt` + `WebSocketHealthMonitor` from `SignalDependencies.kt`.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::StatusCode;
use libsignal_core::{Aci, DeviceId, Pni, ServiceId};
use libsignal_net::chat::server_requests::{DisconnectCause, ServerEvent};
use libsignal_net::chat::{ChatConnection, SendError};
use libsignal_protocol::{
    CiphertextMessageType, ProtocolAddress, PublicKey, SenderKeyDistributionMessage,
    process_sender_key_distribution_message,
};
use prost::Message as _;
use still_signal::SignalError;
use still_signal::cipher::{
    DecryptedEnvelope, decrypt_envelope, is_resendable_protocol_error, parse_aci, parse_pni,
};
use still_signal::env::unidentified_sender_trust_roots;
use still_signal::proto::signalservice::{
    Content, Envelope, content, envelope, sync_message, typing_message,
};
use still_signal::transport::SignalTransport;
use still_store::account::AccountDao;
use still_store::chats::{ChatDao, EnvelopeDao};
use still_store::{AccountKind, StillStore};
use tokio::sync::{Notify, RwLock, watch};
use zeroize::Zeroizing;

use crate::Result;
use crate::platform::{
    ConnectionState, EventSink, IncomingCallSignaling, PlatformPower, WakeLockGuard,
};
use crate::processor::EnvelopeProcessor;

const KEEP_ALIVE_ACTIVE_MS: u64 = 30_000;
const KEEP_ALIVE_SLEEP_MS: u64 = 240_000;
const KEEP_ALIVE_TIMEOUT_MS: u64 = 20_000;
const INCOMING_WAKELOCK_MS: u64 = 30_000;

/// Credentials and dependencies driving the persistent authenticated Signal chat loop.
pub struct ReceiveLoop {
    transport: Arc<SignalTransport>,
    store: StillStore,
    processor: Arc<EnvelopeProcessor>,
    power: Arc<dyn PlatformPower>,
    events: Arc<dyn EventSink>,
    aci: Aci,
    pni: Option<Pni>,
    e164: Option<String>,
    device_id: DeviceId,
    password: Zeroizing<String>,
    trust_roots: Vec<PublicKey>,
    active_ws: Arc<RwLock<Option<Arc<ChatConnection>>>>,
    network_notify: Arc<Notify>,
}

impl ReceiveLoop {
    /// Constructs a [`ReceiveLoop`] from a linked [`StillStore`].
    pub fn from_store(
        transport: Arc<SignalTransport>,
        store: StillStore,
        processor: Arc<EnvelopeProcessor>,
        power: Arc<dyn PlatformPower>,
        events: Arc<dyn EventSink>,
    ) -> Result<Self> {
        let (aci_str, pni_str, e164, dev_u32, password) = store.with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((
                acct.aci()?,
                acct.pni()?,
                acct.number()?,
                acct.device_id()?,
                acct.password()?,
            ))
        })?;
        let aci = parse_aci(aci_str.as_deref(), None)
            .ok_or(SignalError::Config("store missing linked ACI"))?;
        let pni = parse_pni(pni_str.as_deref(), None);
        let dev_u8 =
            u8::try_from(dev_u32).map_err(|_| SignalError::Config("device_id out of range"))?;
        let device_id =
            DeviceId::new(dev_u8).map_err(|_| SignalError::Config("invalid device_id"))?;
        let password = password.ok_or(SignalError::Config("store missing password"))?;
        let trust_roots = unidentified_sender_trust_roots()?;

        Ok(Self {
            transport,
            store,
            processor,
            power,
            events,
            aci,
            pni,
            e164,
            device_id,
            password,
            trust_roots,
            active_ws: Arc::new(RwLock::new(None)),
            network_notify: Arc::new(Notify::new()),
        })
    }

    /// Cancels any reconnect backoff sleep and resets backoff after an OS network transition.
    pub fn notify_network_changed(&self) {
        self.network_notify.notify_one();
    }

    /// Overrides the Sealed Sender trust roots (used by offline unit tests with ephemeral test keys).
    pub fn with_trust_roots(mut self, trust_roots: Vec<PublicKey>) -> Self {
        self.trust_roots = trust_roots;
        self
    }

    /// Returns a handle to the currently connected authenticated [`ChatConnection`], if any.
    pub async fn active_connection(&self) -> Option<Arc<ChatConnection>> {
        self.active_ws.read().await.clone()
    }

    /// Runs the authenticated WebSocket receive loop with exponential reconnect backoff and
    /// screen/Doze-aware keep-alives until `stop_rx` becomes `true` or Signal rejects auth/version.
    pub async fn run(&self, mut stop_rx: watch::Receiver<bool>) {
        let mut caught_up = false;
        let mut backoff: u32 = 0;

        // Always drain any envelopes persisted before a previous crash/restart first.
        if let Err(e) = self.drain_cache().await {
            log::warn!("Initial envelope cache drain error: {e}");
        }

        while !*stop_rx.borrow() {
            self.events.on_connection_state(ConnectionState::Connecting);

            let (conn, mut server_events) = match self
                .transport
                .connect_authenticated(self.aci, self.device_id, self.password.clone())
                .await
            {
                Ok(pair) => pair,
                Err(SignalError::AuthFailed) => {
                    log::warn!("Signal rejected credentials; stopping receive loop");
                    self.events.on_connection_state(ConnectionState::AuthFailed);
                    return;
                }
                Err(SignalError::ClientDeprecated) => {
                    log::warn!("Signal rejected client version; stopping receive loop");
                    self.events
                        .on_connection_state(ConnectionState::ClientDeprecated);
                    return;
                }
                Err(SignalError::RateLimited(wait)) => {
                    self.events
                        .on_connection_state(ConnectionState::Disconnected);
                    let wait = wait.clamp(Duration::from_secs(5), Duration::from_secs(3600));
                    log::warn!("Chat connect rate-limited; retrying in {}s", wait.as_secs());
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = stop_rx.changed() => break,
                    }
                    continue;
                }
                Err(e) => {
                    self.events
                        .on_connection_state(ConnectionState::Disconnected);
                    let wait_ms = 100u64 << backoff.min(9);
                    backoff = backoff.saturating_add(1);
                    log::warn!("Chat connect failed ({e}); retrying in {wait_ms} ms");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                        _ = self.network_notify.notified() => {
                            backoff = 0;
                        }
                        _ = stop_rx.changed() => break,
                    }
                    continue;
                }
            };

            let connected_at = std::time::Instant::now();
            let conn = Arc::new(conn);
            *self.active_ws.write().await = Some(Arc::clone(&conn));
            self.events.on_connection_state(ConnectionState::Connected);

            let (ka_stop_tx, ka_stop_rx) = watch::channel(false);
            let ka_handle = tokio::spawn(run_keepalive_monitor(
                Arc::clone(&conn),
                Arc::clone(&self.power),
                ka_stop_rx,
            ));

            let mut fatal_auth = false;
            let mut connected_elsewhere = false;

            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    maybe_evt = server_events.recv() => {
                        let Some(evt) = maybe_evt else {
                            break;
                        };
                        match evt {
                            ServerEvent::IncomingMessage {
                                envelope,
                                server_delivery_timestamp,
                                send_ack,
                                ..
                            } => {
                                // Stay awake while the envelope is persisted, acked, decrypted, and announced.
                                let _wl = WakeLockGuard::acquire(self.power.as_ref(), INCOMING_WAKELOCK_MS);
                                let delivered_ms = server_delivery_timestamp.epoch_millis() as i64;
                                match self.enqueue_envelope(&envelope, delivered_ms) {
                                    Ok(_) => {
                                        if let Err(e) = send_ack(StatusCode::OK) {
                                            log::warn!("Envelope ack failed: {e}");
                                        }
                                        if let Err(e) = self.drain_cache().await {
                                            log::warn!("Envelope drain error: {e}");
                                        }
                                    }
                                    Err(e) => {
                                        log::error!("Failed to persist incoming envelope before ack: {e}");
                                    }
                                }
                            }
                            ServerEvent::QueueEmpty => {
                                backoff = 0;
                                if !caught_up {
                                    caught_up = true;
                                    self.events.on_caught_up();
                                }
                            }
                            ServerEvent::Stopped(cause) => {
                                log::warn!("Authenticated socket stopped: {cause:?}");
                                if matches!(
                                    cause,
                                    DisconnectCause::Error(SendError::ConnectionInvalidated)
                                ) {
                                    fatal_auth = true;
                                } else if matches!(
                                    cause,
                                    DisconnectCause::Error(SendError::ConnectedElsewhere)
                                ) {
                                    connected_elsewhere = true;
                                }
                                break;
                            }
                            ServerEvent::ServerTimestamp(_) | ServerEvent::Alerts(_) => {}
                        }
                    }
                }
            }

            let _ = ka_stop_tx.send(true);
            self.power.cancel_sleep();
            ka_handle.abort();
            *self.active_ws.write().await = None;
            conn.disconnect().await;

            if fatal_auth {
                self.events.on_connection_state(ConnectionState::AuthFailed);
                return;
            }
            if *stop_rx.borrow() {
                break;
            }
            self.events
                .on_connection_state(ConnectionState::Disconnected);
            if connected_at.elapsed() >= Duration::from_secs(10) && !connected_elsewhere {
                backoff = 0;
            }
            let wait_ms = if connected_elsewhere {
                30_000u64
            } else {
                100u64 << backoff.min(9)
            };
            backoff = backoff.saturating_add(1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                _ = self.network_notify.notified() => {
                    backoff = 0;
                }
                _ = stop_rx.changed() => break,
            }
        }

        self.events
            .on_connection_state(ConnectionState::Disconnected);
    }

    /// Persists a raw protobuf `Envelope` into `envelope_cache` before acknowledging it.
    pub fn enqueue_envelope(
        &self,
        raw_envelope: &[u8],
        server_delivered_timestamp_ms: i64,
    ) -> Result<i64> {
        Ok(self.store.with_conn(|conn| {
            EnvelopeDao::new(conn).put(raw_envelope, server_delivered_timestamp_ms)
        })?)
    }

    /// Drains all cached envelopes from `envelope_cache`, decrypting and filing each one.
    /// Returns the number of cached rows processed.
    pub async fn drain_cache(&self) -> Result<usize> {
        let mut total = 0usize;
        let mut filed = false;
        loop {
            let rows = self
                .store
                .with_conn(|conn| EnvelopeDao::new(conn).oldest(50))?;
            if rows.is_empty() {
                if filed {
                    self.events.on_messages_filed();
                }
                return Ok(total);
            }
            filed = true;
            for row in rows {
                if let Err(e) = self
                    .handle_raw_envelope(
                        &row.envelope,
                        row.server_delivered_timestamp.max(0) as u64,
                    )
                    .await
                {
                    // Log category only: protocol error messages can contain contact UUIDs.
                    log::warn!("Could not process cached envelope ({})", error_kind(&e));
                }
                self.store
                    .with_conn(|conn| EnvelopeDao::new(conn).remove(row.id))?;
                total += 1;
            }
        }
    }

    async fn handle_raw_envelope(
        &self,
        raw_envelope: &[u8],
        server_delivered_timestamp: u64,
    ) -> Result<()> {
        let envelope = Envelope::decode(raw_envelope).map_err(SignalError::from)?;
        let env_type = envelope.r#type();
        if envelope.content.is_none() && env_type != envelope::Type::ServerDeliveryReceipt {
            log::info!("Envelope {env_type:?} without content");
            return Ok(());
        }

        let to_pni = self.is_addressed_to_pni(&envelope);
        let (local_service_id, mut proto_store) = if to_pni {
            let pni = self.pni.ok_or(SignalError::Config(
                "PNI envelope arrived without local PNI",
            ))?;
            (
                ServiceId::Pni(pni),
                self.store.protocol_store(AccountKind::Pni),
            )
        } else {
            (
                ServiceId::Aci(self.aci),
                self.store.protocol_store(AccountKind::Aci),
            )
        };

        let decrypted = {
            let _session_guard = self.store.session_lock()?;
            match futures::executor::block_on(decrypt_envelope(
                &envelope,
                server_delivered_timestamp,
                local_service_id,
                self.e164.as_deref(),
                self.device_id,
                &self.trust_roots,
                &mut proto_store,
            )) {
                Ok(Some(dec)) => dec,
                Ok(None) => return Ok(()),
                Err(SignalError::Undecryptable {
                    ref source,
                    ref info,
                }) if is_resendable_protocol_error(source) => {
                    log::warn!(
                        "Undecryptable envelope (resendable protocol error); requesting resend"
                    );
                    self.events.on_undecryptable((**info).clone());
                    return Ok(());
                }
                Err(SignalError::Undecryptable { source, .. }) => {
                    return Err(SignalError::Protocol(source).into());
                }
                Err(e) => return Err(e.into()),
            }
        };

        if !validate_decrypted_content(&decrypted, self.aci, env_type) {
            log::warn!("Rejected invalid envelope content for ciphertext type");
            return Ok(());
        }

        let content = &decrypted.content;
        let sender_aci_str = decrypted.sender_service_id.service_id_string();
        let sender_device_id = decrypted.sender_device_id;

        if let Some(skdm_bytes) = content.sender_key_distribution_message.as_deref() {
            let skdm =
                SenderKeyDistributionMessage::try_from(skdm_bytes).map_err(SignalError::from)?;
            let remote_addr = ProtocolAddress::new(sender_aci_str.clone(), sender_device_id);
            let mut aci_store = self.store.protocol_store(AccountKind::Aci);
            let _session_guard = self.store.session_lock()?;
            futures::executor::block_on(process_sender_key_distribution_message(
                &remote_addr,
                &skdm,
                &mut aci_store,
            ))
            .map_err(SignalError::from)?;
        }

        if !matches!(content.content, Some(content::Content::TypingMessage(_))) {
            log::info!(
                "Decrypted {} (sealed={})",
                content_kind(content),
                decrypted.sealed_sender
            );
        }

        if let Some(content::Content::SyncMessage(sync)) = content.content.as_ref()
            && let Some(sync_message::Content::Contacts(contacts)) = sync.content.as_ref()
            && let Some(blob) = contacts.blob.as_ref()
        {
            self.events.on_contacts_sync(blob.encode_to_vec());
        }

        if let Some(content::Content::TypingMessage(tm)) = content.content.as_ref() {
            let started = tm.action() == typing_message::Action::Started;
            if let Some(tid) =
                self.resolve_typing_thread(&sender_aci_str, tm.group_id.as_deref())?
            {
                self.events.on_typing(tid, started);
            }
            return Ok(());
        }

        if let Some(new_msg) = self.processor.process_with_timestamp(
            content,
            &sender_aci_str,
            decrypted.sender_e164.as_deref(),
            Some(decrypted.server_timestamp as i64),
        )? {
            self.events.on_new_message(new_msg);
        }

        match content.content.as_ref() {
            Some(content::Content::DecryptionErrorMessage(bytes)) => {
                self.events.on_resend_request(
                    sender_aci_str,
                    u32::from(sender_device_id),
                    bytes.clone(),
                );
            }
            Some(content::Content::CallMessage(cm)) => {
                let age_seconds =
                    server_delivered_timestamp.saturating_sub(decrypted.server_timestamp) / 1000;
                self.events.on_call_signaling(IncomingCallSignaling {
                    sender_aci: sender_aci_str,
                    sender_device_id: u32::from(sender_device_id),
                    call_message_proto: cm.encode_to_vec(),
                    age_seconds,
                });
            }
            Some(content::Content::DataMessage(dm)) => {
                if let Some(ts) = dm.timestamp
                    && decrypted.sender_service_id != ServiceId::Aci(self.aci)
                {
                    self.events.on_delivered(sender_aci_str, ts as i64);
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn is_addressed_to_pni(&self, envelope: &Envelope) -> bool {
        if let Some(dest) = envelope
            .destination_service_id
            .as_deref()
            .filter(|s| !s.is_empty())
            && let Some(pni) = self.pni
        {
            return dest == pni.service_id_string();
        }
        if let Some(bin) = envelope.destination_service_id_binary.as_deref() {
            return bin.len() == 17 && bin[0] == 1;
        }
        false
    }

    fn resolve_typing_thread(
        &self,
        sender_aci: &str,
        group_id: Option<&[u8]>,
    ) -> Result<Option<i64>> {
        Ok(self.store.with_conn(|conn| {
            let dao = ChatDao::new(conn);
            if let Some(gid) = group_id {
                let gid_b64 = BASE64.encode(gid);
                Ok(dao.thread_by_group(&gid_b64)?.map(|t| t.id))
            } else {
                dao.thread_id_by_aci(sender_aci)
            }
        })?)
    }
}

/// Validates decrypted content against the envelope ciphertext type & sender identity
/// (mirrors Signal's `EnvelopeContentValidator` security checks).
fn validate_decrypted_content(
    decrypted: &DecryptedEnvelope,
    local_aci: Aci,
    env_type: envelope::Type,
) -> bool {
    if decrypted.ciphertext_type == CiphertextMessageType::Plaintext {
        let allowed = match decrypted.content.content.as_ref() {
            Some(content::Content::DecryptionErrorMessage(_)) => true,
            Some(content::Content::ReceiptMessage(_)) => {
                env_type == envelope::Type::ServerDeliveryReceipt
            }
            _ => false,
        };
        if !allowed {
            return false;
        }
    }

    !(matches!(
        decrypted.content.content.as_ref(),
        Some(content::Content::SyncMessage(_))
    ) && decrypted.sender_service_id != ServiceId::Aci(local_aci))
}

/// Screen- and Doze-aware keep-alive task matching `WebSocketHealthMonitor`:
/// 30 s cadence while interactive, 4 min while screen off, 20 s response timeout with wake lock.
async fn run_keepalive_monitor(
    conn: Arc<ChatConnection>,
    power: Arc<dyn PlatformPower>,
    mut stop_rx: watch::Receiver<bool>,
) {
    while !*stop_rx.borrow() {
        let cadence = if power.is_interactive() {
            KEEP_ALIVE_ACTIVE_MS
        } else {
            KEEP_ALIVE_SLEEP_MS
        };
        let p_sleep = Arc::clone(&power);
        let sleep_task = tokio::task::spawn_blocking(move || p_sleep.sleep_awake(cadence));

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return;
                }
            }
            _ = sleep_task => {}
        }

        if *stop_rx.borrow() {
            return;
        }

        let _wl = WakeLockGuard::acquire(power.as_ref(), KEEP_ALIVE_TIMEOUT_MS);
        let res =
            SignalTransport::send_keepalive(&conn, Duration::from_millis(KEEP_ALIVE_TIMEOUT_MS))
                .await;
        drop(_wl);

        if let Err(e) = res {
            log::warn!("Keep-alive failed ({e}); forcing socket reconnect");
            conn.disconnect().await;
            return;
        }
    }
}

fn content_kind(content: &Content) -> &'static str {
    match content.content.as_ref() {
        Some(content::Content::DataMessage(_)) => "data message",
        Some(content::Content::SyncMessage(s))
            if matches!(s.content, Some(sync_message::Content::Sent(_))) =>
        {
            "sync: sent transcript"
        }
        Some(content::Content::SyncMessage(_)) => "sync message",
        Some(content::Content::ReceiptMessage(_)) => "receipt",
        Some(content::Content::TypingMessage(_)) => "typing",
        Some(content::Content::EditMessage(_)) => "edit",
        Some(content::Content::CallMessage(_)) => "call",
        Some(content::Content::StoryMessage(_)) => "story",
        Some(content::Content::DecryptionErrorMessage(_)) => "decryption error",
        Some(content::Content::NullMessage(_)) => "null",
        None if content.sender_key_distribution_message.is_some() => "sender key",
        None => "other",
    }
}

fn error_kind(e: &crate::CoreError) -> &'static str {
    match e {
        crate::CoreError::Store(_) => "store",
        crate::CoreError::Signal(SignalError::Protocol(_)) => "protocol",
        crate::CoreError::Signal(SignalError::ProtoDecode(_)) => "proto_decode",
        crate::CoreError::Signal(SignalError::InvalidEnvelope(_)) => "invalid_envelope",
        crate::CoreError::Signal(SignalError::Crypto(_)) => "crypto",
        crate::CoreError::Signal(_) => "signal",
    }
}
