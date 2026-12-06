//! Link-and-sync message history importer.
//!
//! Port of Kotlin `HistoryImport.kt`:
//! - Polls `GET /v1/devices/transfer_archive?timeout=30` (up to 60 times) when `history.ephemeral_key`
//!   is stored from linking
//! - Downloads the encrypted backup archive from Signal CDN
//! - Verifies trailing HMAC-SHA256, decrypts AES-256-CBC, gunzips, and imports varint-delimited
//!   protobuf frames (contacts, groups, chats, messages, quotes, reactions, delivery state, media
//!   placeholders) in 500-frame atomic SQLite transactions
//! - Clears `history.ephemeral_key` once imported (or if the archive is unreadable / not offered).

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use still_signal::SignalError;
use still_signal::backup::{
    RawProto, derive_history_backup_secrets, read_next_backup_frame, verify_and_decompress_backup,
};
use still_signal::cdn::{CdnRemoteId, download_cdn_object, wait_for_transfer_archive};
use still_signal::cipher::parse_aci;
use still_signal::directory::group_id_b64_from_master_key;
use still_signal::transport::SignalTransport;
use still_store::StillStore;
use still_store::account::{AccountDao, keys};
use still_store::chats::{
    ChatDao, MESSAGE_KIND_NORMAL, MESSAGE_STATUS_DELIVERED, MESSAGE_STATUS_FAILED,
    MESSAGE_STATUS_READ, MESSAGE_STATUS_SENT, MessageRow, RecipientRow, ThreadRow,
};
use tokio::sync::watch;

use crate::Result;
use crate::receive::ReceiveLoop;

const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
const MAX_POLL_ATTEMPTS: usize = 60;
const POLL_TIMEOUT_SECS: u64 = 30;
const BATCH_SIZE: usize = 500;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Runs a pending history transfer if `history.ephemeral_key` exists in `key_value`.
///
/// Survives transient WebSocket reconnects by pulling the active connection from `receive_loop`,
/// and only clears `history.ephemeral_key` on completion, server decline, corrupt archive, or
/// exhausting the full 30-minute transfer window (never on a single disconnect or shutdown).
pub async fn run_if_pending<F>(
    transport: &SignalTransport,
    receive_loop: &ReceiveLoop,
    mut stop_rx: watch::Receiver<bool>,
    store: &StillStore,
    mut on_progress: F,
) where
    F: FnMut(Option<&str>),
{
    let (ephemeral_key, self_aci) = match store.with_conn(|conn| {
        let acct = AccountDao::new(conn);
        Ok((acct.get_bytes(keys::HISTORY_EPHEMERAL_KEY)?, acct.aci()?))
    }) {
        Ok((Some(k), Some(aci))) => (k, aci),
        _ => return,
    };

    let Ok(key_arr) = <[u8; 32]>::try_from(ephemeral_key.as_slice()) else {
        clear_history_key(store);
        on_progress(None);
        return;
    };

    on_progress(Some("Waiting for Signal to send history…"));
    let (cdn, cdn_key) = match poll_for_archive(receive_loop, &mut stop_rx).await {
        PollOutcome::Archive(cdn, key) => (cdn, key),
        PollOutcome::NotOffered => {
            log::info!("No history transfer archive was offered");
            clear_history_key(store);
            on_progress(None);
            return;
        }
        PollOutcome::Stopped => {
            on_progress(None);
            return;
        }
    };

    on_progress(Some("Downloading history…"));
    let raw_archive = match download_cdn_object(
        transport,
        cdn,
        &CdnRemoteId::StringKey(cdn_key),
        MAX_ARCHIVE_BYTES,
    )
    .await
    {
        Ok(bytes) => {
            log::info!("Downloaded {} KiB of history archive", bytes.len() / 1024);
            bytes
        }
        Err(e) => {
            log::warn!("History download failed: {e}");
            on_progress(None);
            return;
        }
    };

    on_progress(Some("Reading history…"));
    match import_archive_bytes(store, &self_aci, key_arr, &raw_archive, &mut on_progress) {
        Ok(count) => {
            log::info!("Imported {count} messages of history");
            clear_history_key(store);
            on_progress(None);
        }
        Err(crate::CoreError::Signal(SignalError::Crypto(_))) => {
            log::warn!("History archive unusable; clearing pending key");
            clear_history_key(store);
            on_progress(None);
        }
        Err(e) => {
            log::warn!("History import failed: {e}");
            on_progress(None);
        }
    }
}

enum PollOutcome {
    Archive(u32, String),
    NotOffered,
    Stopped,
}

async fn poll_for_archive(
    receive_loop: &ReceiveLoop,
    stop_rx: &mut watch::Receiver<bool>,
) -> PollOutcome {
    let mut completed_polls = 0usize;
    while completed_polls < MAX_POLL_ATTEMPTS {
        if *stop_rx.borrow() {
            return PollOutcome::Stopped;
        }
        let Some(auth_ws) = receive_loop.active_connection().await else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = stop_rx.changed() => return PollOutcome::Stopped,
            }
            continue;
        };
        let poll_res = tokio::select! {
            res = wait_for_transfer_archive(&auth_ws, POLL_TIMEOUT_SECS) => res,
            _ = stop_rx.changed() => return PollOutcome::Stopped,
        };
        match poll_res {
            Ok(Some(resp)) => {
                if resp.error.is_some() {
                    return PollOutcome::NotOffered;
                }
                if let (Some(cdn), Some(key)) = (resp.cdn, resp.key) {
                    return PollOutcome::Archive(cdn, key);
                }
                completed_polls += 1;
            }
            Ok(None) => {
                // 204 timeout: the server waited POLL_TIMEOUT_SECS cleanly.
                completed_polls += 1;
            }
            Err(_) => {
                // Transient WS disconnect: wait briefly for reconnect without consuming poll budget.
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = stop_rx.changed() => return PollOutcome::Stopped,
                }
            }
        }
    }
    PollOutcome::NotOffered
}

fn clear_history_key(store: &StillStore) {
    let _ = store.with_conn(|conn| AccountDao::new(conn).remove(keys::HISTORY_EPHEMERAL_KEY));
}

#[derive(Clone)]
struct Target {
    recipient_id: Option<i64>,
    thread_id: Option<i64>,
    is_self: bool,
}

/// Verifies, decrypts, gunzips, and imports a raw Signal history backup archive into `store`.
pub fn import_archive_bytes<F>(
    store: &StillStore,
    self_aci_str: &str,
    ephemeral_key: [u8; 32],
    encrypted_archive: &[u8],
    on_progress: &mut F,
) -> Result<usize>
where
    F: FnMut(Option<&str>),
{
    let self_aci = parse_aci(Some(self_aci_str), None)
        .ok_or(SignalError::Config("HistoryImport missing valid ACI"))?;
    let secrets = derive_history_backup_secrets(ephemeral_key, self_aci);
    let decompressed = verify_and_decompress_backup(encrypted_archive, &secrets)?;

    let mut cursor = Cursor::new(decompressed.as_slice());
    // First frame is BackupInfo (skipped, matching HistoryImport.kt).
    if read_next_backup_frame(&mut cursor)?.is_none() {
        return Ok(0);
    }

    let mut recipients: HashMap<u64, Target> = HashMap::new();
    let mut chats: HashMap<u64, i64> = HashMap::new();
    let mut imported = 0usize;
    let mut batch: Vec<RawProto> = Vec::with_capacity(BATCH_SIZE);

    let flush = |batch: &mut Vec<RawProto>,
                 recipients: &mut HashMap<u64, Target>,
                 chats: &mut HashMap<u64, i64>,
                 imported: &mut usize,
                 on_progress: &mut F|
     -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let now = now_millis();
        store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            for frame in batch.iter() {
                if let Some(r) = frame.message(2) {
                    let _ = import_recipient(&dao, self_aci_str, &r, recipients);
                }
                if let Some(c) = frame.message(3) {
                    let _ = import_chat(&dao, &c, recipients, chats, now);
                }
                if let Some(item) = frame.message(4)
                    && import_chat_item(&dao, &item, recipients, chats).unwrap_or(false)
                {
                    *imported += 1;
                }
            }
            Ok(())
        })?;
        batch.clear();
        let label = format!("Reading history… {imported} messages");
        on_progress(Some(&label));
        Ok(())
    };

    while let Some(frame_bytes) = read_next_backup_frame(&mut cursor)? {
        if let Ok(proto) = RawProto::parse(&frame_bytes) {
            batch.push(proto);
        }
        if batch.len() >= BATCH_SIZE {
            flush(
                &mut batch,
                &mut recipients,
                &mut chats,
                &mut imported,
                on_progress,
            )?;
        }
    }
    flush(
        &mut batch,
        &mut recipients,
        &mut chats,
        &mut imported,
        on_progress,
    )?;

    Ok(imported)
}

fn import_recipient(
    dao: &ChatDao<'_>,
    self_aci: &str,
    r: &RawProto,
    recipients: &mut HashMap<u64, Target>,
) -> still_store::Result<()> {
    let Some(id) = r.u64(1) else {
        return Ok(());
    };

    if let Some(contact) = r.message(2) {
        let Some(aci) = parse_aci(None, contact.bytes(1)) else {
            return Ok(());
        };
        let aci_str = aci.service_id_string();
        let number = contact.u64(4).map(|n| format!("+{n}"));
        let existing = dao.recipient_by_aci(&aci_str)?;
        let ours = match existing.as_ref() {
            Some(row) => {
                if let Some(num) = number.as_deref()
                    && row.e164.is_none()
                {
                    dao.set_recipient_number(row.id, num)?;
                }
                row.id
            }
            None => dao.insert_recipient(&RecipientRow {
                id: 0,
                aci: Some(aci_str.clone()),
                pni: None,
                e164: number,
                name: None,
                profile_key: None,
                profile_name: None,
                profile_fetched_at: 0,
                expire_timer_version: 0,
            })?,
        };

        if let Some(pk) = contact.bytes(9)
            && pk.len() == 32
        {
            dao.set_recipient_profile_key(ours, pk)?;
        }

        let nickname = contact
            .message(16)
            .and_then(|n| join_opt(n.string(1).as_deref(), n.string(2).as_deref()));
        let system_name = join_opt(contact.string(18).as_deref(), contact.string(19).as_deref());
        if let Some(name) = nickname.or(system_name)
            && existing.as_ref().and_then(|r| r.name.as_ref()).is_none()
        {
            dao.set_recipient_name(ours, Some(&name))?;
        }
        if let Some(pname) = join_opt(contact.string(11).as_deref(), contact.string(12).as_deref())
        {
            dao.set_profile_name_if_missing(ours, &pname)?;
        }
        recipients.insert(
            id,
            Target {
                recipient_id: Some(ours),
                thread_id: None,
                is_self: aci_str == self_aci,
            },
        );
    } else if let Some(group) = r.message(3) {
        let Some(mk) = group.bytes(1).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return Ok(());
        };
        let group_id = group_id_b64_from_master_key(mk);
        let title = group
            .message(5)
            .and_then(|s| s.message(2))
            .and_then(|t| t.string(1));
        let tid = match dao.thread_by_group(&group_id)? {
            Some(t) => t.id,
            None => dao.insert_thread(&ThreadRow {
                id: 0,
                recipient_id: None,
                group_id: Some(group_id),
                group_master_key: Some(mk.to_vec()),
                title,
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
            })?,
        };
        recipients.insert(
            id,
            Target {
                recipient_id: None,
                thread_id: Some(tid),
                is_self: false,
            },
        );
    } else if r.has(5) {
        let ours = match dao.recipient_by_aci(self_aci)? {
            Some(row) => row.id,
            None => dao.insert_recipient(&RecipientRow {
                id: 0,
                aci: Some(self_aci.to_owned()),
                pni: None,
                e164: None,
                name: None,
                profile_key: None,
                profile_name: None,
                profile_fetched_at: 0,
                expire_timer_version: 0,
            })?,
        };
        recipients.insert(
            id,
            Target {
                recipient_id: Some(ours),
                thread_id: None,
                is_self: true,
            },
        );
    }
    Ok(())
}

fn import_chat(
    dao: &ChatDao<'_>,
    c: &RawProto,
    recipients: &HashMap<u64, Target>,
    chats: &mut HashMap<u64, i64>,
    now_ms: i64,
) -> still_store::Result<()> {
    let Some(id) = c.u64(1) else {
        return Ok(());
    };
    let Some(target) = c.u64(2).and_then(|rid| recipients.get(&rid)) else {
        return Ok(());
    };
    let thread_id = if let Some(tid) = target.thread_id {
        tid
    } else if let Some(rid) = target.recipient_id {
        match dao.thread_by_recipient(rid)? {
            Some(t) => t.id,
            None => dao.insert_thread(&ThreadRow {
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
            })?,
        }
    } else {
        return Ok(());
    };

    chats.insert(id, thread_id);
    dao.set_archived(thread_id, c.u64(3) == Some(1))?;
    if c.has(4) {
        dao.set_pinned(thread_id, true)?;
    }
    if target.thread_id.is_none() {
        let secs = (c.u64(5).unwrap_or(0) / 1000) as i32;
        dao.set_expire_timer(thread_id, secs)?;
    }
    if c.i64(6).unwrap_or(0) > now_ms {
        dao.set_muted(thread_id, true)?;
    }
    Ok(())
}

fn import_chat_item(
    dao: &ChatDao<'_>,
    i: &RawProto,
    recipients: &HashMap<u64, Target>,
    chats: &HashMap<u64, i64>,
) -> still_store::Result<bool> {
    let Some(&thread_id) = i.u64(1).and_then(|cid| chats.get(&cid)) else {
        return Ok(false);
    };
    let Some(author) = i.u64(2).and_then(|aid| recipients.get(&aid)) else {
        return Ok(false);
    };
    let Some(sent_at) = i.i64(3) else {
        return Ok(false);
    };

    let outgoing = i.message(9);
    let sender_id = if outgoing.is_some() || author.is_self {
        None
    } else {
        match author.recipient_id {
            Some(id) => Some(id),
            None => return Ok(false),
        }
    };

    let standard = i.message(11);
    let body = if let Some(std_msg) = standard.as_ref() {
        let text = std_msg
            .message(2)
            .and_then(|t| t.string(1))
            .filter(|s| !s.trim().is_empty());
        text.or_else(|| {
            std_msg.messages(3).first().map(|file| {
                if file.u64(2) == Some(1) {
                    "Voice note".to_owned()
                } else if file
                    .message(1)
                    .and_then(|p| p.string(4))
                    .is_some_and(|ct| ct.starts_with("image/"))
                {
                    "Photo".to_owned()
                } else {
                    "File".to_owned()
                }
            })
        })
    } else if i.has(13) {
        Some("Sticker".to_owned())
    } else if i.has(12) {
        Some("Contact".to_owned())
    } else if i.has(18) {
        Some("View-once media".to_owned())
    } else if i.has(20) {
        Some("Poll".to_owned())
    } else {
        None
    };

    let Some(body) = body else {
        return Ok(false);
    };
    if dao.count_message(thread_id, sent_at, sender_id)? > 0 {
        return Ok(false);
    }

    let status = outgoing
        .as_ref()
        .and_then(|out| {
            out.messages(1)
                .iter()
                .map(|s| {
                    if s.has(6) || s.has(7) {
                        MESSAGE_STATUS_READ
                    } else if s.has(5) {
                        MESSAGE_STATUS_DELIVERED
                    } else if s.has(9) {
                        MESSAGE_STATUS_FAILED
                    } else {
                        MESSAGE_STATUS_SENT
                    }
                })
                .max()
        })
        .unwrap_or(MESSAGE_STATUS_SENT);

    let received_at = i
        .message(8)
        .and_then(|inc| inc.i64(1))
        .or_else(|| outgoing.as_ref().and_then(|o| o.i64(2)))
        .unwrap_or(sent_at);

    let quote = standard.as_ref().and_then(|s| s.message(1));
    let quote_text = quote.as_ref().map(|q| {
        q.message(3)
            .and_then(|t| t.string(1))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Attachment".to_owned())
    });
    let quote_author_id = quote
        .as_ref()
        .and_then(|q| q.u64(2))
        .and_then(|rid| recipients.get(&rid))
        .and_then(|t| t.recipient_id);
    let quote_sent_at = quote.as_ref().and_then(|q| q.i64(1));

    let msg_id = dao.insert_message(&MessageRow {
        id: 0,
        thread_id,
        sender_id,
        sent_at,
        received_at,
        body: Some(body.clone()),
        attachment_count: 0,
        status,
        expires_in: (i.u64(5).unwrap_or(0) / 1000) as i32,
        expire_started_at: i.i64(4),
        unread: false,
        quote_text,
        quote_author_id,
        edited: i.has(6),
        quote_sent_at,
        kind: MESSAGE_KIND_NORMAL,
        revision_at: None,
    })?;

    if let Some(std_msg) = standard.as_ref() {
        for reaction in std_msg.messages(6) {
            let Some(emoji) = reaction.string(1) else {
                continue;
            };
            let Some(reactor) = reaction.u64(2).and_then(|rid| recipients.get(&rid)) else {
                continue;
            };
            let reactor_id = if reactor.is_self {
                0
            } else {
                match reactor.recipient_id {
                    Some(id) => id,
                    None => continue,
                }
            };
            dao.put_reaction(msg_id, reactor_id, &emoji)?;
        }
    }

    let current_last = dao
        .thread(thread_id)?
        .map(|t| t.last_message_at)
        .unwrap_or(0);
    if sent_at > current_last {
        let snippet: String = body.chars().take(120).collect();
        dao.touch_thread(thread_id, sent_at, Some(&snippet), 0)?;
    }

    Ok(true)
}

fn join_opt(given: Option<&str>, family: Option<&str>) -> Option<String> {
    let g = given.map(str::trim).unwrap_or("");
    let f = family.map(str::trim).unwrap_or("");
    match (g.is_empty(), f.is_empty()) {
        (true, true) => None,
        (false, true) => Some(g.to_owned()),
        (true, false) => Some(f.to_owned()),
        (false, false) => Some(format!("{g} {f}")),
    }
}

/// Helper alias so callers can run `HistoryImport` with an `Arc<SignalTransport>`.
pub struct HistoryImport {
    transport: Arc<SignalTransport>,
    store: StillStore,
}

impl HistoryImport {
    pub fn new(transport: Arc<SignalTransport>, store: StillStore) -> Self {
        Self { transport, store }
    }

    pub async fn run_if_pending<F>(
        &self,
        receive_loop: &ReceiveLoop,
        stop_rx: watch::Receiver<bool>,
        on_progress: F,
    ) where
        F: FnMut(Option<&str>),
    {
        run_if_pending(
            &self.transport,
            receive_loop,
            stop_rx,
            &self.store,
            on_progress,
        )
        .await;
    }
}
