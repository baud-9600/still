//! Decrypted Signal content processor -> Still encrypted SQLite database.
//!
//! Full Rust port of Kotlin `EnvelopeProcessor.kt`:
//! - Incoming `DataMessage`, `EditMessage`, `CallMessage` (offer event), `SyncMessage` (sent + read),
//!   `ReceiptMessage` (delivery + read ticks)
//! - Reactions, delete-for-everyone, mentions (`@name`), link preview titles, placeholders
//!   (view-once, stickers, polls, contacts, payments, badges), disappearing timers, group stale marks
//! - Local outgoing / edit / delete / clear / timeline event helpers + orphan attachment file cleanup.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use still_signal::cipher::parse_service_id;
use still_signal::directory::group_id_b64_from_master_key;
use still_signal::proto::signalservice::{
    Content, DataMessage, EditMessage, GroupContextV2, ReceiptMessage, call_message, content,
    receipt_message, sync_message,
};
use still_store::StillStore;
use still_store::chats::{
    AttachmentRow, ChatDao, MESSAGE_KIND_EVENT, MESSAGE_KIND_NORMAL, MESSAGE_STATUS_DELIVERED,
    MESSAGE_STATUS_READ, MESSAGE_STATUS_SENDING, MESSAGE_STATUS_SENT, MessageRow, RecipientRow,
    ThreadRow,
};

use crate::Result;
use crate::platform::{EventSink, NewMessage};

const VOICE_FLAG: u32 = 1;
const FLAG_TIMER_UPDATE: u32 = 2;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub struct EnvelopeProcessor {
    store: StillStore,
    self_aci: String,
    events: Arc<dyn EventSink>,
}

impl EnvelopeProcessor {
    pub fn new(store: StillStore, self_aci: String, events: Arc<dyn EventSink>) -> Self {
        Self {
            store,
            self_aci,
            events,
        }
    }

    /// Files one decrypted [`Content`] into the encrypted DB inside a single atomic transaction.
    pub fn process(
        &self,
        content: &Content,
        sender_aci: &str,
        sender_e164: Option<&str>,
    ) -> Result<Option<NewMessage>> {
        self.process_with_timestamp(content, sender_aci, sender_e164, None)
    }

    /// Files one decrypted [`Content`] into the encrypted DB inside a single atomic transaction,
    /// using `server_timestamp` for events (such as call offers) that carry no message timestamp.
    pub fn process_with_timestamp(
        &self,
        content: &Content,
        sender_aci: &str,
        sender_e164: Option<&str>,
        server_timestamp: Option<i64>,
    ) -> Result<Option<NewMessage>> {
        let now = now_millis();
        let mut read_elsewhere_threads = Vec::new();

        let created = self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let mut created = None;

            match content.content.as_ref() {
                Some(content::Content::DataMessage(dm)) if sender_aci != self.self_aci => {
                    created = self.incoming(&dao, dm, sender_aci, sender_e164, now)?;
                }
                Some(content::Content::EditMessage(em)) if sender_aci != self.self_aci => {
                    let rid = self.upsert_recipient(&dao, sender_aci, sender_e164)?;
                    if !dao.thread_by_recipient(rid)?.is_some_and(|t| t.blocked) {
                        self.apply_edit(&dao, em, Some(rid), now)?;
                    }
                }
                Some(content::Content::CallMessage(cm)) if sender_aci != self.self_aci => {
                    if let Some(offer) = cm.offer.as_ref() {
                        created = self.record_call_offer(
                            &dao,
                            offer,
                            sender_aci,
                            sender_e164,
                            server_timestamp,
                            now,
                        )?;
                    }
                }
                Some(content::Content::SyncMessage(sync)) => {
                    if let Some(sync_message::Content::Sent(sent)) = sync.content.as_ref() {
                        if let Some(tid) = self.apply_sync_sent(&dao, sent, now)? {
                            read_elsewhere_threads.push(tid);
                        }
                        if let Some(edit) = sent.edit_message.as_ref() {
                            self.apply_edit(&dao, edit, None, now)?;
                        }
                    }
                    for r in &sync.read {
                        if let Some(tid) = self.apply_read_elsewhere(&dao, r, now)? {
                            read_elsewhere_threads.push(tid);
                        }
                    }
                }
                Some(content::Content::ReceiptMessage(rm)) => {
                    self.apply_receipt(&dao, rm)?;
                }
                _ => {}
            }

            Ok(created)
        })?;

        for tid in read_elsewhere_threads {
            self.events.on_read_elsewhere(tid);
        }
        Ok(created)
    }

    /// Files a message written on this device as `STATUS_SENDING` for the send queue.
    pub fn outgoing(
        &self,
        thread_id: i64,
        text: Option<&str>,
        reply_to: Option<i64>,
        file: Option<AttachmentRow>,
    ) -> Result<Option<i64>> {
        let now = now_millis();
        let id = self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let Some(thread) = dao.thread(thread_id)? else {
                return Ok(None);
            };
            let quoted = match reply_to {
                Some(mid) => dao.message(mid)?,
                None => None,
            };
            let quote_author_id = match &quoted {
                Some(q) => match q.sender_id {
                    Some(sid) => Some(sid),
                    None => Some(self.upsert_recipient(&dao, &self.self_aci, None)?),
                },
                None => None,
            };
            let quote_text = match &quoted {
                Some(q) => {
                    if let Some(b) = q.body.as_deref().filter(|b| !b.trim().is_empty()) {
                        Some(b.to_string())
                    } else {
                        let first = dao.attachments_of(q.id)?.into_iter().next();
                        let label = match first {
                            Some(a) if a.voice_note => "Voice note".to_string(),
                            Some(a) if a.content_type.starts_with("image/") => "Photo".to_string(),
                            Some(a) => a
                                .file_name
                                .filter(|n| !n.trim().is_empty())
                                .unwrap_or_else(|| "File".to_string()),
                            None => "Attachment".to_string(),
                        };
                        Some(label)
                    }
                }
                None => None,
            };

            let has_file = file.is_some();
            let id = dao.insert_message(&MessageRow {
                id: 0,
                thread_id,
                sender_id: None,
                sent_at: now,
                received_at: now,
                body: text.map(ToOwned::to_owned),
                attachment_count: i32::from(has_file),
                status: MESSAGE_STATUS_SENDING,
                expires_in: thread.expire_timer,
                expire_started_at: (thread.expire_timer > 0).then_some(now),
                unread: false,
                quote_text,
                quote_author_id,
                edited: false,
                quote_sent_at: quoted.as_ref().map(|q| q.sent_at),
                kind: MESSAGE_KIND_NORMAL,
                revision_at: None,
            })?;

            let fallback_kind = file.as_ref().map(|f| {
                if f.voice_note {
                    "Voice note"
                } else if f.content_type.starts_with("image/") {
                    "Photo"
                } else {
                    "File"
                }
            });
            if let Some(mut f) = file {
                f.message_id = id;
                dao.insert_attachment(&f)?;
            }
            let snip = make_snippet(text, fallback_kind);
            dao.touch_thread(thread_id, now, Some(&snip), 0)?;
            Ok(Some(id))
        })?;
        Ok(id)
    }

    pub fn edit_locally(&self, message_id: i64, text: &str, at: i64) -> Result<()> {
        self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let Some(target) = dao.message(message_id)? else {
                return Ok(());
            };
            dao.edit_message(message_id, Some(text), at)?;
            if dao.last_message(target.thread_id)?.map(|m| m.id) == Some(message_id) {
                let snip = make_snippet_count(Some(text), 0);
                dao.set_snippet(target.thread_id, Some(&snip))?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn delete_locally(&self, message_id: i64) -> Result<()> {
        self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            let Some(target) = dao.message(message_id)? else {
                return Ok(());
            };
            dao.delete_message(message_id)?;
            clean_up_orphans(&dao)?;
            let snip = match dao.last_message(target.thread_id)? {
                Some(last) => make_snippet_count(last.body.as_deref(), last.attachment_count),
                None => String::new(),
            };
            dao.set_snippet(target.thread_id, Some(&snip))?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn clear_conversation(&self, thread_id: i64) -> Result<()> {
        self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            dao.delete_messages(thread_id)?;
            clean_up_orphans(&dao)?;
            dao.clear_thread(thread_id)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn clean_up(&self) -> Result<()> {
        self.store
            .transaction(|conn| clean_up_orphans(&ChatDao::new(conn)))?;
        Ok(())
    }

    pub fn note(&self, thread_id: i64, text: &str) -> Result<()> {
        let now = now_millis();
        self.store.transaction(|conn| {
            let dao = ChatDao::new(conn);
            insert_event(&dao, thread_id, None, now, now, text, false)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn thread_with(&self, recipient_id: i64) -> Result<i64> {
        Ok(self
            .store
            .transaction(|conn| direct_thread(&ChatDao::new(conn), recipient_id))?)
    }

    // --- Internal filing logic ---

    fn incoming(
        &self,
        dao: &ChatDao<'_>,
        message: &DataMessage,
        sender_aci: &str,
        sender_e164: Option<&str>,
        now: i64,
    ) -> still_store::Result<Option<NewMessage>> {
        let sender = self.upsert_recipient(dao, sender_aci, sender_e164)?;
        if let Some(pk) = message.profile_key.as_deref() {
            dao.set_recipient_profile_key(sender, pk)?;
        }
        let thread = match message.group_v2.as_ref() {
            Some(gv2) => match group_thread(dao, gv2)? {
                Some(tid) => tid,
                None => return Ok(None),
            },
            None => direct_thread(dao, sender)?,
        };
        if dao.thread(thread)?.is_some_and(|t| t.blocked) {
            return Ok(None);
        }
        let body = self.render_text(dao, message)?;
        let displayable = is_displayable(message, body.as_deref());
        apply_timer(dao, thread, message, displayable)?;
        let Some(sent_at) = message.timestamp.map(|t| t as i64) else {
            return Ok(None);
        };
        self.apply_changes(dao, message, Some(sender))?;
        if let Some(ev) = event_text(message) {
            insert_event(dao, thread, Some(sender), sent_at, now, &ev, false)?;
        }
        if !displayable {
            return Ok(None);
        }
        let Some(id) = self.insert_data_message(
            dao,
            thread,
            Some(sender),
            sent_at,
            now,
            message,
            body.as_deref(),
            1,
            None,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(NewMessage {
            thread_id: thread,
            body: make_snippet(body.as_deref(), message_kind_label(message)),
            message_id: id,
        }))
    }

    fn apply_sync_sent(
        &self,
        dao: &ChatDao<'_>,
        sent: &sync_message::Sent,
        now: i64,
    ) -> still_store::Result<Option<i64>> {
        let Some(message) = sent.message.as_ref() else {
            return Ok(None);
        };
        let thread = if let Some(gv2) = message.group_v2.as_ref() {
            match group_thread(dao, gv2)? {
                Some(tid) => tid,
                None => return Ok(None),
            }
        } else if let Some(dest) = parse_service_id(
            sent.destination_service_id.as_deref(),
            sent.destination_service_id_binary.as_deref(),
        ) {
            let rid = self.upsert_recipient(
                dao,
                &dest.service_id_string(),
                sent.destination_e164.as_deref(),
            )?;
            direct_thread(dao, rid)?
        } else {
            return Ok(None);
        };

        let body = self.render_text(dao, message)?;
        let displayable = is_displayable(message, body.as_deref());
        apply_timer(dao, thread, message, displayable)?;
        let Some(sent_at) = sent.timestamp.or(message.timestamp).map(|t| t as i64) else {
            return Ok(None);
        };
        self.apply_changes(dao, message, None)?;
        if let Some(ev) = event_text(message) {
            insert_event(dao, thread, None, sent_at, now, &ev, false)?;
        }
        if displayable {
            let _ = self.insert_data_message(
                dao,
                thread,
                None,
                sent_at,
                now,
                message,
                body.as_deref(),
                0,
                sent.expiration_start_timestamp.map(|t| t as i64),
            )?;
        }
        let _ = dao.mark_thread_read(thread, now)?;
        Ok(Some(thread))
    }

    fn apply_changes(
        &self,
        dao: &ChatDao<'_>,
        message: &DataMessage,
        sender_id: Option<i64>,
    ) -> still_store::Result<()> {
        if let Some(reaction) = message.reaction.as_ref()
            && let Some(author) = parse_service_id(
                reaction.target_author_aci.as_deref(),
                reaction.target_author_aci_binary.as_deref(),
            )
        {
            let author_str = author.service_id_string();
            let author_id = if author_str == self.self_aci {
                Some(None)
            } else {
                dao.recipient_by_aci(&author_str)?.map(|r| Some(r.id))
            };
            if let (Some(author_id), Some(ts)) = (author_id, reaction.target_sent_timestamp)
                && let Some(target) = dao.message_by(ts as i64, author_id)?
            {
                let reactor_id = sender_id.unwrap_or(0);
                let emoji = reaction.emoji.as_deref().unwrap_or("");
                if reaction.remove == Some(true) || emoji.is_empty() {
                    dao.remove_reaction(target.id, reactor_id)?;
                } else {
                    dao.put_reaction(target.id, reactor_id, emoji)?;
                }
            }
        }
        if let Some(del_ts) = message
            .delete
            .as_ref()
            .and_then(|d| d.target_sent_timestamp)
            && let Some(target) = dao.message_by(del_ts as i64, sender_id)?
        {
            dao.delete_message(target.id)?;
            clean_up_orphans(dao)?;
            let snip = match dao.last_message(target.thread_id)? {
                Some(last) => make_snippet_count(last.body.as_deref(), last.attachment_count),
                None => String::new(),
            };
            dao.set_snippet(target.thread_id, Some(&snip))?;
            let unread = dao.count_unread(target.thread_id)?;
            dao.set_thread_unread(target.thread_id, unread)?;
        }
        Ok(())
    }

    fn apply_edit(
        &self,
        dao: &ChatDao<'_>,
        edit: &EditMessage,
        sender_id: Option<i64>,
        now: i64,
    ) -> still_store::Result<()> {
        let Some(target_ts) = edit.target_sent_timestamp else {
            return Ok(());
        };
        let Some(target) = dao.message_by(target_ts as i64, sender_id)? else {
            return Ok(());
        };
        let Some(dm) = edit.data_message.as_ref() else {
            return Ok(());
        };
        let Some(body) = self.render_text(dao, dm)? else {
            return Ok(());
        };
        let rev_at = dm.timestamp.map(|t| t as i64).unwrap_or(now);
        dao.edit_message(target.id, Some(&body), rev_at)?;
        if dao.last_message(target.thread_id)?.map(|m| m.id) == Some(target.id) {
            let snip = make_snippet_count(Some(&body), target.attachment_count);
            dao.set_snippet(target.thread_id, Some(&snip))?;
        }
        Ok(())
    }

    fn apply_read_elsewhere(
        &self,
        dao: &ChatDao<'_>,
        read: &sync_message::Read,
        now: i64,
    ) -> still_store::Result<Option<i64>> {
        let Some(aci) = parse_service_id(
            read.sender_aci.as_deref(),
            read.sender_aci_binary.as_deref(),
        ) else {
            return Ok(None);
        };
        let Some(sender) = dao.recipient_by_aci(&aci.service_id_string())? else {
            return Ok(None);
        };
        let Some(sent_at) = read.timestamp.map(|t| t as i64) else {
            return Ok(None);
        };
        let Some(thread) = dao.thread_of_message(sent_at, Some(sender.id))? else {
            return Ok(None);
        };
        dao.mark_messages_read_up_to(thread, sent_at, now)?;
        let left = dao.count_unread(thread)?;
        dao.set_thread_unread(thread, left)?;
        Ok((left == 0).then_some(thread))
    }

    fn apply_receipt(
        &self,
        dao: &ChatDao<'_>,
        receipt: &ReceiptMessage,
    ) -> still_store::Result<()> {
        let status = match receipt.r#type() {
            receipt_message::Type::Delivery => MESSAGE_STATUS_DELIVERED,
            receipt_message::Type::Read => MESSAGE_STATUS_READ,
            _ => return Ok(()),
        };
        let timestamps: Vec<i64> = receipt.timestamp.iter().map(|&t| t as i64).collect();
        dao.raise_status(&timestamps, status)
    }

    fn record_call_offer(
        &self,
        dao: &ChatDao<'_>,
        offer: &call_message::Offer,
        sender_aci: &str,
        sender_e164: Option<&str>,
        server_timestamp: Option<i64>,
        now: i64,
    ) -> still_store::Result<Option<NewMessage>> {
        let rid = self.upsert_recipient(dao, sender_aci, sender_e164)?;
        let thread = direct_thread(dao, rid)?;
        if dao.thread(thread)?.is_some_and(|t| t.blocked) {
            return Ok(None);
        }
        let text = if offer.r#type() == call_message::offer::Type::OfferVideoCall {
            "Video call"
        } else {
            "Voice call"
        };
        // CallMessage.Offer.id is a random 64-bit call identifier, NEVER a timestamp.
        let sent_at = server_timestamp.filter(|&ts| ts > 0).unwrap_or(now);
        let Some(id) = insert_event(dao, thread, Some(rid), sent_at, now, text, true)? else {
            return Ok(None);
        };
        Ok(Some(NewMessage {
            thread_id: thread,
            body: text.to_string(),
            message_id: id,
        }))
    }

    fn render_text(
        &self,
        dao: &ChatDao<'_>,
        message: &DataMessage,
    ) -> still_store::Result<Option<String>> {
        let mut body = message.body.clone();
        if let Some(ref mut text) = body {
            // Signal mention offsets are UTF-16 code units; replace from highest start downward.
            let mut mentions: Vec<_> = message
                .body_ranges
                .iter()
                .filter_map(|r| {
                    let aci = match r.associated_value.as_ref()? {
                        still_signal::proto::signalservice::body_range::AssociatedValue::MentionAci(s) => {
                            parse_service_id(Some(s.as_str()), None)
                        }
                        still_signal::proto::signalservice::body_range::AssociatedValue::MentionAciBinary(b) => {
                            parse_service_id(None, Some(b.as_slice()))
                        }
                        _ => None,
                    }?;
                    Some((r.start.unwrap_or(0) as usize, r.length.unwrap_or(1) as usize, aci))
                })
                .collect();
            mentions.sort_by_key(|a| std::cmp::Reverse(a.0));

            let mut utf16: Vec<u16> = text.encode_utf16().collect();
            for (start, len, aci) in mentions {
                let end = start.saturating_add(len);
                if end > utf16.len() {
                    continue;
                }
                let aci_str = aci.service_id_string();
                let name = if aci_str == self.self_aci {
                    "you".to_string()
                } else {
                    dao.name_of(&aci_str)?
                        .unwrap_or_else(|| "someone".to_string())
                };
                let replacement: Vec<u16> = format!("@{name}").encode_utf16().collect();
                utf16.splice(start..end, replacement);
            }
            *text = String::from_utf16_lossy(&utf16);
        }

        if let Some(title) = message
            .preview
            .first()
            .and_then(|p| p.title.as_deref())
            .filter(|t| !t.trim().is_empty())
        {
            let already = body.as_deref().is_some_and(|b| b.contains(title));
            if !already {
                let combined = format!("{}\n{title}", body.as_deref().unwrap_or(""));
                body = Some(combined.trim().to_string());
            }
        }

        if body.as_deref().is_some_and(|b| !b.trim().is_empty()) {
            return Ok(body);
        }

        let placeholder = if message.is_view_once == Some(true) {
            Some("View-once media. Open it in Signal.")
        } else if let Some(sticker) = message.sticker.as_ref() {
            if sticker.data.is_some() {
                None
            } else {
                Some("Sticker")
            }
        } else if !message.contact.is_empty() {
            Some("Contact")
        } else if message.poll_create.is_some() {
            Some("Poll. Open it in Signal.")
        } else if message.payment.is_some() {
            Some("Payment")
        } else if message.gift_badge.is_some() {
            Some("Badge")
        } else {
            None
        };
        Ok(placeholder.map(ToOwned::to_owned))
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_data_message(
        &self,
        dao: &ChatDao<'_>,
        thread: i64,
        sender_id: Option<i64>,
        sent_at: i64,
        now: i64,
        message: &DataMessage,
        body: Option<&str>,
        unread_delta: i32,
        expire_started_at: Option<i64>,
    ) -> still_store::Result<Option<i64>> {
        if dao.count_message(thread, sent_at, sender_id)? > 0 {
            return Ok(None);
        }
        let expires_in = message.expire_timer.unwrap_or(0) as i32;
        let expire_started =
            expire_started_at.or_else(|| (sender_id.is_none() && expires_in > 0).then_some(now));
        let (quote_text, quote_author_id, quote_sent_at) = match message.quote.as_ref() {
            Some(q) => {
                let qt = q
                    .text
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("Attachment")
                    .to_string();
                let qa =
                    match parse_service_id(q.author_aci.as_deref(), q.author_aci_binary.as_deref())
                    {
                        Some(sid) => {
                            Some(self.upsert_recipient(dao, &sid.service_id_string(), None)?)
                        }
                        None => None,
                    };
                (Some(qt), qa, q.id.map(|id| id as i64))
            }
            None => (None, None, None),
        };

        let pointers = if message.is_view_once != Some(true) {
            let mut list = message.attachments.clone();
            if let Some(st) = message.sticker.as_ref().and_then(|s| s.data.clone()) {
                list.push(st);
            }
            list
        } else {
            Vec::new()
        };

        let id = dao.insert_message(&MessageRow {
            id: 0,
            thread_id: thread,
            sender_id,
            sent_at,
            received_at: now,
            body: body.map(ToOwned::to_owned),
            attachment_count: pointers.len() as i32,
            status: MESSAGE_STATUS_SENT,
            expires_in,
            expire_started_at: expire_started,
            unread: unread_delta > 0,
            quote_text,
            quote_author_id,
            edited: false,
            quote_sent_at,
            kind: MESSAGE_KIND_NORMAL,
            revision_at: None,
        })?;

        for ptr in pointers {
            let voice_note = (ptr.flags.unwrap_or(0) & VOICE_FLAG) != 0;
            dao.insert_attachment(&AttachmentRow {
                id: 0,
                message_id: id,
                pointer: Some(ptr.encode_to_vec()),
                content_type: ptr
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".into()),
                file_name: ptr.file_name,
                size: i64::from(ptr.size.unwrap_or(0)),
                voice_note,
                local_path: None,
            })?;
        }

        let snip = make_snippet(body, message_kind_label(message));
        dao.touch_thread(thread, sent_at, Some(&snip), unread_delta)?;
        Ok(Some(id))
    }

    fn upsert_recipient(
        &self,
        dao: &ChatDao<'_>,
        service_id: &str,
        e164: Option<&str>,
    ) -> still_store::Result<i64> {
        // Never store a PNI ("PNI:...") into `recipient.aci`.
        if service_id.starts_with("PNI:") {
            if let Some(existing) = dao.recipient_by_pni(service_id)? {
                return Ok(existing.id);
            }
            return dao.insert_recipient(&RecipientRow {
                id: 0,
                aci: None,
                pni: Some(service_id.to_string()),
                e164: e164.map(ToOwned::to_owned),
                name: None,
                profile_key: None,
                profile_name: None,
                profile_fetched_at: 0,
                expire_timer_version: 1,
            });
        }
        if let Some(existing) = dao.recipient_by_aci(service_id)? {
            if let Some(num) = e164
                && existing.e164.as_deref() != Some(num)
            {
                dao.set_recipient_number(existing.id, num)?;
            }
            return Ok(existing.id);
        }
        dao.insert_recipient(&RecipientRow {
            id: 0,
            aci: Some(service_id.to_string()),
            pni: None,
            e164: e164.map(ToOwned::to_owned),
            name: None,
            profile_key: None,
            profile_name: None,
            profile_fetched_at: 0,
            expire_timer_version: 1,
        })
    }
}

fn direct_thread(dao: &ChatDao<'_>, recipient_id: i64) -> still_store::Result<i64> {
    if let Some(existing) = dao.thread_by_recipient(recipient_id)? {
        return Ok(existing.id);
    }
    dao.insert_thread(&ThreadRow {
        id: 0,
        recipient_id: Some(recipient_id),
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
    })
}

fn group_thread(dao: &ChatDao<'_>, group: &GroupContextV2) -> still_store::Result<Option<i64>> {
    let Some(raw) = group.master_key.as_deref() else {
        return Ok(None);
    };
    let Ok(master_key) = <[u8; 32]>::try_from(raw) else {
        return Ok(None);
    };
    let group_id = group_id_b64_from_master_key(master_key);
    if let Some(existing) = dao.thread_by_group(&group_id)? {
        if let Some(rev) = group.revision {
            dao.mark_group_stale(existing.id, rev as i32)?;
        }
        return Ok(Some(existing.id));
    }
    let id = dao.insert_thread(&ThreadRow {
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
        blocked: false,
        archived: false,
    })?;
    Ok(Some(id))
}

fn apply_timer(
    dao: &ChatDao<'_>,
    thread: i64,
    message: &DataMessage,
    displayable: bool,
) -> still_store::Result<()> {
    if message.group_v2.is_some() || message.reaction.is_some() || message.delete.is_some() {
        return Ok(());
    }
    let is_timer_update = (message.flags.unwrap_or(0) & FLAG_TIMER_UPDATE) != 0;
    if !is_timer_update && !displayable {
        return Ok(());
    }
    if let Some(t) = dao.thread(thread)? {
        if let Some(rid) = t.recipient_id
            && let Some(recipient) = dao.recipient(rid)?
        {
            if let Some(ver) = message.expire_timer_version {
                let ver_i32 = ver as i32;
                if ver_i32 < recipient.expire_timer_version {
                    return Ok(());
                }
                dao.raise_timer_version(rid, ver_i32)?;
            } else if !is_timer_update && message.expire_timer.is_none() {
                return Ok(());
            }
        }
        let seconds = message.expire_timer.unwrap_or(0) as i32;
        if t.expire_timer != seconds {
            dao.set_expire_timer(thread, seconds)?;
        }
    }
    Ok(())
}

fn clean_up_orphans(dao: &ChatDao<'_>) -> still_store::Result<()> {
    dao.delete_orphan_reactions()?;
    for path in dao.orphan_attachment_paths()? {
        let _ = std::fs::remove_file(path);
    }
    dao.delete_orphan_attachments()?;
    Ok(())
}

fn insert_event(
    dao: &ChatDao<'_>,
    thread: i64,
    sender_id: Option<i64>,
    sent_at: i64,
    now: i64,
    text: &str,
    unread: bool,
) -> still_store::Result<Option<i64>> {
    if dao.count_message(thread, sent_at, sender_id)? > 0 {
        return Ok(None);
    }
    let id = dao.insert_message(&MessageRow {
        id: 0,
        thread_id: thread,
        sender_id,
        sent_at,
        received_at: now,
        body: Some(text.to_string()),
        attachment_count: 0,
        status: MESSAGE_STATUS_SENT,
        expires_in: 0,
        expire_started_at: None,
        unread,
        quote_text: None,
        quote_author_id: None,
        edited: false,
        quote_sent_at: None,
        kind: MESSAGE_KIND_EVENT,
        revision_at: None,
    })?;
    dao.touch_thread(thread, sent_at, Some(text), i32::from(unread))?;
    Ok(Some(id))
}

fn is_displayable(message: &DataMessage, body: Option<&str>) -> bool {
    message.reaction.is_none()
        && message.delete.is_none()
        && (body.is_some_and(|b| !b.trim().is_empty())
            || !message.attachments.is_empty()
            || message.sticker.as_ref().is_some_and(|s| s.data.is_some()))
}

fn event_text(message: &DataMessage) -> Option<String> {
    if (message.flags.unwrap_or(0) & FLAG_TIMER_UPDATE) != 0 {
        let secs = message.expire_timer.unwrap_or(0);
        return Some(if secs == 0 {
            "Disappearing messages turned off".into()
        } else {
            format!("Disappearing messages set to {}", format_duration(secs))
        });
    }
    if message
        .group_v2
        .as_ref()
        .is_some_and(|g| g.group_change.is_some())
        && message.body.is_none()
        && message.attachments.is_empty()
        && message.reaction.is_none()
        && message.delete.is_none()
    {
        return Some("Group updated".into());
    }
    if message.group_call_update.is_some() {
        return Some("Group call started".into());
    }
    None
}

fn format_duration(seconds: u32) -> String {
    if seconds.is_multiple_of(604_800) {
        format!("{} wk", seconds / 604_800)
    } else if seconds.is_multiple_of(86_400) {
        format!("{} d", seconds / 86_400)
    } else if seconds.is_multiple_of(3_600) {
        format!("{} h", seconds / 3_600)
    } else if seconds.is_multiple_of(60) {
        format!("{} min", seconds / 60)
    } else {
        format!("{seconds} s")
    }
}

fn message_kind_label(message: &DataMessage) -> Option<&'static str> {
    if message.sticker.is_some() {
        return Some("Sticker");
    }
    let first = message.attachments.first()?;
    if (first.flags.unwrap_or(0) & VOICE_FLAG) != 0 {
        Some("Voice note")
    } else if first
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.starts_with("image/"))
    {
        Some("Photo")
    } else {
        Some("File")
    }
}

fn make_snippet(body: Option<&str>, kind: Option<&str>) -> String {
    if let Some(b) = body.filter(|s| !s.trim().is_empty()) {
        b.chars().take(120).collect()
    } else {
        kind.unwrap_or("").to_string()
    }
}

fn make_snippet_count(body: Option<&str>, attachments: i32) -> String {
    make_snippet(body, (attachments > 0).then_some("Attachment"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use still_signal::proto::signalservice::data_message;
    use still_store::DB_KEY_LEN;

    struct TestSink;
    impl EventSink for TestSink {}

    fn temp_store(label: &str) -> (StillStore, std::path::PathBuf) {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("still_proc_{label}_{hex}.db"));
        let mut key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut key);
        (StillStore::open(&path, &key).unwrap(), path)
    }

    fn cleanup(path: &std::path::Path) {
        for ext in ["", "-wal", "-shm", "-journal"] {
            let mut s = path.as_os_str().to_os_string();
            s.push(ext);
            let _ = std::fs::remove_file(s);
        }
    }

    #[test]
    fn record_call_offer_uses_server_timestamp_not_random_call_id() {
        let (store, path) = temp_store("call_ts");
        let proc = EnvelopeProcessor::new(
            store.clone(),
            "11111111-1111-1111-1111-111111111111".into(),
            Arc::new(TestSink),
        );
        let offer = call_message::Offer {
            id: Some(9_000_000_000_000_000_000u64),
            r#type: Some(call_message::offer::Type::OfferAudioCall as i32),
            ..Default::default()
        };
        let server_ts = 1_750_000_000_000i64;
        let msg = store
            .transaction(|conn| {
                let dao = ChatDao::new(conn);
                let ev = proc
                    .record_call_offer(
                        &dao,
                        &offer,
                        "22222222-2222-2222-2222-222222222222",
                        None,
                        Some(server_ts),
                        server_ts + 500,
                    )?
                    .unwrap();
                dao.message(ev.message_id)
            })
            .unwrap()
            .unwrap();
        assert_eq!(msg.sent_at, server_ts);
        drop(proc);
        drop(store);
        cleanup(&path);
    }

    #[test]
    fn apply_timer_ignores_deletes_and_stale_versions() {
        let (store, path) = temp_store("timer");
        store
            .transaction(|conn| {
                let dao = ChatDao::new(conn);
                let rid = dao.insert_recipient(&RecipientRow {
                    id: 0,
                    aci: Some("22222222-2222-2222-2222-222222222222".into()),
                    pni: None,
                    e164: None,
                    name: None,
                    profile_name: Some("Alice".into()),
                    profile_key: None,
                    profile_fetched_at: 0,
                    expire_timer_version: 3,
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
                    expire_timer: 3600,
                    group_revision: -1,
                    can_edit: false,
                    muted: false,
                    pinned: false,
                    blocked: false,
                    archived: false,
                })?;

                // Delete-for-everyone without expire_timer must not zero the thread timer.
                let delete_msg = DataMessage {
                    delete: Some(data_message::Delete {
                        target_sent_timestamp: Some(12345),
                    }),
                    ..Default::default()
                };
                apply_timer(&dao, tid, &delete_msg, false)?;
                assert_eq!(dao.thread(tid)?.unwrap().expire_timer, 3600);

                // Older expire_timer_version must be ignored.
                let stale = DataMessage {
                    flags: Some(FLAG_TIMER_UPDATE),
                    expire_timer: Some(0),
                    expire_timer_version: Some(2),
                    ..Default::default()
                };
                apply_timer(&dao, tid, &stale, false)?;
                assert_eq!(dao.thread(tid)?.unwrap().expire_timer, 3600);

                // Newer expire_timer_version applies cleanly and bumps stored version.
                let fresh = DataMessage {
                    flags: Some(FLAG_TIMER_UPDATE),
                    expire_timer: Some(86_400),
                    expire_timer_version: Some(4),
                    ..Default::default()
                };
                apply_timer(&dao, tid, &fresh, false)?;
                assert_eq!(dao.thread(tid)?.unwrap().expire_timer, 86_400);
                assert_eq!(dao.recipient(rid)?.unwrap().expire_timer_version, 4);
                Ok(())
            })
            .unwrap();
        drop(store);
        cleanup(&path);
    }
}
