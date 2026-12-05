//! Chat, recipient, thread, message, reaction, attachment, envelope cache, and send-log DAOs.
//!
//! Direct Rust port of `ChatDao` and `EnvelopeDao` from Kotlin `StillDatabase.kt`, operating
//! on the exact Room v12 schema.

use rusqlite::{Connection, OptionalExtension, params};

use crate::Result;

pub const MESSAGE_STATUS_SENDING: i32 = 0;
pub const MESSAGE_STATUS_SENT: i32 = 1;
pub const MESSAGE_STATUS_DELIVERED: i32 = 2;
pub const MESSAGE_STATUS_READ: i32 = 3;
pub const MESSAGE_STATUS_FAILED: i32 = 4;

pub const MESSAGE_KIND_NORMAL: i32 = 0;
pub const MESSAGE_KIND_EVENT: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeRow {
    pub id: i64,
    pub envelope: Vec<u8>,
    pub server_delivered_timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientRow {
    pub id: i64,
    pub aci: Option<String>,
    pub pni: Option<String>,
    pub e164: Option<String>,
    pub name: Option<String>,
    pub profile_key: Option<Vec<u8>>,
    pub profile_name: Option<String>,
    pub profile_fetched_at: i64,
    pub expire_timer_version: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRow {
    pub id: i64,
    pub recipient_id: Option<i64>,
    pub group_id: Option<String>,
    pub group_master_key: Option<Vec<u8>>,
    pub title: Option<String>,
    pub last_message_at: i64,
    pub snippet: Option<String>,
    pub unread: i32,
    pub expire_timer: i32,
    pub group_revision: i32,
    pub can_edit: bool,
    pub muted: bool,
    pub pinned: bool,
    pub blocked: bool,
    pub archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadListRow {
    pub id: i64,
    pub recipient_id: Option<i64>,
    pub group_id: Option<String>,
    pub title: Option<String>,
    pub last_message_at: i64,
    pub snippet: Option<String>,
    pub unread: i32,
    pub expire_timer: i32,
    pub can_edit: bool,
    pub muted: bool,
    pub pinned: bool,
    pub blocked: bool,
    pub archived: bool,
    pub aci: Option<String>,
    pub e164: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRow {
    pub id: i64,
    pub thread_id: i64,
    pub sender_id: Option<i64>,
    pub sent_at: i64,
    pub received_at: i64,
    pub body: Option<String>,
    pub attachment_count: i32,
    pub status: i32,
    pub expires_in: i32,
    pub expire_started_at: Option<i64>,
    pub unread: bool,
    pub quote_text: Option<String>,
    pub quote_author_id: Option<i64>,
    pub edited: bool,
    pub quote_sent_at: Option<i64>,
    pub kind: i32,
    pub revision_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageListRow {
    pub id: i64,
    pub sender_id: Option<i64>,
    pub sent_at: i64,
    pub body: Option<String>,
    pub attachment_count: i32,
    pub status: i32,
    pub expires_in: i32,
    pub sender_name: Option<String>,
    pub sender_e164: Option<String>,
    pub kind: i32,
    pub edited: bool,
    pub quote_text: Option<String>,
    pub quote_author_aci: Option<String>,
    pub quote_author_name: Option<String>,
    pub reactions: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRow {
    pub id: i64,
    pub message_id: i64,
    pub pointer: Option<Vec<u8>>,
    pub content_type: String,
    pub file_name: Option<String>,
    pub size: i64,
    pub voice_note: bool,
    pub local_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRow {
    pub message_id: i64,
    pub thread_id: i64,
    pub body: String,
    pub sent_at: i64,
    pub group_id: Option<String>,
    pub title: Option<String>,
    pub aci: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadRow {
    pub id: i64,
    pub sent_at: i64,
    pub sender_aci: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRow {
    pub id: i64,
    pub name: Option<String>,
    pub e164: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLogRow {
    pub recipient_aci: String,
    pub sent_at: i64,
    pub content: Vec<u8>,
    pub group_id: Option<Vec<u8>>,
    pub created_at: i64,
}

pub struct EnvelopeDao<'a> {
    conn: &'a Connection,
}

impl<'a> EnvelopeDao<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn put(&self, envelope: &[u8], server_delivered_timestamp: i64) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO envelope_cache (envelope, serverDeliveredTimestamp) VALUES (?1, ?2)",
            params![envelope, server_delivered_timestamp],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn oldest(&self, limit: i64) -> Result<Vec<EnvelopeRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, envelope, serverDeliveredTimestamp FROM envelope_cache ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit], |r| {
                Ok(EnvelopeRow {
                    id: r.get(0)?,
                    envelope: r.get(1)?,
                    server_delivered_timestamp: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn remove(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM envelope_cache WHERE id = ?1", [id])?;
        Ok(())
    }
}

pub struct ChatDao<'a> {
    conn: &'a Connection,
}

impl<'a> ChatDao<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    // --- Recipients ---

    pub fn recipient(&self, id: i64) -> Result<Option<RecipientRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, aci, pni, e164, name, profileKey, profileName, profileFetchedAt, expireTimerVersion
                 FROM recipient WHERE id = ?1",
                [id],
                row_to_recipient,
            )
            .optional()?)
    }

    pub fn recipient_by_aci(&self, aci: &str) -> Result<Option<RecipientRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, aci, pni, e164, name, profileKey, profileName, profileFetchedAt, expireTimerVersion
                 FROM recipient WHERE aci = ?1",
                [aci],
                row_to_recipient,
            )
            .optional()?)
    }

    pub fn insert_recipient(&self, row: &RecipientRow) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO recipient (aci, pni, e164, name, profileKey, profileName, profileFetchedAt, expireTimerVersion)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.aci,
                row.pni,
                row.e164,
                row.name,
                row.profile_key,
                row.profile_name,
                row.profile_fetched_at,
                row.expire_timer_version,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn set_recipient_number(&self, id: i64, e164: &str) -> Result<()> {
        self.conn
            .execute("UPDATE recipient SET e164 = ?1 WHERE id = ?2", params![e164, id])?;
        Ok(())
    }

    pub fn set_recipient_name(&self, id: i64, name: Option<&str>) -> Result<()> {
        self.conn
            .execute("UPDATE recipient SET name = ?1 WHERE id = ?2", params![name, id])?;
        Ok(())
    }

    pub fn set_recipient_profile_key(&self, id: i64, profile_key: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE recipient
             SET profileFetchedAt = CASE WHEN profileKey = ?1 THEN profileFetchedAt ELSE 0 END,
                 profileKey = ?1
             WHERE id = ?2",
            params![profile_key, id],
        )?;
        Ok(())
    }

    pub fn set_profile(&self, id: i64, profile_name: Option<&str>, fetched_at: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE recipient SET profileName = ?1, profileFetchedAt = ?2 WHERE id = ?3",
            params![profile_name, fetched_at, id],
        )?;
        Ok(())
    }

    pub fn contacts(&self, self_aci: &str) -> Result<Vec<ContactRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, COALESCE(name, profileName) AS name, e164
             FROM recipient
             WHERE aci IS NOT NULL AND aci != ?1 AND COALESCE(name, profileName) IS NOT NULL
             ORDER BY COALESCE(name, profileName) COLLATE NOCASE",
        )?;
        let rows = stmt
            .query_map([self_aci], |r| {
                Ok(ContactRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    e164: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // --- Threads ---

    pub fn thread(&self, id: i64) -> Result<Option<ThreadRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, recipientId, groupId, groupMasterKey, title, lastMessageAt, snippet, unread,
                        expireTimer, groupRevision, canEdit, muted, pinned, blocked, archived
                 FROM thread WHERE id = ?1",
                [id],
                row_to_thread,
            )
            .optional()?)
    }

    pub fn thread_by_recipient(&self, recipient_id: i64) -> Result<Option<ThreadRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, recipientId, groupId, groupMasterKey, title, lastMessageAt, snippet, unread,
                        expireTimer, groupRevision, canEdit, muted, pinned, blocked, archived
                 FROM thread WHERE recipientId = ?1",
                [recipient_id],
                row_to_thread,
            )
            .optional()?)
    }

    pub fn thread_by_group(&self, group_id: &str) -> Result<Option<ThreadRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, recipientId, groupId, groupMasterKey, title, lastMessageAt, snippet, unread,
                        expireTimer, groupRevision, canEdit, muted, pinned, blocked, archived
                 FROM thread WHERE groupId = ?1",
                [group_id],
                row_to_thread,
            )
            .optional()?)
    }

    pub fn insert_thread(&self, row: &ThreadRow) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO thread (recipientId, groupId, groupMasterKey, title, lastMessageAt, snippet, unread,
                                 expireTimer, groupRevision, canEdit, muted, pinned, blocked, archived)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                row.recipient_id,
                row.group_id,
                row.group_master_key,
                row.title,
                row.last_message_at,
                row.snippet,
                row.unread,
                row.expire_timer,
                row.group_revision,
                row.can_edit as i32,
                row.muted as i32,
                row.pinned as i32,
                row.blocked as i32,
                row.archived as i32,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn touch_thread(
        &self,
        id: i64,
        at: i64,
        snippet: Option<&str>,
        unread_delta: i32,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE thread
             SET lastMessageAt = ?1,
                 snippet = ?2,
                 unread = unread + ?3,
                 archived = CASE WHEN ?3 > 0 THEN 0 ELSE archived END
             WHERE id = ?4",
            params![at, snippet, unread_delta, id],
        )?;
        Ok(())
    }

    pub fn threads(&self, archived: bool) -> Result<Vec<ThreadListRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.recipientId, t.groupId, t.title, t.lastMessageAt, t.snippet, t.unread,
                    t.expireTimer, t.canEdit, t.muted, t.pinned, t.blocked, t.archived,
                    r.aci, r.e164, COALESCE(r.name, r.profileName) AS name
             FROM thread t
             LEFT JOIN recipient r ON r.id = t.recipientId
             WHERE t.archived = ?1 AND (t.lastMessageAt > 0 OR t.groupId IS NOT NULL OR t.pinned = 1)
             ORDER BY t.pinned DESC, t.lastMessageAt DESC, t.title COLLATE NOCASE",
        )?;
        let rows = stmt
            .query_map([archived as i32], row_to_thread_list)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn set_muted(&self, id: i64, muted: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE thread SET muted = ?1 WHERE id = ?2",
            params![muted as i32, id],
        )?;
        Ok(())
    }

    pub fn set_pinned(&self, id: i64, pinned: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE thread SET pinned = ?1 WHERE id = ?2",
            params![pinned as i32, id],
        )?;
        Ok(())
    }

    pub fn set_blocked(&self, id: i64, blocked: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE thread SET blocked = ?1 WHERE id = ?2",
            params![blocked as i32, id],
        )?;
        Ok(())
    }

    pub fn set_archived(&self, id: i64, archived: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE thread SET archived = ?1 WHERE id = ?2",
            params![archived as i32, id],
        )?;
        Ok(())
    }

    pub fn set_group_members(&self, thread_id: i64, recipient_ids: &[i64]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM group_member WHERE threadId = ?1",
            [thread_id],
        )?;
        let mut stmt = self.conn.prepare(
            "INSERT OR REPLACE INTO group_member (threadId, recipientId) VALUES (?1, ?2)",
        )?;
        for &rid in recipient_ids {
            stmt.execute(params![thread_id, rid])?;
        }
        Ok(())
    }

    pub fn group_members(&self, thread_id: i64) -> Result<Vec<ContactRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, COALESCE(r.name, r.profileName) AS name, r.e164
             FROM group_member g
             JOIN recipient r ON r.id = g.recipientId
             WHERE g.threadId = ?1
             ORDER BY COALESCE(r.name, r.profileName, r.e164, 'zzz') COLLATE NOCASE",
        )?;
        let rows = stmt
            .query_map([thread_id], |r| {
                Ok(ContactRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    e164: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // --- Messages, Reactions, Attachments, Search, Expiry ---

    pub fn insert_message(&self, row: &MessageRow) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO message (threadId, senderId, sentAt, receivedAt, body, attachmentCount, status,
                                  expiresIn, expireStartedAt, unread, quoteText, quoteAuthorId, edited,
                                  quoteSentAt, kind, revisionAt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                row.thread_id,
                row.sender_id,
                row.sent_at,
                row.received_at,
                row.body,
                row.attachment_count,
                row.status,
                row.expires_in,
                row.expire_started_at,
                row.unread as i32,
                row.quote_text,
                row.quote_author_id,
                row.edited as i32,
                row.quote_sent_at,
                row.kind,
                row.revision_at,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn messages(&self, thread_id: i64, limit: i64) -> Result<Vec<MessageListRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM (
                 SELECT m.id, m.senderId, m.sentAt, m.body, m.attachmentCount, m.status, m.expiresIn,
                        COALESCE(r.name, r.profileName) AS senderName, r.e164 AS senderE164,
                        m.kind, m.edited, m.quoteText, q.aci AS quoteAuthorAci,
                        COALESCE(q.name, q.profileName, q.e164) AS quoteAuthorName,
                        (SELECT GROUP_CONCAT(emoji, ' ') FROM reaction WHERE messageId = m.id) AS reactions
                 FROM message m
                 LEFT JOIN recipient r ON r.id = m.senderId
                 LEFT JOIN recipient q ON q.id = m.quoteAuthorId
                 WHERE m.threadId = ?1
                 ORDER BY m.sentAt DESC
                 LIMIT ?2
             ) ORDER BY sentAt",
        )?;
        let rows = stmt
            .query_map(params![thread_id, limit], |r| {
                Ok(MessageListRow {
                    id: r.get(0)?,
                    sender_id: r.get(1)?,
                    sent_at: r.get(2)?,
                    body: r.get(3)?,
                    attachment_count: r.get(4)?,
                    status: r.get(5)?,
                    expires_in: r.get(6)?,
                    sender_name: r.get(7)?,
                    sender_e164: r.get(8)?,
                    kind: r.get(9)?,
                    edited: r.get::<_, i32>(10)? != 0,
                    quote_text: r.get(11)?,
                    quote_author_aci: r.get(12)?,
                    quote_author_name: r.get(13)?,
                    reactions: r.get(14)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn put_reaction(&self, message_id: i64, reactor_id: i64, emoji: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO reaction (messageId, reactorId, emoji) VALUES (?1, ?2, ?3)",
            params![message_id, reactor_id, emoji],
        )?;
        Ok(())
    }

    pub fn remove_reaction(&self, message_id: i64, reactor_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM reaction WHERE messageId = ?1 AND reactorId = ?2",
            params![message_id, reactor_id],
        )?;
        Ok(())
    }

    pub fn insert_attachment(&self, row: &AttachmentRow) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO attachment (messageId, pointer, contentType, fileName, size, voiceNote, localPath)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.message_id,
                row.pointer,
                row.content_type,
                row.file_name,
                row.size,
                row.voice_note as i32,
                row.local_path,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn attachments_for_thread(&self, thread_id: i64) -> Result<Vec<AttachmentRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.messageId, a.pointer, a.contentType, a.fileName, a.size, a.voiceNote, a.localPath
             FROM attachment a
             JOIN message m ON m.id = a.messageId
             WHERE m.threadId = ?1",
        )?;
        let rows = stmt
            .query_map([thread_id], |r| {
                Ok(AttachmentRow {
                    id: r.get(0)?,
                    message_id: r.get(1)?,
                    pointer: r.get(2)?,
                    content_type: r.get(3)?,
                    file_name: r.get(4)?,
                    size: r.get(5)?,
                    voice_note: r.get::<_, i32>(6)? != 0,
                    local_path: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn search(&self, query: &str) -> Result<Vec<SearchRow>> {
        let escaped = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.threadId, m.body, m.sentAt, t.groupId, t.title, r.aci,
                    COALESCE(r.name, r.profileName, r.e164) AS name
             FROM message m
             JOIN thread t ON t.id = m.threadId
             LEFT JOIN recipient r ON r.id = t.recipientId
             WHERE m.kind = 0 AND m.body LIKE '%' || ?1 || '%' ESCAPE '\\'
             ORDER BY m.sentAt DESC
             LIMIT 50",
        )?;
        let rows = stmt
            .query_map([escaped], |r| {
                Ok(SearchRow {
                    message_id: r.get(0)?,
                    thread_id: r.get(1)?,
                    body: r.get(2)?,
                    sent_at: r.get(3)?,
                    group_id: r.get(4)?,
                    title: r.get(5)?,
                    aci: r.get(6)?,
                    name: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn mark_thread_read(&self, thread_id: i64, now_ms: i64) -> Result<Vec<UnreadRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.sentAt, r.aci
             FROM message m
             LEFT JOIN recipient r ON r.id = m.senderId
             WHERE m.threadId = ?1 AND m.unread = 1",
        )?;
        let unread = stmt
            .query_map([thread_id], |r| {
                Ok(UnreadRow {
                    id: r.get(0)?,
                    sent_at: r.get(1)?,
                    sender_aci: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        self.conn.execute(
            "UPDATE message
             SET unread = 0,
                 expireStartedAt = CASE WHEN expiresIn > 0 AND expireStartedAt IS NULL THEN ?1 ELSE expireStartedAt END
             WHERE threadId = ?2 AND unread = 1",
            params![now_ms, thread_id],
        )?;
        self.conn
            .execute("UPDATE thread SET unread = 0 WHERE id = ?1", [thread_id])?;
        Ok(unread)
    }

    pub fn delete_expired(&self, now_ms: i64) -> Result<usize> {
        let deleted = self.conn.execute(
            "DELETE FROM message
             WHERE expiresIn > 0 AND expireStartedAt IS NOT NULL AND expireStartedAt + expiresIn * 1000 <= ?1",
            [now_ms],
        )?;
        Ok(deleted)
    }

    // --- Send log (24h resend request answers) ---

    pub fn put_send_log(&self, row: &SendLogRow) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO send_log (recipientAci, sentAt, content, groupId, createdAt)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                row.recipient_aci,
                row.sent_at,
                row.content,
                row.group_id,
                row.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn send_log(&self, recipient_aci: &str, sent_at: i64) -> Result<Option<SendLogRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT recipientAci, sentAt, content, groupId, createdAt
                 FROM send_log WHERE recipientAci = ?1 AND sentAt = ?2",
                params![recipient_aci, sent_at],
                |r| {
                    Ok(SendLogRow {
                        recipient_aci: r.get(0)?,
                        sent_at: r.get(1)?,
                        content: r.get(2)?,
                        group_id: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn prune_send_log(&self, before_ms: i64) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM send_log WHERE createdAt < ?1", [before_ms])?)
    }
}

fn row_to_recipient(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecipientRow> {
    Ok(RecipientRow {
        id: r.get(0)?,
        aci: r.get(1)?,
        pni: r.get(2)?,
        e164: r.get(3)?,
        name: r.get(4)?,
        profile_key: r.get(5)?,
        profile_name: r.get(6)?,
        profile_fetched_at: r.get(7)?,
        expire_timer_version: r.get(8)?,
    })
}

fn row_to_thread(r: &rusqlite::Row<'_>) -> rusqlite::Result<ThreadRow> {
    Ok(ThreadRow {
        id: r.get(0)?,
        recipient_id: r.get(1)?,
        group_id: r.get(2)?,
        group_master_key: r.get(3)?,
        title: r.get(4)?,
        last_message_at: r.get(5)?,
        snippet: r.get(6)?,
        unread: r.get(7)?,
        expire_timer: r.get(8)?,
        group_revision: r.get(9)?,
        can_edit: r.get::<_, i32>(10)? != 0,
        muted: r.get::<_, i32>(11)? != 0,
        pinned: r.get::<_, i32>(12)? != 0,
        blocked: r.get::<_, i32>(13)? != 0,
        archived: r.get::<_, i32>(14)? != 0,
    })
}

fn row_to_thread_list(r: &rusqlite::Row<'_>) -> rusqlite::Result<ThreadListRow> {
    Ok(ThreadListRow {
        id: r.get(0)?,
        recipient_id: r.get(1)?,
        group_id: r.get(2)?,
        title: r.get(3)?,
        last_message_at: r.get(4)?,
        snippet: r.get(5)?,
        unread: r.get(6)?,
        expire_timer: r.get(7)?,
        can_edit: r.get::<_, i32>(8)? != 0,
        muted: r.get::<_, i32>(9)? != 0,
        pinned: r.get::<_, i32>(10)? != 0,
        blocked: r.get::<_, i32>(11)? != 0,
        archived: r.get::<_, i32>(12)? != 0,
        aci: r.get(13)?,
        e164: r.get(14)?,
        name: r.get(15)?,
    })
}
