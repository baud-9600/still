//! Encrypted CDN attachment download and upload backed by [`still_store::AttachmentVault`].
//!
//! Port of Kotlin `Attachments.kt`, upgraded so **plaintext media never touches flash**:
//! - Downloads from Signal CDN -> verifies SHA-256 + HMAC-SHA256 -> decrypts in RAM ->
//!   writes directly to `<attachments_dir>/<id>.stla` encrypted with per-file HKDF-SHA-512 +
//!   chunked AES-256-GCM-SIV (except `text/x-signal-plain`, which updates `message.body` in the
//!   encrypted SQLite DB and deletes the attachment row).
//! - Uploads read from `AttachmentVault` (with transparent fallback for freshly-picked plaintext
//!   files), encrypt with Signal's CDN `AttachmentCipher` + exponential padding, upload once to
//!   CDN2/CDN3, and store the resulting `AttachmentPointer` protobuf on the DB row so retries
//!   never re-upload.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use libsignal_net::chat::ChatConnection;
use prost::Message as _;
use still_signal::SignalError;
use still_signal::cdn::{
    CdnRemoteId, decrypt_attachment, download_cdn_object, encrypt_attachment, upload_cdn_object,
};
use still_signal::proto::signalservice::{AttachmentPointer, attachment_pointer};
use still_signal::transport::SignalTransport;
use still_store::StillStore;
use still_store::chats::{AttachmentRow, ChatDao};
use zeroize::Zeroizing;

use crate::Result;

const AUTO_MAX_SIZE: i64 = 10 * 1024 * 1024;
const MAX_DOWNLOAD_SIZE: usize = 150 * 1024 * 1024;
const AUTO_WINDOW_MS: i64 = 24 * 3600 * 1000;
const VOICE_FLAG: u32 = 1;

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Manages downloading, vaulting, reading, and uploading message attachments.
pub struct AttachmentManager {
    store: StillStore,
    transport: Arc<SignalTransport>,
    attachments_dir: PathBuf,
    busy: Mutex<HashSet<i64>>,
}

impl AttachmentManager {
    pub fn new(
        store: StillStore,
        transport: Arc<SignalTransport>,
        attachments_dir: PathBuf,
    ) -> Self {
        Self {
            store,
            transport,
            attachments_dir,
            busy: Mutex::new(HashSet::new()),
        }
    }

    /// Auto-fetches recent images, voice notes, and `text/x-signal-plain` long texts (<= 10 MiB, last 24h).
    pub async fn fetch_new(&self) -> Result<usize> {
        let since = now_millis().saturating_sub(AUTO_WINDOW_MS);
        let rows = self
            .store
            .with_conn(|conn| ChatDao::new(conn).attachments_to_fetch(AUTO_MAX_SIZE, since))?;
        let mut count = 0usize;
        for row in rows {
            if self.download_row(&row).await.is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Fetches a specific attachment row on user tap.
    pub async fn fetch_by_id(&self, attachment_id: i64) -> Result<bool> {
        let Some(row) = self
            .store
            .with_conn(|conn| ChatDao::new(conn).attachment(attachment_id))?
        else {
            return Ok(false);
        };
        self.download_row(&row).await
    }

    /// Decrypts a locally stored attachment from `AttachmentVault`.
    ///
    /// Legacy plaintext fallback is gated strictly on file extension: any `.stla` file MUST
    /// authenticate via AEAD (never falling back on corrupted magic), whereas pre-migration
    /// non-`.stla` files are read directly even if shorter than the 46-byte `STLA` header.
    pub fn read_attachment_bytes(&self, local_path: &Path) -> Result<Zeroizing<Vec<u8>>> {
        if local_path.extension().and_then(|e| e.to_str()) == Some("stla") {
            return Ok(self.store.attachment_vault().read_decrypted(local_path)?);
        }
        let raw = std::fs::read(local_path).map_err(still_store::StoreError::from)?;
        Ok(Zeroizing::new(raw))
    }

    /// Streams decryption of an encrypted `.stla` attachment (or copies a legacy plaintext file)
    /// into `dest_path`, avoiding whole-file RAM buffering for external viewers.
    pub fn decrypt_attachment_to_file(&self, local_path: &Path, dest_path: &Path) -> Result<()> {
        if local_path.extension().and_then(|e| e.to_str()) == Some("stla") {
            self.store
                .attachment_vault()
                .decrypt_file(local_path, dest_path)?;
            return Ok(());
        }
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(still_store::StoreError::from)?;
        }
        std::fs::copy(local_path, dest_path).map_err(still_store::StoreError::from)?;
        Ok(())
    }

    /// Streams encryption of a plaintext outgoing file at `src` into `AttachmentVault` (`.stla`)
    /// and returns `(vault_path, plaintext_size)`.
    pub fn vault_outgoing_file(&self, file_stem: &str, src: &Path) -> Result<(PathBuf, u64)> {
        std::fs::create_dir_all(&self.attachments_dir).map_err(still_store::StoreError::from)?;
        let path = self.attachments_dir.join(format!("{file_stem}.stla"));
        let size = self.store.attachment_vault().encrypt_file(src, &path)?;
        Ok((path, size))
    }

    /// Stores outgoing attachment bytes encrypted in `AttachmentVault` and returns the vault path.
    pub fn vault_outgoing_bytes(&self, file_stem: &str, plaintext: &[u8]) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.attachments_dir).map_err(still_store::StoreError::from)?;
        let path = self.attachments_dir.join(format!("{file_stem}.stla"));
        self.store
            .attachment_vault()
            .write_encrypted(&path, plaintext)?;
        Ok(path)
    }

    /// Uploads an outgoing attachment row once to Signal's CDN and returns its [`AttachmentPointer`].
    /// If the row already has a serialized `pointer`, reuses it without re-uploading.
    pub async fn ensure_uploaded_pointer(
        &self,
        auth_ws: &ChatConnection,
        row: &AttachmentRow,
    ) -> Result<AttachmentPointer> {
        if let Some(existing) = row.pointer.as_deref() {
            return Ok(AttachmentPointer::decode(existing).map_err(SignalError::from)?);
        }
        let local_path = row
            .local_path
            .as_deref()
            .ok_or(SignalError::Config("outgoing attachment missing localPath"))?;
        let plaintext = self.read_attachment_bytes(Path::new(local_path))?;
        let encrypted = encrypt_attachment(&plaintext)?;
        let uploaded =
            upload_cdn_object(&self.transport, auth_ws, Bytes::from(encrypted.ciphertext)).await?;

        let mut rand_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_bytes);
        let client_uuid = uuid::Builder::from_random_bytes(rand_bytes).into_uuid();

        let ptr = AttachmentPointer {
            content_type: Some(row.content_type.clone()),
            key: Some(encrypted.key.to_vec()),
            size: Some(encrypted.plaintext_len as u32),
            digest: Some(encrypted.digest.to_vec()),
            file_name: row.file_name.clone(),
            flags: if row.voice_note {
                Some(VOICE_FLAG)
            } else {
                None
            },
            cdn_number: Some(uploaded.cdn_number),
            upload_timestamp: Some(uploaded.upload_timestamp_ms),
            client_uuid: Some(client_uuid.as_bytes().to_vec()),
            attachment_identifier: Some(attachment_pointer::AttachmentIdentifier::CdnKey(
                uploaded.cdn_key,
            )),
            ..Default::default()
        };

        let encoded = ptr.encode_to_vec();
        self.store
            .with_conn(|conn| ChatDao::new(conn).set_attachment_pointer(row.id, &encoded))?;
        Ok(ptr)
    }

    async fn download_row(&self, row: &AttachmentRow) -> Result<bool> {
        if row.local_path.is_some() {
            return Ok(true);
        }
        let Some(raw_ptr) = row.pointer.as_deref() else {
            return Ok(false);
        };
        struct BusyGuard<'a>(&'a std::sync::Mutex<HashSet<i64>>, i64);
        impl Drop for BusyGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.remove(&self.1);
                }
            }
        }
        {
            let mut guard = self.busy.lock().unwrap();
            if !guard.insert(row.id) {
                return Ok(false);
            }
        }
        let _busy_guard = BusyGuard(&self.busy, row.id);

        self.download_row_inner(row, raw_ptr).await
    }

    async fn download_row_inner(&self, row: &AttachmentRow, raw_ptr: &[u8]) -> Result<bool> {
        let ptr = AttachmentPointer::decode(raw_ptr).map_err(SignalError::from)?;
        let remote_id = match ptr.attachment_identifier.as_ref() {
            Some(attachment_pointer::AttachmentIdentifier::CdnKey(k)) => {
                CdnRemoteId::StringKey(k.clone())
            }
            Some(attachment_pointer::AttachmentIdentifier::CdnId(id)) => CdnRemoteId::Numeric(*id),
            None => return Ok(false),
        };
        let cdn_num = ptr.cdn_number.unwrap_or(0);
        let Some(key) = ptr.key.as_deref() else {
            return Ok(false);
        };
        let Some(digest) = ptr.digest.as_deref() else {
            return Ok(false);
        };

        let wire =
            download_cdn_object(&self.transport, cdn_num, &remote_id, MAX_DOWNLOAD_SIZE).await?;
        self.store_decrypted_download(row, &wire, key, digest, ptr.size.map(|s| s as usize))
    }

    /// Decrypts downloaded Signal CDN bytes and stores them either inline (`text/x-signal-plain`)
    /// or encrypted inside `AttachmentVault` (`.stla`). Public for offline integration tests.
    pub fn store_decrypted_download(
        &self,
        row: &AttachmentRow,
        wire: &[u8],
        key: &[u8],
        digest: &[u8],
        unpadded_size: Option<usize>,
    ) -> Result<bool> {
        let plaintext = decrypt_attachment(wire, key, digest, unpadded_size)?;

        if row.content_type.starts_with("text/x-signal-plain") {
            let text = String::from_utf8_lossy(&plaintext).into_owned();
            let snippet: String = text.chars().take(120).collect();
            self.store.transaction(|conn| {
                let dao = ChatDao::new(conn);
                dao.set_body(row.message_id, &text)?;
                dao.delete_attachment(row.id)?;
                if let Some(msg) = dao.message(row.message_id)? {
                    let remaining = dao.attachments_of(row.message_id)?.len() as i32;
                    dao.set_attachment_count(row.message_id, remaining)?;
                    if let Some(last) = dao.last_message(msg.thread_id)?
                        && last.id == msg.id
                    {
                        dao.set_snippet(msg.thread_id, Some(&snippet))?;
                    }
                }
                Ok(())
            })?;
            return Ok(true);
        }

        std::fs::create_dir_all(&self.attachments_dir).map_err(still_store::StoreError::from)?;
        let vault_path = self.attachments_dir.join(format!("{}.stla", row.id));
        self.store
            .attachment_vault()
            .write_encrypted(&vault_path, &plaintext)?;

        let path_str = vault_path.to_string_lossy().into_owned();
        self.store
            .with_conn(|conn| ChatDao::new(conn).set_attachment_path(row.id, &path_str))?;
        Ok(true)
    }
}
