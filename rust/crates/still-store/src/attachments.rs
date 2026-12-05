//! Post-quantum 256-bit symmetric encryption at rest for local attachment files.
//!
//! File format (`STLA` v1):
//! - Header (46 bytes): `MAGIC("STLA")` | `version(1)` | `cipher_id(1 = AES-256-GCM-SIV-64K)`
//!   | `salt(32B)` | `nonce_prefix(8B)`
//! - Per-file key: `HKDF-SHA-512(ikm = vault_key, salt = file_salt, info = b"still.attachment.file.v1")`
//! - Chunk stream (64 KiB plaintext chunks): `[ciphertext_len_u32_be][ciphertext + 16B tag]`
//!   where each chunk uses nonce `nonce_prefix[0..8] || chunk_index_u32_be` and
//!   AAD `header || chunk_index_u32_be || is_final_u8`.
//!   The final chunk (including an empty chunk for 0-byte files) has `is_final = 1`,
//!   making truncation, reordering, or splicing attacks cryptographically detectable.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{DB_KEY_LEN, Result, StoreError};

const MAGIC: &[u8; 4] = b"STLA";
const FORMAT_VERSION: u8 = 1;
const CIPHER_AES256_GCM_SIV_64K: u8 = 1;
const SALT_LEN: usize = 32;
const NONCE_PREFIX_LEN: usize = 8;
const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN + NONCE_PREFIX_LEN;
const CHUNK_SIZE: usize = 64 * 1024;
const GCM_TAG_LEN: usize = 16;

/// Encrypts and decrypts local attachment files using a 256-bit vault subkey derived via HKDF-SHA-512.
#[derive(Clone)]
pub struct AttachmentVault {
    vault_key: Zeroizing<[u8; DB_KEY_LEN]>,
}

impl AttachmentVault {
    /// Derives a dedicated 256-bit attachment vault key from the 256-bit root database key.
    pub fn from_root_key(root_key: &[u8; DB_KEY_LEN]) -> Self {
        let hk = Hkdf::<Sha512>::new(None, root_key);
        let mut vault_key = Zeroizing::new([0u8; DB_KEY_LEN]);
        hk.expand(b"still.attachment.vault.v1", &mut *vault_key)
            .expect("32 bytes is valid HKDF-SHA-512 output length");
        Self { vault_key }
    }

    fn derive_file_key(&self, salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; DB_KEY_LEN]> {
        let hk = Hkdf::<Sha512>::new(Some(salt), &*self.vault_key);
        let mut file_key = Zeroizing::new([0u8; DB_KEY_LEN]);
        hk.expand(b"still.attachment.file.v1", &mut *file_key)
            .expect("32 bytes is valid HKDF-SHA-512 output length");
        file_key
    }

    /// Encrypts `plaintext` into a self-authenticating `STLA` v1 file at `path` (atomic write via unique `.tmp`).
    pub fn write_encrypted(&self, path: impl AsRef<Path>, plaintext: &[u8]) -> Result<()> {
        let path = path.as_ref();
        let tmp = unique_tmp_path(path);
        let res = (|| -> Result<()> {
            let mut out = File::create(&tmp)?;
            self.encrypt_reader(plaintext, &mut out)?;
            out.sync_all()?;
            drop(out);
            fs::rename(&tmp, path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }

    /// Streams encryption from a file at `src` into an `STLA` v1 file at `dst`, returning the
    /// plaintext byte count (avoiding whole-file RAM buffering for large attachments).
    pub fn encrypt_file(&self, src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<u64> {
        let src = src.as_ref();
        let dst = dst.as_ref();
        let plain_len = fs::metadata(src)?.len();
        let tmp = unique_tmp_path(dst);
        let res = (|| -> Result<()> {
            let input = File::open(src)?;
            let mut out = File::create(&tmp)?;
            self.encrypt_reader(input, &mut out)?;
            out.sync_all()?;
            drop(out);
            fs::rename(&tmp, dst)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res.map(|()| plain_len)
    }

    /// Streams decryption & authentication from an `STLA` v1 file at `src` into `dst` atomically,
    /// deleting any partial temp output if authentication fails.
    pub fn decrypt_file(&self, src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<()> {
        let src = src.as_ref();
        let dst = dst.as_ref();
        if let Some(parent) = dst.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = unique_tmp_path(dst);
        let res = (|| -> Result<()> {
            let mut input = File::open(src)?;
            let mut out = File::create(&tmp)?;
            self.decrypt_to_writer(&mut input, &mut out)?;
            out.sync_all()?;
            drop(out);
            fs::rename(&tmp, dst)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }

    /// Reads and authenticates an `STLA` v1 attachment file at `path`, returning zeroizing plaintext.
    pub fn read_decrypted(&self, path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>> {
        let mut file = File::open(path)?;
        let mut plain = Zeroizing::new(Vec::new());
        self.decrypt_to_writer(&mut file, &mut *plain)?;
        Ok(plain)
    }

    /// Streams encryption from `reader` into `writer`.
    pub fn encrypt_reader<R: Read, W: Write>(&self, mut reader: R, mut writer: W) -> Result<()> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_prefix);

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = FORMAT_VERSION;
        header[5] = CIPHER_AES256_GCM_SIV_64K;
        header[6..6 + SALT_LEN].copy_from_slice(&salt);
        header[6 + SALT_LEN..HEADER_LEN].copy_from_slice(&nonce_prefix);
        writer.write_all(&header)?;

        let file_key = self.derive_file_key(&salt);
        let cipher = Aes256GcmSiv::new_from_slice(&*file_key)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM-SIV key length"))?;

        // Double-buffered read so we always know with certainty which chunk is final.
        let mut current = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut next = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut cur_len = read_full(&mut reader, &mut current)?;
        let mut chunk_index: u32 = 0;

        loop {
            let next_len = if cur_len == CHUNK_SIZE {
                read_full(&mut reader, &mut next)?
            } else {
                0
            };
            let is_final = next_len == 0;

            let nonce = make_nonce(&nonce_prefix, chunk_index);
            let aad = make_aad(&header, chunk_index, is_final);
            let ct = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: &current[..cur_len],
                        aad: &aad,
                    },
                )
                .map_err(|_| StoreError::Crypto("attachment chunk encryption failed"))?;

            let ct_len: u32 = ct
                .len()
                .try_into()
                .map_err(|_| StoreError::Crypto("ciphertext chunk overflow"))?;
            writer.write_all(&ct_len.to_be_bytes())?;
            writer.write_all(&ct)?;

            if is_final {
                break;
            }
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(StoreError::Crypto("attachment exceeds max chunk count"))?;
            std::mem::swap(&mut current, &mut next);
            cur_len = next_len;
        }
        Ok(())
    }

    /// Streams decryption & authentication from `reader` into `writer`.
    pub fn decrypt_to_writer<R: Read, W: Write>(&self, mut reader: R, writer: W) -> Result<()> {
        let mut header = [0u8; HEADER_LEN];
        reader
            .read_exact(&mut header)
            .map_err(|_| StoreError::Crypto("truncated attachment header"))?;
        if &header[0..4] != MAGIC {
            return Err(StoreError::Crypto("invalid attachment magic"));
        }
        if header[4] != FORMAT_VERSION || header[5] != CIPHER_AES256_GCM_SIV_64K {
            return Err(StoreError::Crypto("unsupported attachment cipher/version"));
        }
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        salt.copy_from_slice(&header[6..6 + SALT_LEN]);
        nonce_prefix.copy_from_slice(&header[6 + SALT_LEN..HEADER_LEN]);

        let file_key = self.derive_file_key(&salt);
        let cipher = Aes256GcmSiv::new_from_slice(&*file_key)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM-SIV key length"))?;

        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .map_err(|_| StoreError::Crypto("unexpected EOF before final attachment chunk"))?;
        self.decrypt_remaining(&cipher, &header, &nonce_prefix, 0, len_buf, reader, writer)
    }

    #[allow(clippy::too_many_arguments)]
    fn decrypt_remaining<R: Read, W: Write>(
        &self,
        cipher: &Aes256GcmSiv,
        header: &[u8; HEADER_LEN],
        nonce_prefix: &[u8; NONCE_PREFIX_LEN],
        mut chunk_index: u32,
        mut len_buf: [u8; 4],
        mut reader: R,
        mut writer: W,
    ) -> Result<()> {
        let max_ct_len = CHUNK_SIZE + GCM_TAG_LEN;
        loop {
            let ct_len = u32::from_be_bytes(len_buf) as usize;
            if ct_len < GCM_TAG_LEN || ct_len > max_ct_len {
                return Err(StoreError::Crypto("invalid attachment chunk length"));
            }
            let mut ct = vec![0u8; ct_len];
            reader
                .read_exact(&mut ct)
                .map_err(|_| StoreError::Crypto("truncated attachment chunk"))?;

            let mut next_byte = [0u8; 1];
            let has_more = read_one_retry_eintr(&mut reader, &mut next_byte)? > 0;
            let is_final = !has_more;

            let nonce = make_nonce(nonce_prefix, chunk_index);
            let aad = make_aad(header, chunk_index, is_final);
            let plain = Zeroizing::new(
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| StoreError::Crypto("attachment authentication failed"))?,
            );
            writer.write_all(&plain)?;

            if is_final {
                return Ok(());
            }
            let mut rest = [0u8; 3];
            reader
                .read_exact(&mut rest)
                .map_err(|_| StoreError::Crypto("truncated next chunk length"))?;
            len_buf[0] = next_byte[0];
            len_buf[1..4].copy_from_slice(&rest);
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(StoreError::Crypto("attachment chunk index overflow"))?;
        }
    }
}

fn unique_tmp_path(target: &Path) -> std::path::PathBuf {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".{}.tmp", hex::encode(suffix)));
    std::path::PathBuf::from(os)
}

fn read_one_retry_eintr<R: Read>(reader: &mut R, buf: &mut [u8; 1]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn make_nonce(prefix: &[u8; NONCE_PREFIX_LEN], chunk_index: u32) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(prefix);
    bytes[8..12].copy_from_slice(&chunk_index.to_be_bytes());
    Nonce::from(bytes)
}

fn make_aad(header: &[u8; HEADER_LEN], chunk_index: u32, is_final: bool) -> [u8; HEADER_LEN + 5] {
    let mut aad = [0u8; HEADER_LEN + 5];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&chunk_index.to_be_bytes());
    aad[HEADER_LEN + 4] = u8::from(is_final);
    aad
}
