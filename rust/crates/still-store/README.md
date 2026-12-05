# still-store

Encrypted local persistence for Still: SQLite database management (`still-sqlite3mc`),
chat/account DAOs, `libsignal_protocol` storage backends, plaintext-to-encrypted database
migration, and the `.stla` encrypted attachment vault.

## Modules

| File | Responsibility |
|---|---|
| [`src/lib.rs`](src/lib.rs) | `StillStore` handle, raw-key SQLCipher v4 keying, `PRAGMA` hardening, transaction wrapper, `session_lock()`, and atomic legacy migration. |
| [`src/schema.rs`](src/schema.rs) | Schema v12 DDL (matching Still `0.1.x` Room tables/indices so upgrades migrate cleanly without re-linking). |
| [`src/account.rs`](src/account.rs) | `AccountDao`: account credentials, ACI/PNI identity keypairs, registration IDs, profile/storage keys, prekey cursors, `history_state`, and `settings`. |
| [`src/chats.rs`](src/chats.rs) | `ChatDao`: `recipient`, `thread`, `message`, `attachment`, `reaction`, `send_log`, `pending_envelope`, disappearing-message expiry queries, and search. |
| [`src/protocol.rs`](src/protocol.rs) | `SignalProtocolStore`: implements `libsignal_protocol`'s `IdentityKeyStore`, `PreKeyStore`, `SignedPreKeyStore`, `KyberPreKeyStore`, `SessionStore`, and `SenderKeyStore` for both `AccountKind::Aci` and `AccountKind::Pni`. |
| [`src/attachments.rs`](src/attachments.rs) | `AttachmentVault`: chunked `AES-256-GCM-SIV` `.stla` encryption/decryption (in-memory and streaming file-to-file) with atomic writes. |

## Database encryption & hardening

Opening a database via `StillStore::open` or `StillStore::open_or_migrate`:

1. Configures `PRAGMA cipher = 'sqlcipher'`, `PRAGMA legacy = 4`, and applies the 32-byte
   key directly (`x'<hex>'`, bypassing PBKDF2 because the key is already 256-bit random
   entropy wrapped by Android Keystore).
2. Enables `PRAGMA memory_security = 1`, `PRAGMA busy_timeout = 5000`,
   `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`,
   `PRAGMA foreign_keys = ON`, and `PRAGMA secure_delete = ON`.
3. Verifies decryption immediately by reading `sqlite_master`. Wrong keys fail closed.

`StillStore::session_lock()` provides a process-wide async mutex that `still-core` holds
around Double Ratchet / PQXDH / Sender Key encrypt and decrypt operations so concurrent
send and receive tasks cannot race read-modify-write updates on `session` rows.

## Legacy migration (`0.1.x` -> `0.2.x`)

`StillStore::open_or_migrate(encrypted_path, legacy_plaintext_path, key)` handles
in-place upgrades from `0.1.x`'s unencrypted Room `still.db`:

- Verifies the legacy DB is initialized (`user_version > 0`).
- Copies it via SQLite's online backup API into a temporary `.migrating` file (with an
  RAII cleanup guard for `.migrating`, `-wal`, `-shm`, and `-journal` on error).
- Normalizes `page_size = 4096; VACUUM;` before rekeying to SQLCipher v4.
- Atomically renames `.migrating` to `still-pq.db`.
- Leaves the legacy plaintext `still.db` intact until `still-core` confirms a successful
  authenticated connection to Signal, after which the legacy file is purged.

## `.stla` attachment format

Attachments are encrypted under a 256-bit subkey derived via HKDF-SHA256
(`info = "still-attachment-vault-v1"`) from the database key:

- **Header (46 bytes):** magic `b"STLA"`, version `1`, 16-byte random salt, 12-byte base
  nonce, 4-byte chunk size (`65536`), 8-byte total plaintext length.
- **Chunks:** each chunk is encrypted with `AES-256-GCM-SIV` using a per-chunk nonce
  (XORed with chunk index) and AAD binding header metadata, chunk index, and an `is_final`
  flag so truncation, reordering, and cross-file splicing are rejected.

## Protocol store invariants

- **Identity trust:** first-seen remote identity keys are saved trusted (`trust = 0`).
  Replacing an existing differing key marks it untrusted (`trust = 1`) and archives
  existing sessions; `is_trusted_identity(Direction::Sending)` rejects sending until
  `force_save_identity` explicitly approves the new key.
- **Kyber replay protection:** `mark_kyber_pre_key_used` persists `(kyberId, ecPreKeyId,
  baseKey)` in `kyber_used` for last-resort Kyber-1024 prekeys, and removing a Kyber
  prekey cleans its `kyber_used` rows.
- **Sender keys:** `store_sender_key` preserves original `createdAt` on ratchet updates
  via `ON CONFLICT DO UPDATE` so rotation schedules stay accurate.

## Testing

```sh
cargo test -p still-store
```
