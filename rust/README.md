# Still Rust Core

This Cargo workspace implements Still's entire Signal client engine, cryptography,
networking, and encrypted local storage in Rust. It compiles into a single native
library (`libstill_ffi.so`) consumed by the Android `signal-bridge` module over
[BoltFFI](https://github.com/boltffi/boltffi).

## Crates

| Crate | Role |
|---|---|
| [`still-sqlite3mc`](crates/still-sqlite3mc/README.md) | Static C build of SQLite3 Multiple Ciphers (`sqlite3mc`) wired into `rusqlite` (`SQLCipher v4` mode, secure delete, secure memory). |
| [`still-store`](crates/still-store/README.md) | Encrypted SQLite schema, chat/account DAOs, `libsignal_protocol` ACI/PNI stores, plaintext-to-encrypted migration, and `.stla` chunked `AES-256-GCM-SIV` attachment vault. |
| [`still-signal`](crates/still-signal/README.md) | Stateless Signal protocol, protobuf definitions, Sealed Sender / PQXDH crypto, authenticated/unauthenticated chat WebSockets, CDN2 attachments, Groups v2, provisioning, registration, backup archive crypto, and calling transport. |
| [`still-core`](crates/still-core/README.md) | Stateful client engine (`StillEngine`): receive loop, envelope processor, message sender/retry, prekey rotation, attachment downloads, profile/group/Storage Service sync, secondary linking, history import, primary promotion, and call signaling bridge. |
| [`still-ffi`](crates/still-ffi/README.md) | BoltFFI `cdylib` boundary, `ZeroAlloc` global allocator, Kotlin binding generation, and privacy-safe Android Logcat forwarding. |

Dependency flow:

```text
still-sqlite3mc
      │
      ▼
 still-store      still-signal
      │                │
      └───────┬────────┘
              ▼
          still-core
              │
              ▼
          still-ffi  ──► libstill_ffi.so + StillFfi.kt
```

## Security properties

- **Encrypted SQLite at rest:** `sqlite3mc` in SQLCipher v4 mode (`AES-256-CBC` +
  `HMAC-SHA512`, raw 256-bit key provided by Android Keystore), with
  `SQLITE_SECURE_DELETE=1`, `SQLITE_TEMP_STORE=3` (memory only), and
  `PRAGMA memory_security = 1`.
- **Encrypted attachments at rest:** `.stla` v1 chunked `AES-256-GCM-SIV` using a
  domain-separated HKDF-SHA256 subkey derived from the database key.
- **Heap zeroing:** `still-ffi` installs `zeroizing-alloc` as the global allocator
  so Rust heap allocations are wiped on free.
- **Checked arithmetic in release builds:** `[profile.release]` enables
  `overflow-checks = true` (relaxed only on constant-time arithmetic crates
  `curve25519-dalek`, `sha2`, and `hmac`).

## Building and testing

Run host unit tests and lints:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Build Android `.so` libraries and regenerate Kotlin bindings (requires
`aarch64-linux-android` and `x86_64-linux-android` Rust targets, Android NDK 27.1,
and `boltffi`):

```sh
cd crates/still-ffi
boltffi generate kotlin            # regenerate Kotlin bindings only
boltffi pack android --release     # compile Android .so libs + Kotlin bindings
```

## Updating Signal libraries

Signal servers reject clients whose version is roughly 90 days old. To bump:

1. Update the `libsignal` git tag (and `boring` / `tokio-boring` tag if required by
   `libsignal`) in [`Cargo.toml`](Cargo.toml).
2. Update `USER_AGENT` and `LIBRARIES_UPDATED` in
   [`crates/still-signal/src/env.rs`](crates/still-signal/src/env.rs).
3. Run `cargo test --workspace`, then repack Android bindings via
   `boltffi pack android --release` (or `../tools/release-apk.sh`).
