# still-sqlite3mc

Static C build of [SQLite3 Multiple Ciphers](https://utelle.github.io/SQLite3MultipleCiphers/)
(`sqlite3mc`) compiled directly into the Rust binary and exposed to `rusqlite` via its
`in_gecko` ABI mode.

## Why this crate exists

`rusqlite`'s standard `bundled-sqlcipher` feature pulls in OpenSSL or a separate
SQLCipher amalgamation that clashes with Signal's BoringSSL fork (`signalapp/boring`)
linked by `libsignal`. `still-sqlite3mc` compiles the self-contained `sqlite3mc` C
amalgamation from `sqlite3mc-src` with no OpenSSL dependency and configures it in
SQLCipher v4 mode.

## Build configuration

[`build.rs`](build.rs) compiles `sqlite3mc_amalgamation.c` via `cc` with:

- `-std=gnu99` — selects compiler `__atomic_*` builtins so `SQLITE3MC_SECURE_MEMORY=1`
  compiles cleanly under Android NDK Clang 18 as well as host GCC.
- `SQLITE_HAS_CODEC=1` — enables the SQLite3MultipleCiphers encryption codec (configured
  at connection open to SQLCipher v4: `AES-256-CBC` with `HMAC-SHA512` page authentication).
- `SQLITE_SECURE_DELETE=1` — overwrites deleted table rows and freed pages with zeros.
- `SQLITE3MC_SECURE_MEMORY=1` — compiles in sqlite3mc's secure memory allocator so
  `PRAGMA memory_security = 1` zeroes internal SQLite allocations on free.
- `SQLITE_TEMP_STORE=3` — forces temporary tables and indices into memory rather than
  plaintext temp files on disk.
- `SQLITE_ENABLE_FTS5=1`, `SQLITE_ENABLE_JSON1=1`, `SQLITE_THREADSAFE=1`,
  `SQLITE_USE_URI=1`, `SQLITE_DQS=0`, `SQLITE_DEFAULT_FOREIGN_KEYS=1`,
  `SQLITE_OMIT_LOAD_EXTENSION=1`, `SQLITE_ENABLE_COLUMN_METADATA=1`, `HAVE_USLEEP=1`
  (plus `SQLITE_OS_UNIX=1` on Android).

## Public API

[`src/lib.rs`](src/lib.rs) exposes a single function:

- `sqlite_version_number() -> i32` — ensures the linker retains the `sqlite3mc` static
  archive (so `rusqlite` in `in_gecko` mode resolves `sqlite3_*` symbols directly against
  it) and returns SQLite's numeric library version.
