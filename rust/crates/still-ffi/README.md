# still-ffi

[BoltFFI](https://github.com/boltffi/boltffi) `cdylib` boundary that compiles Still's Rust
core into `libstill_ffi.so` and generates the Kotlin bindings consumed by
[`signal-bridge`](../../../signal-bridge/README.md).

## What lives here

- [`src/lib.rs`](src/lib.rs):
  - Installs `zeroizing_alloc::ZeroAlloc` as the `#[global_allocator]` so every Rust heap
    allocation inside `libstill_ffi.so` is zeroed on deallocation.
  - Exports `StillCore` (wrapping `Arc<StillEngine>` + its multi-threaded Tokio runtime)
    along with all `#[data]` DTOs and `#[export]` callback traits (`FfiPlatformPower`,
    `FfiEventCallback`).
  - Exports `run_core_self_check()` (used by Settings > Library checks) and
    `libraries_updated()`.
  - Bridges `log` records from `still_*` crate targets to Android Logcat via
    `FfiEventCallback::on_log` (dropping the `LOG_SINK` read guard before crossing JNI,
    installing only after DB open succeeds, and clearing on `shutdown()`).
- [`boltffi.toml`](boltffi.toml):
  - Targets Android `arm64` and `x86_64` (`min_sdk = 31`).
  - Generates Kotlin into `../../../signal-bridge/src/main/rust-gen` under package
    `com.kongeskog.still.bridge.rust`.
  - Packs native `.so` files into `../../../signal-bridge/src/main/jniLibs`.
  - Links with `-Wl,-z,max-page-size=16384` (16 KiB page compatibility), static C++
    runtime (`-lc++_static -lc++abi`), and `-Wl,--exclude-libs,ALL`.

## Regenerating bindings and native libraries

Whenever any `#[export]` or `#[data]` signature in [`src/lib.rs`](src/lib.rs) changes,
regenerate Kotlin bindings so BoltFFI's compile-time staleness check stays clean:

```sh
cd rust/crates/still-ffi
boltffi generate kotlin
```

To cross-compile release Android `.so` libraries and update bindings together:

```sh
cd rust/crates/still-ffi
boltffi pack android --release
```

Note: both `signal-bridge/src/main/jniLibs/` (native `.so` binaries) and
`signal-bridge/src/main/rust-gen/` (generated Kotlin bindings) are gitignored and
rebuilt via `boltffi pack android --release` (or automatically by `tools/release-apk.sh`).

## Testing

```sh
cargo test -p still-ffi
```
