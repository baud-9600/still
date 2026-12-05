# signal-bridge

Android library module bridging the Android OS and Still's Rust core (`libstill_ffi.so`).
[`SignalClient`](src/main/java/com/kongeskog/still/bridge/SignalClient.kt) is the sole
entry point used by the `app` module.

## Files

| File | Responsibility |
|---|---|
| [`SignalClient.kt`](src/main/java/com/kongeskog/still/bridge/SignalClient.kt) | Singleton façade over `StillCore`: exposes `StateFlow` / `Flow` streams (`account`, `connection`, `settings`, `call`, `history`, `typing`, `linkState`, `threads`, `messages`, `message`, `contacts`), serialized settings & linking mutations, app-lifetime send helpers (`enqueueText`, `enqueueFile`), streaming `.stla` decryption, and clean `shutdown()`. |
| [`DbKeyStore.kt`](src/main/java/com/kongeskog/still/bridge/DbKeyStore.kt) | Generates and wraps the 256-bit SQLite database key using hardware-backed Android Keystore (`AES-256-GCM`, preferring StrongBox with TEE fallback), persists `still-db.key` atomically with `fsync`, and zeroes key bytes immediately after passing them to Rust. |
| [`ConnectionService.kt`](src/main/java/com/kongeskog/still/bridge/ConnectionService.kt) | Foreground service keeping the Signal WebSocket alive on devices without Google Play / FCM push, `ConnectivityManager` default-network watcher calling `notifyNetworkChanged()`, `BootReceiver` (restarts on `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED`), and `Notifier` (`MessagingStyle` message + call notifications). |
| [`Power.kt`](src/main/java/com/kongeskog/still/bridge/Power.kt) | Implements `FfiPlatformPower`: reference-counted `still:work` wake lock, dedicated `still:alarm` wake lock, non-exported keep-alive `BroadcastReceiver`, and cancellable `AlarmManager`-backed `sleepAwake()` for Android Doze. |
| [`Calls.kt`](src/main/java/com/kongeskog/still/bridge/Calls.kt) | Voice-only [RingRTC](https://github.com/signalapp/ringrtc) integration: `AudioFocusRequest`, Android 12+ `setCommunicationDevice` routing, dedicated `still:call` wake lock, serialized signaling executor, and off-main TURN server fetching. |
| [`Spike.kt`](src/main/java/com/kongeskog/still/bridge/Spike.kt) | Self-checks shown under Settings > Library checks (native Rust core + `sqlite3mc` + PQXDH, Keystore wrapping, RingRTC availability). |
| `src/main/rust-gen/` | Gitignored BoltFFI-generated Kotlin bindings (`StillFfi.kt`), generated via `boltffi generate kotlin` or `boltffi pack android --release` in `rust/crates/still-ffi`. |
| `src/main/jniLibs/` | Gitignored native `libstill_ffi.so` binaries produced by `boltffi pack android --release`. |

## ProGuard / R8

[`consumer-rules.pro`](consumer-rules.pro) keeps BoltFFI JNI entrypoints, callback bridge
classes, and RingRTC native classes so release builds with R8 minification enabled work
without stripping JNI symbols.

## Notes

- **Zero plaintext key persistence:** `DbKeyStore` fails closed if `still-db.key` exists
  on disk while the Keystore alias is missing, preventing accidental database overwrite.
- **No `androidx.core` dependency:** `signal-bridge` depends only on Kotlin Coroutines and
  `org.signal:ringrtc-android`, keeping the library footprint minimal.
