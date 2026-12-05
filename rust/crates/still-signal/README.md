# still-signal

Stateless Signal protocol, cryptography, protobuf, and network transport crate built
directly on Signal's official Rust [`libsignal`](https://github.com/signalapp/libsignal)
crates (`v0.106.1`). It holds no database handles or UI state; `still-core` supplies
protocol stores and drives higher-level workflows.

## Modules

| File | Responsibility |
|---|---|
| [`src/env.rs`](src/env.rs) | Signal service endpoints (`chat.signal.org`, CDN2/3, Storage Service, SVR2), pinned TLS root store, `USER_AGENT`, and `LIBRARIES_UPDATED`. |
| [`src/proto.rs`](src/proto.rs) | Generated `prost` bindings from `proto/*.proto` (`SignalService`, `Groups`, `Provisioning`, `StorageService`, `DeviceName`). |
| [`src/transport.rs`](src/transport.rs) | Authenticated and unauthenticated `libsignal-net-chat` WebSockets (`ChatConnection`), plus pinned-TLS bounded HTTPS helpers (`https_request`, `https_request_bounded`) over `tokio-boring` + `hyper`. |
| [`src/cipher.rs`](src/cipher.rs) | Envelope encryption/decryption (Signal, PQXDH PreKey, SenderKey, Plaintext, Sealed Sender USMC), 80-byte padding, safety numbers, `UndecryptableEnvelope`, and resendable error classification. |
| [`src/keys.rs`](src/keys.rs) | PreKey bundle fetch (unauthenticated WS with authenticated WS fallback on disconnect/timeout/401), prekey upload, and prekey count queries. |
| [`src/messages.rs`](src/messages.rs) | Multi-device 1:1 send, multi-recipient Sealed Sender send, delivery outcomes (`Sent`, `MismatchedDevices`, `StaleDevices`, `RateLimited`, `Unauthorized`, `Disconnected`), and 413 handling. |
| [`src/cdn.rs`](src/cdn.rs) | Signal attachment padding + `AES-256-CBC` / `HMAC-SHA256` cipher, CDN2 resumable upload and bounded download with `Retry-After` handling. |
| [`src/directory.rs`](src/directory.rs) | Profile fetch/decrypt, Groups v2 fetch/decrypt/create/mutate (`zkgroup`), Storage Service read-only manifest & item decrypt, and linked device name decryption. |
| [`src/provisioning.rs`](src/provisioning.rs) | Secondary device linking WebSocket (`ProvisioningConnection`), QR URL generation, `ProvisionEnvelope` decrypt, and `PUT /v1/devices` registration. |
| [`src/registration.rs`](src/registration.rs) | Primary device promotion (`become_main_device`), SVR2 / KBS PIN normalization, and encrypted profile field upload. |
| [`src/backup.rs`](src/backup.rs) | Signal Backup archive framing, HKDF key derivation, `AES-256-CBC` + `HMAC-SHA256`, gzip decompression, and history protobuf decoding. |
| [`src/calling.rs`](src/calling.rs) | TURN server fetch and RingRTC call signaling envelope helpers. |

## Protobufs

[`build.rs`](build.rs) compiles the `.proto` files under `proto/` at build time with
`prost-build`. No checked-in generated Rust files are needed.

## Updating client version metadata

When bumping `libsignal` in `rust/Cargo.toml`, update both constants in
[`src/env.rs`](src/env.rs):

- `USER_AGENT` — sent on WebSocket and HTTPS requests to Signal.
- `LIBRARIES_UPDATED` — ISO date (`YYYY-MM-DD`) exposed to the Android UI to show the
  **Update due** banner after 60 days.

## Testing

```sh
cargo test -p still-signal
```
