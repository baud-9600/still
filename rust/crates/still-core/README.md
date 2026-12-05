# still-core

Stateful Signal client engine that connects [`still-store`](../still-store/README.md) and
[`still-signal`](../still-signal/README.md) into a complete messaging, group, media,
linking, and calling runtime. Platform concerns (wake locks, Doze-safe sleeps, UI/log
events) are injected through traits in [`src/platform.rs`](src/platform.rs).

## Modules

| File | Responsibility |
|---|---|
| [`src/engine.rs`](src/engine.rs) | Public `StillEngine` façade: DB open/migrate, lifecycle (`start_receiving`, `notify_network_changed`, `shutdown`), queries, user actions, legacy DB/attachment cleanup, and background task orchestration. |
| [`src/receive.rs`](src/receive.rs) | Authenticated chat WebSocket loop with Doze-safe wake/sleep, reconnect backoff (reset only after `QueueEmpty` or sustained connection), envelope persistence (`pending_envelope`), decryption under `session_lock()`, and resend requests. |
| [`src/processor.rs`](src/processor.rs) | Transactional `EnvelopeProcessor`: routes decrypted `DataMessage`, `EditMessage`, `CallMessage`, `SyncMessage`, and `ReceiptMessage` into SQLite (mentions, quotes, reactions, deletes, disappearing timers, group staleness, call events). |
| [`src/sender.rs`](src/sender.rs) | 1:1, Note-to-Self, and Groups v2 delivery with `session_lock()` serialization, mismatched/stale device reconciliation, Sender Key distribution, Sealed Sender with automatic unsealed fallback, untrusted identity approval on retry, and resend fulfillment via `send_log`. |
| [`src/prekeys.rs`](src/prekeys.rs) | Automatic EC one-time, signed, and Kyber-1024 prekey replenishment, rotation, and pruning; stages generated private keys in SQLite *before* uploading public keys to Signal. |
| [`src/attachments.rs`](src/attachments.rs) | Outgoing file vaulting (streaming `.stla` encryption), CDN2 uploads/downloads, `text/x-signal-plain` long-message inlining, streaming decrypt-to-file for external viewers, and legacy plaintext fallback gated strictly on file extension. |
| [`src/directory.rs`](src/directory.rs) | Single-flight profile/group/Storage Service refresh, group creation & mutations, and member resolution. |
| [`src/linking.rs`](src/linking.rs) | Secondary device QR linking state machine and atomic account commit. |
| [`src/history.rs`](src/history.rs) | History transfer download, decryption, and import after linking; survives transient WebSocket reconnects without discarding the ephemeral transfer key. |
| [`src/registration.rs`](src/registration.rs) | Promoting a linked Still device to device 1 (`become_main_device`) without SMS re-registration or safety-number changes. |
| [`src/calls.rs`](src/calls.rs) | Bridge between RingRTC callbacks and Signal's encrypted `CallMessage` envelopes + TURN server credentials. |
| [`src/platform.rs`](src/platform.rs) | `PlatformPower` (`is_interactive`, `hold_wakelock`, `release_wakelock`, `sleep_awake`, `cancel_sleep`), RAII `WakeLockGuard`, `EventSink`, and `LinkState`. |

## Key invariants

- **Session lock:** All ratchet / PQXDH / Sender Key encrypt and decrypt calls hold
  `StillStore::session_lock()` so concurrent sends and receives never corrupt session
  state.
- **Read-only Storage Service:** Still reads Signal's Storage Service to import contacts,
  groups, pins, mutes, and archive flags, and **never** writes back to it, preventing
  accidental corruption of the account's cloud manifest.
- **Unauthenticated WebSocket hygiene:** A dedicated watcher evicts `unauth_ws` when it
  closes or on network change so Sealed Sender and prekey lookups reconnect cleanly.
- **Privacy-safe logging:** Log messages emit status codes, error categories, and numeric
  IDs only — never message bodies, phone numbers, ACIs, or key material.

## Testing

```sh
cargo test -p still-core
```
