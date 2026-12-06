//! Platform abstraction traits keeping `still-core` 100% OS-agnostic.
//!
//! - On Android (Kompakt), `PlatformPower` bridges to `Power.kt` (`WakeLock` + `AlarmManager`),
//!   and `EventSink` bridges to `Notifier`, `Calls.kt`, and Kotlin `StateFlow`s via BoltFFI.
//! - On desktop / CLI, [`DesktopPower`] uses plain `tokio::time::sleep` and no-op wake locks.

use std::time::Duration;

/// Sleep & wake-lock hooks needed for Android Doze / DuraSpeed survival.
pub trait PlatformPower: Send + Sync {
    /// Whether the device screen is currently on/interactive (controls keep-alive cadence).
    fn is_interactive(&self) -> bool;

    /// Holds a CPU wake lock for at most `millis` milliseconds.
    fn hold_wakelock(&self, millis: u64);

    /// Releases the CPU wake lock early when work finishes.
    fn release_wakelock(&self);

    /// Sleeps for `millis` milliseconds in a Doze-aware way (blocking the calling worker thread
    /// on Android via `AlarmManager`, or sleeping normally on desktop).
    fn sleep_awake(&self, millis: u64);

    /// Interrupts any in-progress [`sleep_awake`] call (e.g., on disconnect, reconnect, or shutdown).
    fn cancel_sleep(&self) {}
}

/// RAII guard that holds a platform wake lock on creation and always releases it on drop.
pub struct WakeLockGuard<'a> {
    power: &'a dyn PlatformPower,
}

impl<'a> WakeLockGuard<'a> {
    pub fn acquire(power: &'a dyn PlatformPower, millis: u64) -> Self {
        power.hold_wakelock(millis);
        Self { power }
    }
}

impl Drop for WakeLockGuard<'_> {
    fn drop(&mut self) {
        self.power.release_wakelock();
    }
}

/// Default [`PlatformPower`] for desktop Linux/macOS/Windows and tests.
#[derive(Debug, Default)]
pub struct DesktopPower;

impl PlatformPower for DesktopPower {
    fn is_interactive(&self) -> bool {
        true
    }

    fn hold_wakelock(&self, _millis: u64) {}

    fn release_wakelock(&self) {}

    fn sleep_awake(&self, millis: u64) {
        std::thread::sleep(Duration::from_millis(millis));
    }
}

/// High-level connection status surfaced to the UI and Android foreground service notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Disconnected,
    AuthFailed,
    ClientDeprecated,
}

impl ConnectionState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Connecting => "Connecting…",
            Self::Connected => "Connected",
            Self::Disconnected => "Not connected",
            Self::AuthFailed => "Signed out by Signal. Link again.",
            Self::ClientDeprecated => {
                "Signal no longer accepts this version. Still needs updating."
            }
        }
    }
}

/// Progress of secondary-device QR linking (mirrors Kotlin `LinkState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    ShowCode(String),
    Registering,
    Linked,
    Failed(String),
}

/// A newly stored incoming message (what a notification needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage {
    pub thread_id: i64,
    pub body: String,
    pub message_id: i64,
}

/// An incoming call signaling message forwarded to RingRTC (Kotlin `Calls.kt` on Android).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingCallSignaling {
    pub sender_aci: String,
    pub sender_device_id: u32,
    pub call_message_proto: Vec<u8>,
    pub age_seconds: u64,
}

/// Events pushed from `still-core` up to the host UI / Android shell.
pub trait EventSink: Send + Sync {
    fn on_connection_state(&self, _state: ConnectionState) {}
    fn on_caught_up(&self) {}
    fn on_new_message(&self, _msg: NewMessage) {}
    fn on_read_elsewhere(&self, _thread_id: i64) {}
    fn on_typing(&self, _thread_id: i64, _started: bool) {}
    fn on_undecryptable(&self, _info: still_signal::cipher::UndecryptableEnvelope) {}
    fn on_delivered(&self, _sender_aci: String, _sent_at: i64) {}
    fn on_call_signaling(&self, _call: IncomingCallSignaling) {}
    fn on_resend_request(
        &self,
        _sender_aci: String,
        _device_id: u32,
        _decryption_error_proto: Vec<u8>,
    ) {
    }
    fn on_contacts_sync(&self, _attachment_pointer_proto: Vec<u8>) {}
    fn on_messages_filed(&self) {}
}

/// No-op [`EventSink`] for headless tests or callers that only pull state.
#[derive(Debug, Default)]
pub struct NoopEventSink;
impl EventSink for NoopEventSink {}
