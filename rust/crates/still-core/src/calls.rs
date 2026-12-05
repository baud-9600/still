//! Signaling, TURN relay, and identity-key bridge for RingRTC (Kotlin `Calls.kt` on Android).
//!
//! RingRTC stays native on Android (`org.signal:ringrtc-android` handles WebRTC audio,
//! AudioManager, and Ringtone), while all Signal wire crypto, identity key lookup, TURN server
//! fetching, and signaling delivery run in Rust via this bridge.

use libsignal_net::chat::ChatConnection;
use still_signal::calling::{TurnServerInfo, fetch_calling_relays};
use still_signal::proto::signalservice::{CallMessage, call_message};
use still_store::account::AccountDao;
use still_store::{AccountKind, StillStore};

use crate::Result;
use crate::sender::SendQueue;

/// Raw 32-byte Curve25519 identity public keys RingRTC mixes into 1:1 call encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallIdentityKeys {
    pub remote_public_key_32: Vec<u8>,
    pub local_public_key_32: Vec<u8>,
}

/// Hangup reason mirroring `CallMessage.Hangup.Type` / RingRTC `HangupType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHangupKind {
    Normal,
    Accepted,
    Declined,
    Busy,
    NeedPermission,
}

/// Outgoing RingRTC signaling payload forwarded to Rust for Sealed/Unsealed Signal delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutgoingCallMessage {
    Offer {
        call_id: u64,
        video: bool,
        opaque: Vec<u8>,
        destination_device_id: Option<u32>,
    },
    Answer {
        call_id: u64,
        opaque: Vec<u8>,
        destination_device_id: Option<u32>,
    },
    IceUpdates {
        call_id: u64,
        candidates: Vec<Vec<u8>>,
        destination_device_id: Option<u32>,
    },
    Hangup {
        call_id: u64,
        kind: CallHangupKind,
        device_id: u32,
        destination_device_id: Option<u32>,
    },
    Busy {
        call_id: u64,
        destination_device_id: Option<u32>,
    },
}

impl OutgoingCallMessage {
    /// Converts this structured signaling event into Signal's wire `CallMessage` protobuf.
    pub fn into_proto(self) -> CallMessage {
        match self {
            Self::Offer {
                call_id,
                video,
                opaque,
                destination_device_id,
            } => CallMessage {
                offer: Some(call_message::Offer {
                    id: Some(call_id),
                    r#type: Some(if video {
                        call_message::offer::Type::OfferVideoCall as i32
                    } else {
                        call_message::offer::Type::OfferAudioCall as i32
                    }),
                    opaque: Some(opaque),
                }),
                destination_device_id,
                ..Default::default()
            },
            Self::Answer {
                call_id,
                opaque,
                destination_device_id,
            } => CallMessage {
                answer: Some(call_message::Answer {
                    id: Some(call_id),
                    opaque: Some(opaque),
                }),
                destination_device_id,
                ..Default::default()
            },
            Self::IceUpdates {
                call_id,
                candidates,
                destination_device_id,
            } => CallMessage {
                ice_update: candidates
                    .into_iter()
                    .map(|opaque| call_message::IceUpdate {
                        id: Some(call_id),
                        opaque: Some(opaque),
                    })
                    .collect(),
                destination_device_id,
                ..Default::default()
            },
            Self::Hangup {
                call_id,
                kind,
                device_id,
                destination_device_id,
            } => CallMessage {
                hangup: Some(call_message::Hangup {
                    id: Some(call_id),
                    r#type: Some(match kind {
                        CallHangupKind::Normal => call_message::hangup::Type::HangupNormal as i32,
                        CallHangupKind::Accepted => {
                            call_message::hangup::Type::HangupAccepted as i32
                        }
                        CallHangupKind::Declined => {
                            call_message::hangup::Type::HangupDeclined as i32
                        }
                        CallHangupKind::Busy => call_message::hangup::Type::HangupBusy as i32,
                        CallHangupKind::NeedPermission => {
                            call_message::hangup::Type::HangupNeedPermission as i32
                        }
                    }),
                    device_id: Some(device_id),
                }),
                destination_device_id,
                ..Default::default()
            },
            Self::Busy {
                call_id,
                destination_device_id,
            } => CallMessage {
                busy: Some(call_message::Busy { id: Some(call_id) }),
                destination_device_id,
                ..Default::default()
            },
        }
    }
}

/// Fetches Signal TURN/STUN calling relays over the authenticated WebSocket.
pub async fn fetch_turn_servers(auth_ws: &ChatConnection) -> Result<Vec<TurnServerInfo>> {
    Ok(fetch_calling_relays(auth_ws).await?)
}

/// Looks up the raw 32-byte Curve25519 identity keys `(theirs, ours)` required by RingRTC
/// `receivedOffer` / `receivedAnswer` (matches `Calls.kt::keys`).
pub fn peer_call_keys(store: &StillStore, remote_aci: &str) -> Result<Option<CallIdentityKeys>> {
    let remote = store
        .protocol_store(AccountKind::Aci)
        .stored_identity_key(remote_aci)?;
    let local = store
        .with_conn(|conn| AccountDao::new(conn).identity_key_pair(AccountKind::Aci))?;

    let (Some(remote_id), Some(local_pair)) = (remote, local) else {
        return Ok(None);
    };
    Ok(Some(CallIdentityKeys {
        remote_public_key_32: remote_id.public_key().public_key_bytes().to_vec(),
        local_public_key_32: local_pair.public_key().public_key_bytes().to_vec(),
    }))
}

/// Sends an outgoing RingRTC call signaling message through [`SendQueue`].
pub async fn send_call_signaling(
    sender: &SendQueue,
    auth_ws: &ChatConnection,
    unauth_ws: Option<&ChatConnection>,
    remote_aci: &str,
    message: OutgoingCallMessage,
) -> bool {
    sender
        .send_call_message(auth_ws, unauth_ws, remote_aci, message.into_proto())
        .await
}
