//! Outgoing Signal message submission (sealed 1:1, unsealed 1:1, sync transcripts, upload forms)
//! built directly on official `libsignal-net-chat::api::messages`.

use std::borrow::Cow;
use std::time::Duration;

use libsignal_core::ServiceId;
use libsignal_net::chat::ChatConnection;
use libsignal_net_chat::api::messages::{
    MismatchedDeviceError, SealedSendFailure, SingleOutboundSealedSenderMessage,
    SingleOutboundUnsealedMessage, UnsealedMessageContents, UnsealedSendFailure, UploadTooLarge,
    UserBasedSendAuthorization,
};
use libsignal_net_chat::api::{Auth, RequestError, Unauth, UploadForm, UserBasedAuthorization};
use libsignal_net_chat::ws::OverWs;
use libsignal_protocol::Timestamp;
use zkgroup::profiles::ProfileKey;

use crate::{Result, SignalError};

/// Outcome of a single 1:1 or sync message submission to Signal's chat server.
#[derive(Debug)]
pub enum SendApiOutcome {
    /// Server accepted the message for all specified devices.
    Accepted,
    /// 409 / 410: client's device list for this recipient is out of date; refresh sessions & retry.
    MismatchedDevices(MismatchedDeviceError),
    /// Sealed sender access key rejected (401): retry unsealed over the authenticated socket.
    SealedUnauthorized,
    /// Target ServiceId does not exist (404).
    NotFound,
    /// Server asked us to slow down (429).
    RateLimited(Duration),
    /// The underlying WebSocket was already disconnected (allows callers to evict/fallback).
    Disconnected,
    /// Transient network/server/timeout failure: keep queued and retry later.
    RetryableNetwork(String),
}

/// Derives the 16-byte `UnidentifiedAccessKey` from a 32-byte `ProfileKey`.
pub fn derive_unidentified_access_key(profile_key: &[u8; 32]) -> [u8; zkgroup::ACCESS_KEY_LEN] {
    ProfileKey::create(*profile_key).derive_access_key()
}

/// Sends a Sealed Sender 1:1 message over an unauthenticated [`ChatConnection`].
pub async fn send_sealed_message(
    unauth_ws: &ChatConnection,
    destination: ServiceId,
    timestamp_ms: u64,
    contents: Vec<SingleOutboundSealedSenderMessage<'_>>,
    access_key: [u8; zkgroup::ACCESS_KEY_LEN],
    online_only: bool,
    urgent: bool,
) -> SendApiOutcome {
    let res =
        <Unauth<&ChatConnection> as libsignal_net_chat::api::messages::UnauthenticatedChatApi<
            OverWs,
        >>::send_message(
            &Unauth(unauth_ws),
            destination,
            Timestamp::from_epoch_millis(timestamp_ms),
            contents,
            UserBasedSendAuthorization::User(UserBasedAuthorization::AccessKey(access_key)),
            online_only,
            urgent,
        )
        .await;

    match res {
        Ok(()) => SendApiOutcome::Accepted,
        Err(RequestError::Other(SealedSendFailure::MismatchedDevices(m))) => {
            SendApiOutcome::MismatchedDevices(m)
        }
        Err(RequestError::Other(SealedSendFailure::Unauthorized)) => {
            SendApiOutcome::SealedUnauthorized
        }
        Err(RequestError::Other(SealedSendFailure::ServiceIdNotFound)) => SendApiOutcome::NotFound,
        Err(RequestError::RetryLater(rl)) => {
            SendApiOutcome::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
        }
        Err(RequestError::Disconnected(_)) => SendApiOutcome::Disconnected,
        Err(other) => SendApiOutcome::RetryableNetwork(format!("{other:?}")),
    }
}

/// Sends an unsealed 1:1 message over the authenticated [`ChatConnection`].
pub async fn send_unsealed_message<T: UnsealedMessageContents>(
    auth_ws: &ChatConnection,
    destination: ServiceId,
    timestamp_ms: u64,
    contents: &[SingleOutboundUnsealedMessage<T>],
    online_only: bool,
    urgent: bool,
) -> SendApiOutcome {
    let res = <Auth<&ChatConnection> as libsignal_net_chat::api::messages::AuthenticatedChatApi<
        OverWs,
    >>::send_message(
        &Auth(auth_ws),
        destination,
        Timestamp::from_epoch_millis(timestamp_ms),
        contents,
        online_only,
        urgent,
    )
    .await;

    match res {
        Ok(()) => SendApiOutcome::Accepted,
        Err(RequestError::Other(UnsealedSendFailure::MismatchedDevices(m))) => {
            SendApiOutcome::MismatchedDevices(m)
        }
        Err(RequestError::Other(UnsealedSendFailure::ServiceIdNotFound)) => {
            SendApiOutcome::NotFound
        }
        Err(RequestError::RetryLater(rl)) => {
            SendApiOutcome::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
        }
        Err(RequestError::Disconnected(_)) => SendApiOutcome::Disconnected,
        Err(other) => SendApiOutcome::RetryableNetwork(format!("{other:?}")),
    }
}

/// Sends a sync message (Note to Self, read sync, etc.) to our account's other devices.
pub async fn send_sync_message<T: UnsealedMessageContents>(
    auth_ws: &ChatConnection,
    timestamp_ms: u64,
    contents: &[SingleOutboundUnsealedMessage<T>],
    urgent: bool,
) -> SendApiOutcome {
    let res = <Auth<&ChatConnection> as libsignal_net_chat::api::messages::AuthenticatedChatApi<
        OverWs,
    >>::send_sync_message(
        &Auth(auth_ws),
        Timestamp::from_epoch_millis(timestamp_ms),
        contents,
        urgent,
    )
    .await;

    match res {
        Ok(()) => SendApiOutcome::Accepted,
        Err(RequestError::Other(m)) => SendApiOutcome::MismatchedDevices(m),
        Err(RequestError::RetryLater(rl)) => {
            SendApiOutcome::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
        }
        Err(RequestError::Disconnected(_)) => SendApiOutcome::Disconnected,
        Err(other) => SendApiOutcome::RetryableNetwork(format!("{other:?}")),
    }
}

/// Requests an attachment V4 upload form from Signal's chat server.
pub async fn get_attachment_upload_form(
    auth_ws: &ChatConnection,
    upload_size: u64,
) -> Result<UploadForm> {
    <Auth<&ChatConnection> as libsignal_net_chat::api::messages::AuthenticatedChatApi<OverWs>>::get_upload_form(
        &Auth(auth_ws),
        upload_size,
    )
    .await
    .map_err(|e| match e {
        RequestError::RetryLater(rl) => {
            SignalError::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
        }
        RequestError::Other(UploadTooLarge) => SignalError::HttpStatus {
            endpoint: "/v4/attachments/form/upload",
            status: 413,
        },
        other => SignalError::Transport(other.to_string()),
    })
}

/// Helper wrapping an owned `Vec<u8>` into a `SingleOutboundSealedSenderMessage`.
pub fn sealed_outbound(
    device_id: libsignal_core::DeviceId,
    registration_id: u32,
    bytes: Vec<u8>,
) -> SingleOutboundSealedSenderMessage<'static> {
    SingleOutboundSealedSenderMessage {
        device_id,
        registration_id,
        contents: Cow::Owned(bytes),
    }
}
