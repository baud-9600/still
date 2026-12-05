//! Signal calling relay (TURN/STUN) discovery (`GET /v2/calling/relays`).
//!
//! Feeds RingRTC (`PeerConnection.IceServer`) in Kotlin `Calls.kt`.

use std::time::Duration;

use http::{HeaderMap, Method};
use libsignal_net::chat::ChatConnection;
use serde::Deserialize;

use crate::transport::SignalTransport;
use crate::{Result, SignalError};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnServerInfo {
    pub username: Option<String>,
    pub password: Option<String>,
    pub hostname: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub urls_with_ips: Vec<String>,
    pub ttl: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GetCallingRelaysResponse {
    #[serde(default)]
    relays: Vec<TurnServerInfo>,
}

/// Fetches TURN/STUN relay credentials over the authenticated chat WebSocket (`GET /v2/calling/relays`).
pub async fn fetch_calling_relays(auth_ws: &ChatConnection) -> Result<Vec<TurnServerInfo>> {
    let reply = SignalTransport::ws_request(
        auth_ws,
        Method::GET,
        "/v2/calling/relays",
        HeaderMap::new(),
        None,
        Duration::from_secs(20),
    )
    .await?
    .ensure_success("/v2/calling/relays")?;

    let parsed: GetCallingRelaysResponse = serde_json::from_slice(&reply.body)
        .map_err(|e| SignalError::Transport(format!("parse calling relays json: {e}")))?;
    Ok(parsed.relays)
}
