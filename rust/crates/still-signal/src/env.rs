//! Signal production service configuration, trust roots, and ZK public parameters.
//!
//! Mirrors Kotlin `SignalEnvironment.kt` (matching Signal-Android `v8.37.3` / `libsignal v0.109.1`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use libsignal_protocol::PublicKey;
use zkgroup::ServerPublicParams;

use crate::{Result, SignalError};

pub const USER_AGENT: &str = "Signal-Android/8.37.3 Still/0.2.1";
pub const LIBRARIES_UPDATED: &str = "2026-12-06";

pub const CHAT_HTTP_HOST: &str = "chat.signal.org";
pub const STORAGE_HTTP_HOST: &str = "storage.signal.org";
pub const CDN0_HTTP_HOST: &str = "cdn.signal.org";
pub const CDN2_HTTP_HOST: &str = "cdn2.signal.org";
pub const CDN3_HTTP_HOST: &str = "cdn3.signal.org";

pub const CAPTCHA_URL: &str = "https://signalcaptchas.org/registration/generate.html";

pub fn cdn_host(cdn_number: u32) -> Option<&'static str> {
    match cdn_number {
        0 => Some(CDN0_HTTP_HOST),
        2 => Some(CDN2_HTTP_HOST),
        3 => Some(CDN3_HTTP_HOST),
        _ => None,
    }
}

pub const UNIDENTIFIED_SENDER_TRUST_ROOTS_B64: &[&str] = &[
    "BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF",
    "BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6",
];

const ZK_GROUP_SERVER_PUBLIC_PARAMS_B64: &str = "AMhf5ywVwITZMsff/eCyudZx9JDmkkkbV6PInzG4p8x3VqVJSFiMvnvlEKWuRob/1eaIetR31IYeAbm0NdOuHH8Qi+Rexi1wLlpzIo1gstHWBfZzy1+qHRV5A4TqPp15YzBPm0WSggW6PbSn+F4lf57VCnHF7p8SvzAA2ZZJPYJURt8X7bbg+H3i+PEjH9DXItNEqs2sNcug37xZQDLm7X36nOoGPs54XsEGzPdEV+itQNGUFEjY6X9Uv+Acuks7NpyGvCoKxGwgKgE5XyJ+nNKlyHHOLb6N1NuHyBrZrgtY/JYJHRooo5CEqYKBqdFnmbTVGEkCvJKxLnjwKWf+fEPoWeQFj5ObDjcKMZf2Jm2Ae69x+ikU5gBXsRmoF94GXTLfN0/vLt98KDPnxwAQL9j5V1jGOY8jQl6MLxEs56cwXN0dqCnImzVH3TZT1cJ8SW1BRX6qIVxEzjsSGx3yxF3suAilPMqGRp4ffyopjMD1JXiKR2RwLKzizUe5e8XyGOy9fplzhw3jVzTRyUZTRSZKkMLWcQ/gv0E4aONNqs4P+NameAZYOD12qRkxosQQP5uux6B2nRyZ7sAV54DgFyLiRcq1FvwKw2EPQdk4HDoePrO/RNUbyNddnM/mMgj4FW65xCoT1LmjrIjsv/Ggdlx46ueczhMgtBunx1/w8k8V+l8LVZ8gAT6wkU5J+DPQalQguMg12Jzug3q4TbdHiGCmD9EunCwOmsLuLJkz6EcSYXtrlDEnAM+hicw7iergYLLlMXpfTdGxJCWJmP4zqUFeTTmsmhsjGBt7NiEB/9pFFEB3pSbf4iiUukw63Eo8Aqnf4iwob6X1QviCWuc8t0LUlT9vALgh/f2DPVOOmR0RW6bgRvc7DSF20V/omg+YBw==";

/// Decodes Signal's production Sealed Sender trust root public keys.
pub fn unidentified_sender_trust_roots() -> Result<Vec<PublicKey>> {
    UNIDENTIFIED_SENDER_TRUST_ROOTS_B64
        .iter()
        .map(|b64| {
            let bytes = BASE64
                .decode(b64)
                .map_err(|_| SignalError::Config("invalid trust root base64"))?;
            Ok(PublicKey::deserialize(&bytes)?)
        })
        .collect()
}

pub fn zk_group_server_public_params() -> Result<ServerPublicParams> {
    let bytes = BASE64
        .decode(ZK_GROUP_SERVER_PUBLIC_PARAMS_B64)
        .map_err(|_| SignalError::Config("invalid zkgroup params base64"))?;
    zkgroup::deserialize(&bytes).map_err(|_| SignalError::Config("invalid zkgroup server params"))
}
