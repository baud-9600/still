//! Signal network transport built on official `libsignal-net` (BoringSSL TLS 1.3 + PQ key exchange).
//!
//! Provides:
//! - Authenticated chat WebSocket (`ServerEvent` stream + HTTP-over-WS request/response)
//! - Unauthenticated chat WebSocket (for profiles/keys/sealed sends)
//! - Provisioning WebSocket (`ProvisioningEvent` stream for QR device linking)
//! - Pinned HTTPS client (`SIGNAL_ROOT_CERTIFICATES`, TLS 1.3 via BoringSSL) for direct
//!   `storage.signal.org` and `chat.signal.org` REST calls (`/v1/devices/link`, `/v1/storage/*`, `/v2/groups`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use boring::ssl::{SslConnector, SslMethod, SslVersion};
use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, Method, Request as HttpRequest, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use libsignal_core::{Aci, DeviceId};
use libsignal_net::auth::Auth as SvrAuth;
use libsignal_net::certs::SIGNAL_ROOT_CERTIFICATES;
use libsignal_net::chat::server_requests::{ProvisioningEvent, ServerEvent};
use libsignal_net::chat::{
    AuthenticatedChatHeaders, ChatConnection, ChatHeaders, ConnectError as ChatConnectError,
    LanguageList, Request as WsRequest, Response as WsResponse, UnauthenticatedChatHeaders,
};
use libsignal_net::connect_state::{
    ConnectState, ConnectionResources, DefaultConnectorFactory, PreconnectingFactory,
    SUGGESTED_CONNECT_CONFIG, SUGGESTED_TLS_PRECONNECT_LIFETIME,
};
use libsignal_net::enclave::AnyEnclaveEndpoint as _;
use libsignal_net::enclave::{EnclaveEndpoint, IntoAttestedConnection as _, SvrSgx};
use libsignal_net::env::constants::{CHAT_PROVISIONING_PATH, CHAT_WEBSOCKET_PATH};
use libsignal_net::env::{Env, StaticIpOrder, UserAgent};
use libsignal_net::infra::dns::DnsResolver;
use libsignal_net::infra::host::Host;
use libsignal_net::infra::route::{
    DirectOrProxyMode, DirectOrProxyProvider, RouteProviderExt as _,
};
use libsignal_net::infra::ws::attested::AttestedConnection;
use libsignal_net::infra::{
    AsHttpHeader as _, EnableDomainFronting, EnforceMinimumTls, OverrideNagleAlgorithm,
};
use libsignal_net::svr::SvrConnection;
use libsignal_net::svr2;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::env::USER_AGENT;
use crate::{Result, SignalError};

/// Response from a direct pinned HTTPS request or a WebSocket RPC call.
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl HttpReply {
    pub fn ensure_success(self, endpoint: &'static str) -> Result<Self> {
        if self.status.is_success() {
            Ok(self)
        } else {
            Err(SignalError::HttpStatus {
                endpoint,
                status: self.status.as_u16(),
            })
        }
    }
}

/// Manages `libsignal-net` DNS, TLS preconnection state, and pinned BoringSSL HTTPS clients.
pub struct SignalTransport {
    env: Env<'static>,
    user_agent: UserAgent,
    dns_resolver: DnsResolver,
    connect: Mutex<ConnectState<PreconnectingFactory>>,
    network_change_tx: watch::Sender<()>,
}

impl SignalTransport {
    pub fn production() -> Result<Self> {
        Self::new(libsignal_net::env::PROD, USER_AGENT)
    }

    pub fn new(env: Env<'static>, user_agent: &str) -> Result<Self> {
        let (network_change_tx, network_change_rx) = watch::channel(());
        let mut rng = rand::rng();
        let dns_resolver = DnsResolver::new_with_static_fallback(
            env.static_fallback(StaticIpOrder::Shuffled(&mut rng)),
            &network_change_rx,
        );
        let connect = ConnectState::new_with_transport_connector(
            SUGGESTED_CONNECT_CONFIG,
            PreconnectingFactory::new(DefaultConnectorFactory, SUGGESTED_TLS_PRECONNECT_LIFETIME),
        );
        Ok(Self {
            env,
            user_agent: UserAgent::with_libsignal_version(user_agent),
            dns_resolver,
            connect,
            network_change_tx,
        })
    }

    /// Signals a network change (e.g., Wi-Fi <-> cellular) so sockets and DNS caches refresh.
    pub fn on_network_change(&self) {
        let _ = self.network_change_tx.send(());
    }

    async fn connect_ws(
        &self,
        kind: &'static str,
        endpoint_path: &'static str,
        headers: Option<ChatHeaders>,
    ) -> Result<libsignal_net::chat::PendingChatConnection> {
        let chat_connect = &self.env.chat_domain_config.connect;
        let rx = self.network_change_tx.subscribe();
        let resources = ConnectionResources {
            connect_state: &self.connect,
            dns_resolver: &self.dns_resolver,
            network_change_event: &rx,
            confirmation_header_name: chat_connect
                .confirmation_header_name
                .map(HeaderName::from_static),
        };
        let route_provider = DirectOrProxyProvider {
            inner: chat_connect.route_provider_with_options(
                EnableDomainFronting::No,
                EnforceMinimumTls::Yes,
                OverrideNagleAlgorithm::OverrideToOff,
            ),
            mode: DirectOrProxyMode::DirectOnly,
        };
        ChatConnection::start_connect_with(
            resources,
            chat_connect.service,
            route_provider,
            endpoint_path,
            &self.user_agent,
            self.env.chat_ws_config,
            headers,
            kind,
        )
        .await
        .map_err(|e| match e {
            libsignal_net::chat::ConnectError::DeviceDeregistered => SignalError::AuthFailed,
            libsignal_net::chat::ConnectError::AppExpired => SignalError::ClientDeprecated,
            libsignal_net::chat::ConnectError::RetryLater(rl) => {
                SignalError::RateLimited(Duration::from_secs(u64::from(rl.retry_after_seconds)))
            }
            other => SignalError::Connect(other.to_string()),
        })
    }

    /// Opens an authenticated chat WebSocket and returns the connection + `ServerEvent` receiver.
    pub async fn connect_authenticated(
        &self,
        aci: Aci,
        device_id: DeviceId,
        password: Zeroizing<String>,
    ) -> Result<(ChatConnection, mpsc::UnboundedReceiver<ServerEvent>)> {
        let pending = self
            .connect_ws(
                "authenticated",
                CHAT_WEBSOCKET_PATH,
                Some(
                    AuthenticatedChatHeaders {
                        aci,
                        device_id,
                        password: (*password).clone(),
                        // Stories are out of scope for Still.
                        receive_stories: false.into(),
                        languages: LanguageList::default(),
                    }
                    .into(),
                ),
            )
            .await?;

        let (tx, rx) = mpsc::unbounded_channel();
        let conn = ChatConnection::finish_connect(
            tokio::runtime::Handle::current(),
            pending,
            HashMap::new(),
            true,
            Box::new(move |evt| match ServerEvent::try_from(evt) {
                Ok(se) => {
                    let _ = tx.send(se);
                }
                Err(e) => log::warn!("ignored malformed server event: {e}"),
            }),
        );
        Ok((conn, rx))
    }

    /// Opens an unauthenticated chat WebSocket (for profiles, prekeys, sealed sends).
    pub async fn connect_unauthenticated(
        &self,
    ) -> Result<(ChatConnection, mpsc::UnboundedReceiver<ServerEvent>)> {
        let pending = self
            .connect_ws(
                "unauthenticated",
                CHAT_WEBSOCKET_PATH,
                Some(
                    UnauthenticatedChatHeaders {
                        languages: LanguageList::default(),
                    }
                    .into(),
                ),
            )
            .await?;

        let (tx, rx) = mpsc::unbounded_channel();
        let conn = ChatConnection::finish_connect(
            tokio::runtime::Handle::current(),
            pending,
            HashMap::new(),
            true,
            Box::new(move |evt| {
                if let Ok(se) = ServerEvent::try_from(evt) {
                    let _ = tx.send(se);
                }
            }),
        );
        Ok((conn, rx))
    }

    /// Opens a provisioning WebSocket for secondary-device QR code linking.
    pub async fn connect_provisioning(
        &self,
    ) -> Result<(ChatConnection, mpsc::UnboundedReceiver<ProvisioningEvent>)> {
        let pending = self
            .connect_ws("provisioning", CHAT_PROVISIONING_PATH, None)
            .await?;

        let (tx, rx) = mpsc::unbounded_channel();
        let conn = ChatConnection::finish_connect(
            tokio::runtime::Handle::current(),
            pending,
            HashMap::new(),
            true,
            Box::new(move |evt| match ProvisioningEvent::try_from(evt) {
                Ok(pe) => {
                    let _ = tx.send(pe);
                }
                Err(e) => log::warn!("ignored malformed provisioning event: {e}"),
            }),
        );
        Ok((conn, rx))
    }

    /// Opens an unauthenticated chat WebSocket with a raw disconnect notification
    /// (adapter for `libsignal_net_chat::registration::ConnectUnauthChat`).
    pub async fn connect_unauthenticated_for_registration(
        &self,
        on_disconnect: oneshot::Sender<std::convert::Infallible>,
    ) -> std::result::Result<libsignal_net_chat::api::Unauth<ChatConnection>, ChatConnectError>
    {
        let chat_connect = &self.env.chat_domain_config.connect;
        let rx = self.network_change_tx.subscribe();
        let resources = ConnectionResources {
            connect_state: &self.connect,
            dns_resolver: &self.dns_resolver,
            network_change_event: &rx,
            confirmation_header_name: chat_connect
                .confirmation_header_name
                .map(HeaderName::from_static),
        };
        let route_provider = DirectOrProxyProvider {
            inner: chat_connect.route_provider_with_options(
                EnableDomainFronting::No,
                EnforceMinimumTls::Yes,
                OverrideNagleAlgorithm::OverrideToOff,
            ),
            mode: DirectOrProxyMode::DirectOnly,
        };
        let pending = ChatConnection::start_connect_with(
            resources,
            chat_connect.service,
            route_provider,
            CHAT_WEBSOCKET_PATH,
            &self.user_agent,
            self.env.chat_ws_config,
            Some(
                UnauthenticatedChatHeaders {
                    languages: LanguageList::default(),
                }
                .into(),
            ),
            "registration",
        )
        .await?;

        let mut on_disconnect = Some(on_disconnect);
        let conn = ChatConnection::finish_connect(
            tokio::runtime::Handle::current(),
            pending,
            HashMap::new(),
            true,
            Box::new(move |evt| {
                if matches!(evt, libsignal_net::chat::ws::ListenerEvent::Finished(_)) {
                    let _ = on_disconnect.take();
                }
            }),
        );
        Ok(libsignal_net_chat::api::Unauth(conn))
    }

    /// Returns the configured SVR2 SGX enclave endpoints (current first, then previous if any).
    pub fn svr2_endpoints(&self) -> Vec<&EnclaveEndpoint<'static, SvrSgx>> {
        let mut out = vec![&self.env.svr2.current];
        if let Some(prev) = self.env.svr2.previous.as_ref() {
            out.push(prev);
        }
        out
    }

    /// Connects an SGX-attested WebSocket to an SVR2 enclave endpoint.
    pub async fn connect_svr2(
        &self,
        endpoint: &EnclaveEndpoint<'static, SvrSgx>,
        auth: &SvrAuth,
    ) -> std::result::Result<AttestedConnection, svr2::Error> {
        let rx = self.network_change_tx.subscribe();
        let resources = ConnectionResources {
            connect_state: &self.connect,
            dns_resolver: &self.dns_resolver,
            network_change_event: &rx,
            confirmation_header_name: endpoint
                .domain_config
                .connect
                .confirmation_header_name
                .map(HeaderName::from_static),
        };
        let ua = self.user_agent.as_header();
        let route_provider = DirectOrProxyProvider {
            inner: endpoint
                .enclave_websocket_provider_with_options(
                    EnableDomainFronting::No,
                    EnforceMinimumTls::Yes,
                    OverrideNagleAlgorithm::OverrideToOff,
                )
                .map_routes(move |mut route| {
                    route.fragment.headers.extend([ua.clone()]);
                    route
                }),
            mode: DirectOrProxyMode::DirectOnly,
        };
        let svr_conn = SvrConnection::connect(
            resources,
            endpoint.domain_config.connect.service,
            route_provider,
            endpoint.ws_config,
            &endpoint.params,
            auth,
        )
        .await
        .map_err(svr2::Error::from_enclave_error)?;
        Ok(svr_conn.into_labeled_connection().0)
    }

    /// Sends a keep-alive request over an open [`ChatConnection`].
    pub async fn send_keepalive(conn: &ChatConnection, timeout: Duration) -> Result<()> {
        let reply = Self::ws_request(
            conn,
            Method::GET,
            "/v1/keepalive",
            HeaderMap::new(),
            None,
            timeout,
        )
        .await?;
        reply.ensure_success("/v1/keepalive")?;
        Ok(())
    }

    /// Sends an HTTP-over-WebSocket request on an open [`ChatConnection`].
    pub async fn ws_request(
        conn: &ChatConnection,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<HttpReply> {
        let pq: PathAndQuery = path
            .parse()
            .map_err(|_| SignalError::Config("invalid ws request path"))?;
        let resp: WsResponse = conn
            .send(
                WsRequest {
                    method,
                    path: pq,
                    headers,
                    body,
                },
                timeout,
            )
            .await
            .map_err(|e| SignalError::Transport(e.to_string()))?;
        Ok(HttpReply {
            status: resp.status,
            headers: resp.headers,
            body: resp.body.unwrap_or_default(),
        })
    }

    /// Sends a direct TLS 1.3 HTTPS request pinned to Signal's root certificates
    /// Sends a direct TLS 1.3 HTTPS request pinned to Signal's root certificates
    /// (used for `storage.signal.org`, `/v1/devices/link`, and `/v2/groups`) with a default
    /// 16 MiB response body cap.
    pub async fn https_request(
        &self,
        host: &str,
        method: Method,
        path: &str,
        extra_headers: HeaderMap,
        body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<HttpReply> {
        self.https_request_bounded(
            host,
            method,
            path,
            extra_headers,
            body,
            timeout,
            16 * 1024 * 1024,
        )
        .await
    }

    /// Sends a direct TLS 1.3 HTTPS request pinned to Signal's root certificates, enforcing
    /// `max_bytes` while streaming the response body to prevent OOM on oversized payloads.
    #[allow(clippy::too_many_arguments)]
    pub async fn https_request_bounded(
        &self,
        host: &str,
        method: Method,
        path: &str,
        extra_headers: HeaderMap,
        body: Option<Bytes>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<HttpReply> {
        tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect((host, 443))
                .await
                .map_err(|e| SignalError::Transport(format!("tcp connect {host}: {e}")))?;
            let ssl_connector = build_pinned_ssl_connector(host)?;
            let ssl = ssl_connector
                .configure()
                .map_err(|e| SignalError::Transport(format!("ssl configure: {e}")))?;
            let tls = tokio_boring::connect(ssl, host, tcp)
                .await
                .map_err(|e| SignalError::Transport(format!("tls handshake {host}: {e}")))?;

            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| SignalError::Transport(format!("http1 handshake: {e}")))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    log::debug!("https connection ended: {e}");
                }
            });

            let mut builder = HttpRequest::builder()
                .method(method)
                .uri(path)
                .header(http::header::HOST, host)
                .header(http::header::USER_AGENT, USER_AGENT);
            for (name, val) in &extra_headers {
                builder = builder.header(name, val);
            }
            let req = builder
                .body(Full::new(body.unwrap_or_default()))
                .map_err(|e| SignalError::Transport(format!("build request: {e}")))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| SignalError::Transport(format!("send request: {e}")))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            if let Some(cl) = headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                && cl > max_bytes
            {
                return Err(SignalError::Transport(
                    "https response exceeds limit".into(),
                ));
            }
            let limited = http_body_util::Limited::new(resp.into_body(), max_bytes);
            let body = limited
                .collect()
                .await
                .map_err(|e| SignalError::Transport(format!("read body: {e}")))?
                .to_bytes();
            Ok(HttpReply {
                status,
                headers,
                body,
            })
        })
        .await
        .map_err(|_| SignalError::Transport("https request timed out".into()))?
    }
}

/// Builds a BoringSSL TLS 1.3 connector pinned strictly to Signal's root certificates.
fn build_pinned_ssl_connector(host: &str) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| SignalError::Transport(format!("ssl builder: {e}")))?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| SignalError::Transport(format!("set TLS 1.3: {e}")))?;
    SIGNAL_ROOT_CERTIFICATES
        .apply_to_connector(&mut builder, Host::Domain(host))
        .map_err(|e| SignalError::Transport(format!("apply pinned certs: {e}")))?;
    Ok(builder.build())
}
