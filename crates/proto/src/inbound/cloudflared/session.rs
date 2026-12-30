//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Shared per-inbound state across HA connections.
pub(super) struct Shared {
    pub(super) ctx: Arc<dyn DialContext>,
    pub(super) tag: String,
    pub(super) options: CloudflaredOptions,
    pub(super) credentials: Credentials,
    pub(super) client_id: [u8; 16],
    pub(super) config: RwLock<Option<IngressConfig>>,
    pub(super) config_version: AtomicU64,
    /// Test-only edge override (mock edge).
    pub(super) edge_override: Option<EdgeOverride>,
}

#[derive(Clone)]
pub(super) struct EdgeOverride {
    pub(super) addrs: Vec<SocketAddr>,
    pub(super) roots_der: Vec<Vec<u8>>,
}

impl Shared {
    pub(super) fn log(&self, level: LogLevel, message: String) {
        self.ctx.log_tagged(
            level,
            &format!("inbound/cloudflared[{}]", self.tag),
            message,
        );
    }

    /// Filter first, format only when emitted.
    pub(super) fn log_lazy(&self, level: LogLevel, message: impl FnOnce() -> String) {
        if self.ctx.log_enabled(level) {
            self.log(level, message());
        }
    }
    pub(super) fn datagram_version(&self) -> &str {
        if self.options.datagram_version.is_empty() {
            "v3"
        } else {
            &self.options.datagram_version
        }
    }
    pub(super) fn grace_period(&self) -> Duration {
        self.options
            .grace_period
            .unwrap_or(DEFAULT_GRACE_PERIOD)
            .min(MAX_GRACE_PERIOD)
    }
    /// Apply a pushed remote configuration. Returns
    /// (applied_version, error).
    pub(super) fn apply_config(&self, version: i32, config_json: &[u8]) -> (i32, String) {
        match IngressConfig::parse(config_json) {
            Ok(config) => {
                let unsupported = config.unsupported_fields();
                if !unsupported.is_empty() {
                    self.log(
                        LogLevel::Warn,
                        format!(
                            "remote config uses originRequest fields not implemented here (ignored): {}",
                            unsupported.join(", ")
                        ),
                    );
                }
                let rule_count = config.rules.len();
                *self.config.write().unwrap() = Some(config);
                self.config_version
                    .store(version.max(0) as u64, Ordering::Relaxed);
                self.log(
                    LogLevel::Info,
                    format!("applied remote configuration version {version} ({rule_count} ingress rules)"),
                );
                (version, String::new())
            }
            Err(error) => {
                self.log(
                    LogLevel::Warn,
                    format!("rejected remote configuration version {version}: {error}"),
                );
                (self.config_version.load(Ordering::Relaxed) as i32, error)
            }
        }
    }
    pub(super) fn current_config(&self) -> Option<IngressConfig> {
        self.config.read().unwrap().clone()
    }
}

// ----------------------------------------------------------------
// UDP sessions over QUIC datagrams
// ----------------------------------------------------------------

pub(super) enum UdpSession {
    Direct(tokio::net::UdpSocket),
    Detour(common::PacketConn, common::UdpAddr),
}

impl UdpSession {
    async fn recv(&self, buf: &mut [u8]) -> Result<usize, CoreError> {
        match self {
            Self::Direct(socket) => Ok(socket.recv(buf).await?),
            Self::Detour(packet, dst) => loop {
                let (src, data) = packet.recv_from().await?;
                if src.port != dst.port || src.host != dst.host || data.len() > buf.len() {
                    continue;
                }
                buf[..data.len()].copy_from_slice(&data);
                return Ok(data.len());
            },
        }
    }

    async fn send(&self, payload: &[u8]) -> Result<(), CoreError> {
        match self {
            Self::Direct(socket) => {
                socket.send(payload).await?;
                Ok(())
            }
            Self::Detour(packet, dst) => packet.send_to(payload, dst).await,
        }
    }
}

async fn edge_packet(
    shared: &Shared,
    tag: &str,
    addr: SocketAddr,
) -> Result<common::PacketConn, CoreError> {
    let leaf = shared.ctx.resolve_group_network(tag, 0, "udp")?;
    shared
        .ctx
        .listen_packet_leaf(&leaf, &addr.into(), &shared.tag, 0)
        .await
}

pub(super) struct UdpSessions {
    pub(super) shared: Arc<Shared>,
    pub(super) connection: quinn::Connection,
    pub(super) sessions: Mutex<HashMap<[u8; 16], Arc<UdpSession>>>,
}

impl UdpSessions {
    pub(super) fn new(shared: Arc<Shared>, connection: quinn::Connection) -> Arc<Self> {
        Arc::new(Self {
            shared,
            connection,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Register (or replace) a UDP session toward dst.
    /// Returns an error string for the edge on failure.
    pub(super) async fn register(
        self: &Arc<Self>,
        session_id: [u8; 16],
        dst: SocketAddr,
        idle_hint: Duration,
    ) -> Result<(), String> {
        let session = if let Some(tag) = self.shared.options.tunnel_dialer.detour.as_deref() {
            let packet = edge_packet(&self.shared, tag, dst).await.map_err(|e| {
                format!(
                    "cloudflared: UDP detour failed class={}",
                    common::error_class(&e.to_string())
                )
            })?;
            UdpSession::Detour(packet, dst.into())
        } else {
            let bind: SocketAddr = if dst.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let socket = net::with_dialer_options(
                self.shared.options.tunnel_dialer.dialer.clone(),
                net::bind_udp(bind),
            )
            .await
            .map_err(|e| format!("cloudflared: bind UDP session socket: {e}"))?;
            socket
                .connect(dst)
                .await
                .map_err(|e| format!("cloudflared: connect UDP session to {dst}: {e}"))?;
            UdpSession::Direct(socket)
        };
        let session = Arc::new(session);
        self.sessions
            .lock()
            .unwrap()
            .insert(session_id, session.clone());
        // Reply pump: origin -> edge datagram.
        let sessions = self.clone();
        let idle = if idle_hint.is_zero() {
            Duration::from_secs(60)
        } else {
            idle_hint.min(Duration::from_secs(600))
        };
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(Ok(n)) = tokio::time::timeout(idle, session.recv(&mut buf)).await {
                if !sessions
                    .sessions
                    .lock()
                    .unwrap()
                    .get(&session_id)
                    .is_some_and(|s| Arc::ptr_eq(s, &session))
                {
                    break;
                }
                let datagram =
                    format_datagram(sessions.shared.datagram_version(), &session_id, &buf[..n]);
                if sessions
                    .connection
                    .send_datagram(bytes::Bytes::from(datagram))
                    .is_err()
                {
                    break;
                }
            }
            let mut map = sessions.sessions.lock().unwrap();
            if map
                .get(&session_id)
                .is_some_and(|s| Arc::ptr_eq(s, &session))
            {
                map.remove(&session_id);
            }
        });
        Ok(())
    }

    pub(super) fn unregister(&self, session_id: &[u8; 16]) {
        self.sessions.lock().unwrap().remove(session_id);
    }

    pub(super) async fn forward(&self, session_id: &[u8; 16], payload: &[u8]) {
        let session = self.sessions.lock().unwrap().get(session_id).cloned();
        if let Some(session) = session {
            let _ = session.send(payload).await;
        }
    }
}

/// Outbound datagram framing. v3: type(1)=payload +
/// requestID(16) + payload. v2: sessionID(16) + payload
/// (UNVERIFIED v2 header).
pub(super) fn format_datagram(version: &str, session_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + payload.len());
    if version == "v3" {
        out.push(0x01);
    }
    out.extend_from_slice(session_id);
    out.extend_from_slice(payload);
    out
}

pub(super) enum DatagramAction {
    Forward {
        session_id: [u8; 16],
        payload: Vec<u8>,
    },
    Register {
        request_id: [u8; 16],
        dst: SocketAddr,
        idle_hint: Duration,
    },
    Ignore,
}

/// Parse an inbound edge datagram.
/// v3 types: 0x00 registration, 0x01 payload, 0x02 ICMP,
/// 0x03 registration response. The v3 registration layout
/// after type+requestID is UNVERIFIED; parsed as
/// dstIP(16, v4-mapped allowed) + dstPort(u16 BE) +
/// idleHint(i64 BE seconds), or dstIP(4) + dstPort when
/// the datagram is short.
pub(super) fn parse_datagram(version: &str, data: &[u8]) -> DatagramAction {
    if version == "v2" {
        if data.len() < 16 {
            return DatagramAction::Ignore;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&data[..16]);
        return DatagramAction::Forward {
            session_id,
            payload: data[16..].to_vec(),
        };
    }
    if data.len() < 17 {
        return DatagramAction::Ignore;
    }
    let mut request_id = [0u8; 16];
    request_id.copy_from_slice(&data[1..17]);
    match data[0] {
        0x01 => DatagramAction::Forward {
            session_id: request_id,
            payload: data[17..].to_vec(),
        },
        0x00 => {
            let rest = &data[17..];
            let (dst, idle_hint) = if rest.len() >= 18 {
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&rest[..16]);
                let ip = Ipv6Addr::from(ip_bytes);
                let ip = ip
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(ip));
                let port = u16::from_be_bytes(rest[16..18].try_into().unwrap());
                let idle = if rest.len() >= 26 {
                    let secs = i64::from_be_bytes(rest[18..26].try_into().unwrap());
                    if secs > 0 {
                        Duration::from_secs(secs as u64)
                    } else {
                        Duration::ZERO
                    }
                } else {
                    Duration::ZERO
                };
                (SocketAddr::new(ip, port), idle)
            } else if rest.len() >= 6 {
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes(rest[4..6].try_into().unwrap());
                (SocketAddr::new(IpAddr::V4(ip), port), Duration::ZERO)
            } else {
                return DatagramAction::Ignore;
            };
            DatagramAction::Register {
                request_id,
                dst,
                idle_hint,
            }
        }
        // ICMP (0x02) and registration responses (0x03):
        // not handled; caller logs ICMP once per connection.
        _ => DatagramAction::Ignore,
    }
}

pub(super) fn v3_registration_response(request_id: &[u8; 16], ok: bool, error: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + error.len());
    out.push(0x03);
    out.extend_from_slice(request_id);
    if ok {
        out.push(0x00);
    } else {
        out.push(0xff);
        out.extend_from_slice(error.as_bytes());
    }
    out
}

// ----------------------------------------------------------------
// QUIC data streams
// ----------------------------------------------------------------

/// Handle one edge-opened QUIC stream: consume the 6-byte
/// protocol signature, classify by the first capnp frame
/// (RPC vs ConnectRequest), then serve it.
pub(super) async fn handle_quic_stream(
    shared: Arc<Shared>,
    udp: Arc<UdpSessions>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let mut signature = [0u8; 6];
    if recv.read_exact(&mut signature).await.is_err() {
        return;
    }
    let frame = match read_capnp_frame(&mut recv).await {
        Ok(Some(frame)) => frame,
        _ => return,
    };
    let is_rpc = match rpc_parse(&frame) {
        Ok(RpcInbound::Bootstrap { .. }) => true,
        Ok(RpcInbound::Call { interface_id, .. }) => {
            matches!(
                interface_id,
                IFACE_CLOUDFLARED | IFACE_SESSION | IFACE_CONFIGURATION
            )
        }
        _ => false,
    };
    if is_rpc {
        let reader = std::io::Cursor::new(frame).chain(recv);
        serve_rpc_stream(
            shared,
            Some(udp),
            reader,
            Arc::new(tokio::sync::Mutex::new(send)),
        )
        .await;
        return;
    }
    let request = match parse_connect_request(&frame) {
        Ok(request) => request,
        Err(error) => {
            shared.log(
                LogLevel::Warn,
                format!("invalid ConnectRequest from edge: {error}"),
            );
            let _ = send.write_all(&connect_response(&error, Vec::new())).await;
            let _ = send.finish();
            return;
        }
    };
    handle_connect_request(shared, request, Box::pin(recv), Box::pin(send)).await;
}

pub(super) async fn handle_connect_request(
    shared: Arc<Shared>,
    request: ConnectRequest,
    body_read: BoxRead,
    mut body_write: BoxWrite,
) {
    match request.kind {
        ConnectType::Tcp => {
            let (host, port) = match parse_host_port(&request.dest, 0).filter(|(_, p)| *p != 0) {
                Some(pair) => pair,
                None => {
                    let _ = body_write
                        .write_all(&connect_response(
                            &format!("invalid TCP destination: {}", request.dest),
                            Vec::new(),
                        ))
                        .await;
                    let _ = body_write.shutdown().await;
                    return;
                }
            };
            // A hostname-specific ingress rule with a TCP
            // service wins; otherwise this is warp-routing
            // to the destination itself.
            let mut dial_target = (host.clone(), port);
            let mut timeout = shared
                .current_config()
                .map(|c| c.warp_connect_timeout)
                .unwrap_or(Duration::from_secs(5));
            if let Some(config) = shared.current_config() {
                if let Some(rule) = config
                    .rules
                    .iter()
                    .find(|r| !r.hostname.is_empty() && hostname_matches(&r.hostname, &host))
                {
                    match parse_service(&rule.service) {
                        Ok(ServiceKind::Tcp {
                            host: service_host,
                            port: service_port,
                        }) => {
                            dial_target = (service_host, service_port);
                            timeout = rule.origin.connect_timeout;
                        }
                        Ok(_) => {
                            let _ = body_write
                                .write_all(&connect_response(
                                    &format!(
                                        "ingress service {} is not a TCP service",
                                        rule.service
                                    ),
                                    Vec::new(),
                                ))
                                .await;
                            let _ = body_write.shutdown().await;
                            return;
                        }
                        Err(error) => {
                            let _ = body_write
                                .write_all(&connect_response(&error, Vec::new()))
                                .await;
                            let _ = body_write.shutdown().await;
                            return;
                        }
                    }
                }
            }
            match dial_origin(&shared, &dial_target.0, dial_target.1, timeout).await {
                Ok(origin) => {
                    if body_write
                        .write_all(&connect_response("", Vec::new()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = body_write.flush().await;
                    relay_bidirectional(body_read, body_write, origin).await;
                }
                Err(error) => {
                    let _ = body_write
                        .write_all(&connect_response(&error.to_string(), Vec::new()))
                        .await;
                    let _ = body_write.shutdown().await;
                }
            }
        }
        ConnectType::Http | ConnectType::Websocket => {
            let method = request.meta("HttpMethod").unwrap_or("GET").to_string();
            let mut host = request.meta("HttpHost").unwrap_or_default().to_string();
            let mut path = request.dest.clone();
            if let Some(rest) = path
                .strip_prefix("http://")
                .or_else(|| path.strip_prefix("https://"))
            {
                if let Some((authority, tail)) = rest.split_once('/') {
                    if host.is_empty() {
                        host = authority.to_string();
                    }
                    path = format!("/{tail}");
                } else {
                    if host.is_empty() {
                        host = rest.to_string();
                    }
                    path = "/".to_string();
                }
            }
            if path.is_empty() {
                path = "/".to_string();
            }
            let mut headers = Vec::new();
            if let Some(serialized) = request.meta("HttpHeader") {
                headers.extend(deserialize_headers(serialized));
            }
            for (key, value) in &request.metadata {
                if !matches!(
                    key.as_str(),
                    "HttpMethod" | "HttpHost" | "HttpHeader" | "FlowID"
                ) {
                    headers.push((key.clone(), value.clone()));
                }
            }
            if request.kind == ConnectType::Websocket
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
            {
                headers.push(("Upgrade".into(), "websocket".into()));
                headers.push(("Connection".into(), "Upgrade".into()));
            }
            let http_request = OriginHttpRequest {
                method,
                host,
                path,
                headers,
                body: body_read,
            };
            let (status, headers, mut body) = match proxy_http(&shared, http_request).await {
                Ok(response) => (response.status, response.headers, response.body),
                Err((status, message)) => (
                    status,
                    vec![("content-type".to_string(), "text/plain".to_string())],
                    Box::pin(std::io::Cursor::new(message.into_bytes())) as BoxRead,
                ),
            };
            let metadata = vec![
                ("HttpStatus".to_string(), status.to_string()),
                ("HttpHeader".to_string(), serialize_headers(&headers)),
            ];
            if body_write
                .write_all(&connect_response("", metadata))
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy(&mut body, &mut body_write).await;
            let _ = body_write.shutdown().await;
        }
    }
}

// ----------------------------------------------------------------
// QUIC edge connection
// ----------------------------------------------------------------

#[derive(Clone)]
pub(super) struct ConnFailure {
    pub(super) permanent: bool,
    pub(super) quic_broken: bool,
    pub(super) message: String,
    pub(super) retry_after: Option<Duration>,
    /// True once registration succeeded (resets backoff and
    /// protocol fallback counters).
    pub(super) registered: bool,
}

impl ConnFailure {
    pub(super) fn registration(error: RegisterError) -> Self {
        // control.go treats EDUPCONN as edge-local even when
        // shouldRetry is false. retryAfter is a Go duration (ns).
        if error.cause == "EDUPCONN" {
            return Self::new("already connected to this edge server");
        }
        let mut failure = Self::new(format!("registration failed: {}", error.cause));
        failure.permanent = !error.should_retry;
        if error.should_retry && error.retry_after > 0 {
            failure.retry_after = Some(Duration::from_nanos(error.retry_after as u64));
        }
        failure
    }

    pub(super) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: false,
            quic_broken: false,
            retry_after: None,
            registered: false,
        }
    }
}

pub(super) async fn serve_quic_connection(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
) -> Result<(), ConnFailure> {
    let roots = edge_roots(shared).map_err(|e| ConnFailure::new(e.to_string()))?;
    let tls = tls_client_config_versions(
        &roots,
        &[QUIC_ALPN],
        shared.options.post_quantum,
        false,
        true,
    )
    .map_err(|e| ConnFailure::new(e.to_string()))?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| ConnFailure::new(format!("quic tls config: {e}")))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    quic::apply_bounded_windows(&mut transport);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    // Edge opens one stream per proxied request; 1024 is
    // ample concurrency and bounds per-connection state
    // (was 10000 with quinn's unbounded receive window).
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(1024));
    client_config.transport_config(Arc::new(transport));
    let bind: SocketAddr = if edge_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket: Arc<dyn quinn::AsyncUdpSocket> =
        if let Some(tag) = shared.options.control_dialer.detour.as_deref() {
            let packet = edge_packet(shared, tag, edge_addr).await.map_err(|e| {
                ConnFailure::new(format!(
                    "edge packet detour failed class={}",
                    common::error_class(&e.to_string())
                ))
            })?;
            Arc::new(::quic::quic::PacketConnSocket::new(packet, bind))
        } else {
            let socket = net::with_dialer_options(
                shared.options.control_dialer.dialer.clone(),
                net::bind_udp(bind),
            )
            .await
            .map_err(|e| ConnFailure::new(format!("bind UDP socket for edge: {e}")))?;
            Arc::new(crate::outbound::quic::StdUdpSocket::new(socket))
        };
    let runtime =
        quinn::default_runtime().ok_or_else(|| ConnFailure::new("quic: no async runtime"))?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|e| ConnFailure::new(format!("quic endpoint: {e}")))?;
    let connecting = endpoint
        .connect_with(client_config, edge_addr, QUIC_SNI)
        .map_err(|e| ConnFailure::new(format!("quic connect to {edge_addr}: {e}")))?;
    let connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| ConnFailure::new(format!("quic handshake timeout to {edge_addr}")))?
        .map_err(|e| {
            let mut failure = ConnFailure::new(format!("quic handshake to {edge_addr}: {e:?}"));
            failure.quic_broken = matches!(e, quinn::ConnectionError::TimedOut)
                || matches!(e, quinn::ConnectionError::TransportError(_))
                    && e.to_string().contains("operation not permitted");
            failure
        })?;
    let (mut control_send, mut control_recv) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, connection.open_bi())
            .await
            .map_err(|_| ConnFailure::new("open control stream timeout"))?
            .map_err(|e| ConnFailure::new(format!("open control stream: {e}")))?;
    let origin_local_ip = endpoint
        .local_addr()
        .ok()
        .map(|addr| addr.ip())
        .filter(|ip| !ip.is_unspecified());
    let outcome = register_on_control_stream(
        shared,
        conn_index,
        previous_attempts,
        origin_local_ip,
        &mut control_recv,
        &mut control_send,
    )
    .await
    .map_err(ConnFailure::registration)?;
    shared.log(
        LogLevel::Info,
        format!(
            "registered tunnel connection {conn_index} at {} via QUIC (remotely managed: {})",
            if outcome.location.is_empty() {
                edge_addr.to_string()
            } else {
                outcome.location.clone()
            },
            outcome.remotely_managed
        ),
    );
    let control_dead = Arc::new(tokio::sync::Notify::new());
    {
        let shared = shared.clone();
        let control_dead = control_dead.clone();
        runtime::spawn_scoped(async move {
            drain_control_stream(shared, control_recv).await;
            control_dead.notify_waiters();
        });
    }
    let udp = UdpSessions::new(shared.clone(), connection.clone());
    {
        // Datagram loop (UDP sessions).
        let shared = shared.clone();
        let udp = udp.clone();
        let connection = connection.clone();
        runtime::spawn_scoped(async move {
            let mut icmp_logged = false;
            loop {
                let datagram = match connection.read_datagram().await {
                    Ok(datagram) => datagram,
                    Err(_) => return,
                };
                if shared.datagram_version() == "v3"
                    && datagram.first() == Some(&0x02)
                    && !icmp_logged
                {
                    icmp_logged = true;
                    shared.log(
                        LogLevel::Warn,
                        "ICMP datagrams from edge are not implemented; dropping".into(),
                    );
                    continue;
                }
                match parse_datagram(shared.datagram_version(), &datagram) {
                    DatagramAction::Forward {
                        session_id,
                        payload,
                    } => udp.forward(&session_id, &payload).await,
                    DatagramAction::Register {
                        request_id,
                        dst,
                        idle_hint,
                    } => {
                        let result = udp.register(request_id, dst, idle_hint).await;
                        let response = match &result {
                            Ok(()) => v3_registration_response(&request_id, true, ""),
                            Err(error) => v3_registration_response(&request_id, false, error),
                        };
                        let _ = connection.send_datagram(bytes::Bytes::from(response));
                    }
                    DatagramAction::Ignore => {}
                }
            }
        });
    }
    let result = loop {
        tokio::select! {
            _ = control_dead.notified() => {
                break Err(ConnFailure { permanent:false,quic_broken:false,
                    message: "control stream closed".into(),
                    retry_after: None,
                    registered: true,
                });
            }
            accepted = connection.accept_bi() => {
                match accepted {
                    Ok((send, recv)) => {
                        runtime::spawn_scoped(handle_quic_stream(
                            shared.clone(),
                            udp.clone(),
                            send,
                            recv,
                        ));
                    }
                    Err(error) => {
                        break Err(ConnFailure { permanent:false,quic_broken:false,
                            message: format!("quic connection closed: {error}"),
                            retry_after: None,
                            registered: true,
                        });
                    }
                }
            }
        }
    };
    connection.close(0u32.into(), b"reconnecting");
    endpoint.close(0u32.into(), b"reconnecting");
    result
}

// ----------------------------------------------------------------
// HTTP/2 edge connection (cloudflared is the h2 server)
// ----------------------------------------------------------------

pub(super) struct H2RecvRead {
    pub(super) stream: h2::RecvStream,
    pub(super) current: Option<bytes::Bytes>,
}

impl AsyncRead for H2RecvRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            if let Some(current) = self.current.as_mut() {
                if current.is_empty() {
                    self.current = None;
                    continue;
                }
                let take = current.len().min(buf.remaining());
                let data = current.split_to(take);
                buf.put_slice(&data);
                let _ = self.stream.flow_control().release_capacity(take);
                return Poll::Ready(Ok(()));
            }
            match self.stream.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.current = Some(data);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub(super) struct H2SendWrite {
    pub(super) stream: h2::SendStream<bytes::Bytes>,
    pub(super) finished: bool,
}

impl AsyncWrite for H2SendWrite {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.stream.reserve_capacity(buf.len());
        match self.stream.poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) => {
                let take = capacity.min(buf.len());
                if take == 0 {
                    return Poll::Pending;
                }
                match self
                    .stream
                    .send_data(bytes::Bytes::copy_from_slice(&buf[..take]), false)
                {
                    Ok(()) => Poll::Ready(Ok(take)),
                    Err(error) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    ))),
                }
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                error.to_string(),
            ))),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "http2 stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.finished {
            self.finished = true;
            let _ = self.stream.send_data(bytes::Bytes::new(), true);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

pub(super) fn h2_response(
    status: u16,
    headers: Vec<(String, String)>,
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
) -> Result<h2::SendStream<bytes::Bytes>, String> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let response = builder
        .body(())
        .map_err(|e| format!("build http2 response: {e}"))?;
    respond
        .send_response(response, false)
        .map_err(|e| format!("send http2 response: {e}"))
}

pub(super) async fn serve_http2_connection(
    shared: &Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
) -> Result<(), ConnFailure> {
    // Dial edge TCP through control_dialer.
    let target = target_for(shared, &edge_addr.ip().to_string(), edge_addr.port());
    let dialer = &shared.options.control_dialer;
    let dial = async {
        match &dialer.detour {
            Some(detour) => shared.ctx.dial_detour(Some(detour), &target).await,
            None => {
                net::with_dialer_options(
                    dialer.dialer.clone(),
                    shared.ctx.dial_detour(None, &target),
                )
                .await
            }
        }
    };
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, dial)
        .await
        .map_err(|_| ConnFailure::new(format!("dial edge {edge_addr} timeout")))?
        .map_err(|e| ConnFailure::new(format!("dial edge {edge_addr}: {e}")))?;
    let roots = edge_roots(shared).map_err(|e| ConnFailure::new(e.to_string()))?;
    // post_quantum applies to QUIC upstream; HTTP/2 keeps
    // the default key exchange set.
    let tls = tls_client_config(&roots, &[b"h2"], false, false)
        .map_err(|e| ConnFailure::new(e.to_string()))?;
    let tls_stream = tls_connect(stream, tls, H2_SNI, HANDSHAKE_TIMEOUT)
        .await
        .map_err(|e| ConnFailure::new(e.to_string()))?;
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_concurrent_streams(10_000);
    let mut connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.handshake(tls_stream))
        .await
        .map_err(|_| ConnFailure::new("http2 handshake timeout"))?
        .map_err(|e| ConnFailure::new(format!("http2 handshake: {e}")))?;
    // Registration outcome shared with the control-stream
    // handler task.
    let registration: Arc<Mutex<Option<Result<(), ConnFailure>>>> = Arc::new(Mutex::new(None));
    let (control_dead_tx, mut control_dead_rx) = tokio::sync::watch::channel(false);
    let control_dead = Arc::new(control_dead_tx);
    let register_deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
    loop {
        // Surface a failed registration promptly.
        if let Some(Err(error)) = registration.lock().unwrap().clone() {
            return Err(error);
        }
        if *control_dead_rx.borrow() {
            let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
            return Err(ConnFailure {
                permanent: false,
                quic_broken: false,
                message: "http2 control stream closed".into(),
                retry_after: None,
                registered,
            });
        }
        let accepted = tokio::select! {
            _ = control_dead_rx.changed() => continue,
            _ = tokio::time::sleep_until(register_deadline), if registration.lock().unwrap().is_none() => {
                if registration.lock().unwrap().is_none() {
                    return Err(ConnFailure::new(
                        "http2 control stream did not register in time",
                    ));
                }
                // Registration raced the timer. Resume polling the h2 connection.
                continue;
            }
            accepted = std::future::poll_fn(|cx| connection.poll_accept(cx)) => accepted,
        };
        let (request, respond) = match accepted {
            Some(Ok(pair)) => pair,
            Some(Err(error)) => {
                let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
                return Err(ConnFailure {
                    permanent: false,
                    quic_broken: false,
                    message: format!("http2 connection error: {error}"),
                    retry_after: None,
                    registered,
                });
            }
            None => {
                let registered = matches!(*registration.lock().unwrap(), Some(Ok(())));
                return Err(ConnFailure {
                    permanent: false,
                    quic_broken: false,
                    message: "http2 connection closed by edge".into(),
                    retry_after: None,
                    registered,
                });
            }
        };
        runtime::spawn_scoped(handle_http2_stream(
            shared.clone(),
            conn_index,
            previous_attempts,
            edge_addr,
            request,
            respond,
            registration.clone(),
            control_dead.clone(),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_http2_stream(
    shared: Arc<Shared>,
    conn_index: u8,
    previous_attempts: u8,
    edge_addr: SocketAddr,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    registration: Arc<Mutex<Option<Result<(), ConnFailure>>>>,
    control_dead: Arc<tokio::sync::watch::Sender<bool>>,
) {
    let (parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let upgrade = header("cf-cloudflared-proxy-connection-upgrade").unwrap_or_default();
    match upgrade.as_str() {
        "control-stream" => {
            let send = match h2_response(200, Vec::new(), &mut respond) {
                Ok(send) => send,
                Err(error) => {
                    *registration.lock().unwrap() = Some(Err(ConnFailure::new(error)));
                    let _ = control_dead.send(true);
                    return;
                }
            };
            let mut reader = H2RecvRead {
                stream: body,
                current: None,
            };
            let mut writer = H2SendWrite {
                stream: send,
                finished: false,
            };
            let outcome = register_on_control_stream(
                &shared,
                conn_index,
                previous_attempts,
                None,
                &mut reader,
                &mut writer,
            )
            .await;
            match outcome {
                Ok(outcome) => {
                    shared.log(
                        LogLevel::Info,
                        format!(
                            "registered tunnel connection {conn_index} at {} via HTTP/2 (remotely managed: {})",
                            if outcome.location.is_empty() {
                                edge_addr.to_string()
                            } else {
                                outcome.location
                            },
                            outcome.remotely_managed
                        ),
                    );
                    *registration.lock().unwrap() = Some(Ok(()));
                    drain_control_stream(shared, reader).await;
                }
                Err(error) => {
                    *registration.lock().unwrap() = Some(Err(ConnFailure::registration(error)));
                }
            }
            let _ = control_dead.send(true);
        }
        "update-configuration" => {
            let mut reader = H2RecvRead {
                stream: body,
                current: None,
            };
            let mut payload = Vec::new();
            let read_result = (&mut reader)
                .take(MAX_CAPNP_FRAME as u64)
                .read_to_end(&mut payload)
                .await;
            let (applied, error) = match read_result {
                Ok(_) => {
                    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&payload);
                    match parsed {
                        Ok(value) => {
                            let version =
                                value.get("version").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                            let config_bytes = match value.get("config") {
                                Some(serde_json::Value::String(text)) => text.clone().into_bytes(),
                                Some(config) => serde_json::to_vec(config).unwrap_or_default(),
                                None => Vec::new(),
                            };
                            shared.apply_config(version, &config_bytes)
                        }
                        Err(e) => (0, format!("update-configuration body: {e}")),
                    }
                }
                Err(e) => (0, format!("read update-configuration body: {e}")),
            };
            let body_json = serde_json::json!({
                "lastAppliedVersion": applied,
                "err": error,
            })
            .to_string();
            if let Ok(mut send) = h2_response(
                200,
                vec![("content-type".into(), "application/json".into())],
                &mut respond,
            ) {
                let _ = send.send_data(bytes::Bytes::from(body_json), true);
            }
        }
        "" | "websocket" => {
            if header("cf-cloudflared-proxy-src").is_some_and(|v| !v.is_empty()) {
                // TCP (warp routing / bastion): destination
                // is the :authority.
                let authority = parts
                    .uri
                    .authority()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                let Some((host, port)) = parse_host_port(&authority, 0).filter(|(_, p)| *p != 0)
                else {
                    h2_error_response(&mut respond, 502, "invalid TCP destination");
                    return;
                };
                let timeout = shared
                    .current_config()
                    .map(|c| c.warp_connect_timeout)
                    .unwrap_or(Duration::from_secs(5));
                match dial_origin(&shared, &host, port, timeout).await {
                    Ok(origin) => {
                        let send = match h2_response(
                            200,
                            vec![("cf-cloudflared-response-meta".into(), "origin".into())],
                            &mut respond,
                        ) {
                            Ok(send) => send,
                            Err(_) => return,
                        };
                        relay_bidirectional(
                            Box::pin(H2RecvRead {
                                stream: body,
                                current: None,
                            }),
                            Box::pin(H2SendWrite {
                                stream: send,
                                finished: false,
                            }),
                            origin,
                        )
                        .await;
                    }
                    Err(error) => {
                        h2_error_response(&mut respond, 502, &error.to_string());
                    }
                }
                return;
            }
            // Plain HTTP / websocket request.
            let host = parts
                .uri
                .authority()
                .map(|a| a.to_string())
                .or_else(|| header("host"))
                .unwrap_or_default();
            let path = parts
                .uri
                .path_and_query()
                .map(|pq| pq.to_string())
                .unwrap_or_else(|| "/".to_string());
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Some(serialized) = header("cf-cloudflared-request-headers") {
                headers.extend(deserialize_headers(&serialized));
            }
            for (name, value) in parts.headers.iter() {
                let name = name.as_str();
                if name.starts_with("cf-cloudflared-") || name == "host" {
                    continue;
                }
                if let Ok(value) = value.to_str() {
                    headers.push((name.to_string(), value.to_string()));
                }
            }
            if upgrade == "websocket"
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
            {
                headers.push(("Upgrade".into(), "websocket".into()));
                headers.push(("Connection".into(), "Upgrade".into()));
            }
            let http_request = OriginHttpRequest {
                method: parts.method.to_string(),
                host,
                path,
                headers,
                body: Box::pin(H2RecvRead {
                    stream: body,
                    current: None,
                }),
            };
            match proxy_http(&shared, http_request).await {
                Ok(response) => {
                    let status = if response.status == 101 {
                        200
                    } else {
                        response.status
                    };
                    let mut response_headers = vec![
                        (
                            "cf-cloudflared-response-headers".to_string(),
                            serialize_headers(&response.headers),
                        ),
                        (
                            "cf-cloudflared-response-meta".to_string(),
                            "origin".to_string(),
                        ),
                    ];
                    if let Some((_, length)) = response
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    {
                        response_headers.push(("content-length".into(), length.clone()));
                    }
                    let send = match h2_response(status, response_headers, &mut respond) {
                        Ok(send) => send,
                        Err(_) => return,
                    };
                    let mut writer = H2SendWrite {
                        stream: send,
                        finished: false,
                    };
                    let mut body = response.body;
                    let _ = tokio::io::copy(&mut body, &mut writer).await;
                    let _ = writer.shutdown().await;
                }
                Err((status, message)) => {
                    h2_error_response(&mut respond, status, &message);
                }
            }
        }
        other => {
            h2_error_response(
                &mut respond,
                400,
                &format!("unknown cf-cloudflared-proxy-connection-upgrade: {other}"),
            );
        }
    }
}

pub(super) fn h2_error_response(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    message: &str,
) {
    let headers = vec![
        (
            "cf-cloudflared-response-headers".to_string(),
            serialize_headers(&[("content-type".into(), "text/plain".into())]),
        ),
        (
            "cf-cloudflared-response-meta".to_string(),
            "cfd".to_string(),
        ),
    ];
    if let Ok(mut send) = h2_response(status, headers, respond) {
        let _ = send.send_data(bytes::Bytes::from(message.to_string()), true);
    }
}
