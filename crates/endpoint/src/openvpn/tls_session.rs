//! Split from `openvpn.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Pushed tunnel options parsed from PUSH_REPLY (route,
/// dhcp-option DNS/DOMAIN-SEARCH, dns server metadata).
/// route_no_pull drops these while ifconfig/cipher/peer-id/
/// ping still apply (OpenVPN --route-nopull semantics).
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct PushedOptions {
    pub(super) routes: Vec<String>,
    pub(super) dns: Vec<String>,
    pub(super) dns_servers: Vec<common::OpenVpnPushDnsServer>,
    pub(super) search_domains: Vec<String>,
    /// dhcp-option DOMAIN-ROUTE split-DNS suffixes.
    pub(super) domain_routes: Vec<String>,
}

pub(super) struct TlsSessionResult {
    pub(super) channel: Arc<MultiKeyChannel>,
    pub(super) assigned: Option<(IpAddr, u8)>,
    pub(super) ping_interval: Duration,
    pub(super) pushed: PushedOptions,
}

pub(super) struct PushConfig {
    pub(super) assigned: Option<(IpAddr, u8)>,
    pub(super) peer_id: u32,
    pub(super) ping_interval: Duration,
    pub(super) routes: Vec<String>,
    pub(super) dns: Vec<String>,
    pub(super) dns_servers: Vec<common::OpenVpnPushDnsServer>,
    pub(super) search_domains: Vec<String>,
}

/// Encode one push.dns_servers entry as the OpenVPN 2.6
/// `dns server` pushed option.
pub(super) fn encode_dns_server_option(server: &common::OpenVpnPushDnsServer) -> String {
    let mut out = format!("dns server {}", server.priority);
    for address in &server.addresses {
        out += &format!(" address {address}");
    }
    if !server.resolve_domains.is_empty() {
        out += " resolve-domains";
        for domain in &server.resolve_domains {
            out += &format!(" {domain}");
        }
    }
    if !server.dnssec.is_empty() {
        out += &format!(" dnssec {}", server.dnssec);
    }
    match server.transport.as_str() {
        "dot" => out += " transport DoT",
        "doh" => out += " transport DoH",
        _ => {}
    }
    if !server.sni.is_empty() {
        out += &format!(" sni {}", server.sni);
    }
    out
}

/// Parse the tokens after `dns server <priority>`.
pub(super) fn parse_dns_server_option(parts: &[&str]) -> Option<common::OpenVpnPushDnsServer> {
    let mut entry = common::OpenVpnPushDnsServer {
        priority: parts.get(2)?.parse().ok()?,
        ..Default::default()
    };
    let mut i = 3;
    while i < parts.len() {
        match parts[i] {
            "address" if i + 1 < parts.len() => {
                entry.addresses.push(parts[i + 1].to_string());
                i += 2;
            }
            "resolve-domains" => {
                i += 1;
                while i < parts.len()
                    && !["address", "dnssec", "transport", "sni"].contains(&parts[i])
                {
                    entry.resolve_domains.push(parts[i].to_string());
                    i += 1;
                }
            }
            "dnssec" if i + 1 < parts.len() => {
                entry.dnssec = parts[i + 1].to_string();
                i += 2;
            }
            "transport" if i + 1 < parts.len() => {
                entry.transport = parts[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "sni" if i + 1 < parts.len() => {
                entry.sni = parts[i + 1].to_string();
                i += 2;
            }
            _ => i += 1,
        }
    }
    Some(entry)
}

pub(super) struct ParsedPushReply {
    pub(super) cipher: Option<Cipher>,
    pub(super) assigned: Option<(IpAddr, u8)>,
    pub(super) peer_id: Option<u32>,
    pub(super) ping_interval: Option<Duration>,
    pub(super) use_ekm: bool,
    pub(super) pushed: PushedOptions,
}

pub(super) fn parse_push_reply(
    reply: &str,
    route_no_pull: bool,
) -> Result<ParsedPushReply, CoreError> {
    let mut out = ParsedPushReply {
        cipher: None,
        assigned: None,
        peer_id: None,
        ping_interval: None,
        use_ekm: false,
        pushed: PushedOptions::default(),
    };
    for option_text in reply.split(',').skip(1) {
        let parts: Vec<&str> = option_text.split_whitespace().collect();
        match parts.first().copied() {
            Some("cipher") if parts.len() > 1 => {
                out.cipher = Some(Cipher::parse(parts[1])?);
            }
            Some("ifconfig") if parts.len() > 2 => {
                if let Ok(ip) = parts[1].parse::<IpAddr>() {
                    let bits = parts[2]
                        .parse::<std::net::Ipv4Addr>()
                        .map(|mask| u32::from(mask).count_ones() as u8)
                        .unwrap_or(32);
                    out.assigned = Some((ip, bits));
                }
            }
            Some("peer-id") if parts.len() > 1 => {
                out.peer_id = parts[1].parse::<u32>().ok();
            }
            Some("ping") if parts.len() > 1 => {
                if let Ok(seconds) = parts[1].parse::<u64>() {
                    out.ping_interval = Some(Duration::from_secs(seconds.max(1)));
                }
            }
            Some("protocol-flags") | Some("key-derivation") if option_text.contains("tls-ekm") => {
                out.use_ekm = true;
            }
            // Everything below is dropped under route_no_pull.
            _ if route_no_pull => {}
            Some("route") if parts.len() > 2 => {
                out.pushed.routes.push(parts[1..].join(" "));
            }
            Some("dhcp-option") if parts.len() > 2 => match parts[1] {
                "DNS" | "DNS6" => out.pushed.dns.push(parts[2].to_string()),
                "DOMAIN-SEARCH" | "DOMAIN" => out.pushed.search_domains.push(parts[2].to_string()),
                "DOMAIN-ROUTE" => out.pushed.domain_routes.push(parts[2].to_string()),
                _ => {}
            },
            Some("dns") if parts.get(1) == Some(&"server") => {
                if let Some(entry) = parse_dns_server_option(&parts) {
                    out.pushed.dns_servers.push(entry);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

// ---- Control plane: demultiplex by key_id ----

/// Reliable-control bounds (per key): reorder window ahead
/// of `recv_expected`, unacked retransmit store, queued
/// acks. A peer that never acks / floods far-future message
/// ids must not grow these without limit.
pub(super) const REORDER_WINDOW: u32 = 64;
pub(super) const UNACKED_MAX_ENTRIES: usize = 128;
pub(super) const UNACKED_MAX_BYTES: usize = 256 * 1024;
pub(super) const PENDING_ACKS_MAX: usize = 128;
/// Key states kept (current + renegotiation overlap); older
/// states are evicted instead of accumulating per rekey.
pub(super) const KEY_STATES_MAX: usize = 4;

static OPENVPN_BOUND_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[allow(dead_code)] // observability counter, read by tests/diagnostics
pub(super) fn openvpn_bound_drops() -> u64 {
    OPENVPN_BOUND_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}

fn count_bound_drop() {
    OPENVPN_BOUND_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub(super) struct KeyState {
    pub(super) send_message_id: u32,
    pub(super) recv_expected: u32,
    pub(super) reorder: HashMap<u32, Vec<u8>>,
    pub(super) pending_acks: Vec<u32>,
    pub(super) unacked: HashMap<u32, Vec<u8>>,
    pub(super) unacked_bytes: usize,
    pub(super) control_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

impl KeyState {
    /// Store an out-of-order payload only inside the reorder
    /// window; far-future ids drop (counted), the sender's
    /// retransmit re-offers them once the window advances.
    pub(super) fn admit_reorder(&mut self, message_id: u32, payload: Vec<u8>) -> bool {
        if message_id >= self.recv_expected.saturating_add(REORDER_WINDOW)
            || self.reorder.len() >= REORDER_WINDOW as usize
        {
            count_bound_drop();
            return false;
        }
        self.reorder.insert(message_id, payload);
        true
    }

    pub(super) fn queue_ack(&mut self, message_id: u32) {
        if self.pending_acks.len() >= PENDING_ACKS_MAX {
            count_bound_drop();
            return;
        }
        self.pending_acks.push(message_id);
    }

    /// Track a sent packet for retransmit. False = store
    /// full (entries or bytes): the caller tears the key
    /// session down rather than queueing reliable-control
    /// data without bound behind a peer that never acks.
    pub(super) fn track_unacked(&mut self, message_id: u32, wire: Vec<u8>) -> bool {
        if self.unacked.len() >= UNACKED_MAX_ENTRIES
            || self.unacked_bytes.saturating_add(wire.len()) > UNACKED_MAX_BYTES
        {
            count_bound_drop();
            return false;
        }
        self.unacked_bytes += wire.len();
        self.unacked.insert(message_id, wire);
        true
    }

    pub(super) fn ack_received(&mut self, message_id: u32) {
        if let Some(wire) = self.unacked.remove(&message_id) {
            self.unacked_bytes = self.unacked_bytes.saturating_sub(wire.len());
        }
    }
}

pub(super) enum PlaneCmd {
    /// Locally initiated hard/soft reset for a new key_id.
    Initiate { key_id: u8, opcode: u8 },
    /// Server hard-reset reply (opcode 8) for the first key.
    ResetReply { key_id: u8 },
}

pub(super) struct SessionEvent {
    pub(super) key_id: u8,
    pub(super) first: bool,
    pub(super) tls_side: tokio::io::DuplexStream,
}

pub(super) struct ControlPlane {
    pub(super) io_tx: mpsc::Sender<Vec<u8>>,
    pub(super) wrap: ControlWrap,
    pub(super) own_session: [u8; 8],
    pub(super) peer_session: Arc<Mutex<Option<[u8; 8]>>>,
    pub(super) replay_counter: Arc<AtomicU32>,
    pub(super) epoch: u32,
    pub(super) states: HashMap<u8, KeyState>,
    pub(super) state_order: std::collections::VecDeque<u8>,
    pub(super) seen_first: bool,
    pub(super) event_tx: mpsc::Sender<SessionEvent>,
    pub(super) tls_out_tx: mpsc::Sender<(u8, Vec<u8>)>,
}

impl ControlPlane {
    /// Create the per-key reliable state + TLS duplex and hand
    /// the session side to the manager.
    pub(super) fn create_state(&mut self, key_id: u8) {
        if self.states.contains_key(&key_id) {
            return;
        }
        let (tls_side, control_side) = tokio::io::duplex(256 * 1024);
        let (mut control_read, control_write) = tokio::io::split(control_side);
        let tls_out_tx = self.tls_out_tx.clone();
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match control_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tls_out_tx.send((key_id, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let first = !self.seen_first;
        self.seen_first = true;
        // Bound key-state accumulation across renegotiations:
        // evict the oldest state(s) beyond the overlap cap.
        while self.states.len() >= KEY_STATES_MAX {
            let Some(oldest) = self.state_order.pop_front() else {
                break;
            };
            if self.states.remove(&oldest).is_some() {
                count_bound_drop();
            }
        }
        self.state_order.push_back(key_id);
        self.states.insert(
            key_id,
            KeyState {
                send_message_id: 0,
                recv_expected: 0,
                reorder: HashMap::new(),
                pending_acks: Vec::new(),
                unacked: HashMap::new(),
                unacked_bytes: 0,
                control_write,
            },
        );
        let _ = self.event_tx.try_send(SessionEvent {
            key_id,
            first,
            tls_side,
        });
    }

    pub(super) async fn send_packet(&mut self, key_id: u8, opcode: u8, payload: Vec<u8>) {
        let peer_session = *self.peer_session.lock().await;
        let Some(state) = self.states.get_mut(&key_id) else {
            return;
        };
        let message_id = state.send_message_id;
        state.send_message_id += 1;
        let acks: Vec<u32> = std::mem::take(&mut state.pending_acks);
        let packet = ControlPacket {
            opcode,
            key_id,
            session_id: self.own_session,
            acks,
            peer_session_id: peer_session,
            message_id: Some(message_id),
            payload,
        };
        let wire = encode_control(&packet, &self.wrap, &self.replay_counter, self.epoch);
        if !state.track_unacked(message_id, wire.clone()) {
            // Unacked store full: peer is not acking. Tear
            // this key session down (dropping control_write
            // closes the TLS duplex) instead of buffering
            // reliable-control data without bound.
            self.states.remove(&key_id);
            self.state_order.retain(|id| *id != key_id);
            return;
        }
        let _ = self.io_tx.send(wire).await;
    }

    pub(super) async fn send_ack(&mut self, key_id: u8) {
        let peer_session = *self.peer_session.lock().await;
        let Some(state) = self.states.get_mut(&key_id) else {
            return;
        };
        if state.pending_acks.is_empty() {
            return;
        }
        let acks: Vec<u32> = std::mem::take(&mut state.pending_acks);
        let packet = ControlPacket {
            opcode: 5,
            key_id,
            session_id: self.own_session,
            acks,
            peer_session_id: peer_session,
            message_id: None,
            payload: Vec::new(),
        };
        let wire = encode_control(&packet, &self.wrap, &self.replay_counter, self.epoch);
        let _ = self.io_tx.send(wire).await;
    }

    pub(super) async fn run(
        mut self,
        mut io_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        mut cmd_rx: mpsc::Receiver<PlaneCmd>,
        mut tls_out_rx: mpsc::Receiver<(u8, Vec<u8>)>,
        data_tx: mpsc::Sender<Vec<u8>>,
        peer: Arc<Mutex<Option<SocketAddr>>>,
    ) {
        let mut retransmit = tokio::time::interval(Duration::from_secs(1));
        retransmit.tick().await;
        loop {
            tokio::select! {
                recv = io_rx.recv() => {
                    let Some((addr, packet)) = recv else { break };
                    *peer.lock().await = Some(addr);
                    if packet.is_empty() {
                        continue;
                    }
                    let opcode = packet[0] >> 3;
                    if opcode == 6 || opcode == 9 {
                        let _ = data_tx.try_send(packet);
                        continue;
                    }
                    let Some(control) = decode_control(&packet, &self.wrap) else {
                        continue;
                    };
                    {
                        let mut peer_session = self.peer_session.lock().await;
                        if peer_session.is_none() {
                            *peer_session = Some(control.session_id);
                        }
                    }
                    // Hard/soft reset for an unknown key_id
                    // starts a new TLS session (renegotiation).
                    if matches!(control.opcode, 3 | 7 | 8 | 10)
                        && !self.states.contains_key(&control.key_id)
                    {
                        self.create_state(control.key_id);
                    }
                    let key_id = control.key_id;
                    let Some(state) = self.states.get_mut(&key_id) else {
                        continue;
                    };
                    for ack in &control.acks {
                        state.ack_received(*ack);
                    }
                    let mut deliver: Vec<Vec<u8>> = Vec::new();
                    if let Some(message_id) = control.message_id {
                        state.queue_ack(message_id);
                        if message_id == state.recv_expected {
                            deliver.push(control.payload.clone());
                            state.recv_expected += 1;
                            while let Some(payload) = {
                                let expected = state.recv_expected;
                                state.reorder.remove(&expected)
                            } {
                                deliver.push(payload);
                                state.recv_expected += 1;
                            }
                        } else if message_id > state.recv_expected {
                            state.admit_reorder(message_id, control.payload.clone());
                        }
                    }
                    if let Some(state) = self.states.get_mut(&key_id) {
                        for payload in deliver {
                            if !payload.is_empty() {
                                let _ = state.control_write.write_all(&payload).await;
                            }
                        }
                    }
                    self.send_ack(key_id).await;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(PlaneCmd::Initiate { key_id, opcode }) => {
                            self.create_state(key_id);
                            self.send_packet(key_id, opcode, Vec::new()).await;
                        }
                        Some(PlaneCmd::ResetReply { key_id }) => {
                            self.send_packet(key_id, 8, Vec::new()).await;
                        }
                        None => {}
                    }
                }
                out = tls_out_rx.recv() => {
                    let Some((key_id, bytes)) = out else { continue };
                    for chunk in bytes.chunks(1200) {
                        self.send_packet(key_id, 4, chunk.to_vec()).await;
                    }
                }
                _ = retransmit.tick() => {
                    let packets: Vec<Vec<u8>> = self
                        .states
                        .values()
                        .flat_map(|state| state.unacked.values().cloned())
                        .collect();
                    for packet in packets {
                        let _ = self.io_tx.send(packet).await;
                    }
                }
            }
        }
    }
}

// ---- One TLS session establishment (initial or rekey) ----

#[derive(Clone)]
pub(super) struct EstablishParams {
    pub(super) is_server: bool,
    pub(super) tls_options: OpenVpnTlsOptions,
    pub(super) server_name: String,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) users: Vec<(String, String)>,
    pub(super) cipher_candidates: Vec<Cipher>,
    pub(super) auth: Auth,
    pub(super) route_no_pull: bool,
    pub(super) own_session: [u8; 8],
    pub(super) peer_session: Arc<Mutex<Option<[u8; 8]>>>,
    /// Negotiated on the first session, reused on rekey (no
    /// PUSH_REPLY is exchanged during renegotiation).
    pub(super) negotiated: Arc<std::sync::Mutex<Negotiated>>,
}

#[derive(Default)]
pub(super) struct Negotiated {
    pub(super) cipher: Option<Cipher>,
    pub(super) peer_id: Option<u32>,
    pub(super) use_ekm: bool,
}

pub(super) struct EstablishedSession {
    pub(super) channel: Arc<DataChannel>,
    pub(super) assigned: Option<(IpAddr, u8)>,
    pub(super) ping_interval: Duration,
    pub(super) pushed: PushedOptions,
}

pub(super) async fn establish_session(
    params: &EstablishParams,
    key_id: u8,
    first: bool,
    tls_side: tokio::io::DuplexStream,
    push: Option<PushConfig>,
    cmd_tx: &mpsc::Sender<PlaneCmd>,
) -> Result<EstablishedSession, CoreError> {
    let is_server = params.is_server;
    if is_server && first {
        // Hard-reset reply before TLS data flows.
        let _ = cmd_tx.send(PlaneCmd::ResetReply { key_id }).await;
    }
    let (mut tls_stream, ekm) = if is_server {
        let config = server_tls_config(&params.tls_options)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let stream = tokio::time::timeout(Duration::from_secs(30), acceptor.accept(tls_side))
            .await
            .map_err(|_| msg("openvpn: TLS handshake timeout"))?
            .map_err(|e| msg(format!("openvpn: TLS handshake: {e}")))?;
        let mut ekm = vec![0u8; 256];
        let ekm_ok = stream
            .get_ref()
            .1
            .export_keying_material(&mut ekm, b"EXPORTER-OpenVPN-datakeys", None)
            .is_ok();
        (Box::pin(stream) as common::BoxStream, ekm_ok.then_some(ekm))
    } else {
        let config = client_tls_config(&params.tls_options)?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = rustls::pki_types::ServerName::try_from(params.server_name.as_str())
            .map_err(|_| {
                msg(format!(
                    "openvpn: invalid server_name {}",
                    params.server_name
                ))
            })?
            .to_owned();
        let stream =
            tokio::time::timeout(Duration::from_secs(30), connector.connect(name, tls_side))
                .await
                .map_err(|_| msg("openvpn: TLS handshake timeout"))?
                .map_err(|e| msg(format!("openvpn: TLS handshake: {e}")))?;
        let mut ekm = vec![0u8; 256];
        let ekm_ok = stream
            .get_ref()
            .1
            .export_keying_material(&mut ekm, b"EXPORTER-OpenVPN-datakeys", None)
            .is_ok();
        (Box::pin(stream) as common::BoxStream, ekm_ok.then_some(ekm))
    };

    // Key method 2 exchange.
    let pre_master = random_bytes(48);
    let random1 = random_bytes(32);
    let random2 = random_bytes(32);
    let cipher_list = params
        .cipher_candidates
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(":");
    let occ =
        format!(
        "V4,dev-type tun,link-mtu 1500,tun-mtu 1500,proto UDPv4,cipher {},auth {},key-method 2,{}",
        params.cipher_candidates[0].name(),
        auth_name(params.auth),
        if is_server { "tls-server" } else { "tls-client" }
    );
    let peer_info = if is_server {
        String::new()
    } else {
        format!("IV_VER=2.6.0\nIV_PLAT=linux\nIV_PROTO=10\nIV_CIPHERS={cipher_list}\n")
    };
    let mut key_source = vec![0u8; 4];
    key_source.push(2);
    if !is_server {
        key_source.extend_from_slice(&pre_master);
    }
    key_source.extend_from_slice(&random1);
    key_source.extend_from_slice(&random2);
    for text in [&occ, &params.username, &params.password, &peer_info] {
        if text.is_empty() {
            key_source.extend_from_slice(&0u16.to_be_bytes());
        } else {
            let with_nul = format!("{text}\0");
            key_source.extend_from_slice(&(with_nul.len() as u16).to_be_bytes());
            key_source.extend_from_slice(with_nul.as_bytes());
        }
    }
    tls_stream
        .write_all(&key_source)
        .await
        .map_err(|e| msg(format!("openvpn: write key source: {e}")))?;
    let peer_key_source = read_key_source(&mut tls_stream, is_server).await?;
    let peer_session = params
        .peer_session
        .lock()
        .await
        .ok_or_else(|| msg("openvpn: missing peer session"))?;

    let (client_pre_master, client_r1, server_r1, client_r2, server_r2) = if is_server {
        (
            peer_key_source.pre_master.clone(),
            peer_key_source.random1.clone(),
            random1.clone(),
            peer_key_source.random2.clone(),
            random2.clone(),
        )
    } else {
        (
            pre_master.clone(),
            random1.clone(),
            peer_key_source.random1.clone(),
            random2.clone(),
            peer_key_source.random2.clone(),
        )
    };
    let (client_session, server_session) = if is_server {
        (peer_session, params.own_session)
    } else {
        (params.own_session, peer_session)
    };

    let (cipher, assigned, peer_id, ping_interval, use_ekm, pushed) = if is_server {
        if !params.users.is_empty()
            && !params
                .users
                .iter()
                .any(|(u, p)| u == &peer_key_source.username && p == &peer_key_source.password)
        {
            let _ = tls_stream.write_all(b"AUTH_FAILED\0").await;
            return Err(msg("openvpn-server: authentication failed"));
        }
        let peer_ciphers: Vec<Cipher> = peer_key_source
            .peer_info
            .lines()
            .find_map(|line| line.strip_prefix("IV_CIPHERS="))
            .map(|list| {
                list.split(':')
                    .filter_map(|name| Cipher::parse(name).ok())
                    .collect()
            })
            .unwrap_or_default();
        let negotiated_cipher = params.negotiated.lock().unwrap().cipher;
        let cipher = negotiated_cipher
            .or_else(|| {
                params
                    .cipher_candidates
                    .iter()
                    .copied()
                    .find(|c| peer_ciphers.is_empty() || peer_ciphers.contains(c))
            })
            .unwrap_or(params.cipher_candidates[0]);
        let use_ekm = peer_key_source.peer_info.lines().any(|line| {
            line.strip_prefix("IV_PROTO=")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|flags| flags & 8 != 0)
        }) && ekm.is_some();
        if first {
            let request = read_control_text(&mut tls_stream).await?;
            if !request.starts_with("PUSH_REQUEST") {
                return Err(msg(format!(
                    "openvpn-server: unexpected control message: {request}"
                )));
            }
            let push = push.expect("server push config");
            let mut reply = format!(
                "PUSH_REPLY,topology subnet,ping {},ping-restart {},cipher {},peer-id {}",
                push.ping_interval.as_secs(),
                push.ping_interval.as_secs() * 6,
                cipher.name(),
                push.peer_id
            );
            if use_ekm {
                reply += ",protocol-flags tls-ekm";
            }
            if let Some((ip, bits)) = push.assigned {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits.min(32))
                };
                reply += &format!(",ifconfig {} {}", ip, std::net::Ipv4Addr::from(mask));
            }
            for route in &push.routes {
                reply += &format!(",route {route}");
            }
            for dns in &push.dns {
                reply += &format!(",dhcp-option DNS {dns}");
            }
            for server in &push.dns_servers {
                reply += &format!(",{}", encode_dns_server_option(server));
            }
            for domain in &push.search_domains {
                reply += &format!(",dhcp-option DOMAIN-SEARCH {domain}");
            }
            reply.push('\0');
            tls_stream
                .write_all(reply.as_bytes())
                .await
                .map_err(|e| msg(format!("openvpn: write PUSH_REPLY: {e}")))?;
            params.negotiated.lock().unwrap().cipher = Some(cipher);
            (
                cipher,
                push.assigned,
                Some(push.peer_id),
                push.ping_interval,
                use_ekm,
                PushedOptions::default(),
            )
        } else {
            let peer_id = params.negotiated.lock().unwrap().peer_id;
            (
                cipher,
                None,
                peer_id,
                Duration::from_secs(10),
                use_ekm,
                PushedOptions::default(),
            )
        }
    } else if first {
        tls_stream
            .write_all(b"PUSH_REQUEST\0")
            .await
            .map_err(|e| msg(format!("openvpn: write PUSH_REQUEST: {e}")))?;
        let reply = read_control_text(&mut tls_stream).await?;
        if reply.starts_with("AUTH_FAILED") {
            // Dynamic challenge (OpenVPN management/dynamic
            // challenge protocol): AUTH_FAILED,CRV1:<flags>:
            // <state_id>:<username_b64>:<challenge text>. The
            // marker error is consumed by start_client_with_auth,
            // which publishes the auth-pending challenge and
            // retries with CRV1::<state_id>::<response>.
            if let Some(dynamic) = parse_dynamic_challenge(&reply) {
                return Err(msg(format!(
                    "openvpn-dynamic-challenge:{}:{}:{}:{}",
                    dynamic.state_id,
                    common::base64_encode(dynamic.username.as_bytes()),
                    if dynamic.echo { "1" } else { "0" },
                    common::base64_encode(dynamic.text.as_bytes())
                )));
            }
            return Err(msg("openvpn-client: authentication failed"));
        }
        if !reply.starts_with("PUSH_REPLY") {
            return Err(msg(format!(
                "openvpn-client: unexpected control message: {reply}"
            )));
        }
        let parsed = parse_push_reply(&reply, params.route_no_pull)?;
        let cipher = parsed.cipher.unwrap_or(params.cipher_candidates[0]);
        {
            let mut negotiated = params.negotiated.lock().unwrap();
            negotiated.cipher = Some(cipher);
            negotiated.peer_id = parsed.peer_id;
            negotiated.use_ekm = parsed.use_ekm && ekm.is_some();
        }
        (
            cipher,
            parsed.assigned,
            parsed.peer_id,
            parsed.ping_interval.unwrap_or(Duration::from_secs(10)),
            parsed.use_ekm && ekm.is_some(),
            parsed.pushed,
        )
    } else {
        // Renegotiation: no PUSH exchange; reuse the negotiated
        // cipher/peer-id/EKM mode from the first session. An
        // AUTH_FAILED from the server arrives on the control
        // stream and is drained below.
        let negotiated = params.negotiated.lock().unwrap();
        (
            negotiated.cipher.unwrap_or(params.cipher_candidates[0]),
            None,
            negotiated.peer_id,
            Duration::from_secs(10),
            negotiated.use_ekm && ekm.is_some(),
            PushedOptions::default(),
        )
    };

    let keys = if use_ekm {
        KeySlots::from_bytes(&ekm.unwrap())?
    } else {
        derive_data_keys(
            &client_pre_master,
            &client_r1,
            &server_r1,
            &client_r2,
            &server_r2,
            &client_session,
            &server_session,
        )
    };
    let (send_slot, recv_slot) = if is_server { (1, 0) } else { (0, 1) };
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let channel = Arc::new(DataChannel {
        cipher,
        auth: params.auth,
        keys,
        send_slot,
        recv_slot,
        long_packet_id: false,
        epoch,
        packet_id: AtomicU32::new(0),
        replay: Mutex::new(Replay {
            highest: 0,
            bitmap: 0,
        }),
        peer_id,
        key_id,
    });
    // Drain control text (ping-restart notifications etc.).
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 4096];
        loop {
            match tls_stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    Ok(EstablishedSession {
        channel,
        assigned,
        ping_interval,
        pushed,
    })
}

/// Reliable control plane + first TLS session; a background
/// manager answers peer soft resets and initiates local
/// renegotiation per renegotiate_* (data packets are forwarded
/// to `data_rx` once the first channel exists).
#[allow(clippy::too_many_arguments)]
pub(super) async fn tls_handshake(
    io_tx: mpsc::Sender<Vec<u8>>,
    io_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    wrap: ControlWrap,
    is_server: bool,
    tls_options: &OpenVpnTlsOptions,
    server_name: &str,
    username: &str,
    password: &str,
    users: &[(String, String)],
    cipher_candidates: &[Cipher],
    auth: Auth,
    push: Option<PushConfig>,
    route_no_pull: bool,
    renegotiate: RenegotiateOptions,
    data_tx: mpsc::Sender<Vec<u8>>,
    peer: Arc<Mutex<Option<SocketAddr>>>,
) -> Result<TlsSessionResult, CoreError> {
    let own_session: [u8; 8] = random_bytes(8).try_into().unwrap();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let replay_seed = match &wrap {
        ControlWrap::TlsCrypt {
            wrapped_key: Some(_),
            ..
        } => 0x0f00_0000,
        _ => 0,
    };
    let peer_session: Arc<Mutex<Option<[u8; 8]>>> = Arc::new(Mutex::new(None));
    let (event_tx, mut event_rx) = mpsc::channel::<SessionEvent>(16);
    let (cmd_tx, cmd_rx) = mpsc::channel::<PlaneCmd>(16);
    let (tls_out_tx, tls_out_rx) = mpsc::channel::<(u8, Vec<u8>)>(1024);
    let plane = ControlPlane {
        io_tx,
        wrap: wrap.clone(),
        own_session,
        peer_session: peer_session.clone(),
        replay_counter: Arc::new(AtomicU32::new(replay_seed)),
        epoch,
        states: HashMap::new(),
        state_order: std::collections::VecDeque::new(),
        seen_first: false,
        event_tx,
        tls_out_tx,
    };
    runtime::spawn_scoped(plane.run(io_rx, cmd_rx, tls_out_rx, data_tx, peer));

    if !is_server {
        let hard_reset = match &wrap {
            ControlWrap::TlsCrypt {
                wrapped_key: Some(_),
                ..
            } => 10,
            _ => 7,
        };
        let _ = cmd_tx
            .send(PlaneCmd::Initiate {
                key_id: 0,
                opcode: hard_reset,
            })
            .await;
    }
    let params = EstablishParams {
        is_server,
        tls_options: tls_options.clone(),
        server_name: server_name.to_string(),
        username: username.to_string(),
        password: password.to_string(),
        users: users.to_vec(),
        cipher_candidates: cipher_candidates.to_vec(),
        auth,
        route_no_pull,
        own_session,
        peer_session,
        negotiated: Arc::new(std::sync::Mutex::new(Negotiated::default())),
    };
    let first_event = tokio::time::timeout(Duration::from_secs(30), event_rx.recv())
        .await
        .map_err(|_| msg("openvpn: hard reset timeout"))?
        .ok_or_else(|| msg("openvpn: control plane closed"))?;
    let established = establish_session(
        &params,
        first_event.key_id,
        true,
        first_event.tls_side,
        push,
        &cmd_tx,
    )
    .await?;
    let channel = Arc::new(MultiKeyChannel::new(established.channel));
    let result = TlsSessionResult {
        channel: channel.clone(),
        assigned: established.assigned,
        ping_interval: established.ping_interval,
        pushed: established.pushed,
    };

    // Renegotiation manager: answer peer soft resets, initiate
    // local rekeys when due. One rekey at a time.
    runtime::spawn_scoped(async move {
        let mut last_install = tokio::time::Instant::now();
        let mut rekey_pending = false;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.tick().await;
        loop {
            tokio::select! {
                event = event_rx.recv() => {
                    let Some(event) = event else { break };
                    if event.first {
                        continue;
                    }
                    let params = params.clone();
                    let channel = channel.clone();
                    let cmd_tx = cmd_tx.clone();
                    runtime::spawn_scoped(async move {
                        match establish_session(
                            &params,
                            event.key_id,
                            false,
                            event.tls_side,
                            None,
                            &cmd_tx,
                        )
                        .await
                        {
                            Ok(session) => channel.install(session.channel),
                            Err(_) => {
                                // Failed rekey: keep the old key;
                                // the peer may retry with a new
                                // soft reset.
                            }
                        }
                    });
                    rekey_pending = false;
                    last_install = tokio::time::Instant::now();
                }
                _ = tick.tick() => {
                    if rekey_pending {
                        continue;
                    }
                    let (bytes, packets) = channel.counters();
                    if channel.nearing_wrap() || renegotiate.due(last_install.elapsed(), bytes, packets) {
                        let next = match channel.current_key_id() {
                            0..=6 => channel.current_key_id() + 1,
                            _ => 1,
                        };
                        rekey_pending = true;
                        let _ = cmd_tx
                            .send(PlaneCmd::Initiate {
                                key_id: next,
                                opcode: 3,
                            })
                            .await;
                    }
                }
            }
        }
    });
    Ok(result)
}

pub(super) struct PeerKeySource {
    pub(super) pre_master: Vec<u8>,
    pub(super) random1: Vec<u8>,
    pub(super) random2: Vec<u8>,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) peer_info: String,
}

pub(super) async fn read_exact_stream(
    stream: &mut common::BoxStream,
    count: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut buf = vec![0u8; count];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| msg("openvpn: control read timeout"))?
        .map_err(|e| msg(format!("openvpn: control read: {e}")))?;
    Ok(buf)
}

pub(super) async fn read_key_source(
    stream: &mut common::BoxStream,
    expect_pre_master: bool,
) -> Result<PeerKeySource, CoreError> {
    let fixed = read_exact_stream(stream, if expect_pre_master { 117 } else { 69 }).await?;
    if fixed[4] != 2 {
        return Err(msg(format!("openvpn: unsupported key method {}", fixed[4])));
    }
    let mut strings = Vec::new();
    for _ in 0..4 {
        let length_bytes = read_exact_stream(stream, 2).await?;
        let length = u16::from_be_bytes([length_bytes[0], length_bytes[1]]) as usize;
        if length == 0 {
            strings.push(String::new());
            continue;
        }
        if length > 65536 {
            return Err(msg("openvpn: key source string too long"));
        }
        let bytes = read_exact_stream(stream, length).await?;
        strings.push(
            String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .to_string(),
        );
    }
    let (pre_master, random1, random2) = if expect_pre_master {
        (
            fixed[5..53].to_vec(),
            fixed[53..85].to_vec(),
            fixed[85..117].to_vec(),
        )
    } else {
        (Vec::new(), fixed[5..37].to_vec(), fixed[37..69].to_vec())
    };
    Ok(PeerKeySource {
        pre_master,
        random1,
        random2,
        username: strings.get(1).cloned().unwrap_or_default(),
        password: strings.get(2).cloned().unwrap_or_default(),
        peer_info: strings.get(3).cloned().unwrap_or_default(),
    })
}

pub(super) async fn read_control_text(stream: &mut common::BoxStream) -> Result<String, CoreError> {
    let mut out = Vec::new();
    loop {
        let byte = read_exact_stream(stream, 1).await?;
        if byte[0] == 0 {
            break;
        }
        out.push(byte[0]);
        if out.len() > 65536 {
            return Err(msg("openvpn: control message too long"));
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub(super) fn auth_name(auth: Auth) -> &'static str {
    match auth {
        Auth::Sha1 => "SHA1",
        Auth::Sha256 => "SHA256",
        Auth::Sha384 => "SHA384",
        Auth::Sha512 => "SHA512",
        Auth::None => "none",
    }
}

pub(super) fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    tls::tls::pem_blocks(pem, "")
}

pub(super) fn read_pem_source(lines: &[String], path: &str) -> Result<Option<String>, CoreError> {
    if !lines.is_empty() {
        return Ok(Some(lines.join("\n")));
    }
    if !path.is_empty() {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| msg(format!("openvpn: read {path}: {e}")));
    }
    Ok(None)
}

pub(super) fn client_tls_config(
    tls: &OpenVpnTlsOptions,
) -> Result<Arc<rustls::ClientConfig>, CoreError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .map_err(|e| msg(format!("openvpn tls: {e}")))?;
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = read_pem_source(&tls.certificate, &tls.certificate_path)?;
    match &ca_pem {
        Some(pem) => {
            for der in tls::tls::pem_blocks(pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("openvpn tls CA: {e}")))?;
            }
        }
        None => {
            // Top-level certificate store pool.
            roots = tls::cert_store::root_cert_store(&tls::cert_store::default_roots()?);
        }
    }
    let builder = builder.with_root_certificates(roots);
    let client_cert = read_pem_source(&tls.client_certificate, &tls.client_certificate_path)?;
    let client_key = read_pem_source(&tls.client_key, &tls.client_key_path)?;
    let mut config = match (client_cert, client_key) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
                tls::tls::pem_blocks(&cert_pem, "CERTIFICATE")
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect();
            let key_der = pem_blocks(&key_pem)
                .into_iter()
                .next()
                .ok_or_else(|| msg("openvpn tls: invalid client key"))?;
            let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| msg(format!("openvpn tls client key: {e}")))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| msg(format!("openvpn tls client cert: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };
    if !tls.peer_fingerprint.is_empty() {
        // peer_fingerprint format unverified upstream; refuse
        // rather than silently ignore a pinning request.
        return Err(msg(
            "openvpn: tls.peer_fingerprint unimplemented (format unverified against sing-openvpn)",
        ));
    }
    config.alpn_protocols = Vec::new();
    Ok(Arc::new(config))
}

pub(super) fn server_tls_config(
    tls: &OpenVpnTlsOptions,
) -> Result<Arc<rustls::ServerConfig>, CoreError> {
    let cert_pem = read_pem_source(&tls.certificate, &tls.certificate_path)?
        .ok_or_else(|| msg("openvpn-server: missing tls.certificate"))?;
    let key_pem = read_pem_source(&tls.key, &tls.key_path)?
        .ok_or_else(|| msg("openvpn-server: missing tls.key"))?;
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        tls::tls::pem_blocks(&cert_pem, "CERTIFICATE")
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if chain.is_empty() {
        return Err(msg("openvpn-server: invalid tls.certificate"));
    }
    let key_der = pem_blocks(&key_pem)
        .into_iter()
        .next()
        .ok_or_else(|| msg("openvpn-server: invalid tls.key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("openvpn-server tls key: {e}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .map_err(|e| msg(format!("openvpn tls: {e}")))?;
    let client_ca = read_pem_source(&tls.client_certificate, &tls.client_certificate_path)?;
    let builder = match client_ca {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for der in tls::tls::pem_blocks(&pem, "CERTIFICATE") {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|e| msg(format!("openvpn tls client CA: {e}")))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .allow_unauthenticated()
                .build()
                .map_err(|e| msg(format!("openvpn tls client verifier: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(chain, key)
        .map_err(|e| msg(format!("openvpn-server tls: {e}")))?;
    Ok(Arc::new(config))
}

pub(super) fn cipher_candidates(
    cipher: &str,
    data_ciphers: &[String],
) -> Result<Vec<Cipher>, CoreError> {
    let mut out = Vec::new();
    for name in data_ciphers {
        out.push(Cipher::parse(name)?);
    }
    if !cipher.is_empty() {
        let parsed = Cipher::parse(cipher)?;
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    if out.is_empty() {
        out = vec![
            Cipher::Aes256Gcm,
            Cipher::Aes128Gcm,
            Cipher::ChaCha20Poly1305,
        ];
    }
    Ok(out)
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    fn make_state() -> KeyState {
        let (_a, b) = tokio::io::duplex(1024);
        let (_read, write) = tokio::io::split(b);
        KeyState {
            send_message_id: 0,
            recv_expected: 10,
            reorder: HashMap::new(),
            pending_acks: Vec::new(),
            unacked: HashMap::new(),
            unacked_bytes: 0,
            control_write: write,
        }
    }

    #[test]
    fn reorder_window_drops_far_future() {
        let mut state = make_state();
        let before = openvpn_bound_drops();
        assert!(state.admit_reorder(10 + REORDER_WINDOW - 1, vec![1]));
        assert!(!state.admit_reorder(10 + REORDER_WINDOW, vec![1]));
        assert!(!state.admit_reorder(u32::MAX, vec![1]));
        assert_eq!(state.reorder.len(), 1);
        assert!(openvpn_bound_drops() >= before + 2);
    }

    #[test]
    fn unacked_caps_entries_and_bytes() {
        let mut state = make_state();
        for id in 0..UNACKED_MAX_ENTRIES as u32 {
            assert!(state.track_unacked(id, vec![0; 8]));
        }
        assert!(!state.track_unacked(9999, vec![0; 8]), "entry cap");
        state.ack_received(0);
        assert!(state.track_unacked(9999, vec![0; 8]), "ack frees a slot");
        let mut state = make_state();
        assert!(
            !state.track_unacked(0, vec![0; UNACKED_MAX_BYTES + 1]),
            "byte cap"
        );
        assert!(state.track_unacked(0, vec![0; UNACKED_MAX_BYTES]));
        assert!(!state.track_unacked(1, vec![0; 1]));
    }

    #[test]
    fn pending_acks_capped() {
        let mut state = make_state();
        for id in 0..(PENDING_ACKS_MAX as u32 + 10) {
            state.queue_ack(id);
        }
        assert_eq!(state.pending_acks.len(), PENDING_ACKS_MAX);
    }
}
