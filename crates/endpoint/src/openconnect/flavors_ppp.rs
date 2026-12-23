//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- PPP client (RFC 1661/1662, RFC 1332 IPCP,
// RFC 5072 IPv6CP) for the Fortinet/F5 flavors ----
//
// No PPP authentication: both gateways authenticate at the
// HTTP layer and run PPP unauthenticated. A peer demanding
// an Authentication-Protocol option gets it rejected; if it
// insists, negotiation fails explicitly rather than faking
// credentials PPP-side.

pub(super) const PPP_IP: u16 = 0x0021;
pub(super) const PPP_IPV6: u16 = 0x0057;
pub(super) const PPP_IPCP: u16 = 0x8021;
pub(super) const PPP_IPV6CP: u16 = 0x8057;
pub(super) const PPP_LCP: u16 = 0xc021;

pub(super) fn ppp_frame(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xff, 0x03];
    frame.extend_from_slice(&protocol.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Parse a PPP frame: optional Address/Control (0xff 0x03),
/// 1- or 2-byte protocol (PFC). Returns (protocol, payload).
pub(super) fn parse_ppp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    let mut rest = frame;
    if rest.len() >= 2 && rest[0] == 0xff && rest[1] == 0x03 {
        rest = &rest[2..];
    }
    if rest.is_empty() {
        return None;
    }
    if rest[0] & 1 == 1 {
        Some((rest[0] as u16, &rest[1..]))
    } else {
        if rest.len() < 2 {
            return None;
        }
        Some((u16::from_be_bytes([rest[0], rest[1]]), &rest[2..]))
    }
}

pub(super) fn ppp_option(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut option = vec![kind, (value.len() + 2) as u8];
    option.extend_from_slice(value);
    option
}

pub(super) fn parse_ppp_options(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut options = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() {
        let length = data[offset + 1] as usize;
        if length < 2 || offset + length > data.len() {
            break;
        }
        options.push((data[offset], data[offset + 2..offset + length].to_vec()));
        offset += length;
    }
    options
}

pub(super) enum PppEvent {
    Send(Vec<u8>),
    Packet(Vec<u8>),
    Opened,
    Closed(String),
}

pub(super) struct PppClient {
    pub(super) mtu: u16,
    pub(super) magic: u32,
    pub(super) next_id: u8,
    pub(super) offer_compression: bool,
    pub(super) want_ipv4: bool,
    pub(super) want_ipv6: bool,
    pub(super) assigned4: Option<std::net::Ipv4Addr>,
    #[allow(dead_code)]
    pub(super) assigned6: Option<std::net::Ipv6Addr>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) lcp_our_acked: bool,
    pub(super) lcp_peer_acked: bool,
    pub(super) ipcp_our_acked: bool,
    pub(super) ipcp_peer_acked: bool,
    pub(super) ipv6cp_our_acked: bool,
    pub(super) ipv6cp_peer_acked: bool,
    pub(super) ask_dns: bool,
    pub(super) interface_id: [u8; 8],
    /// Peer ACCM (async control character map) for HDLC
    /// escaping; default escapes all control bytes.
    pub(super) peer_accm: u32,
    pub(super) opened_notified: bool,
}

impl PppClient {
    pub(super) fn new(
        mtu: u16,
        want_ipv4: bool,
        want_ipv6: bool,
        assigned4: Option<std::net::Ipv4Addr>,
        assigned6: Option<std::net::Ipv6Addr>,
        offer_compression: bool,
    ) -> Self {
        let mut magic_bytes = [0u8; 4];
        getrandom::fill(&mut magic_bytes).expect("getrandom");
        let mut interface_id = [0u8; 8];
        if let Some(ip) = assigned6 {
            interface_id.copy_from_slice(&ip.octets()[8..]);
        } else {
            getrandom::fill(&mut interface_id).expect("getrandom");
        }
        PppClient {
            mtu,
            magic: u32::from_be_bytes(magic_bytes),
            next_id: 1,
            offer_compression,
            want_ipv4,
            want_ipv6,
            assigned4,
            assigned6,
            dns: Vec::new(),
            lcp_our_acked: false,
            lcp_peer_acked: false,
            ipcp_our_acked: false,
            ipcp_peer_acked: false,
            ipv6cp_our_acked: false,
            ipv6cp_peer_acked: false,
            ask_dns: true,
            interface_id,
            peer_accm: 0xffff_ffff,
            opened_notified: false,
        }
    }

    pub(super) fn lcp_open(&self) -> bool {
        self.lcp_our_acked && self.lcp_peer_acked
    }
    pub(super) fn is_open(&self) -> bool {
        self.lcp_open()
            && (!self.want_ipv4 || (self.ipcp_our_acked && self.ipcp_peer_acked))
            && (!self.want_ipv6 || (self.ipv6cp_our_acked && self.ipv6cp_peer_acked))
    }

    pub(super) fn configure(&mut self, protocol: u16, code: u8, options: &[u8]) -> Vec<u8> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut payload = vec![code, id];
        payload.extend_from_slice(&((options.len() + 4) as u16).to_be_bytes());
        payload.extend_from_slice(options);
        ppp_frame(protocol, &payload)
    }

    pub(super) fn lcp_request(&mut self) -> Vec<u8> {
        let mut options = Vec::new();
        options.extend(ppp_option(1, &self.mtu.to_be_bytes()));
        options.extend(ppp_option(5, &self.magic.to_be_bytes()));
        if self.offer_compression {
            options.extend(ppp_option(7, &[]));
            options.extend(ppp_option(8, &[]));
        }
        self.configure(PPP_LCP, 1, &options)
    }

    pub(super) fn ipcp_request(&mut self) -> Vec<u8> {
        let mut options = Vec::new();
        let ip = self.assigned4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
        options.extend(ppp_option(3, &ip.octets()));
        if self.ask_dns {
            options.extend(ppp_option(129, &[0, 0, 0, 0]));
            options.extend(ppp_option(130, &[0, 0, 0, 0]));
        }
        self.configure(PPP_IPCP, 1, &options)
    }

    pub(super) fn ipv6cp_request(&mut self) -> Vec<u8> {
        let options = ppp_option(1, &self.interface_id);
        self.configure(PPP_IPV6CP, 1, &options)
    }

    pub(super) fn start(&mut self) -> Vec<Vec<u8>> {
        vec![self.lcp_request()]
    }

    pub(super) fn maybe_open(&mut self, events: &mut Vec<PppEvent>) {
        if self.is_open() && !self.opened_notified {
            self.opened_notified = true;
            events.push(PppEvent::Opened);
        }
    }

    pub(super) fn start_ncp(&mut self, events: &mut Vec<PppEvent>) {
        if self.want_ipv4 && !self.ipcp_our_acked {
            let frame = self.ipcp_request();
            events.push(PppEvent::Send(frame));
        }
        if self.want_ipv6 && !self.ipv6cp_our_acked {
            let frame = self.ipv6cp_request();
            events.push(PppEvent::Send(frame));
        }
    }

    pub(super) fn handle(&mut self, frame: &[u8]) -> Vec<PppEvent> {
        let mut events = Vec::new();
        let Some((protocol, payload)) = parse_ppp_frame(frame) else {
            return events;
        };
        match protocol {
            PPP_IP | PPP_IPV6 => {
                if self.is_open() {
                    events.push(PppEvent::Packet(payload.to_vec()));
                }
            }
            PPP_LCP | PPP_IPCP | PPP_IPV6CP => {
                if payload.len() < 4 {
                    return events;
                }
                let code = payload[0];
                let id = payload[1];
                let length = u16::from_be_bytes([payload[2], payload[3]]) as usize;
                let body = &payload[4..length.min(payload.len()).max(4).min(payload.len())];
                match code {
                    1 => self.handle_configure_request(protocol, id, body, &mut events),
                    2 => {
                        // Configure-Ack of our request.
                        match protocol {
                            PPP_LCP => {
                                let was_open = self.lcp_open();
                                self.lcp_our_acked = true;
                                if !was_open && self.lcp_open() {
                                    self.start_ncp(&mut events);
                                }
                            }
                            PPP_IPCP => self.ipcp_our_acked = true,
                            _ => self.ipv6cp_our_acked = true,
                        }
                        self.maybe_open(&mut events);
                    }
                    3 => {
                        // Configure-Nak: adopt suggested values.
                        for (kind, value) in parse_ppp_options(body) {
                            match (protocol, kind) {
                                (PPP_LCP, 1) if value.len() == 2 => {
                                    self.mtu = u16::from_be_bytes([value[0], value[1]]).max(576);
                                }
                                (PPP_IPCP, 3) if value.len() == 4 => {
                                    self.assigned4 = Some(std::net::Ipv4Addr::new(
                                        value[0], value[1], value[2], value[3],
                                    ));
                                }
                                (PPP_IPCP, 129 | 130) if value.len() == 4 => {
                                    let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                                        value[0], value[1], value[2], value[3],
                                    ));
                                    if !ip.is_unspecified() && !self.dns.contains(&ip) {
                                        self.dns.push(ip);
                                    }
                                }
                                (PPP_IPV6CP, 1) if value.len() == 8 => {
                                    self.interface_id.copy_from_slice(&value);
                                }
                                _ => {}
                            }
                        }
                        let frame = match protocol {
                            PPP_LCP => self.lcp_request(),
                            PPP_IPCP => self.ipcp_request(),
                            _ => self.ipv6cp_request(),
                        };
                        events.push(PppEvent::Send(frame));
                    }
                    4 => {
                        // Configure-Reject: drop rejected options.
                        for (kind, _) in parse_ppp_options(body) {
                            match (protocol, kind) {
                                (PPP_LCP, 7 | 8) => self.offer_compression = false,
                                (PPP_IPCP, 129 | 130) => self.ask_dns = false,
                                _ => {}
                            }
                        }
                        let frame = match protocol {
                            PPP_LCP => self.lcp_request(),
                            PPP_IPCP => self.ipcp_request(),
                            _ => self.ipv6cp_request(),
                        };
                        events.push(PppEvent::Send(frame));
                    }
                    5 => {
                        // Terminate-Request -> Ack + closed.
                        let mut payload = vec![6, id, 0, 4];
                        payload.truncate(4);
                        events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
                        events.push(PppEvent::Closed("peer terminated PPP".to_string()));
                    }
                    9 if protocol == PPP_LCP => {
                        // Echo-Request -> Echo-Reply.
                        let mut reply = vec![10, id, 0, 0];
                        reply.extend_from_slice(&self.magic.to_be_bytes());
                        if body.len() > 4 {
                            reply.extend_from_slice(&body[4..]);
                        }
                        let length = reply.len() as u16;
                        reply[2..4].copy_from_slice(&length.to_be_bytes());
                        events.push(PppEvent::Send(ppp_frame(PPP_LCP, &reply)));
                    }
                    _ => {}
                }
            }
            _ => {
                // Protocol-Reject (LCP code 8).
                if self.lcp_open() {
                    let mut payload = vec![8, self.next_id, 0, 0];
                    self.next_id = self.next_id.wrapping_add(1);
                    payload.extend_from_slice(&protocol.to_be_bytes());
                    payload.extend_from_slice(&frame[..frame.len().min(64)]);
                    let length = payload.len() as u16;
                    payload[2..4].copy_from_slice(&length.to_be_bytes());
                    events.push(PppEvent::Send(ppp_frame(PPP_LCP, &payload)));
                }
            }
        }
        events
    }

    pub(super) fn handle_configure_request(
        &mut self,
        protocol: u16,
        id: u8,
        body: &[u8],
        events: &mut Vec<PppEvent>,
    ) {
        let options = parse_ppp_options(body);
        let mut rejected = Vec::new();
        for (kind, value) in &options {
            let acceptable = match (protocol, kind) {
                // LCP: MRU, ACCM, magic, PFC, ACFC.
                (PPP_LCP, 1 | 2 | 5 | 7 | 8) => true,
                // IPCP: IP address, DNS servers, WINS (ignored).
                (PPP_IPCP, 3 | 129 | 130 | 131 | 132) => true,
                // IPv6CP: interface identifier.
                (PPP_IPV6CP, 1) => true,
                _ => false,
            };
            if acceptable {
                if protocol == PPP_LCP && *kind == 2 && value.len() == 4 {
                    self.peer_accm = u32::from_be_bytes(value.as_slice().try_into().unwrap());
                }
            } else {
                rejected.extend(ppp_option(*kind, value));
            }
        }
        if !rejected.is_empty() {
            let mut payload = vec![4, id];
            payload.extend_from_slice(&((rejected.len() + 4) as u16).to_be_bytes());
            payload.extend_from_slice(&rejected);
            events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
            return;
        }
        let mut payload = vec![2, id];
        payload.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        payload.extend_from_slice(body);
        events.push(PppEvent::Send(ppp_frame(protocol, &payload)));
        match protocol {
            PPP_LCP => {
                let was_open = self.lcp_open();
                self.lcp_peer_acked = true;
                if !was_open && self.lcp_open() {
                    self.start_ncp(events);
                }
            }
            PPP_IPCP => self.ipcp_peer_acked = true,
            _ => self.ipv6cp_peer_acked = true,
        }
        self.maybe_open(events);
    }

    pub(super) fn encapsulate_packet(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.is_open() {
            return None;
        }
        let protocol = match packet.first().map(|b| b >> 4) {
            Some(4) => PPP_IP,
            Some(6) => PPP_IPV6,
            _ => return None,
        };
        Some(ppp_frame(protocol, packet))
    }

    pub(super) fn echo_request(&mut self) -> Vec<u8> {
        let mut payload = vec![9, self.next_id, 0, 8];
        self.next_id = self.next_id.wrapping_add(1);
        payload.extend_from_slice(&self.magic.to_be_bytes());
        ppp_frame(PPP_LCP, &payload)
    }
}

// ---- PPP stream encapsulations ----

#[derive(Clone, Copy, PartialEq)]
pub(super) enum PppEncap {
    /// Fortinet: 6-byte header (total length, 0x5050 magic,
    /// PPP length), all big-endian.
    Fortinet,
    /// F5 non-HDLC: 0xf500 magic + PPP length.
    F5,
    /// F5 HDLC (RFC 1662): flag/escape/FCS-16.
    F5Hdlc,
}

impl PppEncap {
    pub(super) fn encode(&self, frame: &[u8], accm: u32) -> Vec<u8> {
        match self {
            PppEncap::Fortinet => {
                let mut out = Vec::with_capacity(6 + frame.len());
                out.extend_from_slice(&((frame.len() + 6) as u16).to_be_bytes());
                out.extend_from_slice(&0x5050u16.to_be_bytes());
                out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                out.extend_from_slice(frame);
                out
            }
            PppEncap::F5 => {
                let mut out = Vec::with_capacity(4 + frame.len());
                out.extend_from_slice(&0xf500u16.to_be_bytes());
                out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                out.extend_from_slice(frame);
                out
            }
            PppEncap::F5Hdlc => hdlc_encode(frame, accm),
        }
    }

    /// Drain complete PPP frames from the stream buffer.
    /// Err on a framing/magic violation (stream desync).
    pub(super) fn feed(&self, buffer: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut frames = Vec::new();
        match self {
            PppEncap::Fortinet => loop {
                if buffer.len() < 6 {
                    break;
                }
                let total = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                let magic = u16::from_be_bytes([buffer[2], buffer[3]]);
                let ppp_len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
                if magic != 0x5050 || total < 6 || ppp_len > total - 6 {
                    return Err(msg(format!(
                        "openconnect fortinet: bad PPP encapsulation header (magic {magic:#06x})"
                    )));
                }
                if buffer.len() < total {
                    break;
                }
                frames.push(buffer[6..6 + ppp_len].to_vec());
                buffer.drain(..total);
            },
            PppEncap::F5 => loop {
                if buffer.len() < 4 {
                    break;
                }
                let magic = u16::from_be_bytes([buffer[0], buffer[1]]);
                let ppp_len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
                if magic != 0xf500 {
                    return Err(msg(format!(
                        "openconnect f5: bad PPP encapsulation magic {magic:#06x}"
                    )));
                }
                if buffer.len() < 4 + ppp_len {
                    break;
                }
                frames.push(buffer[4..4 + ppp_len].to_vec());
                buffer.drain(..4 + ppp_len);
            },
            PppEncap::F5Hdlc => {
                while let Some(frame) = hdlc_feed(buffer) {
                    frames.push(frame);
                }
            }
        }
        Ok(frames)
    }
}

pub(super) fn hdlc_fcs(data: &[u8], mut fcs: u16) -> u16 {
    for byte in data {
        fcs ^= *byte as u16;
        for _ in 0..8 {
            fcs = if fcs & 1 != 0 {
                (fcs >> 1) ^ 0x8408
            } else {
                fcs >> 1
            };
        }
    }
    fcs
}

pub(super) fn hdlc_encode(frame: &[u8], accm: u32) -> Vec<u8> {
    let fcs = !hdlc_fcs(frame, 0xffff);
    let mut body = frame.to_vec();
    body.extend_from_slice(&fcs.to_le_bytes());
    let mut out = vec![0x7e];
    for byte in body {
        let escape = byte == 0x7e || byte == 0x7d || (byte < 0x20 && (accm >> byte) & 1 == 1);
        if escape {
            out.push(0x7d);
            out.push(byte ^ 0x20);
        } else {
            out.push(byte);
        }
    }
    out.push(0x7e);
    out
}

/// Extract one HDLC frame from the buffer; incomplete data
/// stays buffered, bad-FCS frames are dropped.
pub(super) fn hdlc_feed(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    // Skip to the opening flag.
    let start = buffer.iter().position(|b| *b == 0x7e)?;
    if start > 0 {
        buffer.drain(..start);
    }
    // Find the closing flag (a second flag right after the
    // first is an empty frame / fill).
    let mut index = 1;
    while index < buffer.len() && buffer[index] == 0x7e {
        index += 1;
    }
    if index > 1 {
        buffer.drain(..index - 1);
    }
    let end = buffer[1..].iter().position(|b| *b == 0x7e)? + 1;
    let raw: Vec<u8> = buffer.drain(..=end).collect();
    let mut frame = Vec::new();
    let mut escaped = false;
    for byte in &raw[1..raw.len() - 1] {
        if escaped {
            frame.push(byte ^ 0x20);
            escaped = false;
        } else if *byte == 0x7d {
            escaped = true;
        } else {
            frame.push(*byte);
        }
    }
    if frame.len() < 2 || hdlc_fcs(&frame, 0xffff) != 0xf0b8 {
        return Some(Vec::new());
    }
    frame.truncate(frame.len() - 2);
    Some(frame)
}

pub(super) async fn ppp_tunnel_pump(
    mut stream: BoxStream,
    initial: Vec<u8>,
    encap: PppEncap,
    mut ppp: PppClient,
    inner_tx: mpsc::Sender<Vec<u8>>,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    dpd: Duration,
) -> Result<(), CoreError> {
    let mut buffer = initial;
    let mut last_inbound = tokio::time::Instant::now();
    for frame in ppp.start() {
        stream
            .write_all(&encap.encode(&frame, ppp.peer_accm))
            .await
            .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
    }
    loop {
        for frame in encap.feed(&mut buffer)? {
            if frame.is_empty() {
                continue;
            }
            last_inbound = tokio::time::Instant::now();
            for event in ppp.handle(&frame) {
                match event {
                    PppEvent::Send(frame) => {
                        stream
                            .write_all(&encap.encode(&frame, ppp.peer_accm))
                            .await
                            .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
                    }
                    PppEvent::Packet(packet) => {
                        let _ = inner_tx.send(packet).await;
                    }
                    PppEvent::Opened => {}
                    PppEvent::Closed(reason) => {
                        return Err(msg(format!("openconnect ppp: {reason}")));
                    }
                }
            }
        }
        let mut chunk = [0u8; 16384];
        tokio::select! {
            read = stream.read(&mut chunk) => {
                match read {
                    Ok(0) => return Err(msg("openconnect ppp: tunnel closed")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(msg(format!("openconnect ppp: read: {e}"))),
                }
            }
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else {
                    return Err(msg("openconnect ppp: stack closed"));
                };
                if let Some(frame) = ppp.encapsulate_packet(&packet) {
                    stream
                        .write_all(&encap.encode(&frame, ppp.peer_accm))
                        .await
                        .map_err(|e| msg(format!("openconnect ppp: write: {e}")))?;
                }
            }
            _ = tokio::time::sleep(dpd) => {
                if last_inbound.elapsed() > dpd * 3 {
                    return Err(msg("openconnect ppp: DPD timeout"));
                }
                let frame = ppp.echo_request();
                stream
                    .write_all(&encap.encode(&frame, ppp.peer_accm))
                    .await
                    .map_err(|e| msg(format!("openconnect ppp: write echo: {e}")))?;
            }
        }
    }
}

pub(super) fn oc_warn(engine: &Arc<dyn DialContext>, tag: &str, message: String) {
    engine.log_tagged(
        common::LogLevel::Warn,
        &common::instance_log_tag("endpoint", "openconnect", tag),
        message,
    );
}

pub(super) type OcStack = (
    Arc<StackHandle>,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
);

#[allow(clippy::too_many_arguments)]
pub(super) fn oc_start_stack(
    tag: &str,
    options: &OpenConnectOptions,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    dns: Vec<IpAddr>,
    dns_suffix: Vec<String>,
) -> Result<OcStack, CoreError> {
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.to_string(),
        addresses,
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    handle.set_dns_config(adapter::EndpointDnsConfig {
        resolvers: if dns.is_empty() {
            Vec::new()
        } else {
            vec![adapter::EndpointDnsResolver {
                addresses: dns
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, 53))
                    .collect(),
                domains: Vec::new(),
                transport: String::new(),
                sni: String::new(),
                dnssec_required: false,
            }]
        },
        split_domains: dns_suffix.clone(),
        search_domains: dns_suffix,
        tunnel_all_dns: false,
        default_requires_no_split: true,
    });
    Ok((handle, inner_tx, packet_out_rx))
}

pub(super) fn oc_dpd(options: &OpenConnectOptions) -> Duration {
    options
        .dpd_interval
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(Duration::from_secs(60))
}

pub(super) fn oc_mtu(options: &OpenConnectOptions, config_mtu: Option<usize>) -> usize {
    if options.common.mtu != 0 {
        options.common.mtu as usize
    } else {
        config_mtu.unwrap_or(1500)
    }
}
