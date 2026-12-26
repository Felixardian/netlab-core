//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Address helpers ----

pub(super) fn parse_prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = value.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    Some((ip, bits))
}

pub(super) fn prefix_contains(prefix: (IpAddr, u8), ip: IpAddr) -> bool {
    match (prefix.0, ip) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = if prefix.1 == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.1.min(32))
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = if prefix.1 == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.1.min(128))
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// Client address pool over the server `address` prefixes:
/// the configured host address is the gateway, remaining
/// hosts are assignable; per-user reserved addresses win.
pub(super) struct AddressPool {
    pub(super) prefixes: Vec<(IpAddr, u8)>,
    pub(super) assigned: HashSet<IpAddr>,
}

impl AddressPool {
    pub(super) fn allocate(&mut self, reserved: &[String]) -> Vec<(IpAddr, u8)> {
        let mut result = Vec::new();
        for prefix in self.prefixes.clone() {
            let mut chosen = None;
            for value in reserved {
                // Per-user pool prefix (option/vpn.go): host
                // prefix = exact address, wider = first-fit
                // inside the pool; bare IPs are host prefixes.
                let pool = parse_prefix(value).or_else(|| {
                    value
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| (ip, if ip.is_ipv6() { 128 } else { 32 }))
                });
                if let Some(pool) = pool {
                    if let Some(ip) = user_pool_candidate(pool, &self.assigned, &[prefix.0]) {
                        if prefix_contains(prefix, ip) {
                            chosen = Some(ip);
                            break;
                        }
                    }
                }
            }
            if chosen.is_none() {
                chosen = match prefix.0 {
                    IpAddr::V4(gateway) => {
                        let base = u32::from(gateway);
                        let mask = if prefix.1 == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix.1.min(32))
                        };
                        let network = base & mask;
                        let broadcast = network | !mask;
                        (network + 1..broadcast)
                            .map(Ipv4Addr::from)
                            .map(IpAddr::V4)
                            .find(|ip| *ip != prefix.0 && !self.assigned.contains(ip))
                    }
                    IpAddr::V6(gateway) => {
                        let base = u128::from(gateway);
                        (1..=4096u128)
                            .map(|offset| IpAddr::V6(Ipv6Addr::from(base + offset)))
                            .find(|ip| {
                                prefix_contains(prefix, *ip)
                                    && *ip != prefix.0
                                    && !self.assigned.contains(ip)
                            })
                    }
                };
            }
            if let Some(ip) = chosen {
                self.assigned.insert(ip);
                result.push((ip, prefix.1));
            }
        }
        result
    }

    pub(super) fn release(&mut self, addresses: &[(IpAddr, u8)]) {
        for (ip, _) in addresses {
            self.assigned.remove(ip);
        }
    }
}

// ---- PPP negotiation (LCP / auth / CCP / IPCP / IPv6CP) ----

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Client,
    Server,
}

pub(super) struct SessionConfig {
    pub(super) role: Role,
    pub(super) username: String,
    /// EAP identity (client `identity`, defaults to
    /// username when empty).
    pub(super) identity: String,
    pub(super) password: String,
    pub(super) users: Vec<common::VpnUser>,
    pub(super) auth: Vec<AuthMethod>,
    /// option/sstp.go mppe: negotiate CCP MPPE (official
    /// default off; requires MS-CHAP keying material).
    pub(super) mppe: bool,
    pub(super) mtu: usize,
    /// Client: requested static prefixes. Server: gateway
    /// prefixes (first host is the server address).
    pub(super) addresses: Vec<(IpAddr, u8)>,
    pub(super) dns_push: Vec<Ipv4Addr>,
    pub(super) wins_push: Vec<Ipv4Addr>,
    pub(super) pool: Option<Arc<Mutex<AddressPool>>>,
    /// EAP-TLS certificate material (`eap_tls` options),
    /// resolved at endpoint start.
    pub(super) eap_tls: Option<EapTlsMaterial>,
}

pub(super) struct Established {
    pub(super) addresses: Vec<(IpAddr, u8)>,
    pub(super) dns: Vec<IpAddr>,
    /// IPCP-pushed WINS servers (recorded; no NetBIOS
    /// consumer in the inner stack).
    #[allow(dead_code)]
    pub(super) wins: Vec<IpAddr>,
    pub(super) mppe_send: Option<MppeCipher>,
    pub(super) mppe_recv: Option<MppeCipher>,
    #[allow(dead_code)]
    pub(super) username: String,
}

pub(super) struct Negotiator {
    pub(super) config: SessionConfig,
    pub(super) next_id: u8,
    pub(super) magic: [u8; 4],
    // LCP
    pub(super) lcp_options: Vec<PppOption>,
    pub(super) lcp_our_acked: bool,
    pub(super) lcp_peer_acked: bool,
    pub(super) send_acfc: bool,
    pub(super) send_pfc: bool,
    pub(super) peer_mru: usize,
    // Auth
    pub(super) auth_method: Option<AuthMethod>,
    pub(super) auth_started: bool,
    pub(super) auth_done: bool,
    pub(super) authenticated_user: String,
    pub(super) challenge: [u8; 16],
    pub(super) expected_authenticator: String,
    pub(super) hlak: Option<[u8; 32]>,
    pub(super) mppe_master_send: Option<[u8; 16]>,
    pub(super) mppe_master_recv: Option<[u8; 16]>,
    pub(super) binding_ready: bool,
    pub(super) binding_done: bool,
    pub(super) eap_tls_peer: Option<EapTlsPeer>,
    pub(super) eap_tls_keys_stored: bool,
    // NCPs
    pub(super) ncp_started: bool,
    pub(super) ccp_options: Vec<PppOption>,
    pub(super) ccp_our_acked: bool,
    pub(super) ccp_peer_acked: bool,
    pub(super) ccp_rejected: bool,
    pub(super) ipcp_options: Vec<PppOption>,
    pub(super) ipcp_our_acked: bool,
    pub(super) ipcp_peer_acked: bool,
    pub(super) ipcp_rejected: bool,
    pub(super) ipv6cp_options: Vec<PppOption>,
    pub(super) ipv6cp_our_acked: bool,
    pub(super) ipv6cp_peer_acked: bool,
    pub(super) ipv6cp_rejected: bool,
    pub(super) ipv6_enabled: bool,
    pub(super) assigned: Vec<(IpAddr, u8)>,
    pub(super) dns_received: Vec<IpAddr>,
    pub(super) wins_received: Vec<IpAddr>,
    pub(super) requests_sent: usize,
}

impl Negotiator {
    pub(super) fn new(config: SessionConfig) -> Result<Self, CoreError> {
        if config.auth.is_empty() {
            return Err(msg(
                "sstp: no implemented auth_methods (peap is not supported)",
            ));
        }
        let mtu = config.mtu;
        let ipv6_enabled = config.addresses.iter().any(|(ip, _)| ip.is_ipv6());
        let mut lcp_options = vec![
            (1, (mtu as u16).to_be_bytes().to_vec()), // MRU
            (5, random_bytes::<4>()?.to_vec()),       // Magic-Number
            (7, Vec::new()),                          // PFC
            (8, Vec::new()),                          // ACFC
        ];
        if config.role == Role::Server {
            let method = config.auth.first().copied().unwrap_or(AuthMethod::MsChapV2);
            lcp_options.push((3, method.lcp_value()));
        }
        Ok(Self {
            magic: random_bytes()?,
            next_id: 1,
            lcp_options,
            lcp_our_acked: false,
            lcp_peer_acked: false,
            send_acfc: false,
            send_pfc: false,
            peer_mru: mtu,
            auth_method: None,
            auth_started: false,
            auth_done: false,
            authenticated_user: String::new(),
            challenge: [0; 16],
            expected_authenticator: String::new(),
            hlak: None,
            mppe_master_send: None,
            mppe_master_recv: None,
            binding_ready: false,
            binding_done: false,
            eap_tls_peer: None,
            eap_tls_keys_stored: false,
            ncp_started: false,
            ccp_options: Vec::new(),
            ccp_our_acked: false,
            ccp_peer_acked: false,
            ccp_rejected: false,
            ipcp_options: Vec::new(),
            ipcp_our_acked: false,
            ipcp_peer_acked: false,
            ipcp_rejected: false,
            ipv6cp_options: Vec::new(),
            ipv6cp_our_acked: false,
            ipv6cp_peer_acked: false,
            ipv6cp_rejected: false,
            ipv6_enabled,
            assigned: Vec::new(),
            dns_received: Vec::new(),
            wins_received: Vec::new(),
            requests_sent: 0,
            config,
        })
    }

    pub(super) fn id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn frame(&self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        ppp_frame(protocol, payload, self.send_acfc, self.send_pfc)
    }

    pub(super) fn conf_req(&mut self, protocol: u16, options: &[PppOption]) -> Vec<u8> {
        self.requests_sent += 1;
        let id = self.id();
        self.frame(
            protocol,
            &control_packet(CODE_CONF_REQ, id, &encode_options(options)),
        )
    }

    pub(super) fn start(&mut self) -> Vec<Vec<u8>> {
        let options = self.lcp_options.clone();
        vec![self.conf_req(PPP_LCP, &options)]
    }

    /// Retransmit pending Configure-Requests / auth
    /// challenges (caller ticks on a timer).
    pub(super) fn tick(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        if !self.lcp_our_acked {
            let options = self.lcp_options.clone();
            frames.push(self.conf_req(PPP_LCP, &options));
        }
        if self.ncp_started {
            if !self.ccp_our_acked && !self.ccp_rejected {
                let options = self.ccp_options.clone();
                frames.push(self.conf_req(PPP_CCP, &options));
            }
            if !self.ipcp_our_acked && !self.ipcp_rejected {
                let options = self.ipcp_options.clone();
                frames.push(self.conf_req(PPP_IPCP, &options));
            }
            if self.ipv6_enabled && !self.ipv6cp_our_acked && !self.ipv6cp_rejected {
                let options = self.ipv6cp_options.clone();
                frames.push(self.conf_req(PPP_IPV6CP, &options));
            }
        }
        frames
    }

    pub(super) fn done(&self) -> bool {
        self.lcp_our_acked
            && self.lcp_peer_acked
            && self.auth_done
            && self.binding_done
            && (self.ccp_rejected || (self.ccp_our_acked && self.ccp_peer_acked))
            && (self.ipcp_rejected || (self.ipcp_our_acked && self.ipcp_peer_acked))
            && (!self.ipv6_enabled
                || self.ipv6cp_rejected
                || (self.ipv6cp_our_acked && self.ipv6cp_peer_acked))
    }

    pub(super) fn established(self) -> Result<Established, CoreError> {
        let mut addresses = self.assigned.clone();
        if self.config.role == Role::Client {
            // Static prefixes keep their prefix length;
            // server-assigned addresses are host routes.
            for (ip, bits) in &mut addresses {
                if let Some((_, static_bits)) =
                    self.config.addresses.iter().find(|(addr, _)| addr == ip)
                {
                    *bits = *static_bits;
                }
            }
            if self.ipv6_enabled && !addresses.iter().any(|(ip, _)| ip.is_ipv6()) {
                if let Some((ip, bits)) = self.config.addresses.iter().find(|(ip, _)| ip.is_ipv6())
                {
                    addresses.push((*ip, *bits));
                }
            }
        }
        if addresses.is_empty() {
            return Err(msg("sstp: no address assigned by IPCP/IPv6CP"));
        }
        let mppe = self.ccp_our_acked && self.ccp_peer_acked && !self.ccp_rejected;
        Ok(Established {
            addresses,
            dns: self.dns_received.clone(),
            wins: self.wins_received.clone(),
            mppe_send: if mppe {
                self.mppe_master_send.map(MppeCipher::new)
            } else {
                None
            },
            mppe_recv: if mppe {
                self.mppe_master_recv.map(MppeCipher::new)
            } else {
                None
            },
            username: self.authenticated_user.clone(),
        })
    }

    pub(super) fn store_auth_result(&mut self, method: AuthMethod, result: &MsChapV2Result) {
        self.hlak = Some(match method {
            AuthMethod::EapMsChapV2 => hlak_eap(result),
            _ => hlak_mschapv2(result),
        });
        // msk = client receive key || client send key.
        let receive: [u8; 16] = result.msk[..16].try_into().unwrap();
        let send: [u8; 16] = result.msk[16..32].try_into().unwrap();
        match self.config.role {
            Role::Client => {
                self.mppe_master_send = Some(send);
                self.mppe_master_recv = Some(receive);
            }
            Role::Server => {
                self.mppe_master_send = Some(receive);
                self.mppe_master_recv = Some(send);
            }
        }
    }

    pub(super) fn auth_succeeded(&mut self, username: String) {
        self.auth_done = true;
        self.authenticated_user = username;
        self.binding_ready = true;
        if self.config.role == Role::Server {
            if let Some(pool) = &self.config.pool {
                let reserved = self
                    .config
                    .users
                    .iter()
                    .find(|user| user.username == self.authenticated_user)
                    .map(|user| user.address.clone())
                    .unwrap_or_default();
                self.assigned = pool.lock().unwrap().allocate(&reserved);
            }
        }
    }

    /// Begin CCP/IPCP/IPv6CP (client: right after auth +
    /// Call Connected; server: after binding verified).
    pub(super) fn start_ncp(&mut self) -> Result<Vec<Vec<u8>>, CoreError> {
        if self.ncp_started {
            return Ok(Vec::new());
        }
        self.ncp_started = true;
        let mut frames = Vec::new();
        if self.config.mppe && self.mppe_master_send.is_none() {
            // mppe: true with a keyless method (pap/chap/
            // eap-md5) cannot be honored; fail explicitly
            // instead of silently running unencrypted CCP.
            return Err(msg(format!(
                "sstp: mppe requires MS-CHAP/EAP-TLS keying material, negotiated {}",
                self.auth_method.map(AuthMethod::name).unwrap_or("none")
            )));
        }
        if self.config.mppe {
            self.ccp_options = vec![(18, MPPE_BITS.to_be_bytes().to_vec())];
            let options = self.ccp_options.clone();
            frames.push(self.conf_req(PPP_CCP, &options));
        } else {
            // mppe off (official default): CCP is not
            // attempted and peer CCP requests are rejected.
            self.ccp_rejected = true;
        }
        // IPCP
        let has_v4 = match self.config.role {
            Role::Client => true,
            Role::Server => self.config.addresses.iter().any(|(ip, _)| ip.is_ipv4()),
        };
        if has_v4 {
            self.ipcp_options = match self.config.role {
                Role::Client => {
                    let requested = self
                        .config
                        .addresses
                        .iter()
                        .find(|(ip, _)| ip.is_ipv4())
                        .map(|(ip, _)| *ip)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    let IpAddr::V4(requested) = requested else {
                        unreachable!()
                    };
                    vec![
                        (3, requested.octets().to_vec()),
                        (129, vec![0, 0, 0, 0]),
                        (130, vec![0, 0, 0, 0]),
                        (131, vec![0, 0, 0, 0]),
                        (132, vec![0, 0, 0, 0]),
                    ]
                }
                Role::Server => {
                    let gateway = self
                        .config
                        .addresses
                        .iter()
                        .find(|(ip, _)| ip.is_ipv4())
                        .map(|(ip, _)| *ip)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    let IpAddr::V4(gateway) = gateway else {
                        unreachable!()
                    };
                    vec![(3, gateway.octets().to_vec())]
                }
            };
            let options = self.ipcp_options.clone();
            frames.push(self.conf_req(PPP_IPCP, &options));
        } else {
            self.ipcp_rejected = true;
        }
        if self.ipv6_enabled {
            let iid: [u8; 8] = match self.config.addresses.iter().find(|(ip, _)| ip.is_ipv6()) {
                Some((IpAddr::V6(ip), _)) => ip.octets()[8..].try_into().unwrap(),
                _ => random_bytes()?,
            };
            self.ipv6cp_options = vec![(1, iid.to_vec())];
            let options = self.ipv6cp_options.clone();
            frames.push(self.conf_req(PPP_IPV6CP, &options));
        }
        Ok(frames)
    }

    pub(super) fn maybe_start_auth(&mut self) -> Result<Vec<Vec<u8>>, CoreError> {
        if self.auth_started || !self.lcp_our_acked || !self.lcp_peer_acked {
            return Ok(Vec::new());
        }
        self.auth_started = true;
        let method = match self.config.role {
            Role::Server => {
                // The method we offered (possibly Nak'ed by
                // the client to its preference).
                let offered = self
                    .lcp_options
                    .iter()
                    .find(|(kind, _)| *kind == 3)
                    .and_then(|(_, value)| AuthMethod::from_lcp_value(value, &self.config.auth));
                offered
                    .or_else(|| self.config.auth.first().copied())
                    .unwrap_or(AuthMethod::MsChapV2)
            }
            Role::Client => self.auth_method.unwrap_or(AuthMethod::MsChapV2),
        };
        self.auth_method = Some(method);
        Ok(match (self.config.role, method) {
            (Role::Server, AuthMethod::MsChapV2) => {
                self.challenge = random_bytes()?;
                let mut data = vec![16u8];
                data.extend_from_slice(&self.challenge);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::MsChap) => {
                // RFC 2433: 8-byte challenge.
                self.challenge = random_bytes()?;
                let mut data = vec![8u8];
                data.extend_from_slice(&self.challenge[..8]);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::Chap) => {
                // RFC 1994 CHAP-MD5 challenge.
                self.challenge = random_bytes()?;
                let mut data = vec![16u8];
                data.extend_from_slice(&self.challenge);
                data.extend_from_slice(b"sstp-server");
                let id = self.id();
                vec![self.frame(PPP_CHAP, &control_packet(1, id, &data))]
            }
            (Role::Server, AuthMethod::EapMsChapV2 | AuthMethod::EapMd5 | AuthMethod::EapTls) => {
                let id = self.id();
                vec![self.frame(PPP_EAP, &eap_packet(1, id, Some(1), b""))]
            }
            (Role::Client, AuthMethod::Pap) => {
                let mut data = Vec::new();
                data.push(self.config.username.len() as u8);
                data.extend_from_slice(self.config.username.as_bytes());
                data.push(self.config.password.len() as u8);
                data.extend_from_slice(self.config.password.as_bytes());
                let id = self.id();
                vec![self.frame(PPP_PAP, &control_packet(1, id, &data))]
            }
            _ => Vec::new(),
        })
    }

    pub(super) fn handle(
        &mut self,
        protocol: u16,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        match protocol {
            PPP_LCP => self.handle_lcp(payload),
            PPP_PAP => self.handle_pap(payload),
            PPP_CHAP => self.handle_chap(payload),
            PPP_EAP => self.handle_eap(payload),
            PPP_CCP => self.handle_ccp(payload),
            PPP_IPCP => self.handle_ipcp(payload),
            PPP_IPV6CP => self.handle_ipv6cp(payload),
            PPP_IP | PPP_IPV6 => Ok(Vec::new()), // early data, drop
            other => {
                // LCP Protocol-Reject.
                let mut data = other.to_be_bytes().to_vec();
                data.extend_from_slice(&payload[..payload.len().min(64)]);
                let id = self.id();
                Ok(vec![self.frame(
                    PPP_LCP,
                    &control_packet(CODE_PROTO_REJ, id, &data),
                )])
            }
        }
    }

    pub(super) fn handle_lcp(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let Some((code, id, data)) = parse_control_packet(payload) else {
            return Err(msg("sstp: truncated LCP packet"));
        };
        let mut frames = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let options = decode_options(data);
                let mut nak: Vec<PppOption> = Vec::new();
                let mut rej: Vec<PppOption> = Vec::new();
                let mut peer_auth = None;
                for (kind, value) in &options {
                    match kind {
                        1 => {
                            if value.len() == 2 {
                                self.peer_mru = u16::from_be_bytes([value[0], value[1]]) as usize;
                            } else {
                                rej.push((*kind, value.clone()));
                            }
                        }
                        2 | 5 | 7 | 8 => {}
                        3 => match self.config.role {
                            Role::Client => {
                                match AuthMethod::from_lcp_value(value, &self.config.auth) {
                                    Some(method) if self.config.auth.contains(&method) => {
                                        peer_auth = Some(method);
                                    }
                                    _ => {
                                        let preferred = self
                                            .config
                                            .auth
                                            .first()
                                            .copied()
                                            .unwrap_or(AuthMethod::MsChapV2);
                                        nak.push((3, preferred.lcp_value()));
                                    }
                                }
                            }
                            Role::Server => rej.push((*kind, value.clone())),
                        },
                        _ => rej.push((*kind, value.clone())),
                    }
                }
                if !nak.is_empty() {
                    frames.push(self.frame(
                        PPP_LCP,
                        &control_packet(CODE_CONF_NAK, id, &encode_options(&nak)),
                    ));
                } else if !rej.is_empty() {
                    frames.push(self.frame(
                        PPP_LCP,
                        &control_packet(CODE_CONF_REJ, id, &encode_options(&rej)),
                    ));
                } else {
                    if let Some(method) = peer_auth {
                        self.auth_method = Some(method);
                    }
                    self.lcp_peer_acked = true;
                    frames.push(self.frame(PPP_LCP, &control_packet(CODE_CONF_ACK, id, data)));
                }
            }
            CODE_CONF_ACK => {
                let options = decode_options(data);
                self.send_pfc = options.iter().any(|(kind, _)| *kind == 7);
                self.send_acfc = options.iter().any(|(kind, _)| *kind == 8);
                self.lcp_our_acked = true;
            }
            CODE_CONF_NAK => {
                for (kind, value) in decode_options(data) {
                    if let Some(option) = self.lcp_options.iter_mut().find(|(k, _)| *k == kind) {
                        option.1 = value;
                    } else if kind == 3 {
                        self.lcp_options.push((kind, value));
                    }
                }
                let options = self.lcp_options.clone();
                frames.push(self.conf_req(PPP_LCP, &options));
            }
            CODE_CONF_REJ => {
                let rejected: Vec<u8> =
                    decode_options(data).iter().map(|(kind, _)| *kind).collect();
                self.lcp_options
                    .retain(|(kind, _)| !rejected.contains(kind));
                let options = self.lcp_options.clone();
                frames.push(self.conf_req(PPP_LCP, &options));
            }
            CODE_TERM_REQ => {
                frames.push(self.frame(PPP_LCP, &control_packet(CODE_TERM_ACK, id, data)));
                return Err(msg("sstp: peer terminated the PPP link"));
            }
            CODE_ECHO_REQ => {
                let mut reply = self.magic.to_vec();
                if data.len() > 4 {
                    reply.extend_from_slice(&data[4..]);
                }
                frames.push(self.frame(PPP_LCP, &control_packet(CODE_ECHO_REPLY, id, &reply)));
            }
            CODE_PROTO_REJ if data.len() >= 2 => match u16::from_be_bytes([data[0], data[1]]) {
                PPP_CCP => self.ccp_rejected = true,
                PPP_IPCP => self.ipcp_rejected = true,
                PPP_IPV6CP => self.ipv6cp_rejected = true,
                _ => {}
            },
            _ => {}
        }
        frames.extend(self.maybe_start_auth()?);
        Ok(frames)
    }
}

// ---- Handshake driver (SSTP control + PPP) ----

pub(super) struct BindingContext {
    pub(super) hash_protocol: u8,
    pub(super) nonce: [u8; 32],
    pub(super) cert_der: Vec<u8>,
}

pub(super) struct HandshakeResult {
    pub(super) established: Established,
    pub(super) send_acfc: bool,
    pub(super) send_pfc: bool,
}

pub(super) async fn run_handshake(
    conn: &mut SstpConn,
    negotiator: &mut Negotiator,
    binding: BindingContext,
) -> Result<HandshakeResult, CoreError> {
    // SSTP call setup.
    let binding =
        match negotiator.config.role {
            Role::Client => {
                let request = sstp_control(
                    MSG_CALL_CONNECT_REQUEST,
                    &[sstp_attribute(
                        ATTR_ENCAPSULATED_PROTOCOL,
                        &1u16.to_be_bytes(), // PPP
                    )],
                );
                conn.write_packet(&request).await?;
                // sing-sstp ea01cc0 (overly strict peer
                // validation): echo requests are answered and
                // other unexpected control messages ignored
                // while waiting for the Ack, instead of aborting
                // call setup. The whole wait stays bounded by
                // HANDSHAKE_TIMEOUT.
                let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                loop {
                    let (control, body) = tokio::time::timeout_at(deadline, conn.read_packet())
                        .await
                        .map_err(|_| msg("sstp: Call Connect Ack timeout"))??;
                    if !control {
                        continue;
                    }
                    let message = parse_control(&body)?;
                    match message.message_type {
                        MSG_CALL_CONNECT_ACK => {
                            let value = message.attribute(ATTR_CRYPTO_BINDING_REQUEST).ok_or_else(
                                || msg("sstp: Call Connect Ack missing crypto binding request"),
                            )?;
                            if value.len() < 36 {
                                return Err(msg("sstp: invalid crypto binding request"));
                            }
                            break BindingContext {
                                hash_protocol: value[0],
                                nonce: value[4..36].try_into().unwrap(),
                                cert_der: binding.cert_der.clone(),
                            };
                        }
                        MSG_CALL_CONNECT_NAK | MSG_CALL_ABORT => {
                            return Err(msg(format!(
                                "sstp: server rejected the call (message {})",
                                message.message_type
                            )))
                        }
                        MSG_ECHO_REQUEST => {
                            let reply = sstp_control(MSG_ECHO_RESPONSE, &[]);
                            conn.write_packet(&reply).await?;
                        }
                        _ => {}
                    }
                }
            }
            Role::Server => {
                // Same relaxation on the server side: answer
                // echo, ignore other control messages until the
                // Call Connect Request; a missing encapsulated
                // protocol attribute is accepted (some peers
                // omit it), an explicit non-PPP value still NAKs.
                let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                loop {
                    let (control, body) = tokio::time::timeout_at(deadline, conn.read_packet())
                        .await
                        .map_err(|_| msg("sstp: Call Connect Request timeout"))??;
                    if !control {
                        continue;
                    }
                    let message = parse_control(&body)?;
                    match message.message_type {
                        MSG_CALL_CONNECT_REQUEST => {
                            match message.attribute(ATTR_ENCAPSULATED_PROTOCOL) {
                                Some([0, 1]) | None => {}
                                _ => {
                                    let nak = sstp_control(
                                        MSG_CALL_CONNECT_NAK,
                                        &[sstp_attribute(ATTR_STATUS_INFO, &[0, 0, 0, 2])],
                                    );
                                    let _ = conn.write_packet(&nak).await;
                                    return Err(msg("sstp: encapsulated protocol is not PPP"));
                                }
                            }
                            let nonce = random_bytes::<32>()?;
                            let mut value = vec![HASH_SHA256, 0, 0, 0];
                            value.extend_from_slice(&nonce);
                            let ack = sstp_control(
                                MSG_CALL_CONNECT_ACK,
                                &[sstp_attribute(ATTR_CRYPTO_BINDING_REQUEST, &value)],
                            );
                            conn.write_packet(&ack).await?;
                            break BindingContext {
                                hash_protocol: HASH_SHA256,
                                nonce,
                                cert_der: binding.cert_der.clone(),
                            };
                        }
                        MSG_ECHO_REQUEST => {
                            let reply = sstp_control(MSG_ECHO_RESPONSE, &[]);
                            conn.write_packet(&reply).await?;
                        }
                        MSG_CALL_ABORT | MSG_CALL_DISCONNECT => {
                            return Err(msg("sstp: peer aborted during call setup"))
                        }
                        _ => {}
                    }
                }
            }
        };

    for frame in negotiator.start() {
        conn.write_packet(&sstp_packet(false, &frame)).await?;
    }

    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.tick().await;
    let mut pending_connected: Option<Vec<u8>> = None;
    let mut mppe_recv: Option<MppeCipher> = None;
    loop {
        if negotiator.done() {
            break;
        }
        if negotiator.requests_sent > 60 {
            return Err(msg("sstp: PPP negotiation did not converge"));
        }
        // Crypto binding becomes possible once auth produced
        // the HLAK.
        if negotiator.binding_ready && !negotiator.binding_done {
            match negotiator.config.role {
                Role::Client => {
                    let hlak = negotiator.hlak.unwrap_or([0u8; 32]);
                    let packet = call_connected_packet(
                        binding.hash_protocol,
                        &binding.nonce,
                        &binding.cert_der,
                        &hlak,
                    );
                    conn.write_packet(&packet).await?;
                    negotiator.binding_done = true;
                    for frame in negotiator.start_ncp()? {
                        conn.write_packet(&sstp_packet(false, &frame)).await?;
                    }
                    continue;
                }
                Role::Server => {
                    if let Some(body) = pending_connected.take() {
                        let hlak = negotiator.hlak.unwrap_or([0u8; 32]);
                        verify_call_connected(&body, &binding.nonce, &binding.cert_der, &hlak)?;
                        negotiator.binding_done = true;
                        for frame in negotiator.start_ncp()? {
                            conn.write_packet(&sstp_packet(false, &frame)).await?;
                        }
                        continue;
                    }
                }
            }
        }
        tokio::select! {
            _ = tick.tick() => {
                for frame in negotiator.tick() {
                    conn.write_packet(&sstp_packet(false, &frame)).await?;
                }
            }
            packet = conn.read_packet() => {
                let (control, body) = packet?;
                if tokio::time::Instant::now() > deadline {
                    return Err(msg("sstp: PPP negotiation timeout"));
                }
                if control {
                    let message = parse_control(&body)?;
                    match message.message_type {
                        MSG_ECHO_REQUEST => {
                            let response = sstp_control(
                                MSG_ECHO_RESPONSE,
                                &[sstp_attribute(ATTR_NO_ERROR, &[])],
                            );
                            conn.write_packet(&response).await?;
                        }
                        MSG_CALL_CONNECTED => {
                            pending_connected = Some(body);
                        }
                        MSG_CALL_DISCONNECT => {
                            let ack = sstp_control(
                                MSG_CALL_DISCONNECT_ACK,
                                &[sstp_attribute(ATTR_NO_ERROR, &[])],
                            );
                            let _ = conn.write_packet(&ack).await;
                            return Err(msg("sstp: peer disconnected during negotiation"));
                        }
                        MSG_CALL_ABORT => {
                            return Err(msg("sstp: peer aborted the call"));
                        }
                        _ => {}
                    }
                    continue;
                }
                let Some((mut protocol, payload)) = parse_ppp_frame(&body) else {
                    continue;
                };
                let payload_owned;
                let payload = if protocol == PPP_MPPE {
                    // Encrypted NCP after CCP opened.
                    if mppe_recv.is_none() {
                        mppe_recv = negotiator.mppe_master_recv.map(MppeCipher::new);
                    }
                    let Some(cipher) = mppe_recv.as_mut() else {
                        return Err(msg("sstp: MPPE packet before key negotiation"));
                    };
                    let plaintext = cipher.decrypt(payload)?;
                    let Some((inner_protocol, inner)) = parse_ppp_frame(&plaintext) else {
                        continue;
                    };
                    protocol = inner_protocol;
                    payload_owned = inner.to_vec();
                    &payload_owned
                } else {
                    payload
                };
                for frame in negotiator.handle(protocol, payload)? {
                    conn.write_packet(&sstp_packet(false, &frame)).await?;
                }
            }
        }
    }
    let send_acfc = negotiator.send_acfc;
    let send_pfc = negotiator.send_pfc;
    // Rebuild the negotiator result; ciphers created during
    // negotiation keep their coherency counts.
    let config = std::mem::replace(
        &mut negotiator.config,
        SessionConfig {
            role: Role::Client,
            username: String::new(),
            identity: String::new(),
            password: String::new(),
            users: Vec::new(),
            auth: Vec::new(),
            mppe: false,
            mtu: DEFAULT_MTU,
            addresses: Vec::new(),
            dns_push: Vec::new(),
            wins_push: Vec::new(),
            pool: None,
            eap_tls: None,
        },
    );
    let mut placeholder = Negotiator::new(config)?;
    std::mem::swap(&mut placeholder, negotiator);
    let mut established = placeholder.established()?;
    if mppe_recv.is_some() {
        established.mppe_recv = mppe_recv;
    }
    Ok(HandshakeResult {
        established,
        send_acfc,
        send_pfc,
    })
}

// ---- Data plane ----

pub(super) async fn run_data_plane(
    mut conn: SstpConn,
    mut established: Established,
    send_acfc: bool,
    send_pfc: bool,
    mut packet_out_rx: mpsc::Receiver<Vec<u8>>,
    inner_tx: mpsc::Sender<Vec<u8>>,
) {
    let mut echo = tokio::time::interval(Duration::from_secs(30));
    echo.tick().await;
    loop {
        tokio::select! {
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else { break };
                let protocol = match packet.first().map(|byte| byte >> 4) {
                    Some(4) => PPP_IP,
                    Some(6) => PPP_IPV6,
                    _ => continue,
                };
                let frame = if let Some(cipher) = established.mppe_send.as_mut() {
                    let mut plaintext = protocol.to_be_bytes().to_vec();
                    plaintext.extend_from_slice(&packet);
                    let encrypted = cipher.encrypt(&plaintext);
                    ppp_frame(PPP_MPPE, &encrypted, send_acfc, send_pfc)
                } else {
                    ppp_frame(protocol, &packet, send_acfc, send_pfc)
                };
                if conn.write_packet(&sstp_packet(false, &frame)).await.is_err() {
                    break;
                }
            }
            _ = echo.tick() => {
                let request = sstp_control(
                    MSG_ECHO_REQUEST,
                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                );
                if conn.write_packet(&request).await.is_err() {
                    break;
                }
            }
            packet = conn.read_packet() => {
                let Ok((control, body)) = packet else { break };
                if control {
                    if let Ok(message) = parse_control(&body) {
                        match message.message_type {
                            MSG_ECHO_REQUEST => {
                                let response = sstp_control(
                                    MSG_ECHO_RESPONSE,
                                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                                );
                                if conn.write_packet(&response).await.is_err() {
                                    break;
                                }
                            }
                            MSG_CALL_DISCONNECT => {
                                let ack = sstp_control(
                                    MSG_CALL_DISCONNECT_ACK,
                                    &[sstp_attribute(ATTR_NO_ERROR, &[])],
                                );
                                let _ = conn.write_packet(&ack).await;
                                break;
                            }
                            MSG_CALL_ABORT => break,
                            _ => {}
                        }
                    }
                    continue;
                }
                let Some((mut protocol, payload)) = parse_ppp_frame(&body) else {
                    continue;
                };
                let payload_owned;
                let payload = if protocol == PPP_MPPE {
                    let Some(cipher) = established.mppe_recv.as_mut() else {
                        break;
                    };
                    let Ok(plaintext) = cipher.decrypt(payload) else {
                        break;
                    };
                    let Some((inner_protocol, inner)) = parse_ppp_frame(&plaintext) else {
                        continue;
                    };
                    protocol = inner_protocol;
                    payload_owned = inner.to_vec();
                    &payload_owned
                } else {
                    payload
                };
                match protocol {
                    PPP_IP | PPP_IPV6 => {
                        if inner_tx.try_send(payload.to_vec()).is_err() {
                            // Inner stack queue full/closed:
                            // drop like a device queue.
                        }
                    }
                    PPP_LCP => {
                        if let Some((CODE_ECHO_REQ, id, data)) =
                            parse_control_packet(payload)
                        {
                            let Ok(magic) = random_bytes::<4>() else {
                                break;
                            };
                            let mut reply = magic.to_vec();
                            if data.len() > 4 {
                                reply.extend_from_slice(&data[4..]);
                            }
                            let frame = ppp_frame(
                                PPP_LCP,
                                &control_packet(CODE_ECHO_REPLY, id, &reply),
                                send_acfc,
                                send_pfc,
                            );
                            if conn
                                .write_packet(&sstp_packet(false, &frame))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if let Some((CODE_TERM_REQ, id, data)) =
                            parse_control_packet(payload)
                        {
                            let frame = ppp_frame(
                                PPP_LCP,
                                &control_packet(CODE_TERM_ACK, id, data),
                                send_acfc,
                                send_pfc,
                            );
                            let _ = conn.write_packet(&sstp_packet(false, &frame)).await;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let disconnect = sstp_control(MSG_CALL_DISCONNECT, &[sstp_attribute(ATTR_NO_ERROR, &[])]);
    let _ = conn.write_packet(&disconnect).await;
}
