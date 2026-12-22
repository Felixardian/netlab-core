use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub tag: String,
    pub kind: EndpointKind,
    pub dialer: common::DialerOptions,
}

#[derive(Debug, Clone)]
pub enum EndpointKind {
    WireGuard(Box<WireGuardOptions>),
    MasqueClient(Box<MasqueClientOptions>),
    MasqueServer(Box<MasqueServerOptions>),
    OpenVpnClient(Box<OpenVpnClientOptions>),
    OpenVpnServer(Box<OpenVpnServerOptions>),
    OpenConnect(Box<OpenConnectOptions>),
    IkeV2Client(Box<IkeV2ClientOptions>),
    IkeV2Server(Box<IkeV2ServerOptions>),
    SstpClient(Box<SstpClientOptions>),
    SstpServer(Box<SstpServerOptions>),
    Tailscale(Box<TailscaleOptions>),
}

impl Endpoint {
    pub fn type_name(&self) -> &'static str {
        match &self.kind {
            EndpointKind::WireGuard(_) => "wireguard",
            EndpointKind::MasqueClient(_) => "masque-client",
            EndpointKind::MasqueServer(_) => "masque-server",
            EndpointKind::OpenVpnClient(_) => "openvpn-client",
            EndpointKind::OpenVpnServer(_) => "openvpn-server",
            EndpointKind::OpenConnect(_) => "openconnect",
            EndpointKind::IkeV2Client(_) => "ikev2-client",
            EndpointKind::IkeV2Server(_) => "ikev2-server",
            EndpointKind::SstpClient(_) => "sstp-client",
            EndpointKind::SstpServer(_) => "sstp-server",
            EndpointKind::Tailscale(_) => "tailscale",
        }
    }
    pub fn detour(&self) -> Option<&str> {
        match &self.kind {
            EndpointKind::WireGuard(o) => o.detour.as_deref(),
            EndpointKind::MasqueClient(o) => o.common.detour.as_deref(),
            EndpointKind::OpenVpnClient(o) => o.common.detour.as_deref(),
            EndpointKind::OpenConnect(o) => o.common.detour.as_deref(),
            EndpointKind::IkeV2Client(o) => o.common.detour.as_deref(),
            EndpointKind::SstpClient(o) => o.common.detour.as_deref(),
            EndpointKind::Tailscale(o) => o.detour.as_deref(),
            _ => None,
        }
    }
    pub fn domain_resolver(&self) -> Option<&DomainResolver> {
        match &self.kind {
            EndpointKind::WireGuard(o) => o.domain_resolver.as_ref(),
            EndpointKind::MasqueClient(o) => o.common.domain_resolver.as_ref(),
            EndpointKind::OpenVpnClient(o) => o.common.domain_resolver.as_ref(),
            EndpointKind::OpenConnect(o) => o.common.domain_resolver.as_ref(),
            EndpointKind::IkeV2Client(o) => o.common.domain_resolver.as_ref(),
            EndpointKind::SstpClient(o) => o.common.domain_resolver.as_ref(),
            EndpointKind::Tailscale(o) => o.domain_resolver.as_ref(),
            _ => None,
        }
    }

    /// `inner_domain_resolver` (option/{wireguard,masque,openvpn,
    /// openconnect,ikev2}.go): resolver for destination domains
    /// dialed *through* the endpoint, distinct from the dialer
    /// `domain_resolver` that resolves the endpoint server/peer.
    pub fn inner_domain_resolver(&self) -> Option<&DomainResolver> {
        match &self.kind {
            EndpointKind::WireGuard(o) => o.inner_domain_resolver.as_ref(),
            EndpointKind::MasqueClient(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::MasqueServer(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::OpenVpnClient(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::OpenVpnServer(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::OpenConnect(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::IkeV2Client(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::IkeV2Server(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::SstpClient(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::SstpServer(o) => o.common.inner_domain_resolver.as_ref(),
            EndpointKind::Tailscale(_) => None,
        }
    }

    pub fn detour_mut(&mut self) -> Option<&mut Option<String>> {
        match &mut self.kind {
            EndpointKind::WireGuard(o) => Some(&mut o.detour),
            EndpointKind::MasqueClient(o) => Some(&mut o.common.detour),
            EndpointKind::OpenVpnClient(o) => Some(&mut o.common.detour),
            EndpointKind::OpenConnect(o) => Some(&mut o.common.detour),
            EndpointKind::IkeV2Client(o) => Some(&mut o.common.detour),
            EndpointKind::SstpClient(o) => Some(&mut o.common.detour),
            EndpointKind::Tailscale(o) => Some(&mut o.detour),
            _ => None,
        }
    }

    /// Client endpoint `on_demand` (adapter/endpoint/
    /// on_demand.go); server endpoints report false.
    pub fn on_demand(&self) -> bool {
        match &self.kind {
            EndpointKind::WireGuard(o) => o.on_demand,
            EndpointKind::MasqueClient(o) => o.common.on_demand,
            EndpointKind::OpenVpnClient(o) => o.common.on_demand,
            EndpointKind::OpenConnect(o) => o.common.on_demand,
            EndpointKind::IkeV2Client(o) => o.common.on_demand,
            EndpointKind::SstpClient(o) => o.common.on_demand,
            EndpointKind::Tailscale(o) => o.on_demand,
            _ => false,
        }
    }

    /// Client endpoint on_demand slot (provider/parser/parser.go
    /// overrideEndpoints); server endpoints have none.
    pub fn on_demand_mut(&mut self) -> Option<&mut bool> {
        match &mut self.kind {
            EndpointKind::WireGuard(o) => Some(&mut o.on_demand),
            EndpointKind::MasqueClient(o) => Some(&mut o.common.on_demand),
            EndpointKind::OpenVpnClient(o) => Some(&mut o.common.on_demand),
            EndpointKind::OpenConnect(o) => Some(&mut o.common.on_demand),
            EndpointKind::IkeV2Client(o) => Some(&mut o.common.on_demand),
            EndpointKind::SstpClient(o) => Some(&mut o.common.on_demand),
            EndpointKind::Tailscale(o) => Some(&mut o.on_demand),
            _ => None,
        }
    }

    pub fn domain_resolver_mut(&mut self) -> Option<&mut Option<DomainResolver>> {
        match &mut self.kind {
            EndpointKind::WireGuard(o) => Some(&mut o.domain_resolver),
            EndpointKind::MasqueClient(o) => Some(&mut o.common.domain_resolver),
            EndpointKind::OpenVpnClient(o) => Some(&mut o.common.domain_resolver),
            EndpointKind::OpenConnect(o) => Some(&mut o.common.domain_resolver),
            EndpointKind::IkeV2Client(o) => Some(&mut o.common.domain_resolver),
            EndpointKind::SstpClient(o) => Some(&mut o.common.domain_resolver),
            EndpointKind::Tailscale(o) => Some(&mut o.domain_resolver),
            _ => None,
        }
    }
}

/// `option/wireguard.go` WireGuardEndpointOptions (+ DialerOptions).
#[derive(Debug, Clone, Default)]
pub struct WireGuardOptions {
    /// option/tcp_congestion.go: "" (cubic) | reno | cubic |
    /// bbr, selecting the own TCP engine congestion control
    /// on the endpoint inner stack.
    pub tcp_congestion_control: String,
    /// Device GSO (official default: `system`); without a
    /// system interface it is a no-op, as official.
    pub gso: Option<bool>,
    pub inner_domain_resolver: Option<DomainResolver>,
    pub system: bool,
    pub name: String,
    /// 0 = default 1408 (transport/wireguard/endpoint.go NewEndpoint).
    pub mtu: u32,
    pub address: Vec<String>,
    pub private_key: String,
    pub listen_port: u16,
    pub peers: Vec<WireGuardPeer>,
    /// badoption.Duration; None = 5m default (constant.UDPTimeout,
    /// applied in protocol/wireguard/endpoint.go NewEndpoint).
    pub udp_timeout: Option<String>,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub workers: i64,
    pub on_demand: bool,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
}

/// `option/wireguard.go` WireGuardPeer. Note the peer endpoint is
/// `address`+`port` here (not server/server_port).
#[derive(Debug, Clone, Default)]
pub struct WireGuardPeer {
    pub address: String,
    pub port: u16,
    pub public_key: String,
    pub pre_shared_key: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive_interval: u16,
    pub reserved: Vec<u8>,
}

pub(crate) fn parse_endpoint(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    // GEN-02 scope: endpoints have no inout type table, and
    // subscription parsing calls this directly per node.
    let (result, type_errors) = crate::with_type_error_scope(|| parse_endpoint_inner(v, index));
    crate::merge_type_errors(result, type_errors)
}

fn parse_endpoint_inner(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    let obj = obj_of(v, "endpoint")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("endpoint missing type"))?;
    // Build-tag stub (include/*_stub.go): a type excluded from
    // this build errors with the official rebuild text instead
    // of parsing (see build_tags.rs).
    if let Some(stub) = crate::endpoint_stub_error(&ty) {
        return Err(invalid(stub));
    }
    let tag = tag_of(obj, index);
    let dialer = parse_dialer_options(obj, &format!("{ty} endpoint"))?;
    let mut endpoint = match ty.as_str() {
        "wireguard" => Ok(Endpoint {
            tag,
            kind: EndpointKind::WireGuard(Box::new(parse_wireguard(obj)?)),
            dialer: Default::default(),
        }),
        "masque-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::MasqueClient(Box::new(parse_masque_client(obj)?)),
            dialer: Default::default(),
        }),
        "masque-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::MasqueServer(Box::new(parse_masque_server(obj)?)),
            dialer: Default::default(),
        }),
        "openvpn-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenVpnClient(Box::new(parse_openvpn_client(obj)?)),
            dialer: Default::default(),
        }),
        "openvpn-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenVpnServer(Box::new(parse_openvpn_server(obj)?)),
            dialer: Default::default(),
        }),
        "openconnect" => Ok(Endpoint {
            tag,
            kind: EndpointKind::OpenConnect(Box::new(parse_openconnect(obj)?)),
            dialer: Default::default(),
        }),
        "ikev2-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::IkeV2Client(Box::new(parse_ikev2_client(obj)?)),
            dialer: Default::default(),
        }),
        "ikev2-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::IkeV2Server(Box::new(parse_ikev2_server(obj)?)),
            dialer: Default::default(),
        }),
        "sstp-client" => Ok(Endpoint {
            tag,
            kind: EndpointKind::SstpClient(Box::new(parse_sstp_client(obj)?)),
            dialer: Default::default(),
        }),
        "sstp-server" => Ok(Endpoint {
            tag,
            kind: EndpointKind::SstpServer(Box::new(parse_sstp_server(obj)?)),
            dialer: Default::default(),
        }),
        "tailscale" => Ok(Endpoint {
            tag,
            kind: EndpointKind::Tailscale(Box::new(parse_tailscale(obj)?)),
            dialer: Default::default(),
        }),
        other => Err(invalid(format!("unknown endpoint type: {other}"))),
    }?;
    endpoint.dialer = dialer;
    if let EndpointKind::OpenConnect(options) = &endpoint.kind {
        // D-03: protocol/openconnect/client.go NewEndpoint
        // keepalive resolution: explicit enable (or a
        // keepalive duration) conflicts with
        // disable_tcp_keep_alive; with none of them TCP
        // keepalive defaults OFF for OpenConnect.
        let enabled = options.tcp_keep_alive_enabled
            || endpoint.dialer.tcp_keep_alive.is_some()
            || endpoint.dialer.tcp_keep_alive_interval.is_some();
        if enabled && endpoint.dialer.disable_tcp_keep_alive {
            return Err(invalid(
                "tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive",
            ));
        }
        if !enabled {
            endpoint.dialer.disable_tcp_keep_alive = true;
        }
    }
    Ok(endpoint)
}

/// option/wireguard.go + protocol/wireguard/endpoint.go +
/// transport/wireguard/endpoint.go validation, problems listed all
/// at once.
pub(crate) fn parse_wireguard(obj: &Map<String, Value>) -> Result<WireGuardOptions, ConfigError> {
    let mut keys = vec![
        "type",
        "tag",
        "tcp_congestion_control",
        "gso",
        "inner_domain_resolver",
        "system",
        "name",
        "mtu",
        "address",
        "private_key",
        "listen_port",
        "peers",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "workers",
        "on_demand",
        "detour",
        "domain_resolver",
    ];
    keys.extend(DIALER_EXTRA_KEYS);
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !keys.contains(&key.as_str()) {
            problems.push(format!("wireguard endpoint: unknown field: {key}"));
        }
    }
    // DialerOptions fields we do not implement (non-empty = error).
    for key in DIALER_UNIMPL {
        if obj.get(*key).is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
        }) {
            problems.push(format!("wireguard endpoint: unimplemented field: {key}"));
        }
    }
    let mut wg = WireGuardOptions {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        private_key: get_str(obj, "private_key").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        detour: get_str(obj, "detour").filter(|d| !d.is_empty()),
        ..Default::default()
    };
    parse_device_common(
        obj,
        "wireguard",
        &mut problems,
        &mut wg.tcp_congestion_control,
        &mut wg.gso,
        &mut wg.inner_domain_resolver,
    );
    wg.mtu = match obj.get("mtu") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: mtu must be an unsigned integer".into());
                0
            }
        },
    };
    wg.listen_port = match obj.get("listen_port") {
        None | Some(Value::Null) => 0,
        Some(_) => match get_u16(obj, "listen_port") {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: listen_port must be 0-65535".into());
                0
            }
        },
    };
    wg.udp_nat_max = match obj.get("udp_nat_max") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push("wireguard endpoint: udp_nat_max must be an unsigned integer".into());
                0
            }),
    };
    wg.workers = match obj.get("workers") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_i64().unwrap_or_else(|| {
            problems.push("wireguard endpoint: workers must be an integer".into());
            0
        }),
    };
    // transport/wireguard/endpoint.go: missing private key / decode.
    if wg.private_key.is_empty() {
        problems.push("missing private key".into());
    } else {
        match base64_decode_strict(&wg.private_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid private key, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push("decode private key: illegal base64 data".into()),
        }
    }
    for prefix in &wg.address {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard endpoint: invalid address prefix: {prefix}"
            ));
        }
    }
    // protocol/wireguard/endpoint.go NewEndpoint conflict.
    if wg.detour.is_some() && wg.listen_port != 0 {
        problems.push("`listen_port` is conflict with `detour`".into());
    }
    for (key, value) in [
        ("udp_mapping", &wg.udp_mapping),
        ("udp_filtering", &wg.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "wireguard endpoint: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    wg.udp_timeout = match obj.get("udp_timeout") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(_) => {
            problems.push("wireguard endpoint: invalid udp_timeout".into());
            None
        }
    };
    wg.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    if let Some(peers) = obj.get("peers").filter(|v| !v.is_null()) {
        match peers.as_array() {
            None => problems.push("wireguard endpoint: peers must be an array".into()),
            Some(peers) => {
                for (i, peer) in peers.iter().enumerate() {
                    match parse_wireguard_peer(peer, i) {
                        Ok(peer) => wg.peers.push(peer),
                        Err(e) => problems.push(e.to_string()),
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(wg)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

pub(crate) fn parse_wireguard_peer(v: &Value, index: usize) -> Result<WireGuardPeer, ConfigError> {
    let obj = obj_of(v, "wireguard peer")?;
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if ![
            "address",
            "port",
            "public_key",
            "pre_shared_key",
            "allowed_ips",
            "persistent_keepalive_interval",
            "reserved",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("wireguard peer {index}: unknown field: {key}"));
        }
    }
    let mut peer = WireGuardPeer {
        address: get_str(obj, "address").unwrap_or_default(),
        public_key: get_str(obj, "public_key").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        allowed_ips: get_str_list(obj, "allowed_ips"),
        ..Default::default()
    };
    peer.port = match obj.get("port") {
        None => 0,
        Some(_) => get_u16(obj, "port").unwrap_or_else(|| {
            problems.push(format!("wireguard peer {index}: port must be 0-65535"));
            0
        }),
    };
    peer.persistent_keepalive_interval = match obj.get("persistent_keepalive_interval") {
        None => 0,
        Some(_) => get_u16(obj, "persistent_keepalive_interval").unwrap_or_else(|| {
            problems.push(format!(
                "wireguard peer {index}: persistent_keepalive_interval must be 0-65535"
            ));
            0
        }),
    };
    // transport/wireguard/endpoint.go peer key validation.
    match base64_decode_strict(&peer.public_key) {
        Some(bytes) if bytes.len() == 32 => {}
        Some(bytes) => problems.push(format!(
            "invalid public key for peer {index}, required 32 bytes, got {}",
            bytes.len()
        )),
        None => problems.push(format!(
            "decode public key for peer {index}: illegal base64 data"
        )),
    }
    if !peer.pre_shared_key.is_empty() {
        match base64_decode_strict(&peer.pre_shared_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid pre shared key for peer {index}, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push(format!(
                "decode pre shared key for peer {index}: illegal base64 data"
            )),
        }
    }
    if peer.allowed_ips.is_empty() {
        problems.push(format!("missing allowed ips for peer {index}"));
    }
    for prefix in &peer.allowed_ips {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard peer {index}: invalid allowed_ips prefix: {prefix}"
            ));
        }
    }
    if let Some(reserved) = obj.get("reserved").filter(|v| !v.is_null()) {
        match reserved.as_array() {
            Some(values) => {
                for value in values {
                    match value.as_u64().and_then(|n| u8::try_from(n).ok()) {
                        Some(n) => peer.reserved.push(n),
                        None => {
                            problems.push(format!("wireguard peer {index}: reserved must be bytes"))
                        }
                    }
                }
            }
            None => problems.push(format!("wireguard peer {index}: reserved must be an array")),
        }
        if !peer.reserved.is_empty() && peer.reserved.len() != 3 {
            problems.push(format!(
                "invalid reserved value for peer {index}, required 3 bytes, got {}",
                peer.reserved.len()
            ));
        }
    }
    if problems.is_empty() {
        Ok(peer)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

// ---- VPN endpoints (masque/openvpn/openconnect/ikev2/tailscale) ----
//
// Reference (official sing-box): `option/masque.go`,
// `option/openvpn.go`, `option/openconnect.go`, `option/ikev2.go`,
// `option/tailscale.go`, `option/endpoint.go`; registration in
// `include/registry.go` EndpointRegistry. Runtime subsets and
// deviations are documented in the `endpoint` crate modules;
// fields outside the implemented subset error at parse time,
// listed all at once (never silently accepted).

/// Shared device fields (`MASQUEEndpointOptions` /
/// `OpenVPNEndpointOptions` / `IKEv2EndpointOptions` shapes) plus
/// DialerOptions detour/domain_resolver/network.
#[derive(Debug, Clone, Default)]
pub struct VpnCommon {
    pub tcp_congestion_control: String,
    pub gso: Option<bool>,
    pub inner_domain_resolver: Option<DomainResolver>,
    pub system: bool,
    pub name: String,
    pub mtu: u32,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub udp_timeout: Option<String>,
    pub on_demand: bool,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
}

impl VpnCommon {
    pub fn udp_timeout_duration(&self) -> std::time::Duration {
        self.udp_timeout
            .as_deref()
            .and_then(parse_duration)
            .unwrap_or(std::time::Duration::from_secs(300))
    }
    /// Start-time unimplemented common fields (userspace stack).
    /// `system` (OS interface) is implemented on Linux (EP2,
    /// endpoint system_device) and errors explicitly elsewhere;
    /// `on_demand` runs the idle suspend/resume
    /// controller (adapter/endpoint/on_demand.go, keep-idle
    /// default true so start stays up); `name` alone is
    /// a no-op without `system` upstream, so it is accepted.
    /// `tcp_congestion_control` reno/cubic/bbr select the own
    /// TCP engine controller on inner sockets.
    /// `gso` only reaches the system device upstream
    /// (transport/device/system.go tun Options.GSO, defaulted
    /// to `system` in protocol/*), so userspace `gso: true`
    /// is the same no-op as official and `system: true` turns
    /// on TUN GSO unless `gso: false`. UDP mapping/filtering
    /// behaviors are implemented in the inner stack NAT.
    pub fn start_problems(&self, what: &str) -> Vec<String> {
        let mut problems = Vec::new();
        if self.system && !cfg!(target_os = "linux") {
            problems.push("system (only supported on Linux)".into());
        }
        let _ = what;
        problems
    }
}

/// option/vpn.go VPNServerUser (beta.4, shared by the
/// ikev2/openvpn/masque/sstp servers).
#[derive(Debug, Clone, Default)]
pub struct VpnUser {
    pub username: String,
    pub password: String,
    /// Per-user address pool prefixes (normalized masked
    /// "ip/bits" strings; a bare IP is accepted as a host
    /// prefix, the pre-beta.4 masque/sstp extension form).
    /// Validated against the server `address` pools by
    /// [`build_vpn_address_pools`].
    pub address: Vec<String>,
}

/// option/vpn.go BuildVPNAddressPools: group user address
/// prefixes by username, rejecting address-without-username,
/// conflicting entries for one username, non-masked
/// prefixes, prefixes outside the server address pools, and
/// overlapping user pools. Identical duplicate entries for
/// one username collapse. Returns username -> prefixes.
/// Upstream runs this at server construction; callers here
/// run it at config parse (same errors, earlier).
pub fn build_vpn_address_pools(
    users: &[VpnUser],
    server_addresses: &[String],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let pools_of = |text: &str| -> Option<(std::net::IpAddr, u8)> {
        let (addr, bits) = text.split_once('/')?;
        if !common::valid_prefix_bits(bits) {
            return None;
        }
        let addr: std::net::IpAddr = addr.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some((addr, bits))
    };
    let masked = |(addr, bits): (std::net::IpAddr, u8)| -> std::net::IpAddr {
        match addr {
            std::net::IpAddr::V4(v4) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
            }
            std::net::IpAddr::V6(v6) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    };
    let contains = |(network, bits): (std::net::IpAddr, u8), addr: std::net::IpAddr| -> bool {
        addr.is_ipv4() == network.is_ipv4() && masked((addr, bits)) == masked((network, bits))
    };
    let server: Vec<(std::net::IpAddr, u8)> = server_addresses
        .iter()
        .filter_map(|a| pools_of(a))
        .collect();
    let mut pools: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut prefixes: Vec<(std::net::IpAddr, u8)> = Vec::new();
    for (user_index, user) in users.iter().enumerate() {
        if user.address.is_empty() {
            continue;
        }
        if user.username.is_empty() {
            return Err(format!("users[{user_index}].address requires a username"));
        }
        if let Some(previous) = pools.get(&user.username) {
            if previous != &user.address {
                return Err(format!(
                    "users[{user_index}].address conflicts with another entry for the same username"
                ));
            }
            continue;
        }
        for (prefix_index, text) in user.address.iter().enumerate() {
            let prefix = pools_of(text).ok_or_else(|| {
                format!("users[{user_index}].address[{prefix_index}]: invalid prefix: {text}")
            })?;
            if masked(prefix) != prefix.0 {
                return Err(format!(
                    "users[{user_index}].address[{prefix_index}]: expected a network prefix, got {text}"
                ));
            }
            if !server
                .iter()
                .any(|pool| pool.1 <= prefix.1 && contains(*pool, prefix.0))
            {
                return Err(format!(
                    "users[{user_index}].address[{prefix_index}]: {text} is outside the server address pools"
                ));
            }
            prefixes.push(prefix);
        }
        pools.insert(user.username.clone(), user.address.clone());
    }
    // Overlap check on address-ordered prefixes (upstream
    // sorts by netip.Prefix.Compare then checks neighbours;
    // same-family neighbours are what can overlap).
    let mut ordered = prefixes.clone();
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    for pair in ordered.windows(2) {
        let (first, second) = (pair[0], pair[1]);
        let overlaps = first.0.is_ipv4() == second.0.is_ipv4()
            && (contains(first, second.0) || contains(second, first.0));
        if overlaps {
            return Err(format!(
                "overlapping user address pools: {}/{} and {}/{}",
                first.0, first.1, second.0, second.1
            ));
        }
    }
    Ok(pools)
}

/// Validate one server's users against its address pools,
/// recording the BuildVPNAddressPools error as a problem.
fn vpn_user_pools(
    problems: &mut Vec<String>,
    what: &str,
    users: &[VpnUser],
    server_addresses: &[String],
) {
    if let Err(error) = build_vpn_address_pools(users, server_addresses) {
        problems.push(format!("{what} endpoint: {error}"));
    }
}

/// `option/masque.go` MASQUEClientEndpointOptions.
#[derive(Debug, Clone, Default)]
pub struct MasqueClientOptions {
    pub common: VpnCommon,
    pub server: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub tls: Option<TlsOptions>,
    pub protocol: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// 0 = default 3 (ResolvedVersion).
    pub version: i64,
    pub address: Vec<String>,
    pub advertise_routes: Vec<String>,
    pub disable_version_fallback: bool,
    pub http2_connect_mode: String,
    pub capsule_include_context_id: Option<bool>,
    pub address_mode: String,
    /// option/http.go HTTPClientTransportOptions (embedded
    /// in MASQUEClientEndpointOptions): the HTTP/2/3
    /// connection stops taking new tunnels once this old;
    /// resolved version 1 rejects non-zero at decode.
    pub connection_rotation_interval: Option<String>,
    pub warp: Option<MasqueWarpOptions>,
    pub h3_congestion_control: String,
    /// Flattened QUICOptions/HTTP2Options (option/http.go),
    /// version-dependent; see parse_masque_client.
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, Default)]
pub struct MasqueWarpOptions {
    pub enabled: bool,
    pub private_key: String,
    pub peer_public_key: String,
}

/// `option/masque.go` MASQUEServerEndpointOptions.
#[derive(Debug, Clone, Default)]
pub struct MasqueServerOptions {
    pub common: VpnCommon,
    pub listen: ListenOptions,
    pub users: Vec<VpnUser>,
    pub versions: Vec<i64>,
    pub tls: Option<InboundTlsOptions>,
    pub path: String,
    pub address: Vec<String>,
    pub advertise_routes: Vec<String>,
    pub h3_congestion_control: String,
    pub quic: QuicOptions,
}

/// `option/openvpn.go` OpenVPNClientEndpointOptions (subset).
#[derive(Debug, Clone, Default)]
pub struct OpenVpnClientOptions {
    pub common: VpnCommon,
    pub server: String,
    pub server_port: u16,
    /// `servers[]` remotes (option/openvpn.go
    /// OpenVPNRemoteOptions); tried in order, shuffled when
    /// `remote_random`.
    pub servers: Vec<OpenVpnRemote>,
    pub remote_random: bool,
    pub route_no_pull: bool,
    /// "" = tls (official default mode).
    pub mode: String,
    /// "" = udp.
    pub network: String,
    pub address: Vec<String>,
    pub peer_address: String,
    pub username: String,
    pub password: String,
    /// option/openvpn.go static_challenge: prompt answered
    /// interactively (auth-pending challenge), sent as
    /// SCRV1:base64(password):base64(response).
    pub static_challenge: String,
    pub static_challenge_echo: bool,
    pub static_key: Vec<String>,
    pub static_key_path: String,
    /// "", "server", "client".
    pub key_direction: String,
    pub tls: Option<OpenVpnTlsOptions>,
    pub cipher: String,
    pub data_ciphers: Vec<String>,
    pub auth: String,
    pub ping_interval: Option<String>,
    /// option/openvpn.go renegotiate_* (soft-reset rekey):
    /// interval 0/unset = OpenVPN default, disabled turns it
    /// off, bytes/packets trigger on data-channel counters.
    pub renegotiate_interval: Option<String>,
    pub renegotiate_disabled: bool,
    pub renegotiate_bytes: u64,
    pub renegotiate_packets: u64,
}

#[derive(Debug, Clone, Default)]
pub struct OpenVpnRemote {
    pub server: String,
    pub server_port: u16,
    pub network: String,
}

/// `option/openvpn.go` OpenVPNOutboundTLSOptions /
/// OpenVPNInboundTLSOptions + control wrap (subset).
#[derive(Debug, Clone, Default)]
pub struct OpenVpnTlsOptions {
    pub server_name: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
    pub key: Vec<String>,
    pub key_path: String,
    pub peer_fingerprint: Vec<String>,
    /// "", "tls_auth", "tls_crypt", "tls_crypt_v2".
    pub control_wrap_type: String,
    pub control_wrap_key: Vec<String>,
    pub control_wrap_key_path: String,
    pub control_wrap_direction: String,
}

/// `option/openvpn.go` OpenVPNServerEndpointOptions (subset).
#[derive(Debug, Clone, Default)]
pub struct OpenVpnServerOptions {
    pub common: VpnCommon,
    pub listen: ListenOptions,
    pub mode: String,
    pub network: String,
    pub address: Vec<String>,
    pub peer_address: String,
    pub users: Vec<VpnUser>,
    pub static_key: Vec<String>,
    pub static_key_path: String,
    pub key_direction: String,
    pub tls: Option<OpenVpnTlsOptions>,
    pub cipher: String,
    pub data_ciphers: Vec<String>,
    pub auth: String,
    pub push_routes: Vec<String>,
    pub push_dns: Vec<String>,
    pub push_dns_servers: Vec<OpenVpnPushDnsServer>,
    pub push_search_domains: Vec<String>,
    pub renegotiate_interval: Option<String>,
    pub renegotiate_disabled: bool,
    pub renegotiate_bytes: u64,
    pub renegotiate_packets: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenVpnPushDnsServer {
    pub priority: i64,
    pub addresses: Vec<String>,
    pub resolve_domains: Vec<String>,
    pub dnssec: String,
    pub transport: String,
    pub sni: String,
}

/// `option/openconnect.go` OpenConnectEndpointOptions (subset).
#[derive(Debug, Clone, Default)]
pub struct OpenConnectOptions {
    pub common: VpnCommon,
    pub server: String,
    pub flavor: String,
    pub username: String,
    pub password: String,
    pub auth_group: String,
    pub cookie: String,
    pub reported_os: String,
    pub user_agent: String,
    pub version: String,
    pub local_hostname: String,
    pub no_udp: bool,
    pub dtls_local_port: u16,
    pub compression_disabled: bool,
    pub ipv6_disabled: bool,
    pub tcp_keep_alive_enabled: bool,
    pub base_mtu: u32,
    pub dpd_interval: Option<String>,
    pub tls_insecure: bool,
    pub tls_server_name: String,
    pub tls_peer_fingerprint: Vec<String>,
    pub tls_certificate_authority: Vec<String>,
    pub tls_certificate_authority_path: String,
    pub tls_client_certificate: Vec<String>,
    pub tls_client_certificate_path: String,
    pub tls_client_key: Vec<String>,
    pub tls_client_key_path: String,
    pub token_mode: String,
    pub token_secret: String,
    pub token_secret_path: String,
    pub token_pin: String,
    pub token_password: String,
    pub token_device_id: String,
    pub token_counter: u64,
    pub mobile_platform_version: String,
    pub mobile_device_type: String,
    pub mobile_device_unique_id: String,
    pub csd_wrapper_path: String,
    pub hip_wrapper_path: String,
    pub tncc_wrapper_path: String,
    pub tncc_device_id: String,
    pub tncc_user_agent: String,
    pub tncc_machine_identification_enabled: bool,
    pub tncc_certificates: Vec<String>,
    pub fortinet_hostcheck: String,
    pub fortinet_check_virtual_desktop: String,
    pub form_entries: Vec<OpenConnectFormEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenConnectFormEntry {
    pub form_id: String,
    pub submission_key: String,
    pub name: String,
    pub value: String,
    pub promote: bool,
}

/// `option/ikev2.go` IKEv2ClientEndpointOptions (subset).
#[derive(Debug, Clone, Default)]
pub struct IkeV2ClientOptions {
    pub common: VpnCommon,
    pub server: String,
    pub server_port: u16,
    pub ike_proposals: Vec<String>,
    pub esp_proposals: Vec<String>,
    pub dpd_interval: Option<String>,
    pub ike_lifetime: Option<String>,
    pub child_lifetime: Option<String>,
    pub transport: String,
    pub nat_traversal_port: u16,
    /// "" | "preferred" | "required": RFC 9370 ADDKE1
    /// ML-KEM-768 additional key exchange.
    pub post_quantum: String,
    /// RFC 8229 TCP encapsulation fallback when UDP
    /// IKE_SA_INIT gets no response.
    pub tcp_fallback: bool,
    pub tcp_fallback_port: u16,
    pub local_id: String,
    pub remote_id: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub pre_shared_key: String,
    pub username: String,
    pub password: String,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
    pub eap_tls: Option<IkeV2ClientEapTlsOptions>,
}

/// `option/ikev2.go` IKEv2ClientEAPTLSOptions.
#[derive(Debug, Clone, Default)]
pub struct IkeV2ClientEapTlsOptions {
    pub identity: String,
    pub server_name: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
}

/// `option/ikev2.go` IKEv2ServerEAPTLSOptions.
#[derive(Debug, Clone, Default)]
pub struct IkeV2ServerEapTlsOptions {
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
}

/// `option/ikev2.go` IKEv2ServerEndpointOptions (subset).
#[derive(Debug, Clone, Default)]
pub struct IkeV2ServerOptions {
    pub common: VpnCommon,
    pub listen: ListenOptions,
    pub ike_proposals: Vec<String>,
    pub esp_proposals: Vec<String>,
    pub dpd_interval: Option<String>,
    pub ike_lifetime: Option<String>,
    pub child_lifetime: Option<String>,
    pub nat_traversal_port: u16,
    pub post_quantum: String,
    /// RFC 8229 TCP encapsulation listener.
    pub tcp_encapsulation: bool,
    pub tcp_port: u16,
    pub local_id: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub key: Vec<String>,
    pub key_path: String,
    pub pre_shared_key: String,
    pub users: Vec<VpnUser>,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub eap_tls: Option<IkeV2ServerEapTlsOptions>,
    pub address: Vec<String>,
    pub advertise_routes: Vec<String>,
    pub dns: Vec<String>,
    /// RFC 8598 split DNS domains pushed to clients
    /// (INTERNAL_DNS_DOMAIN).
    pub split_dns_domains: Vec<String>,
}

/// `option/sstp.go` SSTPClientEAPTLSOptions: inner EAP-TLS
/// credentials (protocol/sstp/tls.go clientEAPTLS). Parsed
/// and validated; EAP-TLS/PEAP authentication itself is
/// unimplemented (explicit start error when it is the only
/// configured method, see endpoint sstp module).
#[derive(Debug, Clone, Default)]
pub struct SstpClientEapTlsOptions {
    pub server_name: String,
    pub insecure: bool,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
}

/// `option/sstp.go` SSTPServerEAPTLSOptions: client CA
/// certificates for EAP-TLS (protocol/sstp/tls.go
/// serverClientCAs; missing client certificate is an error
/// upstream when `eap_tls` is present).
#[derive(Debug, Clone, Default)]
pub struct SstpServerEapTlsOptions {
    pub client_certificate: Vec<String>,
    pub client_certificate_path: Vec<String>,
}

/// `option/sstp.go` SSTPClientEndpointOptions (beta.4;
/// shared SSTPEndpointOptions device fields in `common`,
/// incl. `auth_methods` / `mppe`). PPP authentication
/// methods accepted from the server; empty defaults to
/// eap-mschapv2, mschapv2, pap (strongest first). Official
/// enum: mschapv2, eap-mschapv2, peap, mschap, chap, pap,
/// eap-tls, eap-md5 — peap/eap-tls are parsed but
/// unimplemented (explicit start error if no implemented
/// method remains). `host` overrides the HTTPS Host header,
/// `identity` is the EAP identity (defaults to username).
/// `address` is a non-official superset retained for
/// compatibility: it optionally requests static IPv4/IPv6
/// prefixes in IPCP/IPv6CP instead of pure server
/// assignment. TLS defaults to enabled (SSTP is PPP over
/// HTTPS, port 443); `tls.enabled=false` is rejected at
/// start because crypto binding needs the server
/// certificate.
#[derive(Debug, Clone, Default)]
pub struct SstpClientOptions {
    pub common: VpnCommon,
    pub server: String,
    /// 0 = 443 (HTTPS default).
    pub server_port: u16,
    pub host: String,
    pub username: String,
    pub password: String,
    pub identity: String,
    pub auth_methods: Vec<String>,
    pub mppe: bool,
    pub eap_tls: Option<SstpClientEapTlsOptions>,
    pub tls: Option<TlsOptions>,
    pub address: Vec<String>,
}

/// `option/sstp.go` SSTPServerEndpointOptions (beta.4).
/// `address` prefixes: first host is the server/gateway
/// address, the rest of each prefix is the client pool
/// (per-user reserved addresses via `users[].address`, like
/// the other VPN servers). `dns` / `wins` resolvers are
/// pushed in IPCP (options 129/131 and 130/132).
/// `search_domains` is parsed and validated but its
/// DHCP-Inform push is unimplemented (explicit start
/// error). The first implemented `auth_methods` entry is
/// offered in LCP (default eap-mschapv2); peap/eap-tls are
/// parsed but unimplemented.
#[derive(Debug, Clone, Default)]
pub struct SstpServerOptions {
    pub common: VpnCommon,
    pub listen: ListenOptions,
    pub users: Vec<VpnUser>,
    pub auth_methods: Vec<String>,
    pub mppe: bool,
    pub tls: Option<InboundTlsOptions>,
    pub address: Vec<String>,
    pub advertise_routes: Vec<String>,
    pub dns: Vec<String>,
    pub search_domains: Vec<String>,
    pub wins: Vec<String>,
    pub eap_tls: Option<SstpServerEapTlsOptions>,
}

/// `option/tailscale.go` TailscaleEndpointOptions. Runtime:
/// the Go tsnet sidecar loaded on demand by the endpoint crate
/// (`crates/endpoint/src/tailscale.rs`, `crates/endpoint/tsnet-go/`).
#[derive(Debug, Clone, Default)]
pub struct TailscaleOptions {
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub state_directory: String,
    pub auth_key: String,
    pub control_url: String,
    pub ephemeral: bool,
    pub hostname: String,
    pub accept_routes: bool,
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub advertise_routes: Vec<String>,
    pub advertise_exit_node: bool,
    pub advertise_tags: Vec<String>,
    pub listen_port: u16,
    /// Peer relay server UDP port (`relay_server_port`); None =
    /// relay server disabled, Some(0) = random port upstream.
    pub relay_server_port: Option<u16>,
    pub relay_server_static_endpoints: Vec<String>,
    pub system_interface: bool,
    pub system_interface_name: String,
    pub system_interface_mtu: u32,
    pub udp_timeout: Option<String>,
    pub taildrop_directory: String,
    pub on_demand: bool,
    pub system_interface_gso: Option<bool>,
    pub ssh_server_enabled: bool,
    pub ssh_disable_pty: bool,
    pub ssh_disable_sftp: bool,
    pub ssh_disable_forwarding: bool,
}

fn vpn_problems(
    obj: &Map<String, Value>,
    what: &str,
    allowed: &[&str],
    unimpl: &[&str],
) -> Vec<String> {
    let mut problems = Vec::new();
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    for key in unimpl.iter().chain(DIALER_UNIMPL.iter()) {
        if obj.get(*key).is_some_and(|v| {
            !v.is_null()
                && v != &Value::Bool(false)
                && v != &Value::String(String::new())
                && v != &Value::Array(Vec::new())
                && v != &Value::Object(Map::new())
                && v.as_u64() != Some(0)
        }) {
            problems.push(format!("{what} endpoint: unimplemented field: {key}"));
        }
    }
    problems
}

fn vpn_enum(problems: &mut Vec<String>, what: &str, key: &str, value: &str, allowed: &[&str]) {
    if !allowed.contains(&value) {
        problems.push(format!("{what} endpoint: {key}: unknown value: {value}"));
    }
}

fn vpn_prefixes(problems: &mut Vec<String>, what: &str, key: &str, values: &[String]) {
    for value in values {
        if parse_cidr(value).is_none() {
            problems.push(format!("{what} endpoint: invalid {key} prefix: {value}"));
        }
    }
}

fn vpn_duration(
    obj: &Map<String, Value>,
    problems: &mut Vec<String>,
    what: &str,
    key: &str,
) -> Option<String> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(Value::Number(n)) if n.as_i64().is_some_and(|s| s >= 0) => {
            Some(format!("{}s", n.as_i64().unwrap()))
        }
        Some(_) => {
            problems.push(format!("{what} endpoint: invalid {key}"));
            None
        }
    }
}

/// Device fields shared by client and server endpoints
/// (MASQUE/OpenVPN/IKEv2EndpointOptions in option/*.go).
const VPN_DEVICE_KEYS: &[&str] = &[
    "tcp_congestion_control",
    "gso",
    "inner_domain_resolver",
    "system",
    "name",
    "mtu",
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
];

/// Client-only common fields: DialerOptions detour/
/// domain_resolver plus udp_timeout/on_demand. Server endpoints
/// embed ListenOptions instead (its udp_timeout/detour are
/// listen fields) and must not accept these (EP3).
const VPN_CLIENT_KEYS: &[&str] = &["udp_timeout", "on_demand", "detour", "domain_resolver"];

/// option/tcp_congestion.go + device gso/inner_domain_resolver
/// parsing shared by wireguard and the VPN endpoints. Explicit
/// empty tcp_congestion_control is an error upstream
/// (UnmarshalJSON), as is a non-bool gso.
#[allow(clippy::too_many_arguments)]
fn parse_device_common(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
    tcp_congestion_control: &mut String,
    gso: &mut Option<bool>,
    inner_domain_resolver: &mut Option<DomainResolver>,
) {
    if let Some(value) = obj.get("tcp_congestion_control").filter(|v| !v.is_null()) {
        match value.as_str() {
            Some("") => {
                problems.push("tcp_congestion_control must be a nonempty algorithm name".into())
            }
            Some(v @ ("reno" | "cubic" | "bbr")) => {
                *tcp_congestion_control = v.to_string();
            }
            Some(other) => problems.push(format!("unknown tcp_congestion_control: \"{other}\"")),
            None => problems.push(format!(
                "{what} endpoint: tcp_congestion_control must be a string"
            )),
        }
    }
    if let Some(value) = obj.get("gso").filter(|v| !v.is_null()) {
        match value.as_bool() {
            Some(v) => *gso = Some(v),
            None => problems.push(format!("{what} endpoint: gso must be a bool")),
        }
    }
    if let Some(value) = obj.get("inner_domain_resolver") {
        if !value.is_null() {
            let wrapper: Map<String, Value> = [("domain_resolver".to_string(), value.clone())]
                .into_iter()
                .collect();
            match opt_resolver(&wrapper) {
                Ok(resolver) => *inner_domain_resolver = resolver,
                Err(e) => problems.push(format!("inner domain resolver: {e}")),
            }
        }
    }
}

/// option/h3_congestion.go validation: explicit values must be
/// nonempty, known, and require HTTP/3 among `versions`.
fn validate_h3_congestion(
    obj: &Map<String, Value>,
    what: &str,
    versions: &[i64],
    problems: &mut Vec<String>,
) -> String {
    let Some(value) = obj.get("h3_congestion_control").filter(|v| !v.is_null()) else {
        return String::new();
    };
    match value.as_str() {
        Some("") => {
            problems.push("h3_congestion_control must be a nonempty algorithm name".into());
            String::new()
        }
        Some(v @ ("new_reno" | "cubic" | "bbr" | "none")) => {
            if !versions.contains(&3) {
                problems.push("h3_congestion_control requires HTTP version 3".into());
            }
            v.to_string()
        }
        Some(other) => {
            problems.push(format!("unknown h3_congestion_control: \"{other}\""));
            String::new()
        }
        None => {
            problems.push(format!(
                "{what} endpoint: h3_congestion_control must be a string"
            ));
            String::new()
        }
    }
}

fn parse_vpn_common(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
    server: bool,
) -> VpnCommon {
    let mut common = VpnCommon {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        // Server endpoints have no on_demand/detour/
        // domain_resolver of their own (ListenOptions detour is
        // parsed separately); those keys are unknown fields
        // there and rejected by the allowed-key check.
        on_demand: !server && get_bool(obj, "on_demand"),
        detour: if server {
            None
        } else {
            get_str(obj, "detour").filter(|d| !d.is_empty())
        },
        ..Default::default()
    };
    parse_device_common(
        obj,
        what,
        problems,
        &mut common.tcp_congestion_control,
        &mut common.gso,
        &mut common.inner_domain_resolver,
    );
    common.mtu = match obj.get("mtu") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push(format!("{what} endpoint: mtu must be an unsigned integer"));
                0
            }),
    };
    common.udp_nat_max = match obj.get("udp_nat_max") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push(format!(
                    "{what} endpoint: udp_nat_max must be an unsigned integer"
                ));
                0
            }),
    };
    for (key, value) in [
        ("udp_mapping", &common.udp_mapping),
        ("udp_filtering", &common.udp_filtering),
    ] {
        vpn_enum(
            problems,
            what,
            key,
            value,
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        );
    }
    // udp_timeout: client field, or ListenOptions field on
    // servers (same JSON key, same NAT semantics).
    common.udp_timeout = vpn_duration(obj, problems, what, "udp_timeout");
    if !server {
        common.domain_resolver = match opt_resolver(obj) {
            Ok(r) => r,
            Err(e) => {
                problems.push(e.to_string());
                None
            }
        };
    }
    common
}

fn parse_vpn_users(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Vec<VpnUser> {
    let mut users = Vec::new();
    if let Some(values) = obj.get("users").filter(|v| !v.is_null()) {
        match values.as_array() {
            None => problems.push(format!("{what} endpoint: users must be an array")),
            Some(values) => {
                for (i, value) in values.iter().enumerate() {
                    match value.as_object() {
                        None => {
                            problems.push(format!("{what} endpoint: users[{i}] must be an object"))
                        }
                        Some(user) => {
                            for key in user.keys() {
                                if !matches!(key.as_str(), "username" | "password" | "address") {
                                    problems.push(format!(
                                        "{what} endpoint: users[{i}]: unknown field: {key}"
                                    ));
                                }
                            }
                            // option/vpn.go VPNServerUser.address:
                            // Listable[netip.Prefix]. A bare IP is
                            // also accepted as a host prefix (the
                            // pre-beta.4 masque/sstp extension
                            // form); stored normalized "ip/bits",
                            // unmasked prefixes kept as written so
                            // BuildVPNAddressPools reports them.
                            let mut address = Vec::new();
                            for value in get_str_list(user, "address") {
                                match value.split_once('/') {
                                    Some((addr, bits)) => {
                                        let parsed = if common::valid_prefix_bits(bits) {
                                            addr.parse::<std::net::IpAddr>()
                                                .ok()
                                                .zip(bits.parse::<u8>().ok())
                                        } else {
                                            None
                                        };
                                        match parsed {
                                            Some((ip, bits))
                                                if bits
                                                    <= if ip.is_ipv4() { 32 } else { 128 } =>
                                            {
                                                address.push(format!("{ip}/{bits}"))
                                            }
                                            _ => problems.push(format!(
                                                "{what} endpoint: users[{i}]: invalid address prefix: {value}"
                                            )),
                                        }
                                    }
                                    None => match value.parse::<std::net::IpAddr>() {
                                        Ok(ip) => address.push(format!(
                                            "{ip}/{}",
                                            if ip.is_ipv4() { 32 } else { 128 }
                                        )),
                                        Err(_) => problems.push(format!(
                                            "{what} endpoint: users[{i}]: invalid address: {value}"
                                        )),
                                    },
                                }
                            }
                            users.push(VpnUser {
                                username: get_str(user, "username").unwrap_or_default(),
                                password: get_str(user, "password").unwrap_or_default(),
                                address,
                            });
                        }
                    }
                }
            }
        }
    }
    users
}

/// 128: nested endpoint objects/arrays of the wrong JSON type
/// are decode errors, never silently skipped. JSON null is
/// the unset pointer/slice value (126).
fn nested_obj<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<&'a Map<String, Value>> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            problems.push(format!("{what} endpoint: {key} must be an object"));
            None
        }
    }
}

fn nested_arr<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<&'a Vec<Value>> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => Some(items),
        Some(_) => {
            problems.push(format!("{what} endpoint: {key} must be an array"));
            None
        }
    }
}

fn strict_u64(obj: &Map<String, Value>, key: &str, what: &str, problems: &mut Vec<String>) -> u64 {
    match get_u64_opt(obj, key, what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    }
}

fn strict_u32(obj: &Map<String, Value>, key: &str, what: &str, problems: &mut Vec<String>) -> u32 {
    match get_u32_opt(obj, key, what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    }
}

fn finish<T>(problems: Vec<String>, value: T) -> Result<T, ConfigError> {
    if problems.is_empty() {
        Ok(value)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

pub(crate) fn parse_masque_client(
    obj: &Map<String, Value>,
) -> Result<MasqueClientOptions, ConfigError> {
    let what = "masque-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "username",
        "password",
        "tls",
        "protocol",
        "path",
        "headers",
        "version",
        "disable_version_fallback",
        "http2_connect_mode",
        "capsule_include_context_id",
        "address",
        "address_mode",
        "advertise_routes",
        "connection_rotation_interval",
        "warp",
        "h3_congestion_control",
    ];
    // QUICOptions flattened (option/http.go); which subset is
    // accepted depends on the HTTP version (checked below).
    allowed.extend(QUIC_KEYS);
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = MasqueClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        protocol: get_str(obj, "protocol").unwrap_or_default(),
        path: get_str(obj, "path").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        ..Default::default()
    };
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    if out.server_port == 0 {
        problems.push(format!("{what} endpoint: missing server_port"));
    }
    out.version = match get_i64_opt(obj, "version", what) {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            problems.push(e.to_string());
            0
        }
    };
    if ![0, 1, 2, 3].contains(&out.version) {
        problems.push(format!(
            "{what} endpoint: version: unknown value: {}",
            out.version
        ));
    }
    if !out.protocol.is_empty() && !matches!(out.protocol.as_str(), "connect-ip" | "cf-connect-ip")
    {
        problems.push(format!(
            "{what} endpoint: unknown protocol: {}",
            out.protocol
        ));
    }
    out.disable_version_fallback = get_bool(obj, "disable_version_fallback");
    out.http2_connect_mode = get_str(obj, "http2_connect_mode").unwrap_or_default();
    if !matches!(out.http2_connect_mode.as_str(), "" | "extended" | "plain") {
        problems.push(format!(
            "{what} endpoint: unknown http2_connect_mode: {}",
            out.http2_connect_mode
        ));
    }
    out.capsule_include_context_id = match get_bool_opt(obj, "capsule_include_context_id", what) {
        Ok(v) => v,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    out.address_mode = get_str(obj, "address_mode").unwrap_or_default();
    if !matches!(out.address_mode.as_str(), "" | "static" | "request") {
        problems.push(format!("unknown address_mode: {}", out.address_mode));
    }
    if !out.address_mode.is_empty() && out.address.is_empty() {
        problems.push("address_mode requires address".into());
    }
    // Flattened HTTP2/QUIC tuning (option/http.go
    // unmarshalHTTPVersionOptions): version 1 accepts none,
    // version 2 the HTTP2 subset, version 0/3 all QUICOptions.
    let resolved_version = if out.version == 0 { 3 } else { out.version };
    for key in QUIC_KEYS {
        if obj.get(*key).is_none() {
            continue;
        }
        let quic_only = matches!(*key, "initial_packet_size" | "disable_path_mtu_discovery");
        if resolved_version == 1 || (resolved_version == 2 && quic_only) {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    match parse_quic(obj, what) {
        Ok(quic) => out.quic = quic,
        Err(e) => problems.push(e.to_string()),
    }
    match crate::parse_duration_field(obj, "connection_rotation_interval", what) {
        Ok(value) => out.connection_rotation_interval = value,
        Err(e) => problems.push(e.to_string()),
    }
    // option/masque.go UnmarshalJSONContext runs
    // unmarshalVersionOptions with ResolvedVersion (0 -> 3):
    // version 1 rejects a non-zero rotation interval.
    if resolved_version == 1
        && out
            .connection_rotation_interval
            .as_deref()
            .is_some_and(crate::duration_is_nonzero)
    {
        problems.push("connection_rotation_interval requires HTTP/2 or HTTP/3".into());
    }
    out.h3_congestion_control =
        validate_h3_congestion(obj, what, &[resolved_version], &mut problems);
    if let Some(warp) = nested_obj(obj, "warp", what, &mut problems) {
        check_keys(
            warp,
            &["enabled", "private_key", "peer_public_key"],
            "masque-client.warp",
        )?;
        let warp = MasqueWarpOptions {
            enabled: get_bool(warp, "enabled"),
            private_key: get_str(warp, "private_key").unwrap_or_default(),
            peer_public_key: get_str(warp, "peer_public_key").unwrap_or_default(),
        };
        if warp.enabled {
            let version = if out.version == 0 { 3 } else { out.version };
            if version != 2 && version != 3 {
                problems.push("warp only supports HTTP version 2 or 3".into());
            }
            if out.address.is_empty() {
                problems.push("warp requires address".into());
            }
            if warp.private_key.trim().is_empty() {
                problems.push("warp requires private_key".into());
            }
            if !out.protocol.is_empty() {
                problems.push("warp does not support protocol".into());
            }
            if !out.http2_connect_mode.is_empty() {
                problems.push("warp does not support http2_connect_mode".into());
            }
            if out.capsule_include_context_id.is_some() {
                problems.push("warp does not support capsule_include_context_id".into());
            }
            if !out.address_mode.is_empty() {
                problems.push("warp does not support address_mode".into());
            }
        }
        out.warp = Some(warp);
    }
    match parse_headers(obj, what) {
        Ok(headers) => out.headers = headers,
        Err(e) => problems.push(e.to_string()),
    }
    match parse_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    finish(problems, out)
}

pub(crate) fn parse_masque_server(
    obj: &Map<String, Value>,
) -> Result<MasqueServerOptions, ConfigError> {
    let what = "masque-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "users",
        "version",
        "tls",
        "path",
        "address",
        "advertise_routes",
        "h3_congestion_control",
    ];
    allowed.extend(QUIC_KEYS);
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = MasqueServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        users: parse_vpn_users(obj, what, &mut problems),
        path: get_str(obj, "path").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        ..Default::default()
    };
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    match parse_inbound_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    out.versions = match obj.get("version") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(v) => vec![v],
            None => {
                problems.push(format!("{what} endpoint: version must be an integer"));
                Vec::new()
            }
        },
        Some(Value::Array(values)) => {
            let mut versions = Vec::new();
            for value in values {
                match value.as_i64() {
                    Some(v) => versions.push(v),
                    None => problems.push(format!("{what} endpoint: version must be integers")),
                }
            }
            versions
        }
        Some(_) => {
            problems.push(format!(
                "{what} endpoint: version must be a number or array"
            ));
            Vec::new()
        }
    };
    for version in &out.versions {
        if ![1, 2, 3].contains(version) {
            problems.push(format!(
                "{what} endpoint: version: unknown value: {version}"
            ));
        }
    }
    // Versions() default is [1, 2, 3] (option/masque.go).
    let versions: Vec<i64> = if out.versions.is_empty() {
        vec![1, 2, 3]
    } else {
        out.versions.clone()
    };
    for key in QUIC_KEYS {
        if obj.get(*key).is_none() {
            continue;
        }
        let quic_only = matches!(*key, "initial_packet_size" | "disable_path_mtu_discovery");
        if !versions.contains(&2) && !versions.contains(&3) || (quic_only && !versions.contains(&3))
        {
            problems.push(format!("{what} endpoint: unknown field: {key}"));
        }
    }
    match parse_quic(obj, what) {
        Ok(quic) => out.quic = quic,
        Err(e) => problems.push(e.to_string()),
    }
    out.h3_congestion_control = validate_h3_congestion(obj, what, &versions, &mut problems);
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    finish(problems, out)
}

const OPENVPN_CIPHERS: &[&str] = &[
    "",
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "none",
];

fn parse_openvpn_tls(
    obj: &Map<String, Value>,
    what: &str,
    server: bool,
    problems: &mut Vec<String>,
) -> Option<OpenVpnTlsOptions> {
    let tls = obj.get("tls").filter(|v| !v.is_null())?;
    let Some(tls) = tls.as_object() else {
        problems.push(format!("{what} endpoint: tls must be an object"));
        return None;
    };
    let allowed: &[&str] = if server {
        &[
            "certificate",
            "certificate_path",
            "key",
            "key_path",
            "client_certificate",
            "client_certificate_path",
            "verify_client_certificate",
            "client_name",
            "client_name_type",
            "peer_fingerprint",
            "crl_path",
            "remote_certificate_ku",
            "remote_certificate_eku",
            "remote_certificate_tls",
            "certificate_profile",
            "ns_certificate_type",
            "version_min",
            "version_max",
            "cipher",
            "groups",
            "control_wrap",
        ]
    } else {
        &[
            "server_name",
            "server_name_type",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "peer_fingerprint",
            "crl_path",
            "remote_certificate_ku",
            "remote_certificate_eku",
            "remote_certificate_tls",
            "certificate_profile",
            "ns_certificate_type",
            "version_min",
            "version_max",
            "cipher",
            "groups",
            "control_wrap",
        ]
    };
    for key in tls.keys() {
        if !allowed.contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: tls: unknown field: {key}"));
        }
    }
    for key in [
        "server_name_type",
        "verify_client_certificate",
        "client_name",
        "client_name_type",
        "crl_path",
        "remote_certificate_ku",
        "remote_certificate_eku",
        "remote_certificate_tls",
        "certificate_profile",
        "ns_certificate_type",
        "version_min",
        "version_max",
        "cipher",
        "groups",
    ] {
        if tls.get(key).is_some_and(|v| {
            !v.is_null() && v != &Value::String(String::new()) && v != &Value::Array(Vec::new())
        }) {
            problems.push(format!("{what} endpoint: unimplemented field: tls.{key}"));
        }
    }
    let mut out = OpenVpnTlsOptions {
        server_name: get_str(tls, "server_name").unwrap_or_default(),
        certificate: get_str_list(tls, "certificate"),
        certificate_path: get_str(tls, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(tls, "client_certificate"),
        client_certificate_path: get_str(tls, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(tls, "client_key"),
        client_key_path: get_str(tls, "client_key_path").unwrap_or_default(),
        key: get_str_list(tls, "key"),
        key_path: get_str(tls, "key_path").unwrap_or_default(),
        peer_fingerprint: get_str_list(tls, "peer_fingerprint"),
        ..Default::default()
    };
    if let Some(wrap) = tls.get("control_wrap").filter(|v| !v.is_null()) {
        match wrap.as_object() {
            None => problems.push(format!(
                "{what} endpoint: tls.control_wrap must be an object"
            )),
            Some(wrap) => {
                for key in wrap.keys() {
                    if !["type", "key", "key_path", "direction", "force_cookie"]
                        .contains(&key.as_str())
                    {
                        problems.push(format!(
                            "{what} endpoint: tls.control_wrap: unknown field: {key}"
                        ));
                    }
                }
                if get_bool(wrap, "force_cookie") {
                    problems.push(format!(
                        "{what} endpoint: unimplemented field: tls.control_wrap.force_cookie"
                    ));
                }
                out.control_wrap_type = get_str(wrap, "type").unwrap_or_default();
                out.control_wrap_key = get_str_list(wrap, "key");
                out.control_wrap_key_path = get_str(wrap, "key_path").unwrap_or_default();
                out.control_wrap_direction = get_str(wrap, "direction").unwrap_or_default();
                vpn_enum(
                    problems,
                    what,
                    "tls.control_wrap.type",
                    &out.control_wrap_type,
                    &["", "tls_auth", "tls_crypt", "tls_crypt_v2"],
                );
                vpn_enum(
                    problems,
                    what,
                    "tls.control_wrap.direction",
                    &out.control_wrap_direction,
                    &["", "server", "client"],
                );
            }
        }
    }
    Some(out)
}

pub(crate) fn parse_openvpn_client(
    obj: &Map<String, Value>,
) -> Result<OpenVpnClientOptions, ConfigError> {
    let what = "openvpn-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "mode",
        "network",
        "servers",
        "remote_random",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "username",
        "password",
        "auth_retry",
        "static_challenge",
        "static_challenge_echo",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "fragment",
        "replay_window",
        "replay_window_time",
        "compression",
        "compression_lzo",
        "allow_compression",
        "route_no_pull",
        "pull_filters",
        "routes",
        "route_gateway",
        "route_metric",
        "redirect_gateway",
        "redirect_gateway_flags",
        "redirect_private",
        "block_ipv6",
        "ping_interval",
        "ping_restart",
        "ping_restart_disabled",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "tls_timeout",
        "handshake_window",
        "explicit_exit_notify",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "peer_address_ipv6",
            "topology",
            "auth_retry",
            "data_ciphers_fallback",
            "mss_fix",
            "mss_fix_disabled",
            "mss_fix_mode",
            "fragment",
            "replay_window",
            "replay_window_time",
            "compression",
            "compression_lzo",
            "allow_compression",
            "pull_filters",
            "routes",
            "route_gateway",
            "route_metric",
            "redirect_gateway",
            "redirect_gateway_flags",
            "redirect_private",
            "block_ipv6",
            "ping_restart",
            "ping_restart_disabled",
            "tls_timeout",
            "handshake_window",
            "explicit_exit_notify",
        ],
    );
    let mut out = OpenVpnClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        remote_random: get_bool(obj, "remote_random"),
        route_no_pull: get_bool(obj, "route_no_pull"),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        mode: get_str(obj, "mode").unwrap_or_default(),
        network: get_str(obj, "network").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        peer_address: get_str(obj, "peer_address").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        static_challenge: get_str(obj, "static_challenge").unwrap_or_default(),
        static_challenge_echo: get_bool(obj, "static_challenge_echo"),
        password: get_str(obj, "password").unwrap_or_default(),
        static_key: get_str_list(obj, "static_key"),
        static_key_path: get_str(obj, "static_key_path").unwrap_or_default(),
        key_direction: get_str(obj, "key_direction").unwrap_or_default(),
        cipher: get_str(obj, "cipher").unwrap_or_default(),
        data_ciphers: get_str_list(obj, "data_ciphers"),
        auth: get_str(obj, "auth").unwrap_or_default(),
        ..Default::default()
    };
    out.ping_interval = vpn_duration(obj, &mut problems, what, "ping_interval");
    out.renegotiate_interval = vpn_duration(obj, &mut problems, what, "renegotiate_interval");
    out.renegotiate_disabled = get_bool(obj, "renegotiate_disabled");
    out.renegotiate_bytes = strict_u64(obj, "renegotiate_bytes", what, &mut problems);
    out.renegotiate_packets = strict_u64(obj, "renegotiate_packets", what, &mut problems);
    out.tls = parse_openvpn_tls(obj, what, false, &mut problems);
    // servers[] remotes (option/openvpn.go OpenVPNRemoteOptions:
    // ServerOptions + network). The top-level server/server_port
    // is the first remote when set.
    if let Some(servers) = obj.get("servers").filter(|v| !v.is_null()) {
        match servers.as_array() {
            None => problems.push(format!("{what} endpoint: servers must be an array")),
            Some(servers) => {
                for (i, server) in servers.iter().enumerate() {
                    match server.as_object() {
                        None => problems
                            .push(format!("{what} endpoint: servers[{i}] must be an object")),
                        Some(server) => {
                            for key in server.keys() {
                                if !["server", "server_port", "network"].contains(&key.as_str()) {
                                    problems.push(format!(
                                        "{what} endpoint: servers[{i}]: unknown field: {key}"
                                    ));
                                }
                            }
                            let remote = OpenVpnRemote {
                                server: get_str(server, "server").unwrap_or_default(),
                                server_port: get_u16(server, "server_port").unwrap_or(0),
                                network: get_str(server, "network").unwrap_or_default(),
                            };
                            if remote.server.is_empty() {
                                problems
                                    .push(format!("{what} endpoint: servers[{i}]: missing server"));
                            }
                            vpn_enum(
                                &mut problems,
                                what,
                                "servers.network",
                                &remote.network,
                                &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
                            );
                            out.servers.push(remote);
                        }
                    }
                }
            }
        }
    }
    if out.server.is_empty() && out.servers.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    vpn_enum(
        &mut problems,
        what,
        "mode",
        &out.mode,
        &["", "tls", "static_key"],
    );
    vpn_enum(
        &mut problems,
        what,
        "network",
        &out.network,
        &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
    );
    vpn_enum(
        &mut problems,
        what,
        "key_direction",
        &out.key_direction,
        &["", "server", "client"],
    );
    vpn_enum(&mut problems, what, "cipher", &out.cipher, OPENVPN_CIPHERS);
    for cipher in &out.data_ciphers {
        vpn_enum(&mut problems, what, "data_ciphers", cipher, OPENVPN_CIPHERS);
    }
    vpn_enum(
        &mut problems,
        what,
        "auth",
        &out.auth,
        &["", "SHA1", "SHA256", "SHA384", "SHA512", "none"],
    );
    vpn_prefixes(&mut problems, what, "address", &out.address);
    finish(problems, out)
}

pub(crate) fn parse_openvpn_server(
    obj: &Map<String, Value>,
) -> Result<OpenVpnServerOptions, ConfigError> {
    let what = "openvpn-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "mode",
        "network",
        "remote",
        "remote_port",
        "max_clients",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "duplicate_cn",
        "users",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "replay_window",
        "replay_window_time",
        "push",
        "ping_interval",
        "ping_restart",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "handshake_window",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "remote",
            "remote_port",
            "max_clients",
            "peer_address_ipv6",
            "topology",
            "duplicate_cn",
            "data_ciphers_fallback",
            "mss_fix",
            "mss_fix_disabled",
            "mss_fix_mode",
            "replay_window",
            "replay_window_time",
            "ping_interval",
            "ping_restart",
            "handshake_window",
        ],
    );
    let mut out = OpenVpnServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        mode: get_str(obj, "mode").unwrap_or_default(),
        network: get_str(obj, "network").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        peer_address: get_str(obj, "peer_address").unwrap_or_default(),
        users: parse_vpn_users(obj, what, &mut problems),
        static_key: get_str_list(obj, "static_key"),
        static_key_path: get_str(obj, "static_key_path").unwrap_or_default(),
        key_direction: get_str(obj, "key_direction").unwrap_or_default(),
        cipher: get_str(obj, "cipher").unwrap_or_default(),
        data_ciphers: get_str_list(obj, "data_ciphers"),
        auth: get_str(obj, "auth").unwrap_or_default(),
        ..Default::default()
    };
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    out.renegotiate_interval = vpn_duration(obj, &mut problems, what, "renegotiate_interval");
    out.renegotiate_disabled = get_bool(obj, "renegotiate_disabled");
    out.renegotiate_bytes = strict_u64(obj, "renegotiate_bytes", what, &mut problems);
    out.renegotiate_packets = strict_u64(obj, "renegotiate_packets", what, &mut problems);
    out.tls = parse_openvpn_tls(obj, what, true, &mut problems);
    if let Some(push) = obj.get("push").filter(|v| !v.is_null()) {
        match push.as_object() {
            None => problems.push(format!("{what} endpoint: push must be an object")),
            Some(push) => {
                for key in push.keys() {
                    if ![
                        "routes",
                        "dns",
                        "dns_servers",
                        "search_domains",
                        "dhcp_options",
                        "redirect_gateway",
                        "redirect_gateway_flags",
                        "block_outside_dns",
                        "ping_interval",
                        "ping_restart",
                    ]
                    .contains(&key.as_str())
                    {
                        problems.push(format!("{what} endpoint: push: unknown field: {key}"));
                    } else if !["routes", "dns", "dns_servers", "search_domains"]
                        .contains(&key.as_str())
                        && push.get(key).is_some_and(|v| {
                            !v.is_null()
                                && v != &Value::Bool(false)
                                && v != &Value::Array(Vec::new())
                        })
                    {
                        problems.push(format!("{what} endpoint: unimplemented field: push.{key}"));
                    }
                }
                out.push_routes = get_str_list(push, "routes");
                out.push_dns = get_str_list(push, "dns");
                out.push_search_domains = get_str_list(push, "search_domains");
                if let Some(servers) = push.get("dns_servers").filter(|v| !v.is_null()) {
                    match servers.as_array() {
                        None => problems.push(format!(
                            "{what} endpoint: push.dns_servers must be an array"
                        )),
                        Some(servers) => {
                            for (i, server) in servers.iter().enumerate() {
                                let Some(server) = server.as_object() else {
                                    problems.push(format!(
                                        "{what} endpoint: push.dns_servers[{i}] must be an object"
                                    ));
                                    continue;
                                };
                                check_keys(
                                    server,
                                    &[
                                        "priority",
                                        "addresses",
                                        "resolve_domains",
                                        "dnssec",
                                        "transport",
                                        "sni",
                                    ],
                                    "openvpn-server.push.dns_servers",
                                )?;
                                let entry = OpenVpnPushDnsServer {
                                    priority: match get_i64_opt(
                                        server,
                                        "priority",
                                        "openvpn-server.push.dns_servers",
                                    ) {
                                        Ok(v) => v.unwrap_or(0),
                                        Err(e) => {
                                            problems.push(e.to_string());
                                            0
                                        }
                                    },
                                    addresses: get_str_list(server, "addresses"),
                                    resolve_domains: get_str_list(server, "resolve_domains"),
                                    dnssec: get_str(server, "dnssec").unwrap_or_default(),
                                    transport: get_str(server, "transport").unwrap_or_default(),
                                    sni: get_str(server, "sni").unwrap_or_default(),
                                };
                                // option/openvpn.go
                                // OpenVPNPushDNSServerOptions enums;
                                // protocol/openvpn/server.go address
                                // validation (IP, or IP:port with a
                                // non-zero port).
                                vpn_enum(
                                    &mut problems,
                                    what,
                                    "push.dns_servers.dnssec",
                                    &entry.dnssec,
                                    &["", "yes", "optional", "no"],
                                );
                                vpn_enum(
                                    &mut problems,
                                    what,
                                    "push.dns_servers.transport",
                                    &entry.transport,
                                    &["", "plain", "dot", "doh"],
                                );
                                if entry.addresses.is_empty() {
                                    problems.push(format!(
                                        "{what} endpoint: push.dns_servers[{i}].addresses is required"
                                    ));
                                }
                                for (j, address) in entry.addresses.iter().enumerate() {
                                    let valid = address.parse::<std::net::IpAddr>().is_ok()
                                        || address
                                            .parse::<std::net::SocketAddr>()
                                            .is_ok_and(|addr| addr.port() != 0);
                                    if !valid {
                                        problems.push(format!(
                                            "{what} endpoint: invalid push.dns_servers[{i}].addresses[{j}]: {address}"
                                        ));
                                    }
                                }
                                out.push_dns_servers.push(entry);
                            }
                        }
                    }
                }
            }
        }
    }
    vpn_enum(
        &mut problems,
        what,
        "mode",
        &out.mode,
        &["", "tls", "static_key"],
    );
    vpn_enum(
        &mut problems,
        what,
        "network",
        &out.network,
        &["", "tcp", "udp"],
    );
    vpn_enum(
        &mut problems,
        what,
        "key_direction",
        &out.key_direction,
        &["", "server", "client"],
    );
    vpn_enum(&mut problems, what, "cipher", &out.cipher, OPENVPN_CIPHERS);
    for cipher in &out.data_ciphers {
        vpn_enum(&mut problems, what, "data_ciphers", cipher, OPENVPN_CIPHERS);
    }
    vpn_enum(
        &mut problems,
        what,
        "auth",
        &out.auth,
        &["", "SHA1", "SHA256", "SHA384", "SHA512", "none"],
    );
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    // D-11: protocol/openvpn/server.go validateServerAddresses:
    // at most one IPv4 and one IPv6 server address pool.
    let (mut v4_pools, mut v6_pools) = (0, 0);
    for address in &out.address {
        if let Some((addr, _)) = address.split_once('/') {
            match addr.parse::<std::net::IpAddr>() {
                Ok(ip) if ip.is_ipv4() => v4_pools += 1,
                Ok(_) => v6_pools += 1,
                Err(_) => {}
            }
        }
    }
    if v4_pools > 1 {
        problems.push("multiple IPv4 server address pools are not supported".into());
    }
    if v6_pools > 1 {
        problems.push("multiple IPv6 server address pools are not supported".into());
    }
    vpn_prefixes(&mut problems, what, "push.routes", &out.push_routes);
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}

pub(crate) fn parse_openconnect(
    obj: &Map<String, Value>,
) -> Result<OpenConnectOptions, ConfigError> {
    let what = "openconnect";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "flavor",
        "username",
        "password",
        "auth_group",
        "cookie",
        "token",
        "reported_os",
        "user_agent",
        "version",
        "local_hostname",
        "mobile",
        "csd",
        "hip",
        "tncc",
        "fortinet_host_check",
        "no_udp",
        "dtls_local_port",
        "compression_disabled",
        "compression_mode",
        "ipv6_disabled",
        "http_keepalive_disabled",
        "xml_post_disabled",
        "external_auth_disabled",
        "password_authentication_disabled",
        "tcp_keep_alive_enabled",
        "pfs",
        "base_mtu",
        "dpd_interval",
        "reconnect_timeout",
        "trojan_interval",
        "queue_length",
        "allow_insecure_crypto",
        "tls",
        "form_entries",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(
        obj,
        what,
        &allowed,
        &[
            "compression_mode",
            "http_keepalive_disabled",
            "xml_post_disabled",
            "external_auth_disabled",
            "password_authentication_disabled",
            "pfs",
            "reconnect_timeout",
            "trojan_interval",
            "queue_length",
            "allow_insecure_crypto",
        ],
    );
    let mut out = OpenConnectOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        flavor: get_str(obj, "flavor").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        auth_group: get_str(obj, "auth_group").unwrap_or_default(),
        cookie: get_str(obj, "cookie").unwrap_or_default(),
        reported_os: get_str(obj, "reported_os").unwrap_or_default(),
        user_agent: get_str(obj, "user_agent").unwrap_or_default(),
        version: get_str(obj, "version").unwrap_or_default(),
        local_hostname: get_str(obj, "local_hostname").unwrap_or_default(),
        no_udp: get_bool(obj, "no_udp"),
        dtls_local_port: get_u16(obj, "dtls_local_port").unwrap_or(0),
        compression_disabled: get_bool(obj, "compression_disabled"),
        ipv6_disabled: get_bool(obj, "ipv6_disabled"),
        tcp_keep_alive_enabled: get_bool(obj, "tcp_keep_alive_enabled"),
        ..Default::default()
    };
    out.base_mtu = strict_u32(obj, "base_mtu", what, &mut problems);
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    vpn_enum(
        &mut problems,
        what,
        "post_quantum",
        &get_str(obj, "post_quantum").unwrap_or_default(),
        &["", "preferred", "required"],
    );
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    vpn_enum(
        &mut problems,
        what,
        "flavor",
        &out.flavor,
        &["", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"],
    );
    vpn_enum(
        &mut problems,
        what,
        "compression_mode",
        &get_str(obj, "compression_mode").unwrap_or_default(),
        &["", "stateless", "all"],
    );
    if let Some(tls) = obj.get("tls").filter(|v| !v.is_null()) {
        match tls.as_object() {
            None => problems.push(format!("{what} endpoint: tls must be an object")),
            Some(tls) => {
                for key in tls.keys() {
                    if ![
                        "insecure",
                        "server_name",
                        "peer_fingerprint",
                        "system_trust_disabled",
                        "certificate_authority",
                        "certificate_authority_path",
                        "client_certificate",
                        "client_certificate_path",
                        "client_key",
                        "client_key_path",
                        "client_key_password",
                        "mca_certificate",
                        "mca_certificate_path",
                        "mca_key",
                        "mca_key_path",
                        "mca_key_password",
                    ]
                    .contains(&key.as_str())
                    {
                        problems.push(format!("{what} endpoint: tls: unknown field: {key}"));
                    }
                }
                for key in [
                    "system_trust_disabled",
                    "client_key_password",
                    "mca_certificate",
                    "mca_certificate_path",
                    "mca_key",
                    "mca_key_path",
                    "mca_key_password",
                ] {
                    if tls.get(key).is_some_and(|v| {
                        !v.is_null()
                            && v != &Value::Bool(false)
                            && v != &Value::String(String::new())
                            && v != &Value::Array(Vec::new())
                    }) {
                        problems.push(format!("{what} endpoint: unimplemented field: tls.{key}"));
                    }
                }
                out.tls_insecure = get_bool(tls, "insecure");
                out.tls_server_name = get_str(tls, "server_name").unwrap_or_default();
                out.tls_peer_fingerprint = get_str_list(tls, "peer_fingerprint");
                out.tls_certificate_authority = get_str_list(tls, "certificate_authority");
                out.tls_certificate_authority_path =
                    get_str(tls, "certificate_authority_path").unwrap_or_default();
                out.tls_client_certificate = get_str_list(tls, "client_certificate");
                out.tls_client_certificate_path =
                    get_str(tls, "client_certificate_path").unwrap_or_default();
                out.tls_client_key = get_str_list(tls, "client_key");
                out.tls_client_key_path = get_str(tls, "client_key_path").unwrap_or_default();
            }
        }
    }
    // Nested token/mobile/csd/hip/tncc/fortinet/form_entries
    // (option/openconnect.go).
    if let Some(token) = nested_obj(obj, "token", what, &mut problems) {
        check_keys(
            token,
            &[
                "mode",
                "secret",
                "secret_path",
                "pin",
                "password",
                "device_id",
                "counter",
            ],
            "openconnect.token",
        )?;
        out.token_mode = get_str(token, "mode").unwrap_or_default();
        if !matches!(
            out.token_mode.as_str(),
            "" | "totp" | "hotp" | "stoken" | "oidc"
        ) {
            problems.push(format!(
                "openconnect token: unknown mode: {}",
                out.token_mode
            ));
        }
        out.token_secret = get_str(token, "secret").unwrap_or_default();
        out.token_secret_path = get_str(token, "secret_path").unwrap_or_default();
        out.token_pin = get_str(token, "pin").unwrap_or_default();
        out.token_password = get_str(token, "password").unwrap_or_default();
        out.token_device_id = get_str(token, "device_id").unwrap_or_default();
        out.token_counter = strict_u64(token, "counter", "openconnect.token", &mut problems);
    }
    if let Some(mobile) = nested_obj(obj, "mobile", what, &mut problems) {
        check_keys(
            mobile,
            &["platform_version", "device_type", "device_unique_id"],
            "openconnect.mobile",
        )?;
        out.mobile_platform_version = get_str(mobile, "platform_version").unwrap_or_default();
        out.mobile_device_type = get_str(mobile, "device_type").unwrap_or_default();
        out.mobile_device_unique_id = get_str(mobile, "device_unique_id").unwrap_or_default();
    }
    if let Some(csd) = nested_obj(obj, "csd", what, &mut problems) {
        check_keys(csd, &["wrapper_path"], "openconnect.csd")?;
        out.csd_wrapper_path = get_str(csd, "wrapper_path").unwrap_or_default();
    }
    if let Some(hip) = nested_obj(obj, "hip", what, &mut problems) {
        check_keys(hip, &["wrapper_path"], "openconnect.hip")?;
        out.hip_wrapper_path = get_str(hip, "wrapper_path").unwrap_or_default();
    }
    if let Some(tncc) = nested_obj(obj, "tncc", what, &mut problems) {
        check_keys(
            tncc,
            &[
                "wrapper_path",
                "device_id",
                "user_agent",
                "machine_identification_enabled",
                "certificate_authority_path",
                "client_certificate",
                "client_certificate_path",
                "client_key",
                "client_key_path",
                "client_key_password",
                "mca_certificate",
                "mca_certificate_path",
                "mca_key",
                "mca_key_path",
                "mca_key_password",
                "certificates",
            ],
            "openconnect.tncc",
        )?;
        out.tncc_wrapper_path = get_str(tncc, "wrapper_path").unwrap_or_default();
        out.tncc_device_id = get_str(tncc, "device_id").unwrap_or_default();
        out.tncc_user_agent = get_str(tncc, "user_agent").unwrap_or_default();
        out.tncc_machine_identification_enabled = get_bool(tncc, "machine_identification_enabled");
        if let Some(certs) = nested_arr(tncc, "certificates", "openconnect.tncc", &mut problems) {
            for (i, cert) in certs.iter().enumerate() {
                match cert.as_object() {
                    Some(cert) => out.tncc_certificates.push(
                        get_str(cert, "certificate_path")
                            .or_else(|| get_str(cert, "certificate"))
                            .unwrap_or_default(),
                    ),
                    None if cert.is_null() => out.tncc_certificates.push(String::new()),
                    None => problems.push(format!(
                        "openconnect endpoint: tncc.certificates[{i}] must be an object"
                    )),
                }
            }
        }
    }
    if let Some(host_check) = nested_obj(obj, "fortinet_host_check", what, &mut problems) {
        check_keys(
            host_check,
            &["hostcheck", "check_virtual_desktop"],
            "openconnect.fortinet_host_check",
        )?;
        out.fortinet_hostcheck = get_str(host_check, "hostcheck").unwrap_or_default();
        out.fortinet_check_virtual_desktop =
            get_str(host_check, "check_virtual_desktop").unwrap_or_default();
    }
    if let Some(entries) = nested_arr(obj, "form_entries", what, &mut problems) {
        for (i, entry) in entries.iter().enumerate() {
            match entry.as_object() {
                Some(entry) => {
                    check_keys(
                        entry,
                        &["form_id", "submission_key", "name", "value", "promote"],
                        "openconnect.form_entries",
                    )?;
                    out.form_entries.push(OpenConnectFormEntry {
                        form_id: get_str(entry, "form_id").unwrap_or_default(),
                        submission_key: get_str(entry, "submission_key").unwrap_or_default(),
                        name: get_str(entry, "name").unwrap_or_default(),
                        value: get_str(entry, "value").unwrap_or_default(),
                        promote: get_bool(entry, "promote"),
                    });
                }
                None if entry.is_null() => out.form_entries.push(OpenConnectFormEntry {
                    form_id: String::new(),
                    submission_key: String::new(),
                    name: String::new(),
                    value: String::new(),
                    promote: false,
                }),
                None => problems.push(format!(
                    "openconnect endpoint: form_entries[{i}] must be an object"
                )),
            }
        }
    }
    finish(problems, out)
}

fn parse_ike_proposals(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let ike = get_str_list(obj, "ike_proposals");
    let esp = get_str_list(obj, "esp_proposals");
    let _ = (what, problems);
    (ike, esp)
}

fn parse_ikev2_client_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<IkeV2ClientEapTlsOptions> {
    let eap = obj.get("eap_tls").filter(|v| !v.is_null())?;
    let Some(eap) = eap.as_object() else {
        problems.push(format!("{what} endpoint: eap_tls must be an object"));
        return None;
    };
    for key in eap.keys() {
        if ![
            "identity",
            "server_name",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("{what} endpoint: eap_tls: unknown field: {key}"));
        }
    }
    Some(IkeV2ClientEapTlsOptions {
        identity: get_str(eap, "identity").unwrap_or_default(),
        server_name: get_str(eap, "server_name").unwrap_or_default(),
        certificate: get_str_list(eap, "certificate"),
        certificate_path: get_str(eap, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(eap, "client_key"),
        client_key_path: get_str(eap, "client_key_path").unwrap_or_default(),
    })
}

fn parse_ikev2_server_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<IkeV2ServerEapTlsOptions> {
    let eap = obj.get("eap_tls").filter(|v| !v.is_null())?;
    let Some(eap) = eap.as_object() else {
        problems.push(format!("{what} endpoint: eap_tls must be an object"));
        return None;
    };
    for key in eap.keys() {
        if !["client_certificate", "client_certificate_path"].contains(&key.as_str()) {
            problems.push(format!("{what} endpoint: eap_tls: unknown field: {key}"));
        }
    }
    Some(IkeV2ServerEapTlsOptions {
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
    })
}

pub(crate) fn parse_ikev2_client(
    obj: &Map<String, Value>,
) -> Result<IkeV2ClientOptions, ConfigError> {
    let what = "ikev2-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
        "transport",
        "nat_traversal_port",
        "tcp_fallback",
        "tcp_fallback_port",
        "local_id",
        "remote_id",
        "certificate",
        "certificate_path",
        "pre_shared_key",
        "username",
        "password",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "eap_tls",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let (ike_proposals, esp_proposals) = parse_ike_proposals(obj, what, &mut problems);
    let mut out = IkeV2ClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        ike_proposals,
        esp_proposals,
        transport: get_str(obj, "transport").unwrap_or_default(),
        nat_traversal_port: get_u16(obj, "nat_traversal_port").unwrap_or(0),
        post_quantum: get_str(obj, "post_quantum").unwrap_or_default(),
        tcp_fallback: get_bool(obj, "tcp_fallback"),
        tcp_fallback_port: get_u16(obj, "tcp_fallback_port").unwrap_or(0),
        local_id: get_str(obj, "local_id").unwrap_or_default(),
        remote_id: get_str(obj, "remote_id").unwrap_or_default(),
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str(obj, "certificate_path").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        client_certificate: get_str_list(obj, "client_certificate"),
        client_certificate_path: get_str(obj, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(obj, "client_key"),
        client_key_path: get_str(obj, "client_key_path").unwrap_or_default(),
        eap_tls: parse_ikev2_client_eap_tls(obj, what, &mut problems),
        ..Default::default()
    };
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    out.ike_lifetime = vpn_duration(obj, &mut problems, what, "ike_lifetime");
    out.child_lifetime = vpn_duration(obj, &mut problems, what, "child_lifetime");
    vpn_enum(
        &mut problems,
        what,
        "post_quantum",
        &get_str(obj, "post_quantum").unwrap_or_default(),
        &["", "preferred", "required"],
    );
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    vpn_enum(
        &mut problems,
        what,
        "transport",
        &out.transport,
        &["", "udp", "udp_encapsulation", "tcp"],
    );
    finish(problems, out)
}

pub(crate) fn parse_ikev2_server(
    obj: &Map<String, Value>,
) -> Result<IkeV2ServerOptions, ConfigError> {
    let what = "ikev2-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
        "nat_traversal_port",
        "tcp_encapsulation",
        "tcp_port",
        "local_id",
        "certificate",
        "certificate_path",
        "key",
        "key_path",
        "certificate_provider",
        "pre_shared_key",
        "users",
        "client_certificate",
        "client_certificate_path",
        "eap_tls",
        "address",
        "advertise_routes",
        "dns",
        "split_dns_domains",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &["certificate_provider"]);
    let (ike_proposals, esp_proposals) = parse_ike_proposals(obj, what, &mut problems);
    let mut out = IkeV2ServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        ike_proposals,
        esp_proposals,
        nat_traversal_port: get_u16(obj, "nat_traversal_port").unwrap_or(0),
        post_quantum: get_str(obj, "post_quantum").unwrap_or_default(),
        tcp_encapsulation: get_bool(obj, "tcp_encapsulation"),
        tcp_port: get_u16(obj, "tcp_port").unwrap_or(0),
        local_id: get_str(obj, "local_id").unwrap_or_default(),
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str(obj, "certificate_path").unwrap_or_default(),
        key: get_str_list(obj, "key"),
        key_path: get_str(obj, "key_path").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        users: parse_vpn_users(obj, what, &mut problems),
        client_certificate: get_str_list(obj, "client_certificate"),
        client_certificate_path: get_str(obj, "client_certificate_path").unwrap_or_default(),
        eap_tls: parse_ikev2_server_eap_tls(obj, what, &mut problems),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        dns: get_str_list(obj, "dns"),
        split_dns_domains: get_str_list(obj, "split_dns_domains"),
        ..Default::default()
    };
    out.dpd_interval = vpn_duration(obj, &mut problems, what, "dpd_interval");
    out.ike_lifetime = vpn_duration(obj, &mut problems, what, "ike_lifetime");
    out.child_lifetime = vpn_duration(obj, &mut problems, what, "child_lifetime");
    vpn_enum(
        &mut problems,
        what,
        "post_quantum",
        &get_str(obj, "post_quantum").unwrap_or_default(),
        &["", "preferred", "required"],
    );
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    for dns in &out.dns {
        if dns.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid dns address: {dns}"));
        }
    }
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}

/// option/sstp.go SSTPEndpointOptions.auth_methods (enum
/// mschapv2,eap-mschapv2,peap,mschap,chap,pap,eap-tls,
/// eap-md5). The pre-beta.4 non-official `authentication`
/// key is retained as a compatibility alias; specifying
/// both with different values is an error.
fn parse_sstp_auth_methods(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Vec<String> {
    let read = |key: &str, problems: &mut Vec<String>| -> Option<Vec<String>> {
        // Accept a single string or a list (badoption.Listable).
        match obj.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(vec![value.clone()]),
            Some(Value::Array(_)) => Some(get_str_list(obj, key)),
            Some(_) => {
                problems.push(format!(
                    "{what} endpoint: {key} must be a string or array of strings"
                ));
                Some(Vec::new())
            }
        }
    };
    let official = read("auth_methods", problems);
    let legacy = read("authentication", problems);
    let values = match (official, legacy) {
        (Some(official), Some(legacy)) => {
            if official != legacy {
                problems.push(format!(
                    "{what} endpoint: auth_methods and legacy authentication differ; specify only auth_methods"
                ));
            }
            official
        }
        (Some(values), None) | (None, Some(values)) => values,
        (None, None) => Vec::new(),
    };
    for value in &values {
        vpn_enum(
            problems,
            what,
            "auth_methods",
            value,
            &[
                "mschapv2",
                "eap-mschapv2",
                "peap",
                "mschap",
                "chap",
                "pap",
                "eap-tls",
                "eap-md5",
            ],
        );
    }
    values
}

fn parse_sstp_client_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<SstpClientEapTlsOptions> {
    let eap = nested_obj(obj, "eap_tls", what, problems)?;
    if let Err(e) = check_keys(
        eap,
        &[
            "server_name",
            "insecure",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ],
        "sstp-client.eap_tls",
    ) {
        problems.push(e.to_string());
    }
    Some(SstpClientEapTlsOptions {
        server_name: get_str(eap, "server_name").unwrap_or_default(),
        insecure: get_bool(eap, "insecure"),
        certificate: get_str_list(eap, "certificate"),
        certificate_path: get_str(eap, "certificate_path").unwrap_or_default(),
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str(eap, "client_certificate_path").unwrap_or_default(),
        client_key: get_str_list(eap, "client_key"),
        client_key_path: get_str(eap, "client_key_path").unwrap_or_default(),
    })
}

fn parse_sstp_server_eap_tls(
    obj: &Map<String, Value>,
    what: &str,
    problems: &mut Vec<String>,
) -> Option<SstpServerEapTlsOptions> {
    let eap = nested_obj(obj, "eap_tls", what, problems)?;
    if let Err(e) = check_keys(
        eap,
        &["client_certificate", "client_certificate_path"],
        "sstp-server.eap_tls",
    ) {
        problems.push(e.to_string());
    }
    let out = SstpServerEapTlsOptions {
        client_certificate: get_str_list(eap, "client_certificate"),
        client_certificate_path: get_str_list(eap, "client_certificate_path"),
    };
    // protocol/sstp/tls.go serverClientCAs.
    if out.client_certificate.is_empty() && out.client_certificate_path.is_empty() {
        problems.push(format!(
            "{what} endpoint: eap_tls: missing client certificate"
        ));
    }
    Some(out)
}

pub(crate) fn parse_sstp_client(
    obj: &Map<String, Value>,
) -> Result<SstpClientOptions, ConfigError> {
    let what = "sstp-client";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "host",
        "username",
        "password",
        "identity",
        "auth_methods",
        // Legacy non-official alias of auth_methods.
        "authentication",
        "mppe",
        "eap_tls",
        "tls",
        // Non-official superset (static address request).
        "address",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(VPN_CLIENT_KEYS);
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = SstpClientOptions {
        common: parse_vpn_common(obj, what, &mut problems, false),
        server: get_str(obj, "server").unwrap_or_default(),
        server_port: get_u16(obj, "server_port").unwrap_or(0),
        host: get_str(obj, "host").unwrap_or_default(),
        username: get_str(obj, "username").unwrap_or_default(),
        password: get_str(obj, "password").unwrap_or_default(),
        identity: get_str(obj, "identity").unwrap_or_default(),
        auth_methods: parse_sstp_auth_methods(obj, what, &mut problems),
        mppe: get_bool(obj, "mppe"),
        eap_tls: parse_sstp_client_eap_tls(obj, what, &mut problems),
        address: get_str_list(obj, "address"),
        ..Default::default()
    };
    if out.server.is_empty() {
        problems.push(format!("{what} endpoint: missing server"));
    }
    if obj.contains_key("server_port") && out.server_port == 0 {
        problems.push(format!("{what} endpoint: server_port must be 1-65535"));
    }
    match parse_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    finish(problems, out)
}

pub(crate) fn parse_sstp_server(
    obj: &Map<String, Value>,
) -> Result<SstpServerOptions, ConfigError> {
    let what = "sstp-server";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "users",
        "auth_methods",
        // Legacy non-official alias of auth_methods.
        "authentication",
        "mppe",
        "tls",
        "address",
        "advertise_routes",
        "dns",
        "search_domains",
        "wins",
        "eap_tls",
    ];
    allowed.extend(VPN_DEVICE_KEYS);
    allowed.extend(LISTEN_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = SstpServerOptions {
        common: parse_vpn_common(obj, what, &mut problems, true),
        users: parse_vpn_users(obj, what, &mut problems),
        auth_methods: parse_sstp_auth_methods(obj, what, &mut problems),
        mppe: get_bool(obj, "mppe"),
        address: get_str_list(obj, "address"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        dns: get_str_list(obj, "dns"),
        search_domains: get_str_list(obj, "search_domains"),
        wins: get_str_list(obj, "wins"),
        eap_tls: parse_sstp_server_eap_tls(obj, what, &mut problems),
        ..Default::default()
    };
    match parse_listen(obj, what) {
        Ok(listen) => out.listen = listen,
        Err(e) => problems.push(e.to_string()),
    }
    match parse_inbound_tls(obj, what) {
        Ok(tls) => out.tls = tls,
        Err(e) => problems.push(e.to_string()),
    }
    if out.address.is_empty() {
        problems.push(format!("{what} endpoint: missing address"));
    }
    if out.users.is_empty() {
        problems.push(format!("{what} endpoint: missing users"));
    }
    vpn_prefixes(&mut problems, what, "address", &out.address);
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    for dns in &out.dns {
        if dns.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid dns address: {dns}"));
        }
    }
    for wins in &out.wins {
        if wins.parse::<std::net::IpAddr>().is_err() {
            problems.push(format!("{what} endpoint: invalid wins address: {wins}"));
        }
    }
    for domain in &out.search_domains {
        if domain.is_empty()
            || domain
                .chars()
                .any(|c| c.is_whitespace() || c == '/' || c == ':')
        {
            problems.push(format!(
                "{what} endpoint: invalid search_domains entry: {domain}"
            ));
        }
    }
    vpn_user_pools(&mut problems, what, &out.users, &out.address);
    finish(problems, out)
}

pub(crate) fn parse_tailscale(obj: &Map<String, Value>) -> Result<TailscaleOptions, ConfigError> {
    let what = "tailscale";
    let mut allowed: Vec<&str> = vec![
        "type",
        "tag",
        "detour",
        "domain_resolver",
        "state_directory",
        "auth_key",
        "control_url",
        "ephemeral",
        "hostname",
        "accept_routes",
        "exit_node",
        "exit_node_allow_lan_access",
        "advertise_routes",
        "advertise_exit_node",
        "advertise_tags",
        "listen_port",
        "relay_server_port",
        "relay_server_static_endpoints",
        "system_interface",
        "system_interface_name",
        "system_interface_mtu",
        "system_interface_gso",
        "udp_timeout",
        "ssh_server",
        "taildrop_directory",
        "on_demand",
    ];
    allowed.extend(DIALER_EXTRA_KEYS);
    let mut problems = vpn_problems(obj, what, &allowed, &[]);
    let mut out = TailscaleOptions {
        detour: get_str(obj, "detour").filter(|d| !d.is_empty()),
        state_directory: get_str(obj, "state_directory").unwrap_or_default(),
        auth_key: get_str(obj, "auth_key").unwrap_or_default(),
        control_url: get_str(obj, "control_url").unwrap_or_default(),
        ephemeral: get_bool(obj, "ephemeral"),
        hostname: get_str(obj, "hostname").unwrap_or_default(),
        accept_routes: get_bool(obj, "accept_routes"),
        exit_node: get_str(obj, "exit_node").unwrap_or_default(),
        exit_node_allow_lan_access: get_bool(obj, "exit_node_allow_lan_access"),
        advertise_routes: get_str_list(obj, "advertise_routes"),
        advertise_exit_node: get_bool(obj, "advertise_exit_node"),
        advertise_tags: get_str_list(obj, "advertise_tags"),
        listen_port: get_u16(obj, "listen_port").unwrap_or(0),
        relay_server_port: match obj.get("relay_server_port") {
            None | Some(Value::Null) => None,
            Some(_) => match get_u16(obj, "relay_server_port") {
                Some(port) => Some(port),
                None => {
                    problems.push("tailscale endpoint: relay_server_port must be 0-65535".into());
                    None
                }
            },
        },
        relay_server_static_endpoints: get_str_list(obj, "relay_server_static_endpoints"),
        system_interface: get_bool(obj, "system_interface"),
        system_interface_name: get_str(obj, "system_interface_name").unwrap_or_default(),
        taildrop_directory: get_str(obj, "taildrop_directory").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        ..Default::default()
    };
    out.system_interface_mtu = strict_u32(obj, "system_interface_mtu", what, &mut problems);
    out.udp_timeout = vpn_duration(obj, &mut problems, what, "udp_timeout");
    out.system_interface_gso = match get_bool_opt(obj, "system_interface_gso", what) {
        Ok(v) => v,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    match obj.get("ssh_server") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(enabled)) => out.ssh_server_enabled = *enabled,
        Some(Value::Object(ssh)) => {
            check_keys(
                ssh,
                &[
                    "enabled",
                    "disable_pty",
                    "disable_sftp",
                    "disable_forwarding",
                ],
                "tailscale.ssh_server",
            )?;
            out.ssh_server_enabled = get_bool(ssh, "enabled");
            out.ssh_disable_pty = get_bool(ssh, "disable_pty");
            out.ssh_disable_sftp = get_bool(ssh, "disable_sftp");
            out.ssh_disable_forwarding = get_bool(ssh, "disable_forwarding");
        }
        Some(_) => problems.push(format!(
            "{what} endpoint: ssh_server must be a boolean or object"
        )),
    }
    out.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    vpn_prefixes(
        &mut problems,
        what,
        "advertise_routes",
        &out.advertise_routes,
    );
    for endpoint in &out.relay_server_static_endpoints {
        if endpoint.parse::<std::net::SocketAddr>().is_err() {
            problems.push(format!(
                "tailscale endpoint: invalid relay_server_static_endpoints address: {endpoint}"
            ));
        }
    }
    finish(problems, out)
}

#[cfg(test)]
mod ep7_ep8_option_tests {
    use super::*;

    fn obj(json: &str) -> Map<String, Value> {
        serde_json::from_str::<Value>(json)
            .unwrap()
            .as_object()
            .unwrap()
            .clone()
    }

    #[test]
    fn ikev2_tcp_post_quantum_fields_parse() {
        let client = parse_ikev2_client(&obj(
            r#"{"type":"ikev2-client","tag":"i","server":"vpn.example.com",
                "transport":"tcp","post_quantum":"required",
                "tcp_fallback":true,"tcp_fallback_port":8443,
                "ike_proposals":["aes256-sha256-prfsha256-curve25519"],
                "esp_proposals":["ah-sha256-esn-transport"]}"#,
        ))
        .unwrap();
        assert_eq!(client.transport, "tcp");
        assert_eq!(client.post_quantum, "required");
        assert!(client.tcp_fallback);
        assert_eq!(client.tcp_fallback_port, 8443);
        let server = parse_ikev2_server(&obj(
            r#"{"type":"ikev2-server","tag":"s","listen":"0.0.0.0",
                "listen_port":4500,"post_quantum":"preferred",
                "tcp_encapsulation":true,"tcp_port":8443,
                "address":["10.9.0.1/24"]}"#,
        ))
        .unwrap();
        assert_eq!(server.post_quantum, "preferred");
        assert!(server.tcp_encapsulation);
        assert_eq!(server.tcp_port, 8443);
    }

    #[test]
    fn openconnect_new_flavors_parse() {
        for flavor in ["f5", "pulse", "nc", "fortinet"] {
            let options = parse_openconnect(&obj(&format!(
                r#"{{"type":"openconnect","tag":"o",
                    "server":"vpn.example.com","flavor":"{flavor}",
                    "username":"u","password":"p"}}"#
            )))
            .unwrap();
            assert_eq!(options.flavor, flavor);
        }
    }
}
