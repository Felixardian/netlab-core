//! Endpoint declarations (option/endpoint.go,
//! option/wireguard.go, option/masque.go,
//! option/openvpn.go, option/openconnect.go,
//! option/ikev2.go, option/sstp.go,
//! option/tailscale.go). Sunk from option (Builder
//! convergence B6): the endpoint domain consumes the
//! stable types from common; option parses JSON into
//! them and re-exports the old paths.

use crate::{
    parse_duration, DialerOptions, DomainResolver, InboundTlsConfig, ListenOptions, QuicOptions,
    TlsOptions,
};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub tag: String,
    pub kind: EndpointKind,
    pub dialer: DialerOptions,
    /// Tag Options derived endpoint (official beta.5+
    /// `option/outbound_reference.go` +
    /// `adapter/outbound/reference.go`): a parameterized
    /// reference `{"tag": base, "peer": p}` /
    /// `{"tag": base, "exit_node": x}` resolves to a derived
    /// outbound tagged `base[peer=p]` / `base[exit_node=x]`
    /// sharing the base endpoint device. The config parser
    /// synthesizes this entry (kind/dialer cloned from the
    /// base); the engine builds it from the base node instead
    /// of starting a second device. None for configured
    /// endpoints.
    pub derived: Option<DerivedEndpoint>,
}

/// Parameterized-reference selection carried by a derived
/// endpoint (official `ParameterizedOutbound.DeriveOutbound`:
/// `protocol/wireguard/peer.go`, `protocol/tailscale/exit.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedEndpoint {
    WireGuardPeer { base: String, peer: String },
    TailscaleExitNode { base: String, exit_node: String },
}

impl DerivedEndpoint {
    pub fn base(&self) -> &str {
        match self {
            DerivedEndpoint::WireGuardPeer { base, .. }
            | DerivedEndpoint::TailscaleExitNode { base, .. } => base,
        }
    }

    /// Derived tag suffix (`[peer=p]` / `[exit_node=x]`).
    pub fn suffix(&self) -> String {
        match self {
            DerivedEndpoint::WireGuardPeer { peer, .. } => format!("[peer={peer}]"),
            DerivedEndpoint::TailscaleExitNode { exit_node, .. } => {
                format!("[exit_node={exit_node}]")
            }
        }
    }

    /// Base endpoint tag for a derived entry tag: static
    /// derived tags are `base[peer=p]`; provider nodes
    /// carry the provider prefix (`provider/base[peer=p]`),
    /// so the base is `provider/base`.
    pub fn base_tag_for(&self, derived_tag: &str) -> String {
        let derived = format!("{}{}", self.base(), self.suffix());
        if derived_tag == derived {
            return self.base().to_string();
        }
        if let Some(prefix) = derived_tag.strip_suffix(&format!("/{derived}")) {
            return format!("{prefix}/{}", self.base());
        }
        self.base().to_string()
    }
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
            EndpointKind::Tailscale(o) => o.inner_domain_resolver.as_ref(),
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
    /// beta.5+ peer tag: selects this peer in a parameterized
    /// reference `{"tag": <endpoint>, "peer": <tag>}`
    /// (`protocol/wireguard/peer.go`). Empty = untagged (only
    /// reachable through the endpoint default route).
    pub tag: String,
    pub address: String,
    pub port: u16,
    pub public_key: String,
    pub pre_shared_key: String,
    /// Retained permanently in the reF1nd fork (upstream
    /// deprecates it in 1.15.0 for removal in 1.17.0).
    /// `allowed_ips_set` distinguishes an absent field from
    /// an explicit list: any explicit non-empty list puts
    /// the endpoint in explicit/mixed routing mode, where
    /// peers with `allowed_ips` join the primary cryptokey
    /// table, peers without it must carry a tag and act as
    /// pure tag-selected outbound peers, and a peer may
    /// carry both (reF1nd WireGuard docs, beta.6-reF1nd.1).
    pub allowed_ips: Vec<String>,
    pub allowed_ips_set: bool,
    pub persistent_keepalive_interval: u16,
    pub reserved: Vec<u8>,
}

impl WireGuardOptions {
    /// Explicit/mixed routing mode: any peer carries an
    /// explicit `allowed_ips`. The first peer gets no
    /// implicit default route; tag selection stays valid.
    pub fn explicit_routing(&self) -> bool {
        self.peers.iter().any(|peer| peer.allowed_ips_set)
    }

    /// Effective allowed prefixes for one peer. Explicit
    /// mode: the configured list (empty for tag-only peers).
    /// Otherwise: the first peer owns the
    /// endpoint default route (0.0.0.0/0 + ::/0, official
    /// NewEndpoint) and later peers are reachable only
    /// through their own peer stack, where every destination
    /// is accepted (empty here means "no cryptokey filter";
    /// callers that need a prefix list for matching use
    /// [`Self::peer_covers`]).
    pub fn effective_allowed_ips(&self, peer_index: usize) -> Vec<String> {
        if self.explicit_routing() {
            return self
                .peers
                .get(peer_index)
                .map(|peer| peer.allowed_ips.clone())
                .unwrap_or_default();
        }
        if peer_index == 0 {
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
        } else {
            Vec::new()
        }
    }

    /// Whether the endpoint (default route) covers a
    /// destination for PreferredAddress-style matching:
    /// explicit mode = any configured peer prefix (plain
    /// references route via the explicit table); otherwise
    /// the first peer default route covers everything.
    pub fn covers_destination(&self, ip: std::net::IpAddr) -> bool {
        if !self.explicit_routing() {
            return !self.peers.is_empty();
        }
        self.peers.iter().any(|peer| {
            peer.allowed_ips.iter().any(|prefix| {
                crate::parse_cidr(prefix).is_some_and(|(network, bits, is_v6)| {
                    let (addr, total) = match ip {
                        std::net::IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
                        std::net::IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
                        _ => return false,
                    };
                    bits == 0 || (addr >> (total - bits)) == (network >> (total - bits))
                })
            })
        })
    }
}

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
    /// option/masque.go MASQUEServerUser.allowed_routes
    /// (beta.5+): prefixes this user may advertise via
    /// ROUTE_ADVERTISEMENT; the server intersects advertised
    /// routes with this set (transport/masque/server.go
    /// handleRouteAdvertisement), so a user without an entry
    /// may advertise nothing. Only the masque-server parser
    /// populates it; other VPN servers reject the key as an
    /// unknown field, as upstream. Validated by
    /// [`build_masque_allowed_routes`].
    pub allowed_routes: Vec<String>,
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
        if !crate::valid_prefix_bits(bits) {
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

/// protocol/masque/server.go buildAllowedRoutes (beta.5+):
/// group users[].allowed_routes by username, rejecting
/// allowed_routes-without-username, conflicting entries for
/// one username, non-masked prefixes, prefixes inside the
/// server address pools, and prefixes overlapping another
/// user's allowed routes. Identical duplicate entries for
/// one username collapse; overlapping prefixes within one
/// user are merged later by the range builder, as upstream
/// (netipx IPSet). Returns username -> prefixes. Upstream
/// runs this at server construction; callers here run it at
/// config parse and again at server start (same errors).
pub fn build_masque_allowed_routes(
    users: &[VpnUser],
    server_addresses: &[String],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let prefix_of = |text: &str| -> Option<(std::net::IpAddr, u8)> {
        let (addr, bits) = text.split_once('/')?;
        if !crate::valid_prefix_bits(bits) {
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
    let overlaps = |a: (std::net::IpAddr, u8), b: (std::net::IpAddr, u8)| -> bool {
        a.0.is_ipv4() == b.0.is_ipv4() && (contains(a, b.0) || contains(b, a.0))
    };
    let server: Vec<(std::net::IpAddr, u8)> = server_addresses
        .iter()
        .filter_map(|a| prefix_of(a))
        .collect();
    let mut allowed: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (user_index, user) in users.iter().enumerate() {
        if user.allowed_routes.is_empty() {
            continue;
        }
        if user.username.is_empty() {
            return Err(format!(
                "users[{user_index}].allowed_routes requires a username"
            ));
        }
        if let Some(previous) = allowed.get(&user.username) {
            if previous != &user.allowed_routes {
                return Err(format!(
                    "users[{user_index}].allowed_routes conflicts with another entry for the same username"
                ));
            }
            continue;
        }
        for (prefix_index, text) in user.allowed_routes.iter().enumerate() {
            let prefix = prefix_of(text).ok_or_else(|| {
                format!(
                    "users[{user_index}].allowed_routes[{prefix_index}]: invalid prefix: {text}"
                )
            })?;
            if masked(prefix) != prefix.0 {
                return Err(format!(
                    "users[{user_index}].allowed_routes[{prefix_index}]: expected a network prefix, got {text}"
                ));
            }
            if server
                .iter()
                .any(|pool| pool.1 <= prefix.1 && contains(*pool, prefix.0))
            {
                return Err(format!(
                    "users[{user_index}].allowed_routes[{prefix_index}]: {text} is inside the server address pools"
                ));
            }
            for (username, routes) in &allowed {
                if routes
                    .iter()
                    .filter_map(|route| prefix_of(route))
                    .any(|route| overlaps(route, prefix))
                {
                    return Err(format!(
                        "users[{user_index}].allowed_routes[{prefix_index}]: {text} overlaps with the allowed routes of user {username}"
                    ));
                }
            }
        }
        allowed.insert(user.username.clone(), user.allowed_routes.clone());
    }
    Ok(allowed)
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
    /// option/masque.go DisableCapsuleContextID (beta.5+
    /// rename of capsule_include_context_id, polarity
    /// flipped: disable=true is the old include=false; the
    /// old name is deleted upstream and rejected here).
    /// Default false: DATAGRAM capsules carry context ID 0
    /// (transport/masque OmitCapsuleContextID). Warp mode
    /// forces it on internally (cf-connect-ip) and rejects
    /// an explicit true in config (reF1nd Validate).
    pub disable_capsule_context_id: bool,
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

impl MasqueClientOptions {
    /// Whether DATAGRAM capsules carry the context ID:
    /// the inverse of `disable_capsule_context_id`
    /// (default true, matching the official default).
    pub fn include_context_id(&self) -> bool {
        !self.disable_capsule_context_id
    }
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
    pub tls: Option<InboundTlsConfig>,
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
    pub reconnect_timeout: Option<String>,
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
    pub external_auth_disabled: bool,
    pub password_authentication_disabled: bool,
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
/// eap-tls, eap-md5 — peap is parsed but unimplemented
/// (explicit start error if no implemented method
/// remains); eap-tls is implemented (RFC 5216, TLS 1.2)
/// and requires the `eap_tls` client certificate/key. `host` overrides the HTTPS Host header,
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
/// offered in LCP (default eap-mschapv2); peap is parsed
/// but unimplemented; eap-tls is implemented and requires
/// `eap_tls.client_certificate` (client CA) plus the
/// endpoint `tls` identity.
#[derive(Debug, Clone, Default)]
pub struct SstpServerOptions {
    pub common: VpnCommon,
    pub listen: ListenOptions,
    pub users: Vec<VpnUser>,
    pub auth_methods: Vec<String>,
    pub mppe: bool,
    pub tls: Option<InboundTlsConfig>,
    pub address: Vec<String>,
    pub advertise_routes: Vec<String>,
    pub dns: Vec<String>,
    pub search_domains: Vec<String>,
    pub wins: Vec<String>,
    pub eap_tls: Option<SstpServerEapTlsOptions>,
}

/// `option/tailscale.go` DERPServerOptions (beta.5+, shared
/// with `option/tailcat.go` TailcatDERPOptions.derp_servers):
/// generic server options + `stun_port` + outbound TLS. A
/// bare string entry is `{server: <string>}`; TLS is forced
/// enabled upstream (`protocol/tailscale/tailcat_derp.go`
/// newDERPRegion) with ALPN http/1.1 when unset, and
/// `server_port` 0 means the DERP default (443).
#[derive(Debug, Clone, Default)]
pub struct DerpServerOptions {
    pub server: String,
    pub server_port: u16,
    pub stun_port: u16,
    pub tls: Option<TlsOptions>,
}

/// A nested `option/outbound.go` DialerOptions object
/// (`derp_dialer` / `wireguard_dialer` on the tailscale
/// endpoint, beta.5+): `detour` is an outbound reference
/// (plain tag or Tag Options object, resolved by the
/// parser), `domain_resolver` resolves DERP server domains
/// for `derp_dialer`, the rest are socket fields.
#[derive(Debug, Clone, Default)]
pub struct NestedDialerOptions {
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: DialerOptions,
}

impl NestedDialerOptions {
    pub fn is_empty(&self) -> bool {
        self.detour.is_none() && self.domain_resolver.is_none() && self.dialer.is_empty()
    }
}

/// `option/tailscale.go` TailscaleEndpointOptions. Runtime:
/// the Go tsnet sidecar loaded on demand by the endpoint crate
/// (`crates/endpoint/src/tailscale.rs`, `crates/endpoint/tsnet-go/`).
/// The beta.5 DERP fields (`derp_region`, `derp_servers`,
/// `disable_control_derp_servers`, `derp_dialer`,
/// `wireguard_dialer`) are parsed and validated with the
/// official conflict rules, then rejected explicitly at
/// start: upstream tsnet exposes no home-DERP, custom DERP
/// map, or DERP/WireGuard dialer hook (SystemDial covers
/// control-plane dials only), so honoring them is
/// impossible without forking the Tailscale stack.
#[derive(Debug, Clone, Default)]
pub struct TailscaleOptions {
    pub inner_domain_resolver: Option<DomainResolver>,
    pub tcp_congestion_control: String,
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
    pub derp_region: i64,
    pub derp_servers: Vec<DerpServerOptions>,
    pub disable_control_derp_servers: bool,
    pub derp_dialer: Option<NestedDialerOptions>,
    pub wireguard_dialer: Option<NestedDialerOptions>,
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
