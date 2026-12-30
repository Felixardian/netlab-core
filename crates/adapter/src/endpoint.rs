use crate::context::BoxFuture;
use crate::flow::FlowPort;
use crate::outbound::PacketConn;
use crate::vpn_auth::AuthChallengeBroker;
use common::{BoxStream, CoreError};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// One pushed resolver group of a VPN endpoint (official
/// `protocol/{ikev2,openconnect,openvpn}/dns_transport.go`):
/// `domains` empty = general/default resolvers, non-empty =
/// split-DNS group answering only under those suffixes
/// (OpenVPN `dns server … resolve-domains`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointDnsResolver {
    /// Resolver sockets (port 53 unless pushed otherwise,
    /// OpenVPN `dns server … address IP:port`).
    pub addresses: Vec<SocketAddr>,
    pub domains: Vec<String>,
    /// OpenVPN modern group transport: "" (plain UDP/TCP),
    /// "dot" or "doh".
    pub transport: String,
    pub sni: String,
    /// OpenVPN `dnssec yes` group (unsupported upstream too).
    pub dnssec_required: bool,
}

/// DNS configuration pushed by a VPN server to a client
/// endpoint, consumed by the endpoint-bound DNS servers
/// (ikev2/openconnect/openvpn; tailscale keeps its own
/// netmap surface). Not installed into the OS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointDnsConfig {
    pub resolvers: Vec<EndpointDnsResolver>,
    /// Suffixes routed to the general resolvers (IKEv2
    /// RFC 8598 INTERNAL_DNS_DOMAIN, OpenConnect
    /// X-CSTP-Split-DNS, OpenVPN DOMAIN-ROUTE and pushed
    /// search-domain suffixes).
    pub split_domains: Vec<String>,
    /// Pushed search domains for single-label expansion
    /// (`accept_search_domain`).
    pub search_domains: Vec<String>,
    /// OpenConnect X-CSTP-Tunnel-All-DNS: general resolvers
    /// are the default even with split-DNS rules present.
    pub tunnel_all_dns: bool,
    /// IKEv2/OpenConnect semantics: general resolvers become
    /// the default only when no split domains were pushed
    /// (or tunnel_all_dns); OpenVPN accept_default_resolvers
    /// applies to every unmatched query.
    pub default_requires_no_split: bool,
}

impl EndpointDnsConfig {
    pub fn general_addresses(&self) -> Vec<SocketAddr> {
        self.resolvers
            .iter()
            .filter(|r| r.domains.is_empty())
            .flat_map(|r| r.addresses.iter().copied())
            .collect()
    }
}

/// Endpoint node as seen by the outbound graph
/// (official: `adapter.Endpoint`).
pub trait Endpoint: Send + Sync {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn listen_packet<'a>(&'a self) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
    /// Packet-level L3 port for pre-match flow forwarding
    /// (adapter.FlowOutbound); `None` = L4 only, pre-match
    /// continues to the stack.
    fn flow_port(&self) -> Option<Arc<dyn FlowPort>> {
        None
    }
    /// Endpoint's own addresses (local-destination check in
    /// pre-match: traffic to them is local, never forwarded
    /// back into the endpoint).
    fn local_addresses(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    /// Downcast hook for endpoint-specific surfaces (tailscale
    /// DNS transport / certificate provider resolve the
    /// concrete endpoint by tag, official
    /// `endpointManager.Get` + type assertion).
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
    /// Pushed DNS configuration for endpoint-bound DNS
    /// servers; `None` = endpoint type pushes none.
    fn dns_config(&self) -> Option<EndpointDnsConfig> {
        None
    }
    /// Reference-manager keep-idle policy for `on_demand`
    /// endpoints (official SetKeepIdleConnections). Default
    /// keep-idle is true, so an on_demand endpoint stays up
    /// at start until a manager unreferences it.
    fn set_keep_idle_connections(&self, _keep: bool) {}
    /// Interactive-auth challenge broker for VPN client
    /// endpoints (adapter.VPNAuthEndpoint); `None` for
    /// endpoints without an auth challenge surface. While
    /// the broker has a pending challenge the endpoint
    /// status is `auth-pending`.
    fn auth_broker(&self) -> Option<Arc<AuthChallengeBroker>> {
        None
    }
    /// Tunnel established (VPN client endpoints connect
    /// asynchronously; dials wait, DNS waits via
    /// `wait_ready` — official waitReady/waitReadyForDNS).
    fn is_ready(&self) -> bool {
        true
    }
    fn wait_ready<'a>(&'a self) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async { Ok(()) })
    }
    /// Completion of the current VPN packet pump. An orderly peer
    /// termination returns an error to stop the reconnect supervisor.
    fn wait_disconnected(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(std::future::pending())
    }
    /// Graceful protocol teardown on engine shutdown
    /// (official endpoint Close): e.g. the IKEv2 client
    /// sends an INFORMATIONAL Delete for the current IKE SA
    /// and waits briefly for the ack, so the peer drops the
    /// SA immediately instead of at DPD timeout. Bounded
    /// internally; default is a no-op for endpoints with no
    /// session to terminate.
    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    /// `preferred_by` route condition
    /// (adapter.OutboundWithPreferredRoutes): the endpoint
    /// prefers traffic for this domain. Default false;
    /// MASQUE client/server always return false here
    /// (protocol/masque PreferredDomain).
    fn preferred_domain(&self, _domain: &str) -> bool {
        false
    }
    /// `preferred_by` for a destination address on
    /// `network` ("tcp"/"udp"/"icmp"; anything else maps
    /// to IP protocol 0, reF1nd preferredProtocol with nil
    /// metadata). MASQUE evaluates its negotiated /
    /// peer-advertised route ranges with the protocol
    /// filter (ICMPv4=1, ICMPv6=58 by address family).
    fn preferred_address(&self, _network: &str, _address: IpAddr) -> bool {
        false
    }
}
