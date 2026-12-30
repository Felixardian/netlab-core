//! Packet-flow contract between the TUN dispatcher and the
//! router/outbounds (official sing-tun `flow.go` verdict/port/
//! tracker surface and sing-box `adapter/router.go` PreMatch
//! result, re-expressed for this codebase).
//!
//! A verdict is produced once per flow by
//! [`crate::DialContext::judge_flow`]; the dispatcher caches it,
//! NAT-rewrites forwarded packets towards the verdict's
//! [`FlowPort`], and offers return packets from that port back
//! through the attached [`FlowReturn`] paths until one consumes
//! them.

use crate::{CoreError, Target};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// What the dispatcher should do with a judged flow
/// (sing-tun `FlowAction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowAction {
    /// Terminate in the userspace stack (L4 dial/listen path).
    Accept,
    /// Forward at packet level through the verdict port
    /// without terminating TCP.
    Flow,
    /// Reject with the route rule's method (flood protection
    /// already applied by the engine).
    Reject {
        method: crate::RejectMethod,
        no_drop: bool,
    },
    /// Discard silently.
    Drop,
    /// Route bypass: with a port this is packet forwarding
    /// (the dispatcher treats it as `Flow`); without a port it
    /// is the kernel-bypass verdict only an auto_redirect
    /// nfqueue stage can honor — a plain TUN dispatcher falls
    /// back to `Accept`, as upstream.
    Bypass,
    /// Hand UDP packets to the DNS router and synthesize the
    /// reply packet.
    HijackDns,
}

/// Why a forwarded flow ended (sing-tun `FlowCloseReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowCloseReason {
    Reset,
    Finished,
    Timeout,
}

/// Handle the dispatcher gives the tracker so connection
/// management (clash API close, group interrupt) can tear the
/// flow down (sing-tun `FlowHandle`).
pub trait FlowHandle: Send + Sync {
    fn close_flow(&self);
    /// True once the handle has been closed/interrupted
    /// (group interrupt handles; dispatcher handles close
    /// synchronously and report false).
    fn is_closed(&self) -> bool {
        false
    }
    /// Wakeup fired when the handle closes, for watchers
    /// that would otherwise poll `is_closed` on a fixed
    /// interval (detail batch 6). Handles with no notify
    /// surface return `None` and watchers keep polling.
    fn close_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        None
    }
}

/// Per-flow accounting callbacks (sing-tun `FlowTracker`).
/// Counts are full IP packet lengths in each direction.
pub trait FlowTracker: Send + Sync {
    fn attach_flow(&self, handle: Arc<dyn FlowHandle>);
    fn count_forward(&self, bytes: usize);
    fn count_reverse(&self, bytes: usize);
    fn flow_established(&self);
    fn close_flow(&self, reason: FlowCloseReason);
    /// Group interrupt registration after pre-match
    /// (Phase 3f contract; formerly a downcast to the
    /// engine tracker). Default: no interrupt surface.
    fn set_interrupt(&self, _interrupt: Option<Arc<dyn FlowHandle>>) {}
    /// Downcast hook for the engine's own tracker.
    fn as_any(&self) -> &dyn std::any::Any {
        &()
    }
}

/// Return path attached to a port: offered each packet coming
/// back from the port; returns true when consumed by a flow in
/// this dispatcher (sing-tun `Return.ReturnPackets`).
pub trait FlowReturn: Send + Sync {
    fn return_packet(&self, packet: &[u8]) -> bool;
}

/// Packet egress/ingress port of a flow outbound (sing-tun
/// `Port`): bridge backend, endpoint device, direct ping port.
pub trait FlowPort: Send + Sync {
    /// NAT source addresses per family; `None` means the
    /// family is unsupported and the dispatcher falls back to
    /// `Accept`. The unspecified address is a valid port
    /// address (direct ping port): forwarded packets carry it
    /// as source and the port itself originates the traffic.
    fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>);
    /// Port MTU; 0 = unbounded/unknown.
    fn port_mtu(&self) -> u32 {
        0
    }
    /// Kernel interface name when the port is a TUN device
    /// (bridge backend; sing-box `RegisterBridgeInterface`).
    fn interface_name(&self) -> Option<String> {
        None
    }
    /// Routed ports preserve the client source address (only
    /// the selector is NAT-managed). Default is NAT to the
    /// port address, as bridge/endpoint ports do.
    fn routed(&self) -> bool {
        false
    }
    fn attach_return(&self, return_path: Arc<dyn FlowReturn>) -> Result<(), CoreError>;
    fn detach_return(&self, return_path: &Arc<dyn FlowReturn>);
    /// Write already NAT-rewritten packets towards the peer.
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), CoreError>;
    /// Explicit teardown (bridge backend removes its kernel
    /// state); default no-op. Idempotent.
    fn close(&self) {}
}

/// Opaque durable-FakeIP lease hold guard (batch 2
/// ownership): dropping the last clone releases the
/// active-connection reference.
pub type FakeIpHold = Arc<dyn Send + Sync>;

/// One judged flow (sing-tun `FlowVerdict` plus the accepted
/// L4 handoff: the routed target/leaf so an accepted flow does
/// not re-walk rules or re-consume group selection).
#[derive(Clone)]
pub struct FlowVerdict {
    pub action: FlowAction,
    pub port: Option<Arc<dyn FlowPort>>,
    /// DNAT destination (route override resolved to an IP);
    /// `None` keeps the packet destination.
    pub destination: Option<SocketAddr>,
    /// Route-option UDP timeout for forwarded/accepted UDP.
    pub udp_timeout: Option<Duration>,
    /// Route-option `udp_disable_domain_unmapping`: replies
    /// keep the resolved IP instead of being presented as the
    /// original (FakeIP/override) destination; only an
    /// overridden port is mapped back (route/conn.go).
    pub udp_disable_domain_unmapping: bool,
    pub tracker: Option<Arc<dyn FlowTracker>>,
    /// Accepted-flow handoff: post-rule target (FakeIP domain,
    /// overrides, sniff metadata applied) and resolved leaf.
    /// `leaf: None` means the L4 path must still route (sniff
    /// pending, processing, or no pre-match decision).
    pub target: Option<Target>,
    pub leaf: Option<String>,
    pub matched_rule: Option<usize>,
    /// Selector/urltest/loadbalance groups resolved during
    /// pre-match (interrupt registration for accepted flows).
    pub groups: Vec<String>,
    /// A bypass action matched on the way (informational for
    /// accepted flows; the port decides forwarding).
    pub bypass: bool,
    /// TCP to a DNS-hijack address (ProtocolDNS marking; a
    /// hijack-dns rule still decides stream handling).
    pub dns_hijack_address: bool,
    /// The route walk selected the `hijack-dns` action.  This is
    /// separate from `dns_hijack_address` because a rule may hijack
    /// port 53 on an arbitrary destination, including a TCP flow.
    pub hijack_dns: bool,
    /// Accepted packet belongs to the stack itself (ICMP echo
    /// to a TUN/DNS-hijack address answered locally).
    pub local_stack: bool,
    /// Durable FakeIP lease hold for this flow's fake
    /// destination (batch 2 ownership): while any clone
    /// of this verdict (dispatcher accept entry, bridge
    /// task, forwarded-flow state) lives, the lease is
    /// never recycled. Opaque guard; dropping the last
    /// clone releases it. None for non-fake destinations
    /// and ephemeral (no store_fakeip) allocation.
    pub fakeip_hold: Option<FakeIpHold>,
}

impl FlowVerdict {
    pub fn new(action: FlowAction) -> Self {
        Self {
            action,
            port: None,
            destination: None,
            udp_timeout: None,
            udp_disable_domain_unmapping: false,
            tracker: None,
            target: None,
            leaf: None,
            matched_rule: None,
            groups: Vec::new(),
            bypass: false,
            dns_hijack_address: false,
            hijack_dns: false,
            local_stack: false,
            fakeip_hold: None,
        }
    }

    pub fn accept() -> Self {
        Self::new(FlowAction::Accept)
    }
}

impl std::fmt::Debug for FlowVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowVerdict")
            .field("action", &self.action)
            .field("has_port", &self.port.is_some())
            .field("destination", &self.destination)
            .field("udp_timeout", &self.udp_timeout)
            .field("has_tracker", &self.tracker.is_some())
            .field("leaf", &self.leaf)
            .field("matched_rule", &self.matched_rule)
            .field("bypass", &self.bypass)
            .field("hijack_dns", &self.hijack_dns)
            .finish()
    }
}

/// Inputs to one JudgeFlow call (protocol/tun/inbound.go
/// JudgeFlow + route PreMatch metadata).
#[derive(Debug, Clone)]
pub struct FlowJudgeRequest {
    pub inbound: String,
    /// "tcp" | "udp" | "icmp".
    pub network: String,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// Destination is one of the TUN DNS-hijack addresses.
    pub dns_hijack_address: bool,
    /// Destination is a TUN interface address.
    pub local_address: bool,
    /// First UDP payload (pre-match sniffing); empty for TCP.
    pub first_payload: Vec<u8>,
}
