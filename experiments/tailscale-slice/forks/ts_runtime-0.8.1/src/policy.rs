//! Per-runtime extension for experiments. No process-wide callbacks.
use std::{fmt::Debug, sync::Arc};

use ipnet::IpNet;
use ts_bart::{RoutingTable, Table};
use ts_control::Node;
use ts_dataplane::{DataPlane, overlay_router::outbound::RouteAction};
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_transport::PeerId;

#[cfg(feature = "offline-node")]
pub use crate::dataplane::offline::Offline;

/// The selected subset of control-authorized routes. A block is a more
/// specific exception (for example the LAN inside an exit default).
#[derive(Default)]
pub struct Routes {
    /// One owner per prefix, used in both directions.
    pub forward: Vec<(IpNet, PeerId)>,
    /// Additional destinations excluded from the overlay.
    pub block: Vec<IpNet>,
}

/// Implementations must not block on I/O or call back into the runtime.
pub trait NodePolicy: Debug + Send + Sync {
    /// Optional native endpoint hooks. Unmodified SDK clients use the defaults.
    fn listen_port(&self) -> u16 {
        0
    }
    /// Offer the real bound UDP port to the instance mapper.
    fn map_port(
        &self,
        _network: slice_underlay::Underlay,
        _port: u16,
    ) -> Option<tokio::sync::watch::Receiver<Option<std::net::SocketAddr>>> {
        None
    }
    /// Replace the current DNS view.
    fn dns(&self, _view: ts_control::DnsView) {}
    /// Include online exits when discovering paths.
    fn probe_exits(&self) -> bool {
        false
    }
    /// Called with the data plane locked. Return true to refresh routes.
    fn rtt(&self, _peer: &Node, _sample: Option<std::time::Duration>) -> bool {
        false
    }
    /// A missing self update retains the last one. Peers are always a full view.
    fn rebuild(&self, local: Option<&Node>, peers: &[(PeerId, &Node)]) -> Routes;
    /// Additional inbound check after the control plane filter.
    fn allow(&self, packet: &PacketInfo) -> bool;
}

pub(crate) fn install(
    dp: &mut DataPlane,
    policy: &dyn NodePolicy,
    local: Option<&Node>,
    peers: &[(PeerId, &Node)],
) {
    let routes = policy.rebuild(local, peers);
    let mut outbound = Table::default();
    let mut sources = Table::default();
    // Never let an application grant a peer an unapproved source prefix.
    let authorized: std::collections::HashSet<_> = peers
        .iter()
        .flat_map(|(id, node)| {
            node.accepted_routes
                .iter()
                .map(move |net| (net.trunc(), *id))
        })
        .collect();
    for (prefix, id) in routes.forward {
        if authorized.contains(&(prefix, id)) {
            outbound.insert(prefix, RouteAction::Wireguard(id));
            sources.insert(prefix, id);
        }
    }
    for prefix in routes.block {
        outbound.insert(prefix, RouteAction::Drop);
    }
    dp.or_out.swap(outbound);
    dp.src_filter_in = Arc::new(sources);
}

pub(crate) struct Intersection(pub Arc<dyn Filter + Send + Sync>, pub Arc<dyn NodePolicy>);

impl Filter for Intersection {
    fn match_for(&self, packet: &PacketInfo, caps: CapIter) -> Option<&str> {
        self.0
            .match_for(packet, caps)
            .filter(|_| self.1.allow(packet))
    }
}
