//! Opt-in, in-memory Tailscale node. No live registration occurs on import,
//! configuration, lookup, or in the offline test driver.
mod config;
mod map;
#[cfg(test)]
mod tests;

use config::Prepared;
use map::Policy;
use netlab_acl::AclRule;
use netlab_endpoint_config::ConfigError;
use netlab_exit_node::ExitDecision;
use netlab_peer_state::PeerState;
use netlab_portmap::{self as portmap, PortmapAction, PortmapEvent, PortmapState};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tailscale::{
    AuthState, Device, ShutdownStatus,
    netstack::{TcpListener, TcpStream, UdpSocket},
};
use tokio::time::timeout;

/// Extra local restrictions. An empty ACL denies all inbound packets.
/// LANs are supplied by the host. Group membership is indexed by stable ID.
#[derive(Default)]
pub struct LocalPolicy {
    pub rules: Vec<AclRule>,
    pub lan: Vec<ipnet::IpNet>,
    pub groups: BTreeMap<String, Vec<String>>,
}

#[derive(Debug)]
pub enum StartError {
    Configuration(Vec<ConfigError>),
    MissingEnrollment,
    Device,
    Authorization,
    SelfMap,
    Shutdown,
}

/// Validates the same JSON and capability subset used by start, without I/O.
pub fn validate(json: &str, local: LocalPolicy) -> Result<(), Vec<ConfigError>> {
    Prepared::parse(json, local, false).map(drop)
}

pub struct Node {
    device: Device,
    policy: Arc<Policy>,
    pub portmap: PortMapping,
}

const STARTUP: Duration = Duration::from_secs(45);
const SHUTDOWN: Duration = Duration::from_secs(5);

impl Node {
    /// Explicit live entry point. The caller owns authorization and remote
    /// expiration. Dropping or shutting down this device does not log it out.
    pub async fn start(
        json: &str,
        local: LocalPolicy,
        enrollment: String,
    ) -> Result<Self, StartError> {
        let present = !enrollment.trim().is_empty();
        let Prepared {
            device: cfg,
            policy,
        } = Prepared::parse(json, local, present).map_err(StartError::Configuration)?;
        if !present {
            return Err(StartError::MissingEnrollment);
        }
        let device = timeout(
            STARTUP,
            Device::new_with_policy(&cfg, Some(enrollment), Some(policy.clone())),
        )
        .await
        .map_err(|_| StartError::Device)?
        .map_err(|_| StartError::Device)?;
        let ready = timeout(STARTUP, async {
            if !matches!(device.is_authorized().await, Ok(AuthState::Authorized)) {
                return Err(StartError::Authorization);
            }
            let local = device.self_node().await.map_err(|_| StartError::SelfMap)?;
            let keys = tailscale::keys::NodeState::from(&cfg.key_state);
            if local.node_key != keys.node_keys.public
                || local.tailnet_address.ipv4.addr().is_unspecified()
            {
                return Err(StartError::SelfMap);
            }
            policy.ready().await;
            Ok(())
        })
        .await
        .unwrap_or(Err(StartError::SelfMap));
        if let Err(err) = ready {
            if !matches!(
                device.shutdown(Some(SHUTDOWN)).await,
                ShutdownStatus::Success
            ) {
                return Err(StartError::Shutdown);
            }
            return Err(err);
        }
        Ok(Self {
            device,
            policy,
            portmap: PortMapping::default(),
        })
    }

    /// Returns only local MagicDNS answers. No fallback resolver.
    pub fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.policy.resolve(name)
    }

    /// Stable ID for the exact forwarding decision used by the overlay.
    pub fn route(&self, address: IpAddr) -> Option<String> {
        self.policy.route(address)
    }

    pub fn exit(&self) -> ExitDecision {
        self.policy.exit()
    }

    pub fn peer_state(&self, stable_id: &str) -> Option<PeerState> {
        self.policy.peer_state(stable_id)
    }

    pub async fn tcp_connect(&self, remote: SocketAddr) -> crate::Result<TcpStream> {
        self.route(remote.ip()).ok_or("no route")?;
        self.device.tcp_connect(remote).await.map_err(|_| "connect")
    }

    pub async fn tcp_connect_name(&self, name: &str, port: u16) -> crate::Result<TcpStream> {
        let ips = self.resolve(name).ok_or("local DNS miss")?;
        let ip = ips
            .into_iter()
            .find(|ip| self.route(*ip).is_some())
            .ok_or("no route")?;
        self.tcp_connect(SocketAddr::new(ip, port)).await
    }

    // Both protocols pass through the same overlay/source/packet filters.
    pub async fn tcp_listen(&self, bind: SocketAddr) -> crate::Result<TcpListener> {
        self.device.tcp_listen(bind).await.map_err(|_| "listen")
    }

    pub async fn udp_bind(&self, bind: SocketAddr) -> crate::Result<UdpSocket> {
        self.device.udp_bind(bind).await.map_err(|_| "bind")
    }

    pub async fn shutdown(self) -> crate::Result {
        match self.device.shutdown(Some(SHUTDOWN)).await {
            ShutdownStatus::Success => Ok(()),
            ShutdownStatus::TimedOut => Err("shutdown timeout"),
            ShutdownStatus::InUse => Err("device in use"),
        }
    }
}

/// Instance-local port mapping state. The host decides when to feed events.
/// No gateway traffic, automatic renewal or retry timer is started here.
#[derive(Default)]
pub struct PortMapping(PortmapState);

impl PortMapping {
    /// Decisions only. The host owns timers and gateway I/O.
    #[must_use]
    pub fn event(&mut self, event: PortmapEvent, now: u64) -> Vec<PortmapAction> {
        let (next, actions) = portmap::step(self.0, event, now);
        self.0 = next;
        actions
    }

    #[must_use]
    pub fn retry_due(&mut self) -> Vec<PortmapAction> {
        let (next, actions) = portmap::retry_due(self.0);
        self.0 = next;
        actions
    }
}
