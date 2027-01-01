//! Native endpoint node. No live registration occurs on import,
//! configuration, lookup, or in the offline test driver.
mod config;
mod map;
mod services;
pub use services::{Advertisement, ServicePeer};
pub use tailscale::netstack::{TcpListener as OverlayListener, TcpStream as OverlayStream};
mod portmap_io;
pub use crate::identity::{CryptoError, CryptoResult, StorageCrypto, Zeroizing};
pub use ipnet::IpNet;
pub use map::{Peer, Snapshot};
pub use netlab_acl::{AclAction, AclRule};
pub use slice_underlay::{NetworkEvent, ProtectHook, Resolver, SocketHandle, SocketKind, Underlay};
pub use tailscale::netstack::UdpSocket as Datagram;
#[cfg(test)]
mod tests;

use config::Prepared;
use map::Policy;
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
    pub advertisement: Advertisement,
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
    Storage,
    Shutdown,
}

/// Validates the same JSON and capability subset used by start, without I/O.
pub fn validate(json: &str, local: LocalPolicy) -> Result<(), Vec<ConfigError>> {
    validate_with_crypto(json, local, false)
}

/// [`validate`] for a host that will supply a storage crypto
/// provider at start: Android persistent identities are then
/// accepted instead of rejected for lack of a provider.
pub fn validate_with_crypto(
    json: &str,
    local: LocalPolicy,
    has_crypto: bool,
) -> Result<(), Vec<ConfigError>> {
    Prepared::parse(json, local, false, has_crypto).map(drop)
}

/// Cloneable handle so one provider can serve the resume
/// attempt and, only on `Missing`, the create attempt.
#[cfg(unix)]
struct SharedCrypto(Arc<dyn StorageCrypto>);

#[cfg(unix)]
impl StorageCrypto for SharedCrypto {
    fn seal(&self, aad: &[u8], clear: &[u8]) -> CryptoResult<Vec<u8>> {
        self.0.seal(aad, clear)
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.0.open(aad, sealed)
    }
    fn open_v1(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.0.open_v1(aad, sealed)
    }
}

/// Open the identity, returning whether the enrollment
/// credential should still be presented to the control
/// server. Resume wins: a config that keeps its `auth_key`
/// across restarts must reuse the enrolled identity instead
/// of failing with `Exists` or re-registering. Only a
/// genuinely missing identity falls through to creation
/// (with enrollment); busy/unsafe/crypto failures are
/// terminal, never a reason to enroll over the top.
/// Ephemeral identities are always fresh and always enroll.
#[cfg(unix)]
fn open_identity(
    options: &crate::identity::StorageOptions,
    base: &std::path::Path,
    crypto: Option<Arc<dyn StorageCrypto>>,
    enrolled: bool,
) -> crate::identity::Result<(crate::identity::Identity, bool)> {
    use crate::identity::Error;
    let boxed = |crypto: Option<Arc<dyn StorageCrypto>>| {
        crypto.map(|provider| Box::new(SharedCrypto(provider)) as Box<dyn StorageCrypto>)
    };
    if options.ephemeral {
        return Ok((options.resume(base, boxed(crypto))?, enrolled));
    }
    match options.resume(base, boxed(crypto.clone())) {
        Ok(identity) => Ok((identity, false)),
        Err(Error::Missing) if enrolled => Ok((options.create(base, boxed(crypto))?, true)),
        Err(error) => Err(error),
    }
}

pub struct Node {
    device: Device,
    network: Underlay,
    #[cfg(unix)]
    identity: std::sync::Mutex<crate::identity::Identity>,
    policy: Arc<Policy>,
}

const STARTUP: Duration = Duration::from_secs(45);
const SHUTDOWN: Duration = Duration::from_secs(5);

impl Node {
    /// Use a per-instance network. Storage is opened after all configuration checks.
    pub async fn start(
        json: &str,
        local: LocalPolicy,
        enrollment: String,
        network: Underlay,
    ) -> Result<Self, StartError> {
        Self::start_with_crypto(json, local, enrollment, network, None).await
    }

    /// [`Node::start`] with a host storage crypto provider.
    /// Required for persistent identities on Android, where
    /// the host keystore seals the identity record; optional
    /// on desktop Unix (plaintext without one).
    pub async fn start_with_crypto(
        json: &str,
        local: LocalPolicy,
        enrollment: String,
        network: Underlay,
        crypto: Option<Box<dyn StorageCrypto>>,
    ) -> Result<Self, StartError> {
        let present = !enrollment.trim().is_empty();
        let has_crypto = crypto.is_some();
        let Prepared {
            device: mut cfg,
            mut policy,
            state,
        } = Prepared::parse(json, local, present, has_crypto).map_err(StartError::Configuration)?;
        if cfg.ephemeral && !present {
            return Err(StartError::MissingEnrollment);
        }
        #[cfg(unix)]
        let (mut identity, use_enrollment) = {
            use crate::identity::StorageOptions;
            let options = StorageOptions {
                state_dir: state.into(),
                ephemeral: cfg.ephemeral,
            };
            let base = std::path::Path::new(".");
            // Resume first even with a credential configured
            // (see open_identity): restart must not fail or
            // re-register, and a failed resume never creates
            // over another profile or retries a revoked node.
            let (mut id, use_enrollment) =
                open_identity(&options, base, crypto.map(Arc::from), present)
                    .map_err(|_| StartError::Storage)?;
            cfg.key_state = id.begin().map_err(|_| StartError::Storage)?.key_state;
            Arc::get_mut(&mut policy)
                .ok_or(StartError::Device)?
                .set_key(
                    tailscale::keys::NodeState::from(&cfg.key_state)
                        .node_keys
                        .public,
                );
            (id, use_enrollment)
        };
        #[cfg(not(unix))]
        let use_enrollment = {
            let _ = (state, crypto);
            present
        };
        // Retire all protected socket leases even if the future is dropped
        // before authorization or while waiting for the initial map.
        struct Pending(Option<Underlay>);
        impl Drop for Pending {
            fn drop(&mut self) {
                if let Some(network) = self.0.take() {
                    network.close();
                }
            }
        }
        let mut pending = Pending(Some(network.clone()));
        let device = timeout(
            STARTUP,
            Device::new_with_network_policy(
                &network,
                &cfg,
                use_enrollment.then_some(enrollment),
                policy.clone(),
            ),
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
            #[cfg(unix)]
            {
                identity
                    .authorized()
                    .map_err(|_| StartError::Authorization)?;
                identity.self_map(&local).map_err(|_| StartError::SelfMap)?;
            }
            policy.ready().await;
            policy.snapshot().ok_or(StartError::SelfMap)?;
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
        pending.0 = None;
        Ok(Self {
            network,
            #[cfg(unix)]
            identity: std::sync::Mutex::new(identity),
            device,
            policy,
        })
    }

    pub fn snapshot(&self) -> Option<Snapshot> {
        if self.network.state().closed {
            return None;
        }
        self.policy.snapshot()
    }

    /// A stale authorization must stop established flows, including idle flows.
    pub async fn supervise(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let valid = match timeout(Duration::from_secs(5), self.device.self_node()).await {
                Ok(Ok(local)) if !self.network.state().closed && self.policy.authorized() => {
                    #[cfg(unix)]
                    {
                        self.identity.lock().is_ok_and(|mut id| {
                            id.self_map(&local).and_then(|_| id.access()).is_ok()
                        })
                    }
                    #[cfg(not(unix))]
                    {
                        local
                            .node_key_expiry
                            .is_none_or(|t| t > jiff::Timestamp::now())
                    }
                }
                _ => false,
            };
            if !valid {
                self.network.close();
                self.policy.invalidate();
                self.device.force_shutdown(Some(SHUTDOWN)).await;
                return;
            }
        }
    }

    pub fn rebind(&self) -> crate::Result {
        let generation = self
            .network
            .state()
            .epoch
            .checked_add(1)
            .ok_or("network epoch")?;
        self.network
            .publish(generation, NetworkEvent::DefaultChanged)
            .map_err(|_| "network rebind")?;
        self.policy.clear_rtt();
        Ok(())
    }

    /// Returns only local MagicDNS answers. No fallback resolver.
    pub fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.policy.resolve(name)
    }

    /// Stable ID for the exact forwarding decision used by the overlay.
    pub fn route(&self, address: IpAddr) -> Option<String> {
        if self.network.state().closed {
            return None;
        }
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

    pub async fn bind_ephemeral(&self, ip: IpAddr) -> crate::Result<UdpSocket> {
        // smoltcp refuses port zero. Use its dynamic range on the actual overlay IP.
        self.udp_bind((ip, rand::random_range(49152..=u16::MAX)).into())
            .await
    }
    pub async fn close(&self) -> ShutdownStatus {
        self.policy.invalidate();
        let outcome = self.device.force_shutdown(Some(SHUTDOWN)).await;
        self.network.close();
        outcome
    }
    pub async fn shutdown(self) -> crate::Result {
        let result = self.device.shutdown(Some(SHUTDOWN)).await;
        self.network.close();
        match result {
            ShutdownStatus::Success => Ok(()),
            ShutdownStatus::TimedOut => Err("shutdown timeout"),
            ShutdownStatus::InUse => Err("device in use"),
        }
    }
}

/// The per-socket worker executes transitions and owns the timer.
#[derive(Default)]
pub struct PortMapping(PortmapState);

impl PortMapping {
    /// Consume one result, in order, for this mapping generation.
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
