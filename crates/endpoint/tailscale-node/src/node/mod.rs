//! Native endpoint node. No live registration occurs on import,
//! configuration, lookup, or in the offline test driver.
mod config;
mod derp;
pub use derp::{DerpPolicy, DerpServer};
pub use slice_underlay::{DerpDial, DerpTarget, PeerBinding, PeerIo, PeerTunnel, PeerUdp};
mod management;
mod map;
mod services;
pub use services::{Advertisement, ServicePeer};
pub use tailscale::netstack::{TcpListener as OverlayListener, TcpStream as OverlayStream};
mod portmap_io;
pub use crate::identity::{CryptoError, CryptoResult, StorageCrypto, Zeroizing};
pub use ipnet::IpNet;
pub use map::{FlowLease, MagicAnswer, Peer, Snapshot, reverse_name};
pub use netlab_acl::{AclAction, AclRule};
pub use slice_underlay::{ControlDial, ControlStream};
pub use slice_underlay::{NetworkEvent, ProtectHook, Resolver, SocketHandle, SocketKind, Underlay};
pub use tailscale::netstack::UdpSocket as Datagram;
pub use zeroize::Zeroize;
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

pub use slice_underlay::GuardedUdp;
pub use ts_runtime::policy::OverlayOutput;

/// Optional second consumer, downstream of authenticated ingress filtering.
pub trait Ingress: Send + Sync {
    fn ready(&self, _output: OverlayOutput) {}
    fn stack_output(&self, _packet: &[u8]) {}
    fn wants_routes(&self) -> bool {
        false
    }
    fn routes(&self, _local: Option<[IpAddr; 2]>, _routes: &[ipnet::IpNet]) {}
    fn consume(&self, packet: &[u8], reply: &OverlayOutput) -> bool;
}

/// Device-owned peer relay. Only authenticated, authorized requesters reach allocate.
pub trait Relay: Send + Sync {
    fn allocate(&self, sender: [u8; 32], body: &[u8]) -> Option<Vec<u8>>;
    fn retain(&self, allowed: &[[u8; 32]]);
    fn set_stun(&self, _servers: Vec<SocketAddr>) {}
}

/// Extra local restrictions. An empty ACL denies all inbound packets.
/// LANs are supplied by the host. Group membership is indexed by stable ID.
#[derive(Default)]
pub struct LocalPolicy {
    pub derp: DerpPolicy,
    pub advertisement: Advertisement,
    pub ingress: Option<Arc<dyn Ingress>>,
    pub relay: Option<Arc<dyn Relay>>,
    pub rules: Vec<AclRule>,
    pub lan: Vec<ipnet::IpNet>,
    pub groups: BTreeMap<String, Vec<String>>,
}

#[derive(Debug)]
pub enum StartError {
    Configuration(Vec<ConfigError>),
    MissingEnrollment,
    /// No stored identity, no auth key, and interactive
    /// (browser) login is unavailable on this platform.
    MissingIdentity,
    Device,
    Authorization,
    SelfMap,
    /// Identity storage failure with its category preserved
    /// (missing/busy/unsafe path/crypto/I/O kind+errno).
    /// Never carries a path or key material.
    #[cfg(any(unix, windows))]
    Storage(crate::identity::Error),
    #[cfg(not(any(unix, windows)))]
    Storage,
    Shutdown,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::Configuration(errors) => {
                let list: Vec<String> = errors
                    .iter()
                    .map(|e| format!("{}: {}", e.field, e.message))
                    .collect();
                write!(f, "invalid configuration: {}", list.join(", "))
            }
            StartError::MissingEnrollment => f.write_str("ephemeral node requires an auth_key"),
            StartError::MissingIdentity => f.write_str(
                "no stored Tailscale identity and no auth_key, and interactive \
                 browser login is unavailable on this platform; provide an \
                 auth_key or a persistent state_directory",
            ),
            StartError::Device => f.write_str("Tailscale device failed to start"),
            StartError::Authorization => {
                f.write_str("Tailscale authorization failed (auth key rejected?)")
            }
            StartError::SelfMap => {
                f.write_str("Tailscale self node map was not received or did not match")
            }
            #[cfg(any(unix, windows))]
            StartError::Storage(error) => write!(f, "identity storage: {error}"),
            #[cfg(not(any(unix, windows)))]
            StartError::Storage => f.write_str("identity storage failed"),
            StartError::Shutdown => f.write_str("Tailscale device shutdown failed"),
        }
    }
}

impl std::error::Error for StartError {}

/// Authorization progress of a started node, mirroring the
/// Go backend's status semantics: while interactive login is
/// pending the node stays up and reports the login URL
/// instead of failing start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthStatus {
    /// Control server not contacted yet (or map pending).
    Starting,
    /// Waiting for the user to authorize in a browser.
    /// The URL is a login link, safe to surface in status.
    NeedsLogin { auth_url: String },
    /// Authorized and self map accepted; traffic may flow.
    Ready,
    /// Stopped or terminally failed.
    Stopped,
}

impl AuthStatus {
    pub fn auth_url(&self) -> &str {
        match self {
            AuthStatus::NeedsLogin { auth_url } => auth_url,
            _ => "",
        }
    }
    /// ipn state name, aligned with the Go backend.
    pub fn state_name(&self) -> &'static str {
        match self {
            AuthStatus::Starting => "Starting",
            AuthStatus::NeedsLogin { .. } => "NeedsLogin",
            AuthStatus::Ready => "Running",
            AuthStatus::Stopped => "Stopped",
        }
    }
}

/// Pure authorization phase machine. The Device poll feeds
/// it `NotAuthorized(url)` / `Authorized` observations; the
/// identity `authorized()` + `self_map()` step runs exactly
/// once, on the `NeedsLogin|Starting -> Authorizing` edge.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Starting,
    NeedsLogin(String),
    Authorizing,
    Ready,
    Failed,
}

#[derive(Debug, Clone)]
struct AuthMachine {
    phase: Phase,
}

impl AuthMachine {
    fn new() -> Self {
        Self {
            phase: Phase::Starting,
        }
    }
    fn status(&self) -> AuthStatus {
        match &self.phase {
            Phase::Starting | Phase::Authorizing => AuthStatus::Starting,
            Phase::NeedsLogin(url) => AuthStatus::NeedsLogin {
                auth_url: url.clone(),
            },
            Phase::Ready => AuthStatus::Ready,
            Phase::Failed => AuthStatus::Stopped,
        }
    }
    fn is_ready(&self) -> bool {
        self.phase == Phase::Ready
    }
    fn is_pending(&self) -> bool {
        matches!(
            self.phase,
            Phase::Starting | Phase::NeedsLogin(_) | Phase::Authorizing
        )
    }
    /// Record a `NotAuthorized(url)` observation. Returns
    /// true when the reported URL changed.
    fn observe_login_url(&mut self, url: String) -> bool {
        if matches!(
            self.phase,
            Phase::Ready | Phase::Failed | Phase::Authorizing
        ) {
            return false;
        }
        let changed = self.phase != Phase::NeedsLogin(url.clone());
        self.phase = Phase::NeedsLogin(url);
        changed
    }
    /// Record an `Authorized` observation. Returns true only
    /// on the first transition, when the caller must run the
    /// identity `authorized()` step; the login URL clears here.
    fn observe_authorized(&mut self) -> bool {
        if matches!(self.phase, Phase::Starting | Phase::NeedsLogin(_)) {
            self.phase = Phase::Authorizing;
            true
        } else {
            false
        }
    }
    fn mark_ready(&mut self) {
        self.phase = Phase::Ready;
    }
    fn mark_failed(&mut self) {
        self.phase = Phase::Failed;
    }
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
#[cfg(any(unix, windows))]
struct SharedCrypto(Arc<dyn StorageCrypto>);

#[cfg(any(unix, windows))]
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
/// genuinely missing identity falls through to creation:
/// with enrollment when a credential is configured, or as a
/// fresh persistent identity for interactive browser login
/// (`interactive`, enrollment `None`) when it is not.
/// Busy/unsafe/crypto failures are terminal, never a reason
/// to enroll over the top. Ephemeral identities are always
/// fresh and always enroll (the caller rejects ephemeral
/// without a credential before this point).
#[cfg(any(unix, windows))]
fn open_identity(
    options: &crate::identity::StorageOptions,
    base: &std::path::Path,
    crypto: Option<Arc<dyn StorageCrypto>>,
    enrolled: bool,
    interactive: bool,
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
        Err(Error::Missing) if enrolled || interactive => {
            Ok((options.create(base, boxed(crypto))?, enrolled))
        }
        Err(error) => Err(error),
    }
}

pub struct Node {
    control: ts_control::Config,
    device: Device,
    network: Underlay,
    transitions: std::sync::Mutex<()>,
    #[cfg(any(unix, windows))]
    identity: std::sync::Mutex<crate::identity::Identity>,
    policy: Arc<Policy>,
    auth: std::sync::Mutex<AuthMachine>,
    /// Node public key from the identity record, checked
    /// against the self map before traffic is admitted.
    expected_key: tailscale::keys::NodePublicKey,
}

enum Advance {
    Ready,
    Pending,
    Terminal(StartError),
}

const STARTUP: Duration = Duration::from_secs(45);
const SHUTDOWN: Duration = Duration::from_secs(5);

fn transition(network: &Underlay, suspended: bool) -> bool {
    let state = network.state();
    if state.closed || !network.managed() {
        return false;
    }
    if state.online != suspended {
        return true;
    }
    let Some(epoch) = state.epoch.checked_add(1) else {
        return false;
    };
    network
        .publish(
            epoch,
            if suspended {
                NetworkEvent::Down
            } else {
                NetworkEvent::Up
            },
        )
        .is_ok()
}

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
        #[cfg(any(unix, windows))]
        let (identity, use_enrollment) = {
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
            // A missing persistent identity without a credential
            // is created for interactive browser login; the
            // sealed record is on disk before the Device starts,
            // so the login survives a restart mid-flow.
            let interactive = !cfg.ephemeral;
            let (mut id, use_enrollment) =
                open_identity(&options, base, crypto.map(Arc::from), present, interactive)
                    .map_err(|error| match error {
                        crate::identity::Error::Missing if !present => StartError::MissingIdentity,
                        error => StartError::Storage(error),
                    })?;
            cfg.key_state = id.begin().map_err(StartError::Storage)?.key_state;
            Arc::get_mut(&mut policy)
                .ok_or(StartError::Device)?
                .set_key(
                    tailscale::keys::NodeState::from(&cfg.key_state)
                        .node_keys
                        .public,
                );
            (id, use_enrollment)
        };
        #[cfg(not(any(unix, windows)))]
        let use_enrollment = {
            let _ = (state, crypto);
            present
        };
        let expected_key = tailscale::keys::NodeState::from(&cfg.key_state)
            .node_keys
            .public;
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
        let node = Self {
            control: (&cfg).into(),
            network,
            transitions: Default::default(),
            #[cfg(any(unix, windows))]
            identity: std::sync::Mutex::new(identity),
            device,
            policy,
            auth: std::sync::Mutex::new(AuthMachine::new()),
            expected_key,
        };
        // Settle briefly: an already-authorized node returns
        // Ready as before, and a login URL returns at once in
        // NeedsLogin (the Device keeps registering in the
        // background; supervise polls it to Ready). Only a
        // node still waiting for first control contact at the
        // deadline splits: with an enrollment credential that
        // is a start failure as before; without one (browser
        // login or resumed identity) it stays up in Starting
        // and the URL surfaces through status when it arrives.
        let deadline = tokio::time::Instant::now() + STARTUP;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match node
                .try_advance(remaining.min(Duration::from_secs(5)))
                .await
            {
                Advance::Ready => break,
                Advance::Terminal(error) => {
                    node.auth.lock().unwrap().mark_failed();
                    if !matches!(
                        node.device.shutdown(Some(SHUTDOWN)).await,
                        ShutdownStatus::Success
                    ) {
                        return Err(StartError::Shutdown);
                    }
                    return Err(error);
                }
                Advance::Pending => {
                    if matches!(node.auth_status(), AuthStatus::NeedsLogin { .. }) {
                        break;
                    }
                    if remaining.is_zero() {
                        if use_enrollment {
                            node.auth.lock().unwrap().mark_failed();
                            if !matches!(
                                node.device.shutdown(Some(SHUTDOWN)).await,
                                ShutdownStatus::Success
                            ) {
                                return Err(StartError::Shutdown);
                            }
                            return Err(StartError::Authorization);
                        }
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        pending.0 = None;
        Ok(node)
    }

    /// Current authorization progress for status reporting.
    pub fn auth_status(&self) -> AuthStatus {
        if self.network.state().closed {
            return AuthStatus::Stopped;
        }
        self.auth.lock().unwrap().status()
    }

    /// One authorization poll: feed the Device observation
    /// into the phase machine and, on the authorized edge,
    /// run identity `authorized()` then `self_map()` before
    /// admitting traffic. Pending is not an error: login may
    /// take as long as the user needs.
    async fn try_advance(&self, wait: Duration) -> Advance {
        {
            let auth = self.auth.lock().unwrap();
            if auth.is_ready() {
                return Advance::Ready;
            }
            if !auth.is_pending() {
                return Advance::Terminal(StartError::Authorization);
            }
        }
        match timeout(wait, self.device.is_authorized()).await {
            Err(_) => return Advance::Pending,
            Ok(Err(_)) => return Advance::Terminal(StartError::Authorization),
            Ok(Ok(AuthState::NotAuthorized(url))) => {
                self.auth.lock().unwrap().observe_login_url(url.to_string());
                return Advance::Pending;
            }
            Ok(Ok(AuthState::Authorized)) => {}
        }
        if self.auth.lock().unwrap().observe_authorized() {
            #[cfg(any(unix, windows))]
            if let Err(error) = self.identity.lock().unwrap().authorized() {
                return Advance::Terminal(StartError::Storage(error));
            }
        }
        let local = match timeout(wait, self.device.self_node()).await {
            Ok(Ok(local)) => local,
            _ => return Advance::Pending,
        };
        if local.node_key != self.expected_key || local.tailnet_address.ipv4.addr().is_unspecified()
        {
            return Advance::Terminal(StartError::SelfMap);
        }
        #[cfg(any(unix, windows))]
        if let Err(error) = self.identity.lock().unwrap().self_map(&local) {
            return Advance::Terminal(StartError::Storage(error));
        }
        if self.policy.snapshot().is_none() {
            return Advance::Pending;
        }
        self.auth.lock().unwrap().mark_ready();
        Advance::Ready
    }

    pub fn snapshot(&self) -> Option<Snapshot> {
        if self.network.state().closed || !self.auth.lock().unwrap().is_ready() {
            return None;
        }
        self.policy.snapshot()
    }

    fn ready(&self) -> bool {
        !self.network.state().closed && self.auth.lock().unwrap().is_ready()
    }

    /// Drive a pending interactive login to Ready, then
    /// guard it: a stale authorization must stop established
    /// flows, including idle flows. While login is pending
    /// this polls the Device (the fork keeps re-registering
    /// with the login followup until the user authorizes);
    /// only a terminal failure shuts the node down.
    pub async fn supervise(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self.network.state().closed {
                return;
            }
            let before = self.network.state();
            if (!before.online || *self.policy.resuming.borrow()) && self.policy.authorized() {
                continue;
            }
            if !self.auth.lock().unwrap().is_ready() {
                match self.try_advance(Duration::from_secs(5)).await {
                    Advance::Ready | Advance::Pending => continue,
                    Advance::Terminal(_) => {
                        self.auth.lock().unwrap().mark_failed();
                        self.network.close();
                        self.policy.invalidate();
                        self.device.force_shutdown(Some(SHUTDOWN)).await;
                        return;
                    }
                }
            }
            let valid = match timeout(Duration::from_secs(5), self.device.self_node()).await {
                Ok(Ok(local)) if !self.network.state().closed && self.policy.authorized() => {
                    #[cfg(any(unix, windows))]
                    {
                        self.identity.lock().is_ok_and(|mut id| {
                            id.self_map(&local).and_then(|_| id.access()).is_ok()
                        })
                    }
                    #[cfg(not(any(unix, windows)))]
                    {
                        local
                            .node_key_expiry
                            .is_none_or(|t| t > jiff::Timestamp::now())
                    }
                }
                _ => false,
            };
            if !valid && self.network.state().epoch != before.epoch && self.policy.authorized() {
                continue;
            }
            if !valid {
                self.auth.lock().unwrap().mark_failed();
                self.network.close();
                self.policy.invalidate();
                self.device.force_shutdown(Some(SHUTDOWN)).await;
                return;
            }
        }
    }

    /// Refresh the directly connected prefixes before changing underlays.
    pub fn replace_lan(&self, lan: Vec<IpNet>) -> crate::Result {
        self.policy.replace_lan(lan)
    }

    pub fn rebind(&self) -> crate::Result {
        let _guard = self.transitions.lock().unwrap();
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

    /// Suspend or resume the per-device underlay. This is deliberately a
    /// synchronous state transition so the endpoint on-demand controller can
    /// make the decision while holding no async locks. Existing sockets are
    /// invalidated by the underlay generation and new traffic resumes only
    /// after a newer Up event.
    pub fn set_suspended(&self, suspended: bool) -> bool {
        let _guard = self.transitions.lock().unwrap();
        if !self.network.managed() || self.network.state().closed || (suspended && !self.ready()) {
            return false;
        }
        let changed = transition(&self.network, suspended);
        if changed && suspended {
            *self.policy.writer.write().unwrap() = None;
            self.policy.resuming.send_replace(true);
            self.policy.clear_rtt();
        }
        changed
    }

    /// Wait for a current authenticated self map after an idle suspension.
    pub async fn wait_resumed(&self) -> crate::Result {
        let mut gate = self.policy.resuming.subscribe();
        let mut network = self.network.subscribe();
        loop {
            let state = *network.borrow_and_update();
            if state.closed || !state.online {
                return Err("native underlay unavailable");
            }
            if !*gate.borrow_and_update() && self.ready() && self.policy.authorized() {
                return Ok(());
            }
            tokio::select! {
                _=network.changed()=>{},
                _=gate.changed()=>{},
                _=tokio::time::sleep(Duration::from_millis(100)),if !self.ready()=>{},
            }
        }
    }

    pub fn suspended(&self) -> bool {
        self.network.managed() && !self.network.state().online
    }

    /// Use the same guarded transport as control, with no direct fallback.
    pub fn underlay(&self) -> Underlay {
        self.network.clone()
    }

    /// The node only accepts ACME DNS-01 values for a current control grant.
    pub async fn set_challenge(&self, domain: &str, value: &str) -> crate::Result {
        if value.len() != 43
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid DNS challenge");
        }
        let writer = self
            .policy
            .writer
            .read()
            .unwrap()
            .clone()
            .ok_or("control not connected")?;
        if !self
            .snapshot()
            .is_some_and(|s| s.cert_domains.iter().any(|d| d == domain))
        {
            return Err("certificate grant unavailable");
        }
        writer
            .set_txt(
                &format!("_acme-challenge.{}", domain.trim_start_matches("*.")),
                value,
            )
            .await
    }

    /// Bind before asking the stack to emit its first SYN.
    pub async fn tcp_via(
        &self,
        remote: SocketAddr,
        wanted: &str,
    ) -> crate::Result<(TcpStream, Option<FlowLease>)> {
        if self.policy.specific(remote.ip()) {
            return self.tcp_connect(remote).await.map(|s| (s, None));
        }
        let ip = self.snapshot().ok_or("not authorized")?.me.ips[usize::from(remote.is_ipv6())];
        let first = rand::random_range(0..20000u16);
        for n in 0..20000 {
            let local = SocketAddr::new(ip, 20000 + (first + n) % 20000);
            let lease = match self
                .policy
                .flows
                .bind(wanted, ts_packetfilter::IpProto::TCP, local)
            {
                Err("flow port busy") => continue,
                result => result?,
            };
            lease.permit(remote)?;
            let stream = self
                .device
                .tcp_connect_from(local, remote)
                .await
                .map_err(|_| "exit TCP connect")?;
            if !lease.accepts(remote) {
                return Err("exit revoked");
            }
            return Ok((stream, Some(lease)));
        }
        Err("exit TCP ports exhausted")
    }

    /// Retired explicit exits must not capture a later ordinary SYN.
    pub fn tcp_port_available(&self, local: SocketAddr) -> bool {
        self.policy
            .flows
            .available(ts_packetfilter::IpProto::TCP, local)
    }

    /// Reserve a source before a host TCP engine can enqueue a SYN.
    pub fn bind_exit_tcp(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        wanted: &str,
    ) -> crate::Result<Option<FlowLease>> {
        if !self.ready() {
            return Err("not authorized");
        }
        if self.policy.specific(remote.ip()) {
            return Ok(None);
        }
        let lease = self
            .policy
            .flows
            .bind(wanted, ts_packetfilter::IpProto::TCP, local)?;
        lease.permit(remote)?;
        Ok(Some(lease))
    }

    pub fn bind_exit_udp(&self, local: SocketAddr, wanted: &str) -> crate::Result<FlowLease> {
        if !self.ready() {
            return Err("not authorized");
        }
        self.policy
            .flows
            .bind(wanted, ts_packetfilter::IpProto::UDP, local)
    }
    pub fn udp_port_available(&self, local: SocketAddr) -> bool {
        self.policy
            .flows
            .available(ts_packetfilter::IpProto::UDP, local)
    }

    /// Returns only local MagicDNS answers. No fallback resolver.
    pub fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        if !self.ready() {
            return None;
        }
        self.policy.resolve(name)
    }

    /// Read the current DNS preference without starting a node or doing I/O.
    pub fn prefers_name(&self, name: &str, search: bool) -> bool {
        self.ready() && self.policy.preferred_domain(name, search)
    }

    /// Exclude the local node and default routes from endpoint preference.
    pub fn prefers_address(&self, ip: IpAddr) -> bool {
        self.ready() && self.policy.preferred_address(ip)
    }

    pub fn magic(&self, name: &str) -> Option<MagicAnswer> {
        self.ready().then(|| self.policy.magic(name)).flatten()
    }

    /// Stable ID for the exact forwarding decision used by the overlay.
    pub fn route(&self, address: IpAddr) -> Option<String> {
        if !self.ready() {
            return None;
        }
        self.policy.route(address)
    }

    pub fn exit(&self) -> ExitDecision {
        self.policy.exit()
    }

    pub fn peer_state(&self, stable_id: &str) -> Option<PeerState> {
        if !self.ready() {
            return None;
        }
        self.policy.peer_state(stable_id)
    }

    /// True only for an authenticated, unrouted public encrypted DNS server.
    pub fn use_resolver_underlay(&self, ip: IpAddr) -> bool {
        self.ready() && self.policy.public_resolver(ip)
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
        if !self.ready() {
            return Err("not authorized");
        }
        self.device.tcp_listen(bind).await.map_err(|_| "listen")
    }

    pub async fn udp_bind(&self, bind: SocketAddr) -> crate::Result<UdpSocket> {
        if !self.ready() {
            return Err("not authorized");
        }
        self.device.udp_bind(bind).await.map_err(|_| "bind")
    }

    pub async fn bind_ephemeral(&self, ip: IpAddr) -> crate::Result<UdpSocket> {
        // smoltcp refuses port zero. Use its dynamic range on the actual overlay IP.
        self.udp_bind((ip, rand::random_range(49152..=u16::MAX)).into())
            .await
    }
    pub async fn close(&self) -> ShutdownStatus {
        self.auth.lock().unwrap().mark_failed();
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
