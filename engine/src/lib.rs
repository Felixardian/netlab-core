#![allow(deprecated)]
//! sing-box runtime core: outbound graph, route evaluation, mixed inbound.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Mixed inbound dispatch (SOCKS/HTTP on one port): `protocol/mixed/inbound.go`.
//! - Socks outbound handshake: `protocol/socks/outbound.go`.
//! - Selector default/selection semantics: `protocol/group/selector.go`.
//! - URLTest health checking: see `urltest.rs`
//!   (`common/urltest/urltest.go`, `protocol/group/urltest.go`).
//! - Route rule matching order (first match wins, then final, then first
//!   outbound): `route/route.go`, `route/rule/`.
//! - Block outbound rejects dialing: `protocol/block/outbound.go`.
//!
//! DNS layer: see `dns.rs`. Provider injection (SBR extension): see
//! `provider.rs`. TUN inbound: see `tun.rs`. UDP data plane
//! (packet connections, NAT/session table, SOCKS5 UDP ASSOCIATE):
//! see `udp.rs`. Group selection switching interrupts existing
//! connections per common/interrupt (internal always, external
//! only with interrupt_exist_connections); see urltest.rs.
//! Deviation (explicit): detours pre-resolved outside dial_leaf
//! in dns.rs/provider.rs do not register for interruption.

#[cfg(target_os = "linux")]
pub mod auto_redirect;
pub mod bbolt;
pub mod bridge;
pub mod dns;
pub mod flow;
pub mod geo;
pub mod host;
pub mod http_client;
pub mod inbounds;
#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod netns;
pub mod ping;
pub mod processing;
pub mod provider;
pub mod route;
pub mod ruleset;
pub mod service_runtime;
pub mod services;
pub mod srs;
pub mod tor;
pub mod udp;
pub mod ui_nodes;
pub mod ui_runtime;
pub mod urltest;

pub use adapter::RouteDecision;

use adapter::{DialContext, PacketConn, ReplySink};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use option::{InboundKind, Options, OutboundKind};
use proto::outbound::{
    anytls, cns, naive, protocol, quic, shadowtls, snell, ssh, udp as proto_udp, vmess,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Rule UUID (route/rule/rule_abstract.go: uuid.NewString at
/// rule construction). Random v4 from /dev/urandom, with a
/// time/pid/counter hash fallback where urandom is unavailable.
fn new_rule_uuid() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| {
            use std::io::Read;
            file.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ ((std::process::id() as u64) << 32)
            ^ COUNTER.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
        let mut state = seed | 1;
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 32) as u8;
        }
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Process find level (common/process FindLevel): 0 none,
/// 1 owner (process_name/package/user), 2 path
/// (process_path/process_path_regex, or route.find_process).
fn conditions_find_process_level(conditions: &option::Conditions) -> u8 {
    if !conditions.process_path.is_empty() || !conditions.process_path_regex.is_empty() {
        2
    } else if !conditions.process_name.is_empty()
        || !conditions.package_name.is_empty()
        || !conditions.package_name_regex.is_empty()
        || !conditions.user.is_empty()
        || !conditions.user_id.is_empty()
    {
        1
    } else {
        0
    }
}

fn rule_find_process_level(rule: &option::Rule) -> u8 {
    match rule {
        option::Rule::Default { conditions, .. } => conditions_find_process_level(conditions),
        option::Rule::Logical { rules, .. } => {
            rules.iter().map(rule_find_process_level).max().unwrap_or(0)
        }
    }
}

fn dns_rule_find_process_level(rule: &option::DnsRule) -> u8 {
    match rule {
        option::DnsRule::Default { conditions, .. } => conditions_find_process_level(conditions),
        option::DnsRule::Logical { rules, .. } => rules
            .iter()
            .map(dns_rule_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

fn headless_find_process_level(rule: &option::HeadlessRule) -> u8 {
    match rule {
        option::HeadlessRule::Default(conditions) => conditions_find_process_level(conditions),
        option::HeadlessRule::Logical { rules, .. } => rules
            .iter()
            .map(headless_find_process_level)
            .max()
            .unwrap_or(0),
    }
}

pub struct Engine {
    weak: Mutex<std::sync::Weak<Engine>>,
    pub(crate) options: Options,
    pub(crate) geo_db: Mutex<geo::GeoDb>,
    pub(crate) selections: Mutex<HashMap<String, String>>,
    /// Manual URLTest delays for selector/loadbalance groups
    /// (libbox URLTest probes any group; history shown in UI).
    pub(crate) manual_delays: Mutex<HashMap<String, HashMap<String, u16>>>,
    pub(crate) urltest: HashMap<String, Arc<urltest::UrlTestState>>,
    pub(crate) loadbalance: HashMap<String, Arc<urltest::LoadBalanceState>>,
    /// Existing connections per selector/urltest group, for
    /// interrupt_exist_connections (common/interrupt.Group).
    group_connections: Mutex<HashMap<String, Vec<GroupConnection>>>,
    pub(crate) dns_state: dns::DnsState,
    anytls_clients: Mutex<HashMap<String, Arc<anytls::AnyTlsClient>>>,
    /// Last Vision splice per outbound tag, for desensitized
    /// urltest failure diagnostics (xtls/cipher/command state).
    pub(crate) vision_diags: Mutex<HashMap<String, Arc<common::VisionSplice>>>,
    mux_clients: Mutex<HashMap<String, Arc<transport::mux::MuxClient>>>,
    vless_encryption:
        Mutex<HashMap<String, Option<Arc<proto::outbound::encryption::VlessEncryption>>>>,
    ssh_clients: Mutex<HashMap<String, Arc<ssh::SshClient>>>,
    snell_clients: Mutex<HashMap<String, Arc<snell::SnellClient>>>,
    tor_clients:
        tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Arc<tor::TorClient>>>>>,
    naive_clients: Mutex<HashMap<String, Arc<naive::NaiveClient>>>,
    http_clients: Mutex<HashMap<String, Arc<protocol::HttpClient>>>,
    /// Shared http_client transports by tag (common/httpclient
    /// manager sharedTransports + implicit default): connection
    /// pools, HTTP/2 fallback memory, HTTP/3 broken backoff.
    pub(crate) http_transports: Mutex<HashMap<String, Arc<http_client::SharedHttpTransport>>>,
    pub(crate) quic_clients: Mutex<HashMap<String, Arc<quic::QuicCache>>>,
    /// Provider-injected nodes by full tag (`<provider>/<node>`).
    pub(crate) dynamic: Mutex<HashMap<String, option::Outbound>>,
    pub(crate) providers_state: Mutex<HashMap<String, provider::ProviderState>>,
    pub(crate) providers_updating: Mutex<HashSet<String>>,
    pub(crate) providers_started: std::sync::atomic::AtomicBool,
    pub(crate) rule_sets_state: ruleset::RuleSetsState,
    pub(crate) rule_sets_started: Mutex<bool>,
    pub(crate) host_environment: Mutex<common::HostEnvironment>,
    /// Reject flood protection (route/rule/rule_action.go): trigger
    /// times per rule, keyed ("route"|"dns", rule index); after 50
    /// triggers in 30s the method is overwritten to drop unless
    /// the rule sets no_drop.
    pub(crate) reject_triggers:
        Mutex<HashMap<(&'static str, usize), std::collections::VecDeque<std::time::Instant>>>,
    /// Route rule UUIDs + disabled state (route/rule/
    /// rule_abstract.go abstractRule; clash API GET /rules and
    /// PUT /rules/{uuid} toggle). One entry per top-level rule.
    pub(crate) rule_uuids: Vec<String>,
    pub(crate) rule_disabled: Vec<std::sync::atomic::AtomicBool>,
    /// DNS rule UUIDs + disabled state, same abstractRule
    /// mechanism (clash API lists DNS rules before route rules
    /// and PUT /rules/{uuid} searches both).
    pub(crate) dns_rule_uuids: Vec<String>,
    pub(crate) dns_rule_disabled: Vec<std::sync::atomic::AtomicBool>,
    /// Static find-process level from route.find_process and
    /// route/DNS rule conditions (route/router.go NewRouter),
    /// plus the loaded rule-sets' level (updateRuleSetFindProcessLevel).
    pub(crate) static_find_process_level: u8,
    pub(crate) rule_set_find_process_level: std::sync::atomic::AtomicU8,
    pub(crate) provider_load_error: Mutex<Option<String>>,
    pub(crate) udp_sessions: Arc<udp::UdpSessions>,
    pub(crate) wg_clients: tokio::sync::Mutex<HashMap<String, Arc<dyn adapter::Endpoint>>>,
    pub(crate) logger: Arc<common::Logger>,
    pub(crate) logger_error: Mutex<Option<String>>,
    /// common/netns manager state: construction error
    /// (box.New), holder command (`sing-box run` only),
    /// created unshare holders, Initialize-stage latch.
    pub(crate) netns_error: Mutex<Option<String>>,
    pub(crate) netns_holder_args: Mutex<Vec<String>>,
    pub(crate) netns_holders: Mutex<Vec<netns::NetnsHolder>>,
    pub(crate) netns_started: Mutex<bool>,
    pub(crate) clash_mode: Mutex<String>,
    pub(crate) mode_list: Vec<String>,
    pub(crate) cache_file: Mutex<Option<Arc<services::CacheFile>>>,
    /// resolved service per-link DNS state (SetLink* writes,
    /// resolved DNS transport reads; service/resolved).
    pub(crate) resolved_links: Arc<dns::ResolvedLinksState>,
    pub(crate) services_started: Mutex<bool>,
    pub(crate) clash_api_addr: Mutex<Option<SocketAddr>>,
    pub(crate) connections: Mutex<HashMap<String, Arc<services::ConnectionInfo>>>,
    pub(crate) connection_seq: AtomicU64,
    pub(crate) traffic_up: Arc<AtomicU64>,
    pub(crate) traffic_down: Arc<AtomicU64>,
    /// v2ray_api stats counters by v2ray counter name.
    pub(crate) stats_counters: Mutex<HashMap<String, Arc<AtomicU64>>>,
    pub(crate) ntp_status: Mutex<services::NtpStatus>,
    pub(crate) clash_mode_hook: Mutex<Option<host::ClashModeHook>>,
    pub(crate) select_hook: Mutex<Option<host::SelectHook>>,
    pub(crate) owner_finder: Mutex<Option<host::OwnerFinder>>,
    pub(crate) owner_cache: Mutex<HashMap<host::OwnerCacheKey, host::OwnerCacheValue>>,
    /// libbox LocalDNSTransport host callback (Android local DNS
    /// must not loop into the TUN through the system resolver).
    pub(crate) local_dns_transport: Mutex<Option<common::LocalDnsTransport>>,
    /// Host requires the platform local DNS transport (ffi sets
    /// this on Android); a local server without the callback
    /// then fails explicitly instead of self-looping.
    pub(crate) require_local_dns_transport: AtomicBool,
    pub processing: Arc<processing::Processing>,
    pub(crate) service_addrs: Mutex<HashMap<String, SocketAddr>>,
    pub(crate) ssm_states: Mutex<HashMap<String, Arc<service_runtime::SsmState>>>,
    pub(crate) oom_state: Arc<service_runtime::OomState>,
    pub(crate) credential_proxy_upstream: Mutex<HashMap<String, String>>,
    /// api Subscribe*Status endpoint records by tag.
    pub(crate) endpoint_status: Mutex<HashMap<String, service_runtime::EndpointStatusRecord>>,
    /// Dynamic usbip devices provided via ProvideUSBDevices,
    /// by usbip-server service tag.
    pub(crate) usbip_dynamic: Mutex<HashMap<String, Arc<service_runtime::UsbipDynamicHost>>>,
    pub(crate) started_at: u64,
    /// experimental.observability state, constructed at
    /// start_services when enabled (observability.New).
    pub(crate) observability: Mutex<Option<Arc<services::ObservabilityState>>>,
    /// Host platform interface present (libbox ffi): clash
    /// API /restart is not mounted then (clashapi/server.go
    /// PlatformInterface check).
    pub(crate) platform_host: AtomicBool,
    pub(crate) restart_in_progress: AtomicBool,
    /// clash_api external UI download state (server.go
    /// lastEtag/lastUpdated + updateAccess).
    pub(crate) external_ui_state: Mutex<services::ExternalUiState>,
    pub(crate) external_ui_lock: tokio::sync::Mutex<()>,
    /// Closed connections retained for observability recent
    /// queries (trafficcontrol closedConnections).
    pub(crate) recent_connections: Mutex<std::collections::VecDeque<Arc<services::ConnectionInfo>>>,
    /// Bridge outbound backends by tag (protocol/bridge),
    /// started before TUN inbounds.
    pub(crate) bridge_ports: Mutex<HashMap<String, Arc<dyn adapter::FlowPort>>>,
    pub(crate) bridge_started: Mutex<bool>,
}

// ---- group connection interruption (common/interrupt) ----
//
// selector.go SelectOutbound / urltest.go performUpdateCheck call
// interruptGroup.Interrupt(interruptExternalConnections) when the
// selection changes. common/interrupt.Group.Interrupt closes
// internal connections always and external ones only when the flag
// is set. External = routed inbound connections (route/route.go
// marks them); DNS client and adapter-internal dials are internal.
//
// Here every dial runs inside a GROUP_CHAIN task-local scope that
// records the selector/urltest groups resolved along the way; the
// resulting stream/packet conn is wrapped in an InterruptStream /
// InterruptPacket registered under each group. Interrupting sets
// the handle: reads see EOF, writes/sends fail, pending packet
// receives wake with an error.

pub(crate) struct GroupConnection {
    handle: std::sync::Weak<InterruptHandle>,
    external: bool,
}

pub(crate) struct InterruptHandle {
    closed: AtomicBool,
    notify: tokio::sync::Notify,
}

impl InterruptHandle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }
    fn interrupt(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

tokio::task_local! {
    /// (groups resolved in this dial, external flag). Arc<Mutex>
    /// keeps the scope Send across await points.
    static GROUP_CHAIN: Arc<Mutex<(Vec<String>, bool)>>;
}

tokio::task_local! {
    /// DNS exchange <-> dial recursion depth. A DNS detour dial
    /// resolves the node server through DNS, whose detour dials
    /// again...; each leg resets the detour `depth` parameter,
    /// so this task-local is the bound that actually stops a
    /// detour/domain_resolver cycle instead of recursing until
    /// every stage times out.
    static EXCHANGE_DIAL_DEPTH: usize;
}

pub(crate) const EXCHANGE_DIAL_MAX_DEPTH: usize = 48;

/// Run `future` one recursion level deeper; error explicitly
/// past the cap. `what` names the leg for the error message.
pub(crate) async fn with_exchange_dial_guard<F>(
    what: &str,
    future: F,
) -> Result<F::Output, CoreError>
where
    F: std::future::Future,
{
    let depth = EXCHANGE_DIAL_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth >= EXCHANGE_DIAL_MAX_DEPTH {
        return Err(msg(format!(
            "dns/dial recursion too deep (>{EXCHANGE_DIAL_MAX_DEPTH} at {what}): possible dns detour/domain_resolver cycle"
        )));
    }
    Ok(EXCHANGE_DIAL_DEPTH.scope(depth + 1, future).await)
}

pub(crate) fn group_chain_snapshot() -> Vec<String> {
    GROUP_CHAIN
        .try_with(|chain| chain.lock().unwrap().0.clone())
        .unwrap_or_default()
}

pub(crate) fn record_group_chain(tag: &str) {
    let _ = GROUP_CHAIN.try_with(|chain| {
        let mut chain = chain.lock().unwrap();
        if !chain.0.iter().any(|g| g == tag) {
            chain.0.push(tag.to_string());
        }
    });
}

struct InterruptStream {
    inner: BoxStream,
    handle: Arc<InterruptHandle>,
}

impl tokio::io::AsyncRead for InterruptStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Ok(())); // EOF
        }
        // Register for interrupt wakeup; without this a switch
        // never wakes a blocked read (notify_waiters with no
        // registered waiter is lost).
        {
            let handle = self.handle.clone();
            let notified = handle.notify.notified();
            tokio::pin!(notified);
            if std::future::Future::poll(notified.as_mut(), cx).is_ready() || handle.is_closed() {
                return std::task::Poll::Ready(Ok(()));
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for InterruptStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection interrupted by group switch",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct InterruptPacket {
    inner: PacketConn,
    handle: Arc<InterruptHandle>,
}

impl adapter::PacketConnection for InterruptPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            self.inner.send_to(payload, dst).await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.notified() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.recv_from() => result,
            }
        })
    }
}

/// Packet connection through an endpoint that resolves domain
/// destinations first (common/dialer NewInnerDNSQueryOptions:
/// `inner_domain_resolver` forces the resolver for destinations
/// dialed through the endpoint; unset follows DNS route rules).
/// The inner stacks only accept IP destinations.
struct InnerResolvingPacket {
    inner: PacketConn,
    engine: std::sync::Weak<Engine>,
    resolver: Option<option::DomainResolver>,
    inbound: String,
}

impl adapter::PacketConnection for InnerResolvingPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if dst.host.parse::<IpAddr>().is_ok() {
                return self.inner.send_to(payload, dst).await;
            }
            let engine = self.engine.upgrade().ok_or_else(|| msg("engine is gone"))?;
            let ips = engine
                .resolve_domain(
                    &dst.host,
                    self.resolver.as_ref().and_then(|r| r.server_tag()),
                    self.resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                    &self.inbound,
                    false,
                )
                .await?;
            let ip = ips
                .first()
                .ok_or_else(|| msg(format!("no addresses for {}", dst.host)))?;
            self.inner
                .send_to(payload, &UdpAddr::new(ip.to_string(), dst.port))
                .await
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move { self.inner.recv_from().await })
    }
}

/// option/direct.go proxy_protocol: write PROXY protocol
/// v1 (text) or v2 (binary) header for the inbound source.
async fn write_proxy_protocol(
    stream: &mut BoxStream,
    version: u16,
    target: &Target,
    dst: Option<std::net::SocketAddr>,
) -> Result<(), CoreError> {
    let src_ip = target
        .meta
        .source_ip
        .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let src_port = target.meta.source_port.unwrap_or(0);
    let (dst_ip, dst_port) = match dst {
        Some(addr) => (addr.ip(), addr.port()),
        None => (
            target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok())
                .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])),
            target.port,
        ),
    };
    let header: Vec<u8> = match version {
        1 => match (src_ip, dst_ip) {
            (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => {
                format!("PROXY TCP4 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => {
                format!("PROXY TCP6 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        _ => {
            let mut out = Vec::new();
            out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            out.push(0x21); // version 2, PROXY command
            match (src_ip, dst_ip) {
                (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                    out.push(0x11);
                    out.extend_from_slice(&12u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                    out.push(0x21);
                    out.extend_from_slice(&36u16.to_be_bytes());
                    out.extend_from_slice(&src.octets());
                    out.extend_from_slice(&dst.octets());
                }
                _ => {
                    out.push(0x00);
                    out.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&out).await?;
                    return Ok(());
                }
            }
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(&dst_port.to_be_bytes());
            out
        }
    };
    stream.write_all(&header).await?;
    Ok(())
}

/// HTTP outbound dial parts captured by the connect/http3
/// closures (protocol/http/outbound.go).
#[derive(Clone)]
struct HttpParts {
    server: String,
    server_port: u16,
    tls: Option<option::TlsOptions>,
    detour: Option<String>,
    domain_resolver: Option<option::DomainResolver>,
    quic: option::QuicOptions,
    h3_congestion_control: String,
}

/// Pre-match handoff for an accepted UDP flow:
/// (leaf, matched rule, groups, target).
pub(crate) type AcceptedUdp = (String, Option<usize>, Vec<String>, Option<Target>);

impl Engine {
    pub fn new(options: Options) -> Arc<Self> {
        let urltest = Self::build_urltest_states(&options);
        let loadbalance = Self::build_loadbalance_states(&options);
        // log/log.go New: build logger from log options; a bad
        // output path fails startup (start_services), not silently.
        let observable = options
            .experimental
            .clash_api
            .as_ref()
            .is_some_and(|api| api.external_controller.is_some())
            || options.services.iter().any(|svc| svc.service_type == "api");
        let (logger, logger_error) = match common::Logger::new(
            options.log.disabled,
            options.log.level.as_deref(),
            options.log.output.as_deref(),
            options.log.timestamp,
            observable,
        ) {
            Ok(logger) => (Arc::new(logger), None),
            Err(e) => (
                Arc::new(common::Logger::capture(common::LogLevel::Trace)),
                Some(e),
            ),
        };
        // experimental/clashmode: default mode + mode list from
        // route/DNS rule clash_mode conditions.
        let (clash_mode, mode_list) = Self::initial_clash_mode(&options);
        let processing = processing::Processing::new(&options);
        let rule_uuids: Vec<String> = (0..options.route.rules.len())
            .map(|_| new_rule_uuid())
            .collect();
        let rule_disabled: Vec<std::sync::atomic::AtomicBool> = (0..options.route.rules.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let dns_rule_uuids: Vec<String> = (0..options.dns.rules.len())
            .map(|_| new_rule_uuid())
            .collect();
        let dns_rule_disabled: Vec<std::sync::atomic::AtomicBool> = (0..options.dns.rules.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        // route/router.go NewRouter: find_process or a
        // process-path condition => path level; an owner
        // condition => owner level. (Android with a platform
        // interface also defaults to owner upstream; here the
        // host registers the owner finder only when it can
        // answer, and gating below still requires a level, so
        // Android package matching needs a package condition or
        // find_process in config — stated deviation.)
        let static_find_process_level = if options.route.find_process {
            2
        } else {
            options
                .route
                .rules
                .iter()
                .map(rule_find_process_level)
                .chain(options.dns.rules.iter().map(dns_rule_find_process_level))
                .max()
                .unwrap_or(0)
        };
        // box.New: netns manager construction validates declared
        // namespaces and publishes the ResolvePath table.
        let netns_error = netns::construct_network_namespaces(&options);
        let engine = Arc::new(Self {
            weak: Mutex::new(std::sync::Weak::new()),
            geo_db: Mutex::new(geo::GeoDb::load(
                options
                    .route
                    .geoip
                    .as_ref()
                    .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
                options
                    .route
                    .geosite
                    .as_ref()
                    .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
            )),
            options,
            selections: Mutex::new(HashMap::new()),
            manual_delays: Mutex::new(HashMap::new()),
            urltest,
            loadbalance,
            group_connections: Mutex::new(HashMap::new()),
            dns_state: dns::DnsState::new(),
            anytls_clients: Mutex::new(HashMap::new()),
            vision_diags: Mutex::new(HashMap::new()),
            mux_clients: Mutex::new(HashMap::new()),
            vless_encryption: Mutex::new(HashMap::new()),
            ssh_clients: Mutex::new(HashMap::new()),
            snell_clients: Mutex::new(HashMap::new()),
            tor_clients: tokio::sync::Mutex::new(HashMap::new()),
            naive_clients: Mutex::new(HashMap::new()),
            http_clients: Mutex::new(HashMap::new()),
            http_transports: Mutex::new(HashMap::new()),
            quic_clients: Mutex::new(HashMap::new()),
            dynamic: Mutex::new(HashMap::new()),
            providers_state: Mutex::new(HashMap::new()),
            providers_updating: Mutex::new(HashSet::new()),
            providers_started: std::sync::atomic::AtomicBool::new(false),
            rule_sets_state: Mutex::new(HashMap::new()),
            rule_sets_started: Mutex::new(false),
            host_environment: Mutex::new(common::HostEnvironment::default()),
            reject_triggers: Mutex::new(HashMap::new()),
            rule_uuids,
            rule_disabled,
            dns_rule_uuids,
            dns_rule_disabled,
            static_find_process_level,
            rule_set_find_process_level: std::sync::atomic::AtomicU8::new(0),
            provider_load_error: Mutex::new(None),
            udp_sessions: Arc::new(udp::UdpSessions::new()),
            wg_clients: tokio::sync::Mutex::new(HashMap::new()),
            logger,
            logger_error: Mutex::new(logger_error),
            netns_error: Mutex::new(netns_error),
            netns_holder_args: Mutex::new(Vec::new()),
            netns_holders: Mutex::new(Vec::new()),
            netns_started: Mutex::new(false),
            clash_mode: Mutex::new(clash_mode),
            mode_list,
            cache_file: Mutex::new(None),
            resolved_links: Arc::new(dns::ResolvedLinksState::default()),
            services_started: Mutex::new(false),
            clash_api_addr: Mutex::new(None),
            connections: Mutex::new(HashMap::new()),
            connection_seq: AtomicU64::new(0),
            traffic_up: Arc::new(AtomicU64::new(0)),
            traffic_down: Arc::new(AtomicU64::new(0)),
            stats_counters: Mutex::new(HashMap::new()),
            ntp_status: Mutex::new(services::NtpStatus::default()),
            clash_mode_hook: Mutex::new(None),
            select_hook: Mutex::new(None),
            owner_finder: Mutex::new(None),
            owner_cache: Mutex::new(HashMap::new()),
            local_dns_transport: Mutex::new(None),
            require_local_dns_transport: AtomicBool::new(false),
            processing,
            service_addrs: Mutex::new(HashMap::new()),
            ssm_states: Mutex::new(HashMap::new()),
            oom_state: Arc::new(service_runtime::OomState::default()),
            credential_proxy_upstream: Mutex::new(HashMap::new()),
            endpoint_status: Mutex::new(HashMap::new()),
            usbip_dynamic: Mutex::new(HashMap::new()),
            started_at: service_runtime::unix_now(),
            observability: Mutex::new(None),
            platform_host: AtomicBool::new(false),
            restart_in_progress: AtomicBool::new(false),
            external_ui_state: Mutex::new(services::ExternalUiState::default()),
            external_ui_lock: tokio::sync::Mutex::new(()),
            recent_connections: Mutex::new(std::collections::VecDeque::new()),
            bridge_ports: Mutex::new(HashMap::new()),
            bridge_started: Mutex::new(false),
        });
        *engine.weak.lock().unwrap() = Arc::downgrade(&engine);
        // Inline providers hold their nodes from construction
        // (provider/local/lcoal.go NewProviderInline UpdateNodes).
        engine.load_inline_providers();
        engine.load_inline_rule_sets();
        engine
    }

    /// Install the host LocalDNSTransport (libbox
    /// PlatformInterface.LocalDNSTransport).
    pub fn set_local_dns_transport(&self, transport: Option<common::LocalDnsTransport>) {
        *self.local_dns_transport.lock().unwrap() = transport;
    }

    pub fn set_require_local_dns_transport(&self, require: bool) {
        self.require_local_dns_transport
            .store(require, Ordering::Relaxed);
    }

    pub fn has_local_dns_transport(&self) -> bool {
        self.local_dns_transport.lock().unwrap().is_some()
    }

    /// experimental/clashmode/mode_list.go CalculateModeList +
    /// manager.go NewManager: default mode is clash_api
    /// default_mode or "Rule", prepended to the mode list when
    /// absent; other modes come from rule clash_mode conditions.
    fn initial_clash_mode(options: &Options) -> (String, Vec<String>) {
        fn collect(rule: &option::Rule, out: &mut Vec<String>) {
            match rule {
                option::Rule::Default { conditions, .. } => {
                    for mode in &conditions.clash_mode {
                        if !mode.is_empty() {
                            out.push(mode.clone());
                        }
                    }
                }
                option::Rule::Logical { rules, .. } => {
                    for rule in rules {
                        collect(rule, out);
                    }
                }
            }
        }
        fn collect_dns(rule: &option::DnsRule, out: &mut Vec<String>) {
            match rule {
                option::DnsRule::Default { conditions, .. } => {
                    for mode in &conditions.clash_mode {
                        if !mode.is_empty() {
                            out.push(mode.clone());
                        }
                    }
                }
                option::DnsRule::Logical { rules, .. } => {
                    for rule in rules {
                        collect_dns(rule, out);
                    }
                }
            }
        }
        // clashmode/mode_list.go CalculateModeList: route
        // rules then DNS rules, exact-string dedupe, custom
        // modes sorted, predefined Rule/Global/Direct (when
        // present) last in that order.
        let mut clash_modes: Vec<String> = Vec::new();
        for rule in &options.route.rules {
            collect(rule, &mut clash_modes);
        }
        for rule in &options.dns.rules {
            collect_dns(rule, &mut clash_modes);
        }
        let mut uniq: Vec<String> = Vec::new();
        for mode in clash_modes {
            if !uniq.contains(&mode) {
                uniq.push(mode);
            }
        }
        const PREDEFINED: [&str; 3] = ["Rule", "Global", "Direct"];
        let mut mode_list: Vec<String> = uniq
            .iter()
            .filter(|mode| !PREDEFINED.contains(&mode.as_str()))
            .cloned()
            .collect();
        mode_list.sort();
        for mode in PREDEFINED {
            if uniq.iter().any(|m| m == mode) {
                mode_list.push(mode.to_string());
            }
        }
        // clashmode/manager.go NewManager.
        let default_mode = options
            .experimental
            .clash_api
            .as_ref()
            .and_then(|api| api.default_mode.clone())
            .filter(|mode| !mode.is_empty())
            .unwrap_or_else(|| "Rule".to_string());
        if !mode_list.contains(&default_mode) {
            mode_list.insert(0, default_mode.clone());
        }
        (default_mode, mode_list)
    }

    /// Mark a host platform interface (libbox): clash API
    /// /restart is not mounted for platform hosts.
    pub fn set_platform_host(&self, present: bool) {
        self.platform_host.store(present, Ordering::Relaxed);
    }

    pub fn select(&self, group: &str, member: &str) -> Result<(), CoreError> {
        match self.kind_clone(group) {
            Some(OutboundKind::Selector {
                default,
                interrupt_exist_connections,
                ..
            }) => {
                let members = self.group_members(group);
                if !members.iter().any(|m| m == member) {
                    return Err(msg(format!("{member} is not a member of {group}")));
                }
                // selector.go SelectOutbound: swapping to the same
                // member returns without interrupting; a real
                // change interrupts existing connections (external
                // only with interrupt_exist_connections).
                let previous = self
                    .selections
                    .lock()
                    .unwrap()
                    .get(group)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned());
                self.selections
                    .lock()
                    .unwrap()
                    .insert(group.to_string(), member.to_string());
                if previous.as_deref() != Some(member) {
                    self.interrupt_group_connections(group, interrupt_exist_connections);
                }
                // protocol/group/selector.go SelectOutbound stores
                // to cache_file when present.
                if let Some(cache) = self.cache_file() {
                    cache.store_selected(group, member);
                }
                self.log(
                    common::LogLevel::Info,
                    format!("selector {group} selected {member}"),
                );
                self.fire_select_hook(group, member);
                Ok(())
            }
            Some(_) => Err(msg(format!("{group} is not a selector"))),
            None => Err(msg(format!("unknown outbound: {group}"))),
        }
    }

    /// Inject host environment values (clash mode, network type,
    /// wifi, process/package/user) used by route/DNS conditions
    /// when a connection does not carry them.
    pub fn set_host_environment(&self, env: common::HostEnvironment) {
        *self.host_environment.lock().unwrap() = env;
    }

    /// route/router.go findProcessLevel / NeedFindProcess.
    pub(crate) fn find_process_level(&self) -> u8 {
        self.static_find_process_level
            .max(self.rule_set_find_process_level.load(Ordering::Relaxed))
    }

    /// route/router.go updateRuleSetFindProcessLevel: recompute
    /// from loaded rule-set metadata after a set loads/updates.
    pub(crate) fn update_rule_set_find_process_level(&self) {
        let level = {
            let state = self.rule_sets_state.lock().unwrap();
            state
                .values()
                .flat_map(|set| set.rules.iter())
                .map(headless_find_process_level)
                .max()
                .unwrap_or(0)
        };
        self.rule_set_find_process_level
            .store(level, Ordering::Relaxed);
    }

    pub(crate) fn with_host_environment(&self, target: &Target) -> Target {
        let mut target = target.clone();
        let env = self.host_environment.lock().unwrap().clone();
        target.meta.apply_host_environment(&env);
        // route/rule/rule_item_clash_mode.go reads the clash mode
        // manager; it exists when clash_api is configured.
        if target.meta.clash_mode.is_none() && self.options.experimental.clash_api.is_some() {
            target.meta.clash_mode = Some(self.clash_mode());
        }
        // route.find_neighbor / dhcp_lease_files: fill source
        // MAC/hostname from the neighbor table and DHCP leases
        // (route/neighbor*.go upstream; here /proc/net/arp +
        // dnsmasq/ISC lease files).
        if (self.options.route.find_neighbor || !self.options.route.dhcp_lease_files.is_empty())
            && (target.meta.source_mac_address.is_none() || target.meta.source_hostname.is_none())
        {
            if let Some(source_ip) = target.meta.source_ip {
                let (mac, hostname) =
                    neighbor_lookup(source_ip, &self.options.route.dhcp_lease_files);
                if target.meta.source_mac_address.is_none() {
                    target.meta.source_mac_address = mac;
                }
                if target.meta.source_hostname.is_none() {
                    target.meta.source_hostname = hostname;
                }
            }
        }
        // PlatformInterface.FindConnectionOwner: fill process /
        // package / user when the inbound did not carry them
        // (route/rule/rule_item_process*.go, rule_item_package_name.go).
        // Only when a process condition (or find_process) needs
        // it (route/router.go NeedFindProcess; previously the
        // host callback ran unconditionally), only for local
        // sources when interface addresses are known
        // (process_cache.go isLocalSource), cached 200ms/256
        // entries per flow tuple (processCache).
        let find_level = self.find_process_level();
        if find_level > 0
            && target.meta.process_path.is_none()
            && target.meta.package_name.is_none()
        {
            if let (Some(src_ip), Some(src_port)) = (target.meta.source_ip, target.meta.source_port)
            {
                let known_addrs: Vec<IpAddr> = target
                    .meta
                    .interface_addresses
                    .iter()
                    .copied()
                    .chain(
                        target
                            .meta
                            .host_interfaces
                            .iter()
                            .flat_map(|(_, _, addrs)| addrs.iter().copied()),
                    )
                    .collect();
                let local_source =
                    src_ip.is_loopback() || known_addrs.is_empty() || known_addrs.contains(&src_ip);
                if local_source {
                    let key = (
                        target.network.clone(),
                        src_ip.to_string(),
                        src_port,
                        target.host.clone(),
                        target.port,
                        find_level,
                    );
                    let cached = self
                        .owner_cache
                        .lock()
                        .unwrap()
                        .get(&key)
                        .filter(|(at, _)| at.elapsed() <= std::time::Duration::from_millis(200))
                        .map(|(_, owner)| owner.clone());
                    let owner = match cached {
                        Some(owner) => owner,
                        None => {
                            let finder = self.owner_finder.lock().unwrap().clone();
                            let owner = finder.and_then(|finder| {
                                finder(
                                    if target.network == "udp" { 17 } else { 6 },
                                    &src_ip.to_string(),
                                    i32::from(src_port),
                                    &target.host,
                                    i32::from(target.port),
                                )
                            });
                            let mut cache = self.owner_cache.lock().unwrap();
                            cache.retain(|_, (at, _)| {
                                at.elapsed() <= std::time::Duration::from_millis(200)
                            });
                            if cache.len() >= 256 {
                                cache.clear();
                            }
                            cache.insert(key, (std::time::Instant::now(), owner.clone()));
                            owner
                        }
                    };
                    if let Some(owner) = owner {
                        if target.meta.process_name.is_none() {
                            target.meta.process_name = owner.process_name();
                        }
                        if !owner.process_path.is_empty() {
                            target.meta.process_path = Some(owner.process_path.clone());
                        }
                        if target.meta.package_name.is_none() {
                            target.meta.package_name = owner.package_names.first().cloned();
                        }
                        if target.meta.user.is_none() && !owner.user_name.is_empty() {
                            target.meta.user = Some(owner.user_name.clone());
                        }
                        if target.meta.user_id.is_none() && owner.user_id >= 0 {
                            target.meta.user_id = Some(owner.user_id);
                        }
                    }
                }
            }
        }
        target
    }

    fn load_inline_rule_sets(&self) {
        for set in &self.options.route.rule_sets {
            if let option::RuleSetKind::Inline { rules } = &set.kind {
                for tag in &set.tags {
                    self.rule_sets_state.lock().unwrap().insert(
                        tag.clone(),
                        ruleset::RuleSetState {
                            rules: rules.clone(),
                            loaded: true,
                            last_updated: Some(std::time::SystemTime::now()),
                            ..Default::default()
                        },
                    );
                }
            }
        }
        self.update_rule_set_find_process_level();
    }

    /// common/interrupt.Group.Interrupt(flag): internal
    /// connections always close; external only when flag is set.
    pub(crate) fn interrupt_group_connections(&self, group: &str, interrupt_external: bool) {
        let mut handles = Vec::new();
        {
            let mut all = self.group_connections.lock().unwrap();
            if let Some(connections) = all.get_mut(group) {
                connections.retain(|conn| match conn.handle.upgrade() {
                    None => false,
                    Some(handle) => {
                        if !conn.external || interrupt_external {
                            handles.push(handle);
                            false
                        } else {
                            true
                        }
                    }
                });
            }
        }
        for handle in handles {
            handle.interrupt();
        }
    }

    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>> {
        if groups.is_empty() {
            return None;
        }
        let handle = InterruptHandle::new();
        let mut all = self.group_connections.lock().unwrap();
        for group in groups {
            let connections = all.entry(group.clone()).or_default();
            connections.retain(|conn| conn.handle.strong_count() > 0);
            connections.push(GroupConnection {
                handle: Arc::downgrade(&handle),
                external,
            });
        }
        Some(handle)
    }

    fn wrap_group_stream(&self, stream: BoxStream, groups: &[String], external: bool) -> BoxStream {
        match self.register_group_connection(groups, external) {
            Some(handle) => Box::pin(InterruptStream {
                inner: stream,
                handle,
            }),
            None => stream,
        }
    }

    fn wrap_group_packet(&self, conn: PacketConn, groups: &[String], external: bool) -> PacketConn {
        match self.register_group_connection(groups, external) {
            Some(handle) => Arc::new(InterruptPacket {
                inner: conn,
                handle,
            }),
            None => conn,
        }
    }

    pub(crate) fn resolve_group(&self, tag: &str, depth: usize) -> Result<String, CoreError> {
        self.resolve_group_network(tag, depth, "tcp")
    }

    pub(crate) fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        self.resolve_group_network_key(tag, depth, network, None)
    }

    /// `key` = (source, destination host) for loadbalance
    /// consistent-hashing/sticky-sessions (getKey /
    /// getKeyWithSrcAndDst in protocol/group/loadbalance.go).
    pub(crate) fn resolve_group_network_key(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
        key: Option<&(String, String)>,
    ) -> Result<String, CoreError> {
        if depth > 16 {
            return Err(msg("outbound group nesting too deep (cycle?)"));
        }
        if self.is_endpoint(tag) {
            return Ok(tag.to_string());
        }
        let kind = self
            .kind_clone(tag)
            .ok_or_else(|| msg(format!("unknown outbound: {tag}")))?;
        match &kind {
            OutboundKind::Selector { default, .. } => {
                record_group_chain(tag);
                // selector.go outboundSelect: explicit selection, then
                // default, then first member (Compatible if empty).
                let members = self.group_members(tag);
                let picked = self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone());
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            OutboundKind::UrlTest { .. } => {
                record_group_chain(tag);
                let members = self.group_members(tag);
                let picked = self.urltest_pick_network(tag, &members, network);
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            OutboundKind::LoadBalance { .. } => {
                let members = self.group_members(tag);
                let picked = self.loadbalance_pick(tag, &members, network, key);
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            _ => Ok(tag.to_string()),
        }
    }

    pub(crate) fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return Some(outbound.kind.clone());
        }
        if let Some(outbound) = self.dynamic.lock().unwrap().get(tag) {
            return Some(outbound.kind.clone());
        }
        if tag == "Compatible" && !self.options.providers.is_empty() {
            return Some(OutboundKind::Direct {
                detour: None,
                domain_resolver: None,
                proxy_protocol: 0,
            });
        }
        // Implicit direct fallback (adapter/outbound/manager.go
        // Initialize + box.go): created only when there are no
        // outbounds at all; endpoints do not count.
        if tag == "direct"
            && self.options.outbounds.is_empty()
            && !self.options.endpoints.iter().any(|e| e.tag == "direct")
        {
            return Some(OutboundKind::Direct {
                detour: None,
                domain_resolver: None,
                proxy_protocol: 0,
            });
        }
        None
    }

    /// route/rule/rule_abstract.go Disabled().
    pub(crate) fn rule_disabled(&self, index: usize) -> bool {
        self.rule_disabled
            .get(index)
            .is_some_and(|disabled| disabled.load(Ordering::Relaxed))
    }

    /// abstractRule.ChangeStatus(): toggle by UUID, false when
    /// the UUID is not a route rule (clash API 404).
    pub(crate) fn toggle_rule_status(&self, uuid: &str) -> bool {
        // findRuleByUUID searches route rules, then DNS rules.
        if let Some(index) = self.rule_uuids.iter().position(|known| known == uuid) {
            self.rule_disabled[index].fetch_xor(true, Ordering::Relaxed);
            return true;
        }
        if let Some(index) = self.dns_rule_uuids.iter().position(|known| known == uuid) {
            self.dns_rule_disabled[index].fetch_xor(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// DNS rule Disabled() (dns/router.go walkDNSRules skips).
    pub(crate) fn dns_rule_disabled(&self, index: usize) -> bool {
        self.dns_rule_disabled
            .get(index)
            .is_some_and(|disabled| disabled.load(Ordering::Relaxed))
    }

    /// AbstractDialerOptions for a leaf tag, with route
    /// default_network_* filling unset network selection
    /// (common/dialer/default.go DefaultOptions).
    pub(crate) fn dialer_for(&self, tag: &str) -> common::DialerOptions {
        let mut dialer =
            if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
                outbound.dialer.clone()
            } else if let Some(outbound) = self.dynamic.lock().unwrap().get(tag) {
                outbound.dialer.clone()
            } else if let Some(endpoint) = self.options.endpoints.iter().find(|e| e.tag == tag) {
                endpoint.dialer.clone()
            } else {
                common::DialerOptions::default()
            };
        // `netns` references resolve at socket creation through
        // the manager's ResolvePath table (common::resolve_netns);
        // nothing to pre-resolve here.
        let route = &self.options.route;
        if dialer.network_strategy.is_none() {
            dialer.network_strategy = route.default_network_strategy.clone();
        }
        if dialer.network_type.is_empty() {
            dialer.network_type = route.default_network_type.clone();
        }
        if dialer.fallback_network_type.is_empty() {
            dialer.fallback_network_type = route.default_fallback_network_type.clone();
        }
        if dialer.fallback_delay.is_none() {
            dialer.fallback_delay = route.default_fallback_delay;
        }
        // Route-action network_strategy/fallback_delay
        // (metadata) wins over outbound and route defaults.
        let route_override = common::current_route_dialer_override();
        if route_override.network_strategy.is_some() {
            dialer.network_strategy = route_override.network_strategy;
        }
        if route_override.fallback_delay.is_some() {
            dialer.fallback_delay = route_override.fallback_delay;
        }
        dialer
    }

    /// DialerOptions.network restriction for a leaf tag (empty =
    /// unrestricted).
    pub(crate) fn outbound_network(&self, tag: &str) -> Vec<String> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return outbound.network.clone();
        }
        if let Some(outbound) = self.dynamic.lock().unwrap().get(tag) {
            return outbound.network.clone();
        }
        Vec::new()
    }

    /// Whether a group member supports a network (urltest
    /// Select(network) member filter; adapter Network lists).
    pub(crate) fn member_supports_network(&self, tag: &str, network: &str) -> bool {
        if self.endpoint_options(tag).is_some() {
            // protocol/wireguard/endpoint.go: tcp/udp/icmp adapter
            // (icmp dialing itself is not exposed by the engine).
            return matches!(network, "tcp" | "udp" | "icmp");
        }
        if self.is_endpoint(tag) {
            // VPN endpoints serve tcp/udp through the inner stack.
            return matches!(network, "tcp" | "udp");
        }
        let restriction = self.outbound_network(tag);
        if !restriction.is_empty() {
            return restriction.iter().any(|n| n == network);
        }
        match self.kind_clone(tag) {
            // protocol/shadowtls/outbound.go and
            // protocol/ssh/outbound.go: TCP only upstream.
            Some(OutboundKind::ShadowTls { .. }) | Some(OutboundKind::Ssh { .. }) => {
                network == "tcp"
            }
            // protocol/naive/outbound.go: UDP only with UoT.
            Some(OutboundKind::Naive {
                udp_over_tcp_enabled,
                ..
            }) => network == "tcp" || udp_over_tcp_enabled,
            // SBR protocol/snell/outbound.go: UDP requires v3+.
            Some(OutboundKind::Snell { version, .. }) => network == "tcp" || version >= 3,
            // protocol/tor/outbound.go: ListenPacket os.ErrInvalid.
            Some(OutboundKind::Tor { .. }) => network == "tcp",
            // protocol/bridge/outbound.go: Network() lists
            // tcp/udp but Dial/ListenPacket error (L3 only).
            Some(OutboundKind::Bridge { .. }) => true,
            Some(_) => true,
            None => false,
        }
    }

    fn check_network(&self, tag: &str, network: &str) -> Result<(), CoreError> {
        if self.member_supports_network(tag, network) {
            Ok(())
        } else {
            Err(msg(format!(
                "outbound {tag} does not support network {network}"
            )))
        }
    }

    /// Dial `target` through the routed outbound. `via` forces a leaf tag
    /// (used for detour chains).
    pub async fn dial(self: &Arc<Self>, target: &Target) -> Result<BoxStream, CoreError> {
        // Routed inbound connection: external for interrupt
        // purposes (route/route.go). Nested dials inside an
        // existing scope keep that scope's classification.
        if GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return self.dial_routed(target).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), true)));
        let stream = GROUP_CHAIN
            .scope(chain.clone(), self.dial_routed(target))
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_stream(stream, &groups, true))
    }

    async fn dial_routed(self: &Arc<Self>, target: &Target) -> Result<BoxStream, CoreError> {
        self.urltest_touch();
        // FakeIP reverse mapping: route/dial by domain (dns/router.go).
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    owned = target.clone();
                    owned.host = domain;
                    &owned
                }
                None if self.is_fakeip_ip(ip) => {
                    // No mapping (restart without store_fakeip,
                    // or another app's fake address): dialing
                    // the fake address literally only times
                    // out, fail fast with the reason instead.
                    return Err(msg(format!(
                        "fakeip {ip} has no domain mapping (mapping lost or not allocated by this instance)"
                    )));
                }
                None => target,
            }
        } else {
            target
        };
        let mut owned_target = target.clone();
        let plan = self.route_async(&mut owned_target).await?;
        plan.apply_override(&mut owned_target);
        let target = &owned_target;
        match plan
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))?
        {
            RouteDecision::Outbound(leaf) => {
                let stream = common::with_route_dialer_override(
                    common::RouteDialerOverride {
                        network_strategy: target.meta.route_network_strategy.clone(),
                        fallback_delay: target.meta.route_fallback_delay,
                    },
                    transport::tls::with_route_tls_fragment(
                        transport::tls::RouteTlsFragment {
                            fragment: target.meta.tls_fragment,
                            record_fragment: target.meta.tls_record_fragment,
                            fallback_delay: target.meta.tls_fragment_fallback_delay,
                        },
                        Box::pin(self.dial_leaf(&leaf, target, 0)),
                    ),
                )
                .await
                .map_err(|error| {
                    self.log(
                        common::LogLevel::Warn,
                        format!(
                            "dial {}:{} via {leaf} failed: {error}",
                            target.host, target.port
                        ),
                    );
                    error
                })?;
                Ok(self.track_connection(stream, target, &leaf, plan.matched_rule))
            }
            RouteDecision::Reject { .. } => {
                self.log(
                    common::LogLevel::Info,
                    format!(
                        "connection to {}:{} rejected by route rule",
                        target.host, target.port
                    ),
                );
                Err(msg("rejected by route rule"))
            }
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    /// Dial an accepted TUN flow whose leaf pre-match already
    /// resolved (handoff: no second rule walk/group pick).
    pub(crate) async fn dial_accepted(
        self: &Arc<Self>,
        target: &Target,
        leaf: Option<&str>,
        matched_rule: Option<usize>,
        groups: &[String],
    ) -> Result<BoxStream, CoreError> {
        let Some(leaf) = leaf else {
            return self.dial(target).await;
        };
        self.urltest_touch();
        let stream = common::with_route_dialer_override(
            common::RouteDialerOverride {
                network_strategy: target.meta.route_network_strategy.clone(),
                fallback_delay: target.meta.route_fallback_delay,
            },
            transport::tls::with_route_tls_fragment(
                transport::tls::RouteTlsFragment {
                    fragment: target.meta.tls_fragment,
                    record_fragment: target.meta.tls_record_fragment,
                    fallback_delay: target.meta.tls_fragment_fallback_delay,
                },
                Box::pin(self.dial_leaf(leaf, target, 0)),
            ),
        )
        .await
        .map_err(|error| {
            self.log(
                common::LogLevel::Warn,
                format!(
                    "dial {}:{} via {leaf} failed: {error}",
                    target.host, target.port
                ),
            );
            error
        })?;
        let stream = self.track_connection(stream, target, leaf, matched_rule);
        Ok(self.wrap_group_stream(stream, groups, true))
    }

    /// Listen packet for an accepted TUN UDP flow (handoff).
    pub(crate) async fn listen_packet_accepted(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
        groups: &[String],
    ) -> Result<PacketConn, CoreError> {
        self.urltest_touch();
        let dst = UdpAddr::new(target.host.clone(), target.port);
        let conn = common::with_route_dialer_override(
            common::RouteDialerOverride {
                network_strategy: target.meta.route_network_strategy.clone(),
                fallback_delay: target.meta.route_fallback_delay,
            },
            self.listen_packet_leaf(leaf, &dst, &target.inbound, 0),
        )
        .await
        .map_err(|error| {
            self.log(
                common::LogLevel::Warn,
                format!(
                    "udp listen {}:{} via {leaf} failed: {error}",
                    target.host, target.port
                ),
            );
            error
        })?;
        let conn = self.track_packet_connection(conn, target, leaf, matched_rule);
        Ok(self.wrap_group_packet(conn, groups, true))
    }

    // Boxed future: the ECH query handler installed below calls
    // back into the DNS router, whose detour path re-enters
    // dial_leaf; an opaque async-fn type here makes Send
    // inference cyclic (E0391).
    pub(crate) fn dial_leaf<'a>(
        self: &'a Arc<Self>,
        tag: &'a str,
        target: &'a Target,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send + 'a>,
    > {
        let engine = self.clone();
        let tag_owned = tag.to_string();
        Box::pin(async move {
            with_exchange_dial_guard(
                &format!("dial {tag_owned}"),
                Box::pin(async move { engine.dial_leaf_scoped(&tag_owned, target, depth).await }),
            )
            .await?
        })
    }

    async fn dial_leaf_scoped(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        // Internal dial (detour/probe/dns): registers under the
        // groups it resolves so a selection switch interrupts it
        // even without interrupt_exist_connections.
        // Query-only ECH (common/tls/ech.go): the TLS layer
        // fetches the config list through this leaf's
        // domain_resolver via the DNS router (dns.rs).
        let ech_query = self.ech_config_query_handler(tag);
        if GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let dialer = self.dialer_for(tag);
            return transport::tls::with_ech_config_query(
                ech_query,
                Box::pin(common::with_dialer_options(
                    dialer,
                    Box::pin(self.dial_leaf_inner(tag, target, depth)),
                )),
            )
            .await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let dialer = self.dialer_for(tag);
        let stream = GROUP_CHAIN
            .scope(
                chain.clone(),
                transport::tls::with_ech_config_query(
                    ech_query,
                    Box::pin(common::with_dialer_options(
                        dialer,
                        Box::pin(self.dial_leaf_inner(tag, target, depth)),
                    )),
                ),
            )
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_stream(stream, &groups, false))
    }

    async fn dial_leaf_inner(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        if depth > 16 {
            return Err(msg("detour chain too deep (cycle?)"));
        }
        let ctx: Arc<dyn DialContext> = self.clone();
        // Groups resolve to a leaf below; restriction applies to leaves.
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "tcp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "tcp")?;
            return self.dial_endpoint(tag, target).await;
        }
        // Multiplex (common/mux): dial through a mux session whose
        // underlying connection is this same outbound dialing the
        // mux destination. The session dial is marked in meta so it
        // does not recurse into multiplex.
        if target.meta.protocol.as_deref() != Some("mux-session") {
            let multiplex = match self.kind_clone(tag) {
                Some(OutboundKind::Shadowsocks { multiplex, .. })
                | Some(OutboundKind::Vless { multiplex, .. })
                | Some(OutboundKind::Vmess { multiplex, .. })
                | Some(OutboundKind::Trojan { multiplex, .. }) => multiplex,
                _ => None,
            };
            if let Some(multiplex) = multiplex.filter(|m| m.enabled) {
                let client = {
                    let mut clients = self.mux_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(transport::mux::MuxClient::new(multiplex.clone()))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tag_owned = tag.to_string();
                let inbound = target.inbound.clone();
                // Boxed: mux dial re-enters dial_leaf for the
                // session connection; keeping this future on
                // the heap avoids nesting two dial_leaf_inner
                // frames inline (stack overflow in CI).
                return Box::pin(client.dial(target, move || {
                    let engine = engine.clone();
                    let tag_owned = tag_owned.clone();
                    let inbound = inbound.clone();
                    async move {
                        let mut mux_target = Target {
                            host: transport::mux::MUX_DESTINATION_HOST.to_string(),
                            port: transport::mux::MUX_DESTINATION_PORT,
                            network: "tcp".into(),
                            inbound,
                            meta: Default::default(),
                        };
                        mux_target.meta.protocol = Some("mux-session".to_string());
                        Box::pin(engine.dial_leaf(&tag_owned, &mux_target, depth + 1)).await
                    }
                }))
                .await;
            }
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                proxy_protocol,
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group(&detour, 0)?;
                    let mut stream = Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await?;
                    if proxy_protocol != 0 {
                        write_proxy_protocol(&mut stream, proxy_protocol, target, None).await?;
                    }
                    return Ok(stream);
                }
                // Domain targets resolve through the DNS layer
                // (protocol/direct/outbound.go + domain_resolver).
                let resolver = domain_resolver.as_ref().or(self
                    .options
                    .route
                    .default_domain_resolver
                    .as_ref());
                let ips = if !target.meta.destination_ips.is_empty() {
                    target.meta.destination_ips.clone()
                } else {
                    self.resolve_domain(
                        &target.host,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        &target.inbound,
                        true,
                    )
                    .await?
                };
                let addrs: Vec<std::net::SocketAddr> = ips
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, target.port))
                    .collect();
                // Race addresses (staggered): serial connects
                // burned 5s per blackholed IP and starved
                // urltest probes of their budget.
                match common::connect_tcp_any(&addrs).await {
                    Ok(stream) => {
                        let mut stream: BoxStream = Box::pin(stream);
                        if proxy_protocol != 0 {
                            let dst = addrs.first().copied();
                            write_proxy_protocol(&mut stream, proxy_protocol, target, dst).await?;
                        }
                        Ok(stream)
                    }
                    Err(e) => Err(msg(format!("direct: {e}"))),
                }
            }
            Some(OutboundKind::Block) => Err(msg("blocked by block outbound")),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                version,
                username,
                password,
                detour,
                domain_resolver,
                inner_domain_resolver,
                ..
            }) => {
                let mut stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                // protocol/socks/outbound.go: version 4 resolves
                // the target locally, 4a sends the domain, 5 is
                // SOCKS5. UDP is v5/UoT only (explicit below).
                match version.as_str() {
                    "4" => {
                        let host = if target.host.parse::<std::net::Ipv4Addr>().is_ok() {
                            target.host.clone()
                        } else {
                            // SOCKS4 inner_domain_resolver wins
                            // for the target (option/simple.go).
                            let resolver = inner_domain_resolver
                                .as_ref()
                                .or(domain_resolver.as_ref())
                                .or(self.options.route.default_domain_resolver.as_ref());
                            let ips = self
                                .resolve_domain(
                                    &target.host,
                                    resolver.and_then(|r| r.server_tag()),
                                    resolver.and_then(|r| r.strategy.as_deref()),
                                    &target.inbound,
                                    true,
                                )
                                .await?;
                            ips.iter()
                                .find(|ip| ip.is_ipv4())
                                .map(|ip| ip.to_string())
                                .ok_or_else(|| msg("socks4: no IPv4 address for target"))?
                        };
                        proto::outbound::socks::socks4_client_handshake(
                            &mut stream,
                            username.as_deref(),
                            &host,
                            target.port,
                            false,
                        )
                        .await?;
                    }
                    "4a" => {
                        proto::outbound::socks::socks4_client_handshake(
                            &mut stream,
                            username.as_deref(),
                            &target.host,
                            target.port,
                            true,
                        )
                        .await?;
                    }
                    _ => {
                        proto::outbound::socks::socks5_client_handshake(
                            &mut stream,
                            username.as_deref(),
                            password.as_deref(),
                            &target.host,
                            target.port,
                        )
                        .await?;
                    }
                }
                Ok(stream)
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
                plugin,
                plugin_opts,
                ..
            }) => {
                // SIP003 plugin (protocol/shadowsocks/outbound.go:
                // plugin.DialContext replaces the plain dial;
                // UDP bypasses the plugin).
                let stream = if plugin.is_empty() {
                    self.connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?
                } else {
                    transport::sip003::validate_plugin(&plugin, &plugin_opts)?;
                    let opts = transport::sip003::parse_plugin_opts(&plugin_opts)?;
                    match plugin.as_str() {
                        "obfs-local" => {
                            let raw = self
                                .connect_server(
                                    &server,
                                    server_port,
                                    detour.as_deref(),
                                    domain_resolver.as_ref(),
                                    target,
                                    depth,
                                )
                                .await?;
                            let host = transport::sip003::opt_get(&opts, "obfs-host")
                                .unwrap_or_default()
                                .to_string();
                            match transport::sip003::opt_get(&opts, "obfs").unwrap_or("http") {
                                "tls" => transport::sip003::tls_obfs_wrap(raw, host),
                                _ => transport::sip003::http_obfs_wrap(raw, host, server_port),
                            }
                        }
                        "v2ray-plugin" => {
                            // transport/sip003/v2ray.go defaults.
                            let host = transport::sip003::opt_get(&opts, "host")
                                .unwrap_or("cloudfront.com")
                                .to_string();
                            let path = transport::sip003::opt_get(&opts, "path")
                                .unwrap_or("/")
                                .to_string();
                            let tls = if transport::sip003::opt_get(&opts, "tls").is_some() {
                                let mut tls = option::TlsOptions {
                                    enabled: true,
                                    server_name: Some(host.clone()),
                                    ..Default::default()
                                };
                                if let Some(cert) = transport::sip003::opt_get(&opts, "cert") {
                                    tls.certificate_path = cert.to_string();
                                }
                                if let Some(raw) = transport::sip003::opt_get(&opts, "certRaw") {
                                    tls.certificate = vec![format!(
                                        "-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----"
                                    )];
                                }
                                Some(tls)
                            } else {
                                None
                            };
                            let transport = option::Transport::WebSocket {
                                path: Some(path),
                                headers: vec![("Host".to_string(), host)],
                                max_early_data: 0,
                                early_data_header_name: String::new(),
                            };
                            let raw = self
                                .dial_transport_stream(
                                    &server,
                                    server_port,
                                    detour.as_deref(),
                                    domain_resolver.as_ref(),
                                    tls.as_ref(),
                                    Some(&transport),
                                    target,
                                    depth,
                                )
                                .await?;
                            let mux: i64 = transport::sip003::opt_get(&opts, "mux")
                                .map(|v| v.parse().unwrap_or(1))
                                .unwrap_or(1);
                            if mux > 0 {
                                transport::sip003::vmess_mux_wrap(raw)
                            } else {
                                raw
                            }
                        }
                        other => return Err(msg(format!("plugin not found: {other}"))),
                    }
                };
                protocol::shadowsocks_dial(stream, &method, &password, target).await
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                encryption,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // Vision over raw TCP+TLS: arm the downlink
                // splice so a server padding-direct switch to
                // raw inner records is read correctly
                // (common::VisionSplice). Transports (ws/grpc/
                // xhttp) and VLESS encryption keep the framed
                // path, as upstream splice needs the TLS layer.
                let splice = (flow.as_deref() == Some("xtls-rprx-vision")
                    && transport.is_none()
                    && encryption.as_deref().is_none_or(|e| e.is_empty()))
                .then(common::VisionSplice::new);
                if let Some(splice) = &splice {
                    self.vision_diags
                        .lock()
                        .unwrap()
                        .insert(tag.to_string(), splice.clone());
                }
                // Boxed: the splice-scoped future otherwise
                // inflates dial_leaf_inner's state machine and
                // detour chains overflow the stack.
                let dial = Box::pin(async {
                    let stream = self
                        .dial_transport_stream(
                            &server,
                            server_port,
                            detour.as_deref(),
                            domain_resolver.as_ref(),
                            tls.as_ref(),
                            transport.as_ref(),
                            target,
                            depth,
                        )
                        .await?;
                    let stream = match self.vless_encryption_client(tag, encryption.as_deref())? {
                        Some(client) => client.handshake(stream).await?,
                        None => stream,
                    };
                    protocol::vless_dial(stream, &uuid, flow.as_deref(), target).await
                });
                match splice {
                    Some(splice) => common::with_vision_splice(splice, dial).await,
                    None => dial.await,
                }
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                vmess::vmess_dial(
                    stream,
                    &vmess::VmessParams {
                        uuid,
                        security,
                        alter_id,
                        global_padding,
                        authenticated_length,
                        tls_enabled,
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                protocol::trojan_dial(stream, &password, target).await
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                disable_reuse,
                tls,
                detour,
                domain_resolver,
            }) => {
                let client = {
                    let mut clients = self.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                                disable_reuse,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                client
                    .dial(target, move || async move {
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        transport::tls::tls_wrap(stream, tls, &server).await
                    })
                    .await
            }
            Some(OutboundKind::ShadowTls {
                server,
                server_port,
                version,
                password,
                tls,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                let tls = tls.as_ref().expect("config requires tls");
                shadowtls::shadowtls_dial(stream, version, &password, tls, &server).await
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                server_ports,
                hop_interval,
                hop_interval_max,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                realm,
                bbr_profile,
                brutal_debug,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::hysteria2_dial(
                    &ctx,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        hop_interval_max: parse_hop_interval(
                            hop_interval_max.as_deref(),
                            "hop_interval_max",
                        )?,
                        gecko: (obfs_type == "gecko").then_some((
                            if obfs_min_packet_size > 0 {
                                obfs_min_packet_size as usize
                            } else {
                                512
                            },
                            if obfs_max_packet_size > 0 {
                                obfs_max_packet_size as usize
                            } else {
                                1200
                            },
                        )),
                        realm: realm.as_ref(),
                        bbr_profile: &bbr_profile,
                        brutal_debug,
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::tuic_dial(
                    &ctx,
                    &cache,
                    &quic::TuicParams {
                        server: &server,
                        server_port,
                        uuid: &uuid,
                        password: &password,
                        congestion_control: &congestion_control,
                        udp_relay_mode: "",
                        udp_over_stream: false,
                        zero_rtt_handshake,
                        heartbeat: heartbeat.as_deref(),
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Ssh {
                server,
                server_port,
                user,
                password,
                private_key,
                private_key_path,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
                client_version,
                cipher,
                mac,
                kex_algorithm,
                detour,
                domain_resolver,
            }) => {
                // protocol/ssh/outbound.go: port 0 -> 22.
                let server_port = if server_port == 0 { 22 } else { server_port };
                let client = {
                    let mut clients = self.ssh_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(ssh::SshClient::new(ssh::SshParams {
                                user,
                                password,
                                private_key,
                                private_key_path,
                                private_key_passphrase,
                                host_key,
                                host_key_algorithms,
                                client_version,
                                cipher,
                                mac,
                                kex_algorithm,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                client
                    .dial(target, move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                target,
                                depth,
                            )
                            .await
                    })
                    .await
            }
            Some(kind @ OutboundKind::Http { .. }) => {
                self.http_dial(tag, &kind, target, depth).await
            }

            Some(OutboundKind::Naive {
                server,
                server_port,
                username,
                password,
                insecure_concurrency,
                extra_headers,
                stream_receive_window,
                udp_over_tcp_version,
                quic: naive_quic,
                quic_congestion_control,
                quic_session_receive_window,
                tls,
                detour,
                domain_resolver,
                ..
            }) => {
                let params = naive::NaiveParams {
                    username,
                    password,
                    insecure_concurrency,
                    extra_headers,
                    stream_receive_window,
                    udp_over_tcp_version,
                };
                if naive_quic {
                    let cache = self.quic_cache(tag);
                    let tls = tls.as_ref().expect("config requires tls");
                    return quic::naive_quic_dial(
                        &ctx,
                        &cache,
                        &quic::NaiveQuicParams {
                            detour: detour.as_deref(),
                            server: &server,
                            server_port,
                            congestion_control: &quic_congestion_control,
                            session_receive_window: quic_session_receive_window,
                            tls,
                            domain_resolver: domain_resolver.as_ref(),
                        },
                        &params,
                        target,
                    )
                    .await;
                }
                let client = {
                    let mut clients = self.naive_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(naive::NaiveClient::new(params)))
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let target_owned = target.clone();
                client
                    .dial(target, move || async move {
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target_owned,
                                depth,
                            )
                            .await?;
                        let mut tls = tls.clone().expect("config requires tls");
                        if tls.alpn.is_empty() {
                            tls.alpn = vec!["h2".to_string()];
                        }
                        transport::tls::tls_wrap(stream, &tls, &server).await
                    })
                    .await
            }
            Some(OutboundKind::Snell {
                server,
                server_port,
                version,
                psk,
                userkey,
                reuse,
                obfs_mode,
                obfs_host,
                mode,
                detour,
                domain_resolver,
                ..
            }) => {
                let client = {
                    let mut clients = self.snell_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(snell::SnellClient::new(snell::SnellParams {
                                version,
                                psk: psk.clone(),
                                userkey: userkey.clone(),
                                reuse,
                                obfs_mode: obfs_mode.clone(),
                                obfs_host: obfs_host.clone(),
                                mode: mode.clone(),
                                quic_proxy_mode: false,
                                server_port,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let target_owned = target.clone();
                client
                    .dial(target, move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target_owned,
                                depth,
                            )
                            .await
                    })
                    .await
            }
            Some(OutboundKind::Hysteria {
                server,
                server_port,
                server_ports,
                hop_interval,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                quic::hysteria1_dial(
                    &ctx,
                    &cache,
                    &quic::Hysteria1Params {
                        detour: detour.as_deref(),
                        server: &server,
                        server_port,
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        send_bps,
                        receive_bps,
                        obfs: &obfs,
                        auth: &auth,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Cns {
                server,
                server_port,
                key,
                password,
                flag,
                headers,
                detour,
                domain_resolver,
            }) => {
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        target,
                        depth,
                    )
                    .await?;
                cns::cns_dial(
                    stream,
                    &cns::CnsParams {
                        server: server.clone(),
                        key,
                        password,
                        flag,
                        headers,
                    },
                    target,
                )
                .await
            }
            Some(OutboundKind::Tor {
                executable_path,
                extra_args,
                data_directory,
                torrc,
                detour,
                domain_resolver,
            }) => {
                let params = tor::TorParams {
                    executable_path: executable_path.clone(),
                    extra_args: extra_args.clone(),
                    data_directory: data_directory.clone(),
                    torrc: torrc.clone(),
                    detour: detour.clone(),
                    domain_resolver: domain_resolver.is_some(),
                };
                let tor_config = tor::validate(&params)?;
                let cell = {
                    let mut clients = self.tor_clients.lock().await;
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                        .clone()
                };
                let client = cell
                    .get_or_try_init(|| tor::bootstrap(&tor_config))
                    .await?
                    .clone();
                tor::dial(&client, target).await
            }
            Some(OutboundKind::Bridge { .. }) => Err(msg("only L3 traffic is supported by bridge")),
            Some(_) => {
                let key = (
                    target
                        .meta
                        .source_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    target.host.clone(),
                );
                let leaf = self.resolve_group_network_key(tag, 0, "tcp", Some(&key))?;
                Box::pin(self.dial_leaf(&leaf, target, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }

    fn vless_encryption_client(
        &self,
        tag: &str,
        encryption: Option<&str>,
    ) -> Result<Option<Arc<proto::outbound::encryption::VlessEncryption>>, CoreError> {
        let mut cache = self.vless_encryption.lock().unwrap();
        if let Some(client) = cache.get(tag) {
            return Ok(client.clone());
        }
        let client = match encryption {
            Some(value) => {
                proto::outbound::encryption::VlessEncryption::parse(value)?.map(Arc::new)
            }
            None => None,
        };
        cache.insert(tag.to_string(), client.clone());
        Ok(client)
    }

    /// Per-tag HTTP outbound client + dial parts
    /// (protocol/http/outbound.go keeps one transport/http
    /// client per outbound).
    fn http_client(
        &self,
        tag: &str,
        kind: &OutboundKind,
    ) -> (Arc<protocol::HttpClient>, HttpParts) {
        let OutboundKind::Http {
            server,
            server_port,
            username,
            password,
            path,
            headers,
            version,
            disable_version_fallback,
            del_host,
            h3_congestion_control,
            quic: quic_options,
            tls,
            detour,
            domain_resolver,
        } = kind
        else {
            unreachable!("http_client on non-http outbound")
        };
        let authority = if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:{server_port}")
        } else {
            format!("{server}:{server_port}")
        };
        let params = protocol::HttpClientParams {
            username: username.clone(),
            password: password.clone(),
            path: path.clone(),
            headers: headers.clone(),
            version: *version,
            disable_version_fallback: *disable_version_fallback,
            del_host: *del_host,
            authority,
            tls_enabled: tls.as_ref().is_some_and(|t| t.enabled),
            quic: quic_options.clone(),
        };
        let client = self
            .http_clients
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(protocol::HttpClient::new(params)))
            .clone();
        let parts = HttpParts {
            server: server.clone(),
            server_port: *server_port,
            tls: tls.clone(),
            detour: detour.clone(),
            domain_resolver: domain_resolver.clone(),
            quic: quic_options.clone(),
            h3_congestion_control: h3_congestion_control.clone(),
        };
        (client, parts)
    }

    // Boxed futures: the connect closure recurses into
    // dial_leaf (detour), so an async fn here creates a Send
    // computation cycle.
    fn http_dial(
        self: &Arc<Self>,
        tag: &str,
        kind: &OutboundKind,
        target: &Target,
        depth: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>>
    {
        let (client, parts) = self.http_client(tag, kind);
        let connect = self.http_connect_fn(&parts, target.clone(), depth);
        let http3 = self.http3_fn(tag, &parts, target.inbound.clone());
        let target = target.clone();
        Box::pin(async move { client.dial_tcp(&target, connect, http3).await })
    }

    fn http_listen_packet(
        self: &Arc<Self>,
        tag: &str,
        kind: &OutboundKind,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send>>
    {
        let (client, parts) = self.http_client(tag, kind);
        let target = Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: inbound.to_string(),
            meta: Default::default(),
        };
        let connect = self.http_connect_fn(&parts, target, depth);
        let http3 = self.http3_fn(tag, &parts, inbound.to_string());
        let dst = dst.clone();
        Box::pin(async move {
            let conn = client.listen_packet(&dst, connect, http3).await?;
            Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                conn,
            )))
        })
    }

    /// TCP dial to the HTTP proxy server with TLS layering.
    /// ALPN follows transport/http/client.go NewClientWithTLS:
    /// default [h2, http/1.1] for the HTTP/2 attempt,
    /// [http/1.1] for HTTP/1 when ALPN is default or already
    /// lists it.
    fn http_connect_fn(
        self: &Arc<Self>,
        parts: &HttpParts,
        target: Target,
        depth: usize,
    ) -> impl Fn(
        protocol::HttpAlpn,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>,
    > {
        let engine = self.clone();
        let parts = parts.clone();
        move |alpn| {
            let engine = engine.clone();
            let parts = parts.clone();
            let target = target.clone();
            let fut: std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>,
            > = Box::pin(async move {
                let stream = engine
                    .connect_server(
                        &parts.server,
                        parts.server_port,
                        parts.detour.as_deref(),
                        parts.domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                match parts.tls.as_ref().filter(|t| t.enabled) {
                    Some(tls) => {
                        let mut tls = tls.clone();
                        match alpn {
                            protocol::HttpAlpn::H2OrH1 => {
                                if tls.alpn.is_empty() {
                                    tls.alpn = vec!["h2".into(), "http/1.1".into()];
                                }
                            }
                            protocol::HttpAlpn::H1Only => {
                                if tls.alpn.is_empty() || tls.alpn.iter().any(|a| a == "http/1.1") {
                                    tls.alpn = vec!["http/1.1".into()];
                                }
                            }
                        }
                        transport::tls::tls_wrap(stream, &tls, &parts.server).await
                    }
                    None => Ok(stream),
                }
            });
            fut
        }
    }

    /// HTTP/3 opener (transport/http/client_h3.go). A detour
    /// rides the detour outbound's UDP relay as the QUIC socket.
    #[allow(clippy::type_complexity)]
    fn http3_fn(
        self: &Arc<Self>,
        tag: &str,
        parts: &HttpParts,
        inbound: String,
    ) -> impl Fn(
        http::Request<()>,
        bool,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, quic::Http3OpenError>> + Send>,
    > {
        let engine = self.clone();
        let cache = self.quic_cache(tag);
        let parts = parts.clone();
        move |request, extended_connect| {
            let engine = engine.clone();
            let cache = cache.clone();
            let parts = parts.clone();
            let inbound = inbound.clone();
            let fut: std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<BoxStream, quic::Http3OpenError>>
                        + Send,
                >,
            > = Box::pin(async move {
                let tls = parts.tls.as_ref().expect("config requires tls");
                let ctx: Arc<dyn DialContext> = engine.clone();
                quic::http3_open(
                    &ctx,
                    &cache,
                    &quic::Http3Params {
                        detour: parts.detour.as_deref(),
                        server: &parts.server,
                        server_port: parts.server_port,
                        tls,
                        quic: &parts.quic,
                        domain_resolver: parts.domain_resolver.as_ref(),
                        congestion: &parts.h3_congestion_control,
                    },
                    &inbound,
                    request,
                    extended_connect,
                )
                .await
            });
            fut
        }
    }

    pub(crate) fn quic_cache(&self, tag: &str) -> Arc<quic::QuicCache> {
        self.quic_clients
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(quic::QuicCache::new()))
            .clone()
    }

    /// Dial the proxy server and layer tls + v2ray transport
    /// (official outbound constructors). QUIC transport dials UDP
    /// directly; xhttp packet-up/stream-up redial per request.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dial_transport_stream(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&option::DomainResolver>,
        tls: Option<&option::TlsOptions>,
        transport: Option<&option::Transport>,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        match transport {
            Some(option::Transport::Quic) => {
                let resolver =
                    domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
                let ips = self
                    .resolve_domain(
                        server,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        &target.inbound,
                        true,
                    )
                    .await?;
                let ip = ips
                    .into_iter()
                    .next()
                    .ok_or_else(|| msg("quic transport: server did not resolve"))?;
                let addr = std::net::SocketAddr::new(ip, server_port);
                let packet = match detour {
                    Some(detour) => {
                        let dst = common::UdpAddr::new(ip.to_string(), server_port);
                        // Erased future breaks the async recursion
                        // (listen_packet_leaf -> dial_transport_stream).
                        let ctx: Arc<dyn DialContext> = self.clone();
                        Some(
                            adapter::DialContext::listen_packet_leaf(
                                &*ctx,
                                detour,
                                &dst,
                                &target.inbound,
                                depth,
                            )
                            .await?,
                        )
                    }
                    None => None,
                };
                transport::stream::quic_transport_dial(addr, tls, server, packet).await
            }
            Some(option::Transport::XHttp(options)) => {
                // client.go decideHTTPVersion per leg (upload
                // TLS here, download_settings TLS below): ALPN
                // exactly ["h3"] selects XHTTP/3 (QUIC dial in
                // make_dial), stream-one included.
                transport::xhttp::decide_http_version(tls)?;
                let reality = tls
                    .and_then(|t| t.reality.as_ref())
                    .is_some_and(|r| r.enabled);
                // One redial closure per leg (upload, and the
                // download_settings endpoint when enabled):
                // connect_server + tls_wrap_alpn, decided
                // version + negotiated ALPN resolved to the
                // effective version per connection, like
                // wrap_tls_transport. A non-empty
                // download dialer replaces the upload dialer
                // wholesale (xhttp.go newDownloadEndpoint
                // reflect-IsZero check); download TLS is its
                // own (absent/disabled = plaintext download leg
                // even when upload uses TLS).
                let make_dial =
                    |leg_server: String,
                     leg_port: u16,
                     leg_detour: Option<String>,
                     leg_resolver: Option<option::DomainResolver>,
                     leg_tls: Option<option::TlsOptions>,
                     leg_dialer: common::DialerOptions,
                     leg_options: option::XHttpOptions| {
                        let engine = self.clone();
                        let target_owned = target.clone();
                        move || {
                            let engine = engine.clone();
                            let leg_server = leg_server.clone();
                            let leg_detour = leg_detour.clone();
                            let leg_resolver = leg_resolver.clone();
                            let leg_tls = leg_tls.clone();
                            let leg_dialer = leg_dialer.clone();
                            let leg_options = leg_options.clone();
                            let target_owned = target_owned.clone();
                            async move {
                                common::with_dialer_options(leg_dialer, async move {
                                    let decided =
                                        transport::xhttp::decide_http_version(leg_tls.as_ref())?;
                                    if decided == transport::xhttp::XHttpVersion::H3 {
                                        // h3.go buildH3Transport Dial:
                                        // UDP to the server address
                                        // (detour packet conn when
                                        // set), QUIC + HTTP/3.
                                        let tls = leg_tls
                                            .as_ref()
                                            .filter(|t| t.enabled)
                                            .ok_or_else(|| msg("xhttp h3: TLS required"))?;
                                        let resolver = leg_resolver.as_ref().or(engine
                                            .options
                                            .route
                                            .default_domain_resolver
                                            .as_ref());
                                        let ips = engine
                                            .resolve_domain(
                                                &leg_server,
                                                resolver.and_then(|r| r.server_tag()),
                                                resolver.and_then(|r| r.strategy.as_deref()),
                                                &target_owned.inbound,
                                                true,
                                            )
                                            .await?;
                                        let mut last_err = msg("xhttp h3: server did not resolve");
                                        for ip in ips {
                                            let packet = match leg_detour.as_deref() {
                                                Some(detour) => {
                                                    let dst = common::UdpAddr::new(
                                                        ip.to_string(),
                                                        leg_port,
                                                    );
                                                    let ctx: Arc<dyn DialContext> = engine.clone();
                                                    match adapter::DialContext::listen_packet_leaf(
                                                        &*ctx,
                                                        detour,
                                                        &dst,
                                                        &target_owned.inbound,
                                                        depth,
                                                    )
                                                    .await
                                                    {
                                                        Ok(packet) => Some(packet),
                                                        Err(e) => {
                                                            last_err = e;
                                                            continue;
                                                        }
                                                    }
                                                }
                                                None => None,
                                            };
                                            match transport::xhttp::xhttp_h3_dial(
                                                std::net::SocketAddr::new(ip, leg_port),
                                                tls,
                                                &leg_server,
                                                packet,
                                                &leg_options,
                                            )
                                            .await
                                            {
                                                Ok(client) => {
                                                    return Ok(transport::xhttp::XHttpDialed::H3(
                                                        client,
                                                    ))
                                                }
                                                Err(e) => last_err = e,
                                            }
                                        }
                                        return Err(last_err);
                                    }
                                    let stream = engine
                                        .connect_server(
                                            &leg_server,
                                            leg_port,
                                            leg_detour.as_deref(),
                                            leg_resolver.as_ref(),
                                            &target_owned,
                                            depth,
                                        )
                                        .await?;
                                    let mut leg_tls = leg_tls;
                                    if let Some(t) = leg_tls.as_mut() {
                                        if let Some(alpn) =
                                            transport::xhttp::default_alpn(t, decided)
                                        {
                                            t.alpn = alpn;
                                        }
                                    }
                                    match leg_tls.as_ref().filter(|t| t.enabled) {
                                        Some(t) => {
                                            let (stream, negotiated) =
                                                transport::tls::tls_wrap_alpn(
                                                    stream,
                                                    t,
                                                    &leg_server,
                                                )
                                                .await?;
                                            let version = transport::xhttp::effective_version(
                                                decided,
                                                negotiated.as_deref(),
                                            )?;
                                            Ok(transport::xhttp::XHttpDialed::Tcp(stream, version))
                                        }
                                        None => {
                                            Ok(transport::xhttp::XHttpDialed::Tcp(stream, decided))
                                        }
                                    }
                                })
                                .await
                            }
                        }
                    };
                let upload_dial = make_dial(
                    server.to_string(),
                    server_port,
                    detour.map(str::to_string),
                    domain_resolver.cloned(),
                    tls.cloned(),
                    // Upload leg uses this node's own dialer
                    // (the scope dial_leaf installed); passing
                    // empty would now clear it.
                    common::current_dialer_options(),
                    (**options).clone(),
                );
                let download_dial = match options
                    .download_settings
                    .as_ref()
                    .filter(|d| d.enabled != Some(false))
                {
                    Some(download) => {
                        transport::xhttp::decide_http_version(download.tls.as_ref())
                            .map_err(|e| msg(format!("xhttp download_settings: {e}")))?;
                        let dialer_empty = download.detour.is_none()
                            && download.domain_resolver.is_none()
                            && download.dialer.is_empty();
                        Some(make_dial(
                            if download.server.is_empty() {
                                server.to_string()
                            } else {
                                download.server.clone()
                            },
                            if download.server_port == 0 {
                                server_port
                            } else {
                                download.server_port
                            },
                            if dialer_empty {
                                detour.map(str::to_string)
                            } else {
                                download.detour.clone()
                            },
                            if dialer_empty {
                                domain_resolver.cloned()
                            } else {
                                download.domain_resolver.clone()
                            },
                            download.tls.clone(),
                            download.dialer.clone(),
                            download.options.clone(),
                        ))
                    }
                    None => None,
                };
                // Boxed like xhttp_serve: keep the large xhttp
                // future out of dial_transport_stream/dial_leaf.
                Box::pin(transport::xhttp::xhttp_dial(
                    options,
                    server,
                    reality,
                    upload_dial,
                    download_dial,
                ))
                .await
            }
            _ => {
                let stream = self
                    .connect_server(server, server_port, detour, domain_resolver, target, depth)
                    .await?;
                transport::stream::wrap_tls_transport(stream, tls, transport, server).await
            }
        }
    }

    /// Connect to a proxy server: via detour leaf, else resolve the server
    /// domain through domain_resolver/default resolver and TCP connect
    /// (common/dialer + ServerOptions semantics).
    pub(crate) async fn connect_server(
        self: &Arc<Self>,
        server: &str,
        server_port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&option::DomainResolver>,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        if let Some(detour) = detour {
            let leaf = self.resolve_group(detour, 0)?;
            let server_target = Target {
                host: server.to_string(),
                port: server_port,
                network: "tcp".into(),
                inbound: target.inbound.clone(),
                meta: Default::default(),
            };
            // Chain context: the bare tail error (e.g. connect
            // to the detour's own server) otherwise reads as if
            // the target itself were that address.
            return Box::pin(self.dial_leaf(&leaf, &server_target, depth + 1))
                .await
                .map_err(|e| msg(format!("detour {leaf} -> {server}:{server_port}: {e}")));
        }
        let resolver = domain_resolver.or(self.options.route.default_domain_resolver.as_ref());
        let ips = self
            .resolve_domain(
                server,
                resolver.and_then(|r| r.server_tag()),
                resolver.and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                true,
            )
            .await?;
        let addrs: Vec<std::net::SocketAddr> = ips
            .iter()
            .map(|ip| std::net::SocketAddr::new(*ip, server_port))
            .collect();
        // Race addresses (staggered) instead of serial 5s
        // timeouts per blackholed IP (see connect_tcp_any).
        match common::connect_tcp_any(&addrs).await {
            Ok(stream) => Ok(Box::pin(stream)),
            Err(e) => Err(msg(format!("connect {server}:{server_port}: {e}"))),
        }
    }

    /// Open a routed UDP packet connection to `target`
    /// (route/route.go routePacketConnection + outbound
    /// ListenPacket). Reject/hijack-dns route actions error here;
    /// inbounds handle hijack-dns themselves.
    pub async fn listen_packet(self: &Arc<Self>, target: &Target) -> Result<PacketConn, CoreError> {
        if GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return self.listen_packet_routed(target).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), true)));
        let conn = GROUP_CHAIN
            .scope(chain.clone(), self.listen_packet_routed(target))
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_packet(conn, &groups, true))
    }

    async fn listen_packet_routed(
        self: &Arc<Self>,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        self.urltest_touch();
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    owned = target.clone();
                    owned.host = domain;
                    owned.network = "udp".into();
                    &owned
                }
                None if self.is_fakeip_ip(ip) => {
                    return Err(msg(format!(
                        "fakeip {ip} has no domain mapping (mapping lost or not allocated by this instance)"
                    )));
                }
                None => target,
            }
        } else {
            target
        };
        let mut udp_target = target.clone();
        udp_target.network = "udp".into();
        let plan = self.route_async(&mut udp_target).await?;
        plan.apply_override(&mut udp_target);
        match plan
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))?
        {
            RouteDecision::Outbound(leaf) => {
                let dst = UdpAddr::new(udp_target.host.clone(), udp_target.port);
                let conn = common::with_route_dialer_override(
                    common::RouteDialerOverride {
                        network_strategy: udp_target.meta.route_network_strategy.clone(),
                        fallback_delay: udp_target.meta.route_fallback_delay,
                    },
                    self.listen_packet_leaf(&leaf, &dst, &udp_target.inbound, 0),
                )
                .await
                .map_err(|error| {
                    self.log(
                        common::LogLevel::Warn,
                        format!(
                            "udp listen {}:{} via {leaf} failed: {error}",
                            udp_target.host, udp_target.port
                        ),
                    );
                    error
                })?;
                Ok(self.track_packet_connection(conn, &udp_target, &leaf, plan.matched_rule))
            }
            RouteDecision::Reject { .. } => {
                self.log(
                    common::LogLevel::Info,
                    format!(
                        "udp connection to {}:{} rejected by route rule",
                        udp_target.host, udp_target.port
                    ),
                );
                Err(msg("rejected by route rule"))
            }
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    /// Forward one client UDP packet through the NAT/session table
    /// (tun/socks inbounds). Route evaluation happens once per
    /// session, on its first destination.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> Result<(), CoreError> {
        self.udp_forward_inner(
            inbound, src, dst, payload, None, timeout, mapping, filtering, nat_max, reply, None,
        )
        .await
    }

    /// Accepted TUN UDP packet with pre-match handoff.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_accepted(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&str>,
        matched_rule: Option<usize>,
        groups: &[String],
        target: Option<&Target>,
    ) -> Result<(), CoreError> {
        let accepted = leaf.map(|leaf| {
            (
                leaf.to_string(),
                matched_rule,
                groups.to_vec(),
                target.cloned(),
            )
        });
        self.udp_forward_inner(
            inbound,
            src,
            dst,
            payload,
            route_timeout,
            tun_timeout,
            mapping,
            filtering,
            nat_max,
            reply,
            accepted,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn udp_forward_inner(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        mut reply: ReplySink,
        accepted: Option<AcceptedUdp>,
    ) -> Result<(), CoreError> {
        self.urltest_touch();
        // SBR MitM QUIC hook (http3.go HandleQUIC / proxy.go
        // RejectQUIC): intercept or drop matching QUIC sessions
        // before NAT session creation.
        if self.processing.active() {
            match self
                .processing
                .handle_udp(self, inbound, src, dst, payload, reply)
                .await
            {
                processing::UdpHandle::Consumed => return Ok(()),
                processing::UdpHandle::Pass(returned) => reply = returned,
            }
        }
        // route/splice.go packetTimeout: a route-action
        // udp_timeout wins outright; else the protocol timeout
        // caps the inbound session timeout.
        let route_target = Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: inbound.to_string(),
            meta: common::TargetMeta {
                source_ip: Some(src.0),
                source_port: Some(src.1),
                protocol: (dst.port == 53).then(|| "dns".to_string()),
                ..Default::default()
            },
        };
        // Only walk when some rule can set udp_timeout: a full
        // walk per packet would also double-count reject flood
        // triggers (listen_packet walks again for the session).
        let any_udp_timeout = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| match rule.action() {
                option::RuleAction::Route { options, .. }
                | option::RuleAction::RouteOptions { options }
                | option::RuleAction::Bypass { options, .. } => options.udp_timeout.is_some(),
                _ => false,
            });
        let route_udp_timeout = route_timeout
            .filter(|timeout| !timeout.is_zero())
            .or_else(|| {
                (accepted.is_none() && any_udp_timeout)
                    .then(|| self.route_plan(&route_target, 0, false).ok())
                    .flatten()
                    .and_then(|plan| plan.options.udp_timeout)
                    .filter(|timeout| !timeout.is_zero())
            });
        let timeout = match route_udp_timeout {
            Some(route_timeout) => route_timeout,
            None => match udp::protocol_timeout(dst.port) {
                Some(protocol) => timeout.min(protocol),
                None => timeout,
            },
        };
        let engine = self.clone();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.udp_sessions
            .forward(
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                move || reply,
                || async move {
                    let target = match accepted.as_ref().and_then(|accepted| accepted.3.clone()) {
                        Some(target) => target,
                        None => Target {
                            host: dst_owned.host.clone(),
                            port: dst_owned.port,
                            network: "udp".into(),
                            inbound: inbound_owned,
                            meta: common::TargetMeta {
                                source_ip: Some(src.0),
                                source_port: Some(src.1),
                                protocol: (dst_owned.port == 53).then(|| "dns".to_string()),
                                ..Default::default()
                            },
                        },
                    };
                    match accepted {
                        Some((leaf, matched_rule, groups, _)) => {
                            engine
                                .listen_packet_accepted(&target, &leaf, matched_rule, &groups)
                                .await
                        }
                        None => engine.listen_packet(&target).await,
                    }
                },
            )
            .await
    }

    pub fn udp_session_count(&self) -> usize {
        self.udp_sessions.count()
    }

    /// Datagram transport to a proxy server: through the detour
    /// outbound's packet connection, else a connected UDP socket
    /// to the resolved server address.
    fn datagram_transport<'a>(
        self: &'a Arc<Self>,
        server: &'a str,
        server_port: u16,
        detour: Option<&'a str>,
        domain_resolver: Option<&'a option::DomainResolver>,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<adapter::DatagramTransport, CoreError>> {
        let engine = self.clone();
        let server = server.to_string();
        let detour = detour.map(str::to_string);
        let domain_resolver = domain_resolver.cloned();
        let inbound = inbound.to_string();
        Box::pin(async move {
            if let Some(detour) = detour.as_deref() {
                let leaf = engine.resolve_group_network(detour, 0, "udp")?;
                let server_addr = UdpAddr::new(server.clone(), server_port);
                let conn =
                    Box::pin(engine.listen_packet_leaf(&leaf, &server_addr, &inbound, depth + 1))
                        .await
                        .map_err(|e| {
                            msg(format!("detour {leaf} -> {server}:{server_port}: {e}"))
                        })?;
                return Ok(adapter::DatagramTransport::Packet(conn, server_addr));
            }
            let resolver =
                domain_resolver
                    .as_ref()
                    .or(engine.options.route.default_domain_resolver.as_ref());
            let ips = engine
                .resolve_domain(
                    &server,
                    resolver.and_then(|r| r.server_tag()),
                    resolver.and_then(|r| r.strategy.as_deref()),
                    &inbound,
                    false,
                )
                .await?;
            let mut last_err = msg("server did not resolve");
            for ip in ips {
                let local: std::net::SocketAddr = if ip.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                match common::bind_udp(local).await {
                    Ok(socket) => match socket.connect((ip, server_port)).await {
                        Ok(()) => return Ok(adapter::DatagramTransport::Socket(Arc::new(socket))),
                        Err(e) => last_err = e.into(),
                    },
                    Err(e) => last_err = e.into(),
                }
            }
            Err(last_err)
        })
    }

    // Boxed future: the ECH query handler installed in
    // listen_packet_leaf_scoped calls back into the DNS
    // router, whose detour path re-enters listen_packet_leaf;
    // an opaque async-fn type makes Send inference cyclic
    // (same as dial_leaf).
    pub(crate) fn listen_packet_leaf<'a>(
        self: &'a Arc<Self>,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send + 'a>,
    > {
        Box::pin(async move {
            with_exchange_dial_guard(
                &format!("listen_packet {tag}"),
                Box::pin(self.listen_packet_leaf_scoped(tag, dst, inbound, depth)),
            )
            .await?
        })
    }

    async fn listen_packet_leaf_scoped(
        self: &Arc<Self>,
        tag: &str,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<PacketConn, CoreError> {
        // Query-only ECH handler, same as dial_leaf_scoped:
        // QUIC outbounds fetch the config list on this path.
        // Boxed future type spelled out: the handler calls
        // back into the DNS router (Send inference, E0283).
        let ech_query = self.ech_config_query_handler(tag);
        let dialer = self.dialer_for(tag);
        let inner: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send + '_>,
        > = Box::pin(common::with_dialer_options(
            dialer,
            Box::pin(self.listen_packet_leaf_inner(tag, dst, inbound, depth)),
        ));
        if GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return transport::tls::with_ech_config_query(ech_query, inner).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let conn = GROUP_CHAIN
            .scope(
                chain.clone(),
                transport::tls::with_ech_config_query(ech_query, inner),
            )
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_packet(conn, &groups, false))
    }

    async fn listen_packet_leaf_inner(
        self: &Arc<Self>,
        tag: &str,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<PacketConn, CoreError> {
        if depth > 16 {
            return Err(msg("detour chain too deep (cycle?)"));
        }
        // Multiplex UDP (common/mux client ListenPacket):
        // UDP-over-mux stream through the same outbound.
        let multiplex = match self.kind_clone(tag) {
            Some(OutboundKind::Shadowsocks { multiplex, .. })
            | Some(OutboundKind::Vless { multiplex, .. })
            | Some(OutboundKind::Vmess { multiplex, .. })
            | Some(OutboundKind::Trojan { multiplex, .. }) => multiplex,
            _ => None,
        };
        if let Some(multiplex) = multiplex.filter(|m| m.enabled) {
            let client = {
                let mut clients = self.mux_clients.lock().unwrap();
                clients
                    .entry(tag.to_string())
                    .or_insert_with(|| Arc::new(transport::mux::MuxClient::new(multiplex.clone())))
                    .clone()
            };
            let engine = self.clone();
            let tag_owned = tag.to_string();
            let inbound_owned = inbound.to_string();
            return Box::pin(client.listen_packet(dst, move || {
                let engine = engine.clone();
                let tag_owned = tag_owned.clone();
                let inbound = inbound_owned.clone();
                async move {
                    let mut mux_target = Target {
                        host: transport::mux::MUX_DESTINATION_HOST.to_string(),
                        port: transport::mux::MUX_DESTINATION_PORT,
                        network: "tcp".into(),
                        inbound,
                        meta: Default::default(),
                    };
                    mux_target.meta.protocol = Some("mux-session".to_string());
                    Box::pin(engine.dial_leaf(&tag_owned, &mux_target, depth + 1)).await
                }
            }))
            .await;
        }
        // udp_over_tcp (sing common/uot Client): socks/shadowsocks
        // UDP rides a TCP stream dialed to the magic destination
        // through the same outbound.
        let uot_version = match self.kind_clone(tag) {
            Some(OutboundKind::Socks {
                udp_over_tcp_enabled: true,
                udp_over_tcp_version,
                ..
            })
            | Some(OutboundKind::Shadowsocks {
                udp_over_tcp_enabled: true,
                udp_over_tcp_version,
                ..
            }) => Some(udp_over_tcp_version),
            _ => None,
        };
        if let Some(version) = uot_version {
            let magic = proto_udp::uot_magic_target(version, inbound);
            let stream = Box::pin(self.dial_leaf(tag, &magic, depth + 1)).await?;
            return Ok(proto_udp::uot_packet_conn(stream, dst));
        }
        let ctx: Arc<dyn DialContext> = self.clone();
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "udp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "udp")?;
            return self.listen_packet_endpoint(tag).await;
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                ..
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group_network(&detour, 0, "udp")?;
                    return Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await;
                }
                // protocol/direct/outbound.go ListenPacket: bind an
                // unconnected UDP socket (endpoint-independent
                // replies from any peer reach the NAT filter).
                let resolver = domain_resolver.as_ref().or(self
                    .options
                    .route
                    .default_domain_resolver
                    .as_ref());
                let ips = self
                    .resolve_domain(
                        &dst.host,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        inbound,
                        false,
                    )
                    .await?;
                let v6 = ips.first().is_some_and(|ip| ip.is_ipv6());
                let local: std::net::SocketAddr = if v6 {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let socket = common::bind_udp(local).await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Direct(
                    Box::new(proto_udp::DirectPacket {
                        socket: Arc::new(socket),
                        engine: self.clone(),
                        inbound: inbound.to_string(),
                        resolver: domain_resolver,
                    }),
                )))
            }
            Some(OutboundKind::Block) => Err(msg("blocked by block outbound")),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                version,
                username,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                if version != "5" {
                    return Err(msg(format!(
                        "socks outbound version {version}: UDP unsupported (SOCKS5/UoT only)"
                    )));
                }
                // sing protocol/socks/client.go DialContext(udp):
                // TCP control + UDP ASSOCIATE for the destination,
                // then datagrams to the reply bind address
                // (unspecified bind falls back to the server).
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let mut control = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let bind = proto::outbound::socks::socks5_client_handshake_cmd(
                    &mut control,
                    username.as_deref(),
                    password.as_deref(),
                    &dst.host,
                    dst.port,
                    0x03,
                )
                .await?;
                let relay = if bind.host == "0.0.0.0" || bind.host == "::" {
                    UdpAddr::new(server.clone(), bind.port)
                } else {
                    bind
                };
                let transport = self
                    .datagram_transport(
                        &relay.host,
                        relay.port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Socks {
                    transport,
                    _control: tokio::sync::Mutex::new(control),
                }))
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                let codec = proto_udp::SsUdpCodec::new(&method, &password)?;
                let transport = self
                    .datagram_transport(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(proto_udp::packet_conn(
                    proto_udp::PacketConnKind::Shadowsocks { transport, codec },
                ))
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                encryption,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let mut stream = match self.vless_encryption_client(tag, encryption.as_deref())? {
                    Some(client) => client.handshake(stream).await?,
                    None => stream,
                };
                // protocol/vless/outbound.go: absent = xudp.
                match packet_encoding.as_deref() {
                    None | Some("xudp") => {
                        // DialEarlyXUDPPacketConn: request with
                        // CommandMux (no destination), then XUDP
                        // frames carry destinations. With vision
                        // flow the request carries flow addons and
                        // prepareConn wraps the stream in the
                        // vision padding data plane (sing-vmess
                        // vless/client.go); the response header is
                        // consumed in cleartext before unpadding.
                        let mut header = vec![0u8];
                        header.extend_from_slice(&protocol::parse_uuid_pub(&uuid));
                        if let Some(flow) = &flow {
                            let mut addons = vec![(1 << 3) | 2, flow.len() as u8];
                            addons.extend_from_slice(flow.as_bytes());
                            header.push(addons.len() as u8);
                            header.extend_from_slice(&addons);
                        } else {
                            header.push(0); // addons length
                        }
                        header.push(0x03); // CommandMux
                        let header_len = header.len() as u64;
                        stream.write_all(&header).await?;
                        let stream = if flow.as_deref() == Some("xtls-rprx-vision") {
                            proto::outbound::vision::wrap_vless_response(
                                stream,
                                Some(protocol::parse_uuid_pub(&uuid)),
                                header_len,
                            )
                        } else {
                            stream
                        };
                        let (read, write) = tokio::io::split(stream);
                        Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Xudp(
                            Box::new(proto_udp::XudpPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(read),
                                destination: dst.clone(),
                                first: std::sync::atomic::AtomicBool::new(true),
                            }),
                        )))
                    }
                    // packetaddr/plain PacketConn: upstream
                    // WritePacketRequest writes zero addons and
                    // does not wrap vision padding, so flow is
                    // silently ignored on these paths (mirrored).
                    Some("packetaddr") => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        // PacketConn to the packetaddr magic address.
                        protocol::vless_packet_request(
                            &mut stream,
                            &uuid,
                            "sp.packet-addr.v2fly.arpa",
                            0,
                        )
                        .await?;
                        let (read, write) = tokio::io::split(stream);
                        let inner =
                            proto_udp::PacketConnKind::Vless(Box::new(proto_udp::VlessPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(proto_udp::VlessRead {
                                    half: read,
                                    response_read: false,
                                }),
                                destination: dst.clone(),
                            }));
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::PacketAddr {
                                inner: Box::new(inner),
                            },
                        ))
                    }
                    Some("") => {
                        protocol::vless_packet_request(&mut stream, &uuid, &dst.host, dst.port)
                            .await?;
                        let (read, write) = tokio::io::split(stream);
                        Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Vless(
                            Box::new(proto_udp::VlessPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(proto_udp::VlessRead {
                                    half: read,
                                    response_read: false,
                                }),
                                destination: dst.clone(),
                            }),
                        )))
                    }
                    Some(other) => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                server_ports,
                hop_interval,
                hop_interval_max,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                realm,
                bbr_profile,
                brutal_debug,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::hysteria2_listen_packet(
                    &ctx,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        hop_interval_max: parse_hop_interval(
                            hop_interval_max.as_deref(),
                            "hop_interval_max",
                        )?,
                        gecko: (obfs_type == "gecko").then_some((
                            if obfs_min_packet_size > 0 {
                                obfs_min_packet_size as usize
                            } else {
                                512
                            },
                            if obfs_max_packet_size > 0 {
                                obfs_max_packet_size as usize
                            } else {
                                1200
                            },
                        )),
                        realm: realm.as_ref(),
                        bbr_profile: &bbr_profile,
                        brutal_debug,
                    },
                    inbound,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                udp_over_stream,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let params = quic::TuicParams {
                    server: &server,
                    server_port,
                    uuid: &uuid,
                    password: &password,
                    congestion_control: &congestion_control,
                    udp_relay_mode: &udp_relay_mode,
                    udp_over_stream,
                    zero_rtt_handshake,
                    heartbeat: heartbeat.as_deref(),
                    tls,
                    quic: &quic_options,
                    domain_resolver: domain_resolver.as_ref(),
                    detour: detour.as_deref(),
                };
                if udp_over_stream {
                    // protocol/tuic/outbound.go: UoT v2 over a
                    // TUIC stream to the magic destination.
                    let conn =
                        quic::tuic_udp_over_stream(&ctx, &cache, &params, dst, inbound).await?;
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        conn,
                    )));
                }
                let session = quic::tuic_listen_packet(&ctx, &cache, &params, inbound).await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // protocol/vmess/outbound.go ListenPacket.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                let params = vmess::VmessParams {
                    uuid,
                    security,
                    alter_id,
                    global_padding,
                    authenticated_length,
                    tls_enabled,
                };
                match packet_encoding.as_str() {
                    "" => {
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &target, vmess::COMMAND_UDP).await?;
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::BoundChannel(Box::new(
                                proto_udp::BoundChannel {
                                    tx,
                                    rx: tokio::sync::Mutex::new(rx),
                                    destination: dst.clone(),
                                },
                            )),
                        ))
                    }
                    "packetaddr" => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        let magic = Target {
                            host: "sp.packet-addr.v2fly.arpa".into(),
                            port: 0,
                            network: "udp".into(),
                            inbound: inbound.to_string(),
                            meta: Default::default(),
                        };
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &magic, vmess::COMMAND_UDP).await?;
                        let inner = proto_udp::PacketConnKind::BoundChannel(Box::new(
                            proto_udp::BoundChannel {
                                tx,
                                rx: tokio::sync::Mutex::new(rx),
                                destination: dst.clone(),
                            },
                        ));
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::PacketAddr {
                                inner: Box::new(inner),
                            },
                        ))
                    }
                    "xudp" => {
                        let (tx, rx) =
                            vmess::vmess_open(stream, &params, &target, vmess::COMMAND_MUX).await?;
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::XudpChannel(Box::new(
                                proto_udp::XudpChannel {
                                    tx,
                                    read: tokio::sync::Mutex::new(proto_udp::XudpChannelRead {
                                        rx,
                                        buf: Vec::new(),
                                    }),
                                    destination: dst.clone(),
                                    first: std::sync::atomic::AtomicBool::new(true),
                                    send_lock: tokio::sync::Mutex::new(()),
                                },
                            )),
                        ))
                    }
                    other => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // protocol/trojan/outbound.go ListenPacket +
                // transport/trojan/protocol.go ClientHandshakePacket:
                // key CRLF CommandUDP socksaddr CRLF, prepended to
                // the first packet frame.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let mut header = protocol::trojan_key_hex(&password).into_bytes();
                header.extend_from_slice(b"\r\n");
                header.push(0x03); // CommandUDP
                header.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
                header.extend_from_slice(b"\r\n");
                let (read, write) = tokio::io::split(stream);
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Trojan(
                    Box::new(proto_udp::TrojanPacket {
                        write: tokio::sync::Mutex::new(write),
                        read: tokio::sync::Mutex::new(read),
                        pending_header: tokio::sync::Mutex::new(Some(header)),
                    }),
                )))
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                disable_reuse,
                tls,
                detour,
                domain_resolver,
            }) => {
                // protocol/anytls/outbound.go ListenPacket: UoT v2
                // over an anytls stream to the magic destination;
                // request isConnect=false + destination, prepended
                // to the first packet.
                let client = {
                    let mut clients = self.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                                disable_reuse,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let magic = Target {
                    host: "sp.v2.udp-over-tcp.arpa".into(),
                    port: 0,
                    network: "tcp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let magic_for_connect = magic.clone();
                let stream = client
                    .dial(&magic, move || async move {
                        let magic = magic_for_connect;
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &magic,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        transport::tls::tls_wrap(stream, tls, &server).await
                    })
                    .await?;
                let mut header = vec![0u8]; // isConnect = false
                header.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
                let (read, write) = tokio::io::split(stream);
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Uot(
                    Box::new(proto_udp::UotPacket {
                        write: tokio::sync::Mutex::new(write),
                        read: tokio::sync::Mutex::new(read),
                        pending_header: tokio::sync::Mutex::new(Some(header)),
                    }),
                )))
            }
            Some(OutboundKind::Ssh { .. }) => {
                Err(msg("ssh outbound: UDP unsupported (TCP only upstream)"))
            }
            Some(kind @ OutboundKind::Http { .. }) => {
                self.http_listen_packet(tag, &kind, dst, inbound, depth)
                    .await
            }
            Some(OutboundKind::ShadowTls { .. }) => Err(msg(
                "shadowtls outbound: UDP unsupported (TCP only upstream)",
            )),

            Some(OutboundKind::Naive {
                server,
                server_port,
                username,
                password,
                insecure_concurrency,
                extra_headers,
                stream_receive_window,
                udp_over_tcp_enabled,
                udp_over_tcp_version,
                quic: naive_quic,
                quic_congestion_control,
                quic_session_receive_window,
                tls,
                detour,
                domain_resolver,
                ..
            }) => {
                if !udp_over_tcp_enabled {
                    return Err(msg("UDP is not supported unless UDP over TCP is enabled"));
                }
                if naive_quic {
                    // protocol/naive/outbound.go: the UoT client
                    // dialer is the naive dialer itself, h3 here:
                    // CONNECT the magic destination over HTTP/3.
                    let params = naive::NaiveParams {
                        username,
                        password,
                        insecure_concurrency,
                        extra_headers,
                        stream_receive_window,
                        udp_over_tcp_version,
                    };
                    let magic = proto_udp::uot_magic_target(udp_over_tcp_version, inbound);
                    let cache = self.quic_cache(tag);
                    let tls = tls.as_ref().expect("config requires tls");
                    let stream = quic::naive_quic_dial(
                        &ctx,
                        &cache,
                        &quic::NaiveQuicParams {
                            detour: detour.as_deref(),
                            server: &server,
                            server_port,
                            congestion_control: &quic_congestion_control,
                            session_receive_window: quic_session_receive_window,
                            tls,
                            domain_resolver: domain_resolver.as_ref(),
                        },
                        &params,
                        &magic,
                    )
                    .await?;
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        proto_udp::uot_packet_conn(stream, dst),
                    )));
                }
                let client = {
                    let mut clients = self.naive_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(naive::NaiveClient::new(naive::NaiveParams {
                                username,
                                password,
                                insecure_concurrency,
                                extra_headers,
                                stream_receive_window,
                                udp_over_tcp_version,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let conn = client
                    .listen_packet(dst, move || async move {
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target,
                                depth,
                            )
                            .await?;
                        let mut tls = tls.clone().expect("config requires tls");
                        if tls.alpn.is_empty() {
                            tls.alpn = vec!["h2".to_string()];
                        }
                        transport::tls::tls_wrap(stream, &tls, &server).await
                    })
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Snell {
                server,
                server_port,
                version,
                psk,
                userkey,
                reuse,
                obfs_mode,
                obfs_host,
                mode,
                quic_proxy_mode,
                detour,
                domain_resolver,
            }) => {
                let params = snell::SnellParams {
                    version,
                    psk,
                    userkey,
                    reuse,
                    obfs_mode,
                    obfs_host,
                    mode,
                    quic_proxy_mode,
                    server_port,
                };
                // SBR protocol/snell/outbound.go ListenPacket:
                // v5 and v6+quic_proxy_mode try QUIC-proxy first
                // (lazy), else UDP-over-TCP records.
                let client = {
                    let mut clients = self.snell_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(snell::SnellClient::new(params.clone())))
                        .clone()
                };
                // SBR protocol/snell/outbound.go ListenPacket:
                // v5 and v6+quic_proxy_mode try QUIC-proxy first
                // (lazy), else UDP-over-TCP records.
                if version == 5 || (version == 6 && quic_proxy_mode) {
                    let engine = self.clone();
                    let server_udp = server.clone();
                    let detour_udp = detour.clone();
                    let resolver_udp = domain_resolver.clone();
                    let inbound_udp = inbound.to_string();
                    let udp_connect: snell::UdpConnectFn = Arc::new(move || {
                        let engine = engine.clone();
                        let server_udp = server_udp.clone();
                        let detour_udp = detour_udp.clone();
                        let resolver_udp = resolver_udp.clone();
                        let inbound_udp = inbound_udp.clone();
                        Box::pin(async move {
                            engine
                                .datagram_transport(
                                    &server_udp,
                                    server_port,
                                    detour_udp.as_deref(),
                                    resolver_udp.as_ref(),
                                    &inbound_udp,
                                    depth,
                                )
                                .await
                        })
                    });
                    let engine = self.clone();
                    let client_tcp = client.clone();
                    let inbound_tcp = inbound.to_string();
                    let dst_tcp = dst.clone();
                    let tcp_connect: snell::TcpConnectFn = Arc::new(move || {
                        let engine = engine.clone();
                        let client_tcp = client_tcp.clone();
                        let inbound_tcp = inbound_tcp.clone();
                        let dst_tcp = dst_tcp.clone();
                        let server = server.clone();
                        let detour = detour.clone();
                        let domain_resolver = domain_resolver.clone();
                        Box::pin(async move {
                            let target = Target {
                                host: dst_tcp.host.clone(),
                                port: dst_tcp.port,
                                network: "udp".into(),
                                inbound: inbound_tcp,
                                meta: Default::default(),
                            };
                            client_tcp
                                .listen_packet(move || async move {
                                    engine
                                        .connect_server(
                                            &server,
                                            server_port,
                                            detour.as_deref(),
                                            domain_resolver.as_ref(),
                                            &target,
                                            depth,
                                        )
                                        .await
                                })
                                .await
                        })
                    });
                    let conn = snell::SnellQuicProxyPacket::new(
                        params,
                        dst.clone(),
                        udp_connect,
                        tcp_connect,
                    );
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        Arc::new(conn),
                    )));
                }
                let engine = self.clone();
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let conn = client
                    .listen_packet(move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target,
                                depth,
                            )
                            .await
                    })
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Hysteria {
                server,
                server_port,
                server_ports,
                hop_interval,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::hysteria1_listen_packet(
                    &ctx,
                    &cache,
                    &quic::Hysteria1Params {
                        detour: detour.as_deref(),
                        server: &server,
                        server_port,
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        send_bps,
                        receive_bps,
                        obfs: &obfs,
                        auth: &auth,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    dst,
                    inbound,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Cns {
                server,
                server_port,
                key,
                password,
                flag,
                headers,
                detour,
                domain_resolver,
            }) => {
                // SBR protocol/cns/outbound.go ListenPacket
                // resolves the destination to an IP first.
                let dst_ip = if dst.host.parse::<IpAddr>().is_ok() {
                    dst.clone()
                } else {
                    let resolver = domain_resolver.as_ref().or(self
                        .options
                        .route
                        .default_domain_resolver
                        .as_ref());
                    let ips = self
                        .resolve_domain(
                            &dst.host,
                            resolver.and_then(|r| r.server_tag()),
                            resolver.and_then(|r| r.strategy.as_deref()),
                            inbound,
                            false,
                        )
                        .await?;
                    let ip = ips
                        .into_iter()
                        .next()
                        .ok_or_else(|| msg("cns: destination did not resolve"))?;
                    UdpAddr::new(ip.to_string(), dst.port)
                };
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let conn = cns::cns_listen_packet(
                    stream,
                    &cns::CnsParams {
                        server: server.clone(),
                        key,
                        password,
                        flag,
                        headers,
                    },
                    &dst_ip,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Tor { .. }) => Err(msg(
                "tor outbound: UDP unsupported (protocol/tor ListenPacket returns os.ErrInvalid)",
            )),
            Some(OutboundKind::Bridge { .. }) => Err(msg("only L3 traffic is supported by bridge")),
            Some(_) => {
                let key = (String::new(), dst.host.clone());
                let leaf = self.resolve_group_network_key(tag, 0, "udp", Some(&key))?;
                Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }

    /// Start all mixed inbounds; returns bound addresses by tag.
    pub async fn start_inbounds(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, SocketAddr>, CoreError> {
        let (addrs, _tun_handles) = self.start_with_platform(None).await?;
        Ok(addrs)
    }

    /// Full service start (official `box.go` Start stages +
    /// libbox `CommandServer.StartOrReloadService`): services,
    /// rule-sets, providers, endpoints, then inbounds. Tun
    /// inbounds go through the host platform (`OpenTun`) when one
    /// is supplied; without a platform they error explicitly
    /// listing the host-owned fields. Returns mixed listen
    /// addresses and tun handles (host keeps them for shutdown).
    /// Desensitized startup stage log: stage, elapsed, result
    /// and error class only. Raw startup errors embed tags,
    /// listen addresses, provider/rule-set URLs and paths, so
    /// they stay in the returned error for the host UI, not in
    /// exported logs.
    fn log_startup_stage(
        &self,
        stage: &str,
        started: std::time::Instant,
        result: &Result<(), CoreError>,
    ) {
        match result {
            Ok(()) => self.log(
                common::LogLevel::Info,
                format!(
                    "startup stage {stage}: ok {}ms",
                    started.elapsed().as_millis()
                ),
            ),
            Err(error) => self.log(
                common::LogLevel::Error,
                format!(
                    "startup stage {stage}: FAILED {}ms class={}",
                    started.elapsed().as_millis(),
                    dns::error_class(&error.to_string())
                ),
            ),
        }
    }

    pub async fn start_with_platform(
        self: &Arc<Self>,
        platform: Option<Arc<dyn adapter::TunPlatform>>,
    ) -> Result<
        (
            HashMap<String, SocketAddr>,
            HashMap<String, proto::inbound::tun::TunHandle>,
        ),
        CoreError,
    > {
        // route.auto_detect_interface: egress control through the
        // host platform (protect callback / default-interface
        // binding, common::platform). Set before any service or
        // provider dial.
        common::set_auto_detect_interface(self.options.route.auto_detect_interface);
        common::set_bind_interface(self.options.route.default_interface.clone());
        common::set_default_mark(self.options.route.default_mark);
        // Desensitized config summary + stage timing: "startup
        // stuck/failed" reports need the stage and shape, not
        // tags, servers or subscription URLs.
        self.log(
            common::LogLevel::Info,
            format!(
                "startup begin inbounds={} outbounds={} endpoints={} providers={} services={} dns_servers={} dns_rules={} route_rules={} rule_sets={} platform={}",
                self.options.inbounds.len(),
                self.options.outbounds.len(),
                self.options.endpoints.len(),
                self.options.providers.len(),
                self.options.services.len(),
                self.options.dns.servers.len(),
                self.options.dns.rules.len(),
                self.options.route.rules.len(),
                self.options.route.rule_sets.len(),
                if platform.is_some() { "host" } else { "none" }
            ),
        );
        let stage = std::time::Instant::now();
        let result = self.start_services().await;
        self.log_startup_stage("services", stage, &result);
        result?;
        // Providers before rule-sets: a remote rule-set's
        // download_detour is commonly a selector over provider
        // nodes (use_all_providers). Starting rule-sets first
        // resolved that selector to its static default (usually
        // direct, since no provider nodes existed yet), so the
        // first uncached rule-set (e.g. a newly added
        // category-ads-all) fetched direct, failed on networks
        // where the rule-set host is unreachable direct, and
        // killed startup even though the intended proxy node
        // was available in the provider cache.
        let stage = std::time::Instant::now();
        let result = self.start_providers().await;
        self.log_startup_stage("providers", stage, &result);
        result?;
        let stage = std::time::Instant::now();
        let result = self.start_rule_sets().await;
        self.log_startup_stage("rule-sets", stage, &result);
        result?;
        let stage = std::time::Instant::now();
        let result = self.start_endpoints().await;
        self.log_startup_stage("endpoints", stage, &result);
        result?;
        // Bridge backends (protocol/bridge Start stage) before
        // TUN inbounds judge flows towards them.
        let stage = std::time::Instant::now();
        let result = self.start_bridges();
        self.log_startup_stage("bridge", stage, &result);
        result?;
        // urltest initial checks are PostStart upstream (box.go
        // postStart stage, after inbounds): touching here spawned
        // probes that dialed outbounds before the TUN interface
        // was established, racing VpnService.establish(). A probe
        // socket created in that window can be routed into the
        // TUN and blackholed; for session-pooling outbounds
        // (anytls) the dead session was then pooled and reused
        // for real traffic, so anytls stayed broken while
        // fresh-dial protocols (vless/direct) worked.
        let tun_tags: Vec<&str> = self
            .options
            .inbounds
            .iter()
            .filter(|i| matches!(i.kind, InboundKind::Tun(_)))
            .map(|i| i.tag.as_str())
            .collect();
        let mut tun_handles = HashMap::new();
        if !tun_tags.is_empty()
            && cfg!(target_os = "android")
            && common::socket_protector().is_none()
        {
            // Without VpnService.protect, kernel egress sockets
            // loop back into the tun and every direct/DoH dial
            // times out. Warn loudly, do not block startup
            // (host may register late / route may not need it).
            self.log(
                common::LogLevel::Warn,
                "platform: tun inbound on Android but no socket protector registered; egress sockets will loop into the tun (host must provide protect_socket)",
            );
        }
        if !tun_tags.is_empty() {
            let stage = std::time::Instant::now();
            self.log(
                common::LogLevel::Info,
                format!("startup stage tun: begin count={}", tun_tags.len()),
            );
            match platform {
                Some(platform) => {
                    let result = self.start_tun_with_platform(platform).await;
                    match result {
                        Ok(handles) => {
                            tun_handles = handles;
                            self.log_startup_stage("tun", stage, &Ok(()));
                        }
                        Err(error) => {
                            self.log_startup_stage("tun", stage, &Err(msg(error.to_string())));
                            return Err(error);
                        }
                    }
                }
                None => {
                    self.log(
                        common::LogLevel::Error,
                        "startup stage tun: FAILED class=no-platform".to_string(),
                    );
                    return Err(msg(format!(
                        "tun inbound(s) {} require a host platform open_tun callback (libbox PlatformInterface.OpenTun): auto_route/strict_route/package filters are host-owned",
                        tun_tags.join(", ")
                    )));
                }
            }
        }
        let stage = std::time::Instant::now();
        let addrs = match self.start_all_inbounds().await {
            Ok(addrs) => {
                self.log_startup_stage("inbounds", stage, &Ok(()));
                addrs
            }
            Err(error) => {
                self.log_startup_stage("inbounds", stage, &Err(msg(error.to_string())));
                // TUN is already established at this point; shut
                // its stack down explicitly instead of dropping
                // the handles (drop neither aborts the task nor
                // closes the host fd channel, so a failed start
                // left a live TUN data plane behind a Stopped UI
                // and the next start fought the old interface).
                for (_, handle) in tun_handles.drain() {
                    handle.shutdown().await;
                }
                return Err(error);
            }
        };
        // PostStart: urltest/loadbalance initial checks, now
        // that TUN + inbounds are up and egress protect() applies
        // to an established VPN.
        self.urltest_touch();
        // Official box.go logs started only after every stage
        // (services/endpoints/inbounds) is bound; readiness
        // probes key on this line.
        self.log(common::LogLevel::Info, "sing-box started");
        Ok((addrs, tun_handles))
    }
}

impl Engine {
    fn arc_self(&self) -> Result<Arc<Engine>, CoreError> {
        self.weak
            .lock()
            .unwrap()
            .upgrade()
            .ok_or_else(|| msg("engine dropped"))
    }

    pub fn tun_options(&self, tag: &str) -> Option<option::TunOptions> {
        self.options.inbounds.iter().find_map(|inbound| {
            if inbound.tag != tag {
                return None;
            }
            match &inbound.kind {
                InboundKind::Tun(options) => Some((**options).clone()),
                _ => None,
            }
        })
    }

    /// Start every tun inbound through a host platform implementation.
    pub async fn start_tun_with_platform(
        self: &Arc<Self>,
        platform: Arc<dyn adapter::TunPlatform>,
    ) -> Result<HashMap<String, proto::inbound::tun::TunHandle>, CoreError> {
        let mut handles: HashMap<String, proto::inbound::tun::TunHandle> = HashMap::new();
        // Official RegisterAutoRedirectOutputMark: only one
        // auto-redirect may be configured.
        let auto_redirect_count = self
            .options
            .inbounds
            .iter()
            .filter(|inbound| {
                matches!(&inbound.kind, InboundKind::Tun(options) if options.auto_redirect)
            })
            .count();
        if auto_redirect_count > 1 {
            return Err(msg("only one auto-redirect can be configured"));
        }
        for inbound in &self.options.inbounds {
            if let InboundKind::Tun(options) = &inbound.kind {
                let platform = platform.clone();
                let started = async {
                    // protocol/tun/inbound.go: route_*_set tags
                    // resolve against loaded rule-sets; mark
                    // mode cannot be disabled with them.
                    let (route_include, route_exclude) = self.route_address_set_prefixes(
                        &options.route_address_set,
                        &options.route_exclude_address_set,
                    )?;
                    if options.auto_redirect
                        && options.auto_redirect_disable_mark_mode
                        && (!options.route_address_set.is_empty()
                            || !options.route_exclude_address_set.is_empty())
                    {
                        return Err(msg(
                            "`auto_redirect` mark mode cannot be disabled with `route_address_set` or `route_exclude_address_set`",
                        ));
                    }
                    let mut context = adapter::AutoRedirectContext {
                        route_include: route_include.clone(),
                        route_exclude: route_exclude.clone(),
                        bridge_interfaces: self.bridge_interface_names(),
                        ..Default::default()
                    };
                    if options.auto_redirect {
                        // Egress sockets carry the output mark so
                        // nftables bypasses them (official
                        // AutoRedirectOutputMarkFunc); a conflicting
                        // route.default_mark cannot also apply.
                        let output_mark = if options.auto_redirect_output_mark != 0 {
                            options.auto_redirect_output_mark
                        } else {
                            0x2024
                        };
                        let default_mark = self.options.route.default_mark;
                        if default_mark != 0 && default_mark != output_mark {
                            return Err(msg(format!(
                                "auto_redirect output mark {output_mark:#x} conflicts with route.default_mark {default_mark:#x}"
                            )));
                        }
                        common::set_default_mark(output_mark);
                        let want_v6 = options.address.iter().any(|a| a.contains(':'));
                        let udp_timeout = options
                            .udp_timeout
                            .as_deref()
                            .and_then(option::parse_duration)
                            .unwrap_or(std::time::Duration::from_secs(5 * 60));
                        let port = self
                            .start_auto_redirect_listeners(&inbound.tag, want_v6, udp_timeout)
                            .await?;
                        context.port = port;
                        // nfqueue pre-match judge (sing-tun
                        // AutoRedirectHandler.JudgeFlow).
                        // Weak: the nfqueue handler owns this
                        // closure; a strong Engine clone would
                        // cycle engine -> platform state ->
                        // judge -> engine and block teardown.
                        let engine = Arc::downgrade(self);
                        context.judge = Some(Arc::new(move |request| {
                            let engine = engine.clone();
                            Box::pin(async move {
                                match engine.upgrade() {
                                    Some(engine) => engine.judge_flow(&request).await,
                                    None => Err(common::msg(
                                        "auto_redirect judge: engine shutting down",
                                    )),
                                }
                            })
                        }));
                    }
                    platform.set_auto_redirect_context(context);
                    let mut channel = platform.open_tun(&inbound.tag, options)?;
                    // Live route_*_set updates under
                    // auto_redirect (UpdateRouteAddressSet on
                    // rule-set change upstream; 1s poll of the
                    // extracted prefixes here, matching the
                    // local rule-set watcher cadence).
                    if options.auto_redirect
                        && (!options.route_address_set.is_empty()
                            || !options.route_exclude_address_set.is_empty())
                    {
                        let weak = Arc::downgrade(self);
                        let platform = platform.clone();
                        let include_tags = options.route_address_set.clone();
                        let exclude_tags = options.route_exclude_address_set.clone();
                        let mut last = (route_include, route_exclude);
                        tokio::spawn(async move {
                            loop {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                let Some(engine) = weak.upgrade() else {
                                    return;
                                };
                                let Ok(current) = engine
                                    .route_address_set_prefixes(&include_tags, &exclude_tags)
                                else {
                                    continue;
                                };
                                if current != last {
                                    match platform
                                        .update_route_address_set(&current.0, &current.1)
                                    {
                                        Ok(()) => last = current,
                                        Err(error) => engine.log(
                                            common::LogLevel::Error,
                                            format!("update route address set: {error}"),
                                        ),
                                    }
                                }
                            }
                        });
                    }
                    // protocol/tun/inbound.go: the oom-killer
                    // service state is the stack memory-
                    // pressure source (nil upstream when the
                    // service is absent; ours stays None=0
                    // until the timer runs).
                    if channel.memory_pressure.is_none() {
                        channel.memory_pressure = Some(self.oom_state.pressure.clone());
                    }
                    let ctx: Arc<dyn DialContext> = self.clone();
                    proto::inbound::tun::start_tun_platform_applied(
                        ctx,
                        &inbound.tag,
                        (**options).clone(),
                        channel,
                        platform.handled_fields(),
                    )
                    .await
                }
                .await;
                let handle = match started {
                    Ok(handle) => handle,
                    Err(error) => {
                        // Partial start: shut down the TUNs that
                        // did come up (see start_with_platform).
                        for (_, handle) in handles.drain() {
                            handle.shutdown().await;
                        }
                        return Err(error);
                    }
                };
                handles.insert(inbound.tag.clone(), handle);
            }
        }
        Ok(handles)
    }

    /// Start one tun inbound on a host-provided packet channel.
    pub async fn start_tun(
        self: &Arc<Self>,
        tag: &str,
        mut channel: adapter::PacketChannel,
    ) -> Result<proto::inbound::tun::TunHandle, CoreError> {
        if channel.memory_pressure.is_none() {
            channel.memory_pressure = Some(self.oom_state.pressure.clone());
        }
        let options = self
            .tun_options(tag)
            .ok_or_else(|| msg(format!("tun inbound not found: {tag}")))?;
        self.start_bridges()?;
        let ctx: Arc<dyn DialContext> = self.clone();
        proto::inbound::tun::start_tun(ctx, tag, options, channel).await
    }

    pub fn endpoint_options(&self, tag: &str) -> Option<option::WireGuardOptions> {
        self.options.endpoints.iter().find_map(|endpoint| {
            if endpoint.tag != tag {
                return None;
            }
            match &endpoint.kind {
                option::EndpointKind::WireGuard(options) => Some((**options).clone()),
                _ => None,
            }
        })
    }

    pub(crate) fn is_endpoint(&self, tag: &str) -> bool {
        self.options.endpoints.iter().any(|e| e.tag == tag)
    }

    /// Lazily start (once) and return the endpoint node
    /// (official: endpoint registry construction at Start).
    pub(crate) async fn endpoint_node(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<dyn adapter::Endpoint>, CoreError> {
        let mut clients = self.wg_clients.lock().await;
        if let Some(endpoint) = clients.get(tag) {
            return Ok(endpoint.clone());
        }
        let endpoint = self
            .options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == tag)
            .ok_or_else(|| msg(format!("unknown endpoint: {tag}")))?;
        // api Subscribe*Status record: connecting until the
        // synchronous tunnel setup returns.
        self.endpoint_status.lock().unwrap().insert(
            tag.to_string(),
            service_runtime::EndpointStatusRecord {
                state: "connecting".into(),
                ..Default::default()
            },
        );
        let ctx: Arc<dyn DialContext> = self.clone();
        #[allow(clippy::type_complexity)]
        let started: Result<(Arc<dyn adapter::Endpoint>, Vec<String>, u32), CoreError> =
            match &endpoint.kind {
                option::EndpointKind::WireGuard(options) => {
                    // The transport UDP socket is created through the
                    // endpoint dialer options (netns/bind/mark),
                    // protocol/wireguard/endpoint.go ListenPacket.
                    common::with_dialer_options(
                        endpoint.dialer.clone(),
                        endpoint::wireguard::start_endpoint(
                            ctx,
                            tag.to_string(),
                            (**options).clone(),
                        ),
                    )
                    .await
                    .map(|node| (node as Arc<dyn adapter::Endpoint>, Vec::new(), 0))
                }
                option::EndpointKind::MasqueClient(options) => {
                    endpoint::masque::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::MasqueServer(options) => {
                    endpoint::masque::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenVpnClient(options) => {
                    endpoint::openvpn::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenVpnServer(options) => {
                    endpoint::openvpn::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::OpenConnect(options) => {
                    endpoint::openconnect::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::IkeV2Client(options) => {
                    endpoint::ikev2::start_client(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::IkeV2Server(options) => {
                    endpoint::ikev2::start_server(ctx, tag.to_string(), (**options).clone())
                        .await
                        .map(|handle| {
                            let addresses = handle
                                .prefixes()
                                .iter()
                                .map(|(ip, bits)| format!("{ip}/{bits}"))
                                .collect();
                            let mtu = handle.mtu() as u32;
                            (handle as Arc<dyn adapter::Endpoint>, addresses, mtu)
                        })
                }
                option::EndpointKind::Tailscale(_) => Err(msg(format!(
                    "tailscale endpoint {tag}: unimplemented (official embeds tsnet, the Go Tailscale stack; no Rust equivalent is bundled)"
                ))),
            };
        let (node, addresses, mtu) = match started {
            Ok(started) => started,
            Err(error) => {
                self.endpoint_status.lock().unwrap().insert(
                    tag.to_string(),
                    service_runtime::EndpointStatusRecord {
                        state: "error".into(),
                        error: error.to_string(),
                        last_error: error.to_string(),
                        ..Default::default()
                    },
                );
                return Err(error);
            }
        };
        self.endpoint_status.lock().unwrap().insert(
            tag.to_string(),
            service_runtime::EndpointStatusRecord {
                state: "connected".into(),
                connected_since: service_runtime::unix_now(),
                addresses,
                mtu,
                ..Default::default()
            },
        );
        clients.insert(tag.to_string(), node.clone());
        Ok(node)
    }

    /// Start every endpoint (official Start stages).
    pub async fn start_endpoints(self: &Arc<Self>) -> Result<(), CoreError> {
        let tags: Vec<String> = self
            .options
            .endpoints
            .iter()
            .map(|e| e.tag.clone())
            .collect();
        for tag in tags {
            self.endpoint_node(&tag).await?;
        }
        Ok(())
    }

    pub(crate) async fn dial_endpoint(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        let endpoint = self.endpoint_node(tag).await?;
        // protocol/wireguard/endpoint.go DialContext: domain
        // destinations are resolved through the DNS router first;
        // inner_domain_resolver forces a resolver for destinations
        // dialed through the endpoint (common/dialer
        // NewInnerDNSQueryOptions).
        let resolver = self
            .options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == tag)
            .and_then(|endpoint| endpoint.inner_domain_resolver().cloned());
        let ips = self
            .resolve_domain(
                &target.host,
                resolver.as_ref().and_then(|r| r.server_tag()),
                resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                true,
            )
            .await?;
        let mut last_err = msg("wireguard: no addresses");
        for ip in ips {
            match endpoint
                .dial_tcp(std::net::SocketAddr::new(ip, target.port))
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub(crate) async fn listen_packet_endpoint(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<PacketConn, CoreError> {
        let conn = self.endpoint_node(tag).await?.listen_packet().await?;
        let resolver = self
            .options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == tag)
            .and_then(|endpoint| endpoint.inner_domain_resolver().cloned());
        Ok(Arc::new(InnerResolvingPacket {
            inner: conn,
            engine: Arc::downgrade(self),
            resolver,
            inbound: tag.to_string(),
        }))
    }
}

impl adapter::ProviderMembers for Engine {
    fn group_members(&self, group: &str) -> Vec<String> {
        Engine::group_members(self, group)
    }
}

impl DialContext for Engine {
    fn options(&self) -> &Options {
        &self.options
    }
    fn mux_inbound_options(&self, tag: &str) -> Option<(bool, Option<(i64, i64)>)> {
        self.options
            .inbounds
            .iter()
            .find(|i| i.tag == tag)
            .and_then(|i| {
                let mux = match &i.kind {
                    option::InboundKind::Shadowsocks { multiplex, .. }
                    | option::InboundKind::Vless { multiplex, .. }
                    | option::InboundKind::Vmess { multiplex, .. }
                    | option::InboundKind::Trojan { multiplex, .. } => multiplex,
                    _ => return None,
                };
                mux.enabled.then_some((
                    mux.padding,
                    mux.brutal_enabled
                        .then_some((mux.brutal_up_mbps, mux.brutal_down_mbps)),
                ))
            })
    }
    fn log(&self, level: common::LogLevel, message: String) {
        Engine::log(self, level, message);
    }
    fn logger(&self) -> Option<std::sync::Arc<common::Logger>> {
        Some(self.logger.clone())
    }
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain(host, server, strategy, inbound, tcp)
                .await
        })
    }
    fn dial<'a>(
        &'a self,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dial(target).await
        })
    }
    fn dial_detour<'a>(
        &'a self,
        detour: Option<&'a str>,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            match detour {
                Some(detour) => {
                    if GROUP_CHAIN.try_with(|_| ()).is_ok() {
                        let leaf = engine.resolve_group(detour, 0)?;
                        return engine.dial_leaf(&leaf, target, 0).await;
                    }
                    let chain = Arc::new(Mutex::new((Vec::new(), false)));
                    let engine2 = engine.clone();
                    let detour = detour.to_string();
                    let target = target.clone();
                    let stream = GROUP_CHAIN
                        .scope(chain.clone(), async move {
                            let leaf = engine2.resolve_group(&detour, 0)?;
                            engine2.dial_leaf(&leaf, &target, 0).await
                        })
                        .await?;
                    let groups = chain.lock().unwrap().0.clone();
                    Ok(engine.wrap_group_stream(stream, &groups, false))
                }
                None => {
                    // Direct dial (official net.Dialer without detour).
                    let resolver = engine.options.route.default_domain_resolver.as_ref();
                    let ips = engine
                        .resolve_domain(
                            &target.host,
                            resolver.and_then(|r| r.server_tag()),
                            resolver.and_then(|r| r.strategy.as_deref()),
                            &target.inbound,
                            true,
                        )
                        .await?;
                    let addrs: Vec<std::net::SocketAddr> = ips
                        .iter()
                        .map(|ip| std::net::SocketAddr::new(*ip, target.port))
                        .collect();
                    // connect_tcp_any, not TcpStream::connect:
                    // egress protection (Android
                    // VpnService.protect) must run before each
                    // SYN, else it loops into the tun; addresses
                    // race staggered instead of serial 5s waits.
                    match common::connect_tcp_any(&addrs).await {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            Ok(Box::pin(stream) as BoxStream)
                        }
                        Err(e) => Err(msg(format!("dial {}:{}: {e}", target.host, target.port))),
                    }
                }
            }
        })
    }
    fn icmp_echo<'a>(
        &'a self,
        inbound: &'a str,
        src: std::net::IpAddr,
        dst: std::net::IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
    ) -> adapter::BoxFuture<'a, Result<Option<Vec<u8>>, CoreError>> {
        Box::pin(async move {
            let target = Target {
                host: dst.to_string(),
                port: 0,
                network: "icmp".into(),
                inbound: inbound.to_string(),
                meta: common::TargetMeta {
                    source_ip: Some(src),
                    ..Default::default()
                },
            };
            let tag = match self.route(&target)? {
                RouteDecision::Outbound(tag) => tag,
                _ => return Ok(None),
            };
            let leaf = self.resolve_group_network(&tag, 0, "icmp")?;
            // Only a plain direct outbound carries ICMP (ping
            // socket, sing-tun ping/destination.go); a detour
            // or proxy/endpoint leaf cannot here, and no reply
            // is faked.
            match self.kind_clone(&leaf) {
                Some(OutboundKind::Direct { detour: None, .. }) => {
                    ping::icmp_echo(src, dst, identifier, sequence, payload).await
                }
                _ => {
                    self.log(
                        common::LogLevel::Debug,
                        format!(
                            "icmp echo {dst} via outbound {leaf}: not carried (direct only), dropped"
                        ),
                    );
                    Ok(None)
                }
            }
        })
    }
    fn judge_flow<'a>(
        &'a self,
        request: &'a adapter::FlowJudgeRequest,
    ) -> adapter::BoxFuture<'a, Result<adapter::FlowVerdict, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.judge_flow(request).await
        })
    }
    fn dial_accepted<'a>(
        &'a self,
        target: &'a Target,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .dial_accepted(target, leaf, matched_rule, groups)
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_accepted<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
        target: Option<&'a Target>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .udp_forward_accepted(
                    inbound,
                    src,
                    dst,
                    payload,
                    route_timeout,
                    tun_timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply,
                    leaf,
                    matched_rule,
                    groups,
                    target,
                )
                .await
        })
    }
    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        Engine::route(self, target)
    }
    fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<adapter::RoutePlan, CoreError> {
        Engine::route_plan(self, target, from_index, allow_sniff)
    }
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, depth, network)
    }
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.listen_packet_leaf(tag, dst, inbound, depth).await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward<'a>(
        &'a self,
        inbound: &'a str,
        src: (std::net::IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .udp_forward(
                    inbound, src, dst, payload, timeout, mapping, filtering, nat_max, reply,
                )
                .await
        })
    }
    fn dns_exchange_raw<'a>(
        &'a self,
        query: &'a [u8],
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            let query = dns::Message::decode(query)?;
            let resp = engine.dns_exchange(&query, inbound).await?;
            Ok(resp.encode())
        })
    }
    fn dns_hijack_timeout(&self) -> std::time::Duration {
        match self.arc_self() {
            Ok(engine) => engine.dns_hijack_timeout(),
            Err(_) => std::time::Duration::from_secs(35),
        }
    }
    fn reverse_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        if !self.options.dns.reverse_mapping {
            return None;
        }
        self.dns_state.reverse_lookup(ip)
    }
    fn processing_wants(&self, target: &Target) -> bool {
        self.processing.wants_tcp(target)
    }
    fn handle_tcp<'a>(
        &'a self,
        stream: common::BoxStream,
        target: &'a Target,
        prefix: Vec<u8>,
    ) -> adapter::BoxFuture<'a, adapter::HandleTcpResult> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .processing
                .clone()
                .handle_tcp(&engine, stream, target, prefix)
                .await
        })
    }
    fn handle_hijack_dns<'a>(
        &'a self,
        mut stream: BoxStream,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            // hijack-dns over TCP: length-framed DNS queries into
            // the DNS router (route/route.go HijackDNS).
            let engine = self.arc_self()?;
            loop {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).await.is_err() {
                    return Ok(());
                }
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                stream.read_exact(&mut buf).await?;
                let query = dns::Message::decode(&buf)?;
                let resp = engine.dns_exchange(&query, inbound).await?;
                let payload = resp.encode();
                stream
                    .write_all(&(payload.len() as u16).to_be_bytes())
                    .await?;
                stream.write_all(&payload).await?;
            }
        })
    }
}

impl Engine {
    /// Blocking dial for $httpClient (`ui_processing.go` dial:
    /// routed through the outbound graph, processing disabled to
    /// avoid recursion). Runs the async dial on a helper thread
    /// with its own runtime and converts the stream to a std
    /// socket via a local relay pair.
    pub(crate) fn script_dial_closure(self: &Arc<Self>) -> Option<processing::ScriptDial> {
        let engine = self.clone();
        Some(Arc::new(move |host: &str, port: u16| {
            let target = Target {
                host: host.to_string(),
                port,
                network: "tcp".into(),
                inbound: "sbr-scripts".into(),
                meta: Default::default(),
            };
            let engine = engine.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => runtime.block_on(async move {
                        let upstream = match engine.dial(&target).await {
                            Ok(upstream) => upstream,
                            Err(e) => {
                                let _ = tx.send(Err(e));
                                return;
                            }
                        };
                        // Relay pair: std socket for the script
                        // thread, async copy to the outbound.
                        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                            Ok(listener) => listener,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let addr = listener.local_addr().unwrap();
                        let client = match std::net::TcpStream::connect(addr) {
                            Ok(client) => client,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let (mut relay, _) = match listener.accept().await {
                            Ok(pair) => pair,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let _ = tx.send(Ok(client));
                        let mut upstream = upstream;
                        let _ = tokio::io::copy_bidirectional(&mut relay, &mut upstream).await;
                    }),
                    Err(e) => {
                        let _ = tx.send(Err(msg(e.to_string())));
                    }
                }
            });
            rx.recv().map_err(|_| msg("script dial thread failed"))?
        }))
    }

    pub fn set_mitm_ca(&self, cert_pem: &str, key_pem: &str) -> Result<(), CoreError> {
        self.processing
            .set_ca(processing::Authority::load(cert_pem, key_pem)?);
        Ok(())
    }

    pub fn set_mitm_ca_with_signer(
        &self,
        cert_pem: &str,
        signer: Arc<dyn processing::MitmSigner>,
    ) -> Result<(), CoreError> {
        self.processing
            .set_ca(processing::Authority::load_with_signer(cert_pem, signer)?);
        Ok(())
    }

    pub fn processing_status(&self) -> serde_json::Value {
        self.processing.status_json()
    }

    pub fn run_script_task(self: &Arc<Self>, kind: &str, index: usize) -> Result<(), CoreError> {
        self.processing.run_task(self, kind, index, Vec::new())
    }

    pub fn notify_script_event(self: &Arc<Self>, event: &str) {
        self.processing.notify_event(self, event);
    }
}

/// sing-quic hysteria ParsePorts: "20000:30000" ranges (official
/// server_ports format, option/hysteria.go); "-" ranges and single
/// ports are also accepted for compatibility. An empty bound means
/// the full range edge, matching ParsePorts.
pub(crate) fn expand_server_ports(server_ports: &[String]) -> Result<Vec<u16>, CoreError> {
    // Bound the expansion: at most every distinct port once.
    // Overlapping/huge ranges in a hostile or fat-fingered config
    // must error, not allocate unboundedly (each entry alone can
    // name 65535 ports, and entries are unbounded).
    const MAX_EXPANDED_PORTS: usize = u16::MAX as usize;
    let mut ports: Vec<u16> = Vec::new();
    for entry in server_ports {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(msg("invalid server_ports: empty entry"));
        }
        if let Some((start, end)) = entry.split_once(':').or_else(|| entry.split_once('-')) {
            let parse_bound = |bound: &str, default: u16| -> Result<u16, CoreError> {
                let bound = bound.trim();
                if bound.is_empty() {
                    Ok(default)
                } else {
                    bound
                        .parse()
                        .map_err(|_| msg(format!("invalid server_ports: {entry}")))
                }
            };
            let start = parse_bound(start, 1)?;
            let end = parse_bound(end, u16::MAX)?;
            // Port 0 is not a hop target (sing-quic ParsePorts
            // rejects it via the range check on the dial side;
            // explicit here so it cannot silently hop to :0).
            if start == 0 || end == 0 {
                return Err(msg(format!("invalid server_ports range: {entry}")));
            }
            if end < start {
                return Err(msg(format!("invalid server_ports range: {entry}")));
            }
            let count = (end - start) as usize + 1;
            if ports.len() + count > MAX_EXPANDED_PORTS {
                return Err(msg(format!(
                    "server_ports expands to more than {MAX_EXPANDED_PORTS} ports"
                )));
            }
            ports.extend(start..=end);
        } else {
            let port: u16 = entry
                .parse()
                .map_err(|_| msg(format!("invalid server_ports: {entry}")))?;
            if port == 0 {
                return Err(msg(format!("invalid server_ports: {entry}")));
            }
            if ports.len() + 1 > MAX_EXPANDED_PORTS {
                return Err(msg(format!(
                    "server_ports expands to more than {MAX_EXPANDED_PORTS} ports"
                )));
            }
            ports.push(port);
        }
    }
    Ok(ports)
}

/// hop_interval / hop_interval_max at dial time. Config parsing
/// already validates these (option outbound hysteria/hysteria2);
/// this is the second line of defence so an illegal value can
/// never silently fall back to the 30s default.
pub(crate) fn parse_hop_interval(
    value: Option<&str>,
    field: &str,
) -> Result<Option<std::time::Duration>, CoreError> {
    match value {
        None => Ok(None),
        Some(v) => option::parse_duration(v)
            .filter(|d| !d.is_zero())
            .map(Some)
            .ok_or_else(|| msg(format!("invalid {field}: {v}"))),
    }
}

/// Neighbor lookup for route.find_neighbor: MAC from the kernel
/// ARP table (`/proc/net/arp`, Linux/Android), MAC/hostname from
/// DHCP lease files (dnsmasq `timestamp mac ip hostname id` and
/// ISC dhcpd.leases `lease ip { hardware ethernet mac;
/// client-hostname "name"; }`).
pub(crate) fn neighbor_lookup(
    source_ip: IpAddr,
    dhcp_lease_files: &[String],
) -> (Option<String>, Option<String>) {
    let mut mac = None;
    let mut hostname = None;
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[0] == source_ip.to_string() {
                let candidate = fields[3].to_ascii_lowercase();
                if candidate != "00:00:00:00:00:00" {
                    mac = Some(candidate);
                }
            }
        }
    }
    for path in dhcp_lease_files {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        // dnsmasq lease lines.
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[2] == source_ip.to_string() {
                if mac.is_none() {
                    mac = Some(fields[1].to_ascii_lowercase());
                }
                if fields[3] != "*" {
                    hostname = Some(fields[3].to_string());
                }
            }
        }
        // ISC dhcpd.leases blocks; last block for the IP wins.
        let mut current_ip: Option<String> = None;
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("lease ") {
                current_ip = rest
                    .trim_end_matches('{')
                    .split_whitespace()
                    .next()
                    .map(str::to_string);
            } else if current_ip.as_deref() == Some(source_ip.to_string().as_str()) {
                if let Some(rest) = line.strip_prefix("hardware ethernet ") {
                    mac = Some(rest.trim_end_matches(';').trim().to_ascii_lowercase());
                } else if let Some(rest) = line.strip_prefix("client-hostname ") {
                    hostname = Some(
                        rest.trim_end_matches(';')
                            .trim()
                            .trim_matches('"')
                            .to_string(),
                    );
                }
            }
        }
    }
    (mac, hostname.filter(|h| !h.is_empty()))
}

#[cfg(test)]
mod neighbor_tests {
    use super::{expand_server_ports, neighbor_lookup};

    #[test]
    fn server_ports_colon_range() {
        // Official format (option/hysteria.go): "60000:65530".
        let ports = expand_server_ports(&["60000:65530".to_string()]).unwrap();
        assert_eq!(ports.len(), 5531);
        assert_eq!(ports[0], 60000);
        assert_eq!(*ports.last().unwrap(), 65530);
        assert_eq!(
            expand_server_ports(&["2000-2002".to_string(), "443".to_string()]).unwrap(),
            vec![2000, 2001, 2002, 443]
        );
        assert!(expand_server_ports(&["abc:def".to_string()]).is_err());
        assert!(expand_server_ports(&["3000:2000".to_string()]).is_err());
        // Port 0 is never a hop target; empty entries are not
        // silently dropped; expansion is bounded.
        assert!(expand_server_ports(&["0".to_string()]).is_err());
        assert!(expand_server_ports(&["0:100".to_string()]).is_err());
        assert!(expand_server_ports(&["100:0".to_string()]).is_err());
        assert!(expand_server_ports(&["".to_string()]).is_err());
        assert!(expand_server_ports(&["1:65535".to_string(), "443".to_string()]).is_err());
        assert_eq!(
            expand_server_ports(&["1:65535".to_string()]).unwrap().len(),
            65535
        );
    }
    use std::net::IpAddr;

    #[test]
    fn dhcp_lease_files_dnsmasq_and_isc() {
        let dir = std::env::temp_dir().join(format!("sb-neighbor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dnsmasq = dir.join("dnsmasq.leases");
        std::fs::write(
            &dnsmasq,
            "1893456000 AA:BB:CC:DD:EE:FF 192.168.1.50 phone-1 01:aa\n\
             1893456000 11:22:33:44:55:66 192.168.1.51 * *\n",
        )
        .unwrap();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let (mac, hostname) = neighbor_lookup(ip, &[dnsmasq.to_string_lossy().into_owned()]);
        assert_eq!(mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(hostname.as_deref(), Some("phone-1"));

        let isc = dir.join("dhcpd.leases");
        std::fs::write(
            &isc,
            "lease 192.168.1.60 {\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"laptop\";\n}\n",
        )
        .unwrap();
        let ip: IpAddr = "192.168.1.60".parse().unwrap();
        let (mac, hostname) = neighbor_lookup(ip, &[isc.to_string_lossy().into_owned()]);
        assert_eq!(mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(hostname.as_deref(), Some("laptop"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
