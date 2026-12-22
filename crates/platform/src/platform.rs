//! Host platform hooks (official: `experimental/libbox/platform.go`
//! `PlatformInterface`, `adapter/platform.go`).
//!
//! The egress socket protector mirrors libbox
//! `AutoDetectInterfaceControl(fd)`: on Android the host calls
//! `VpnService.protect(fd)` so kernel-originated sockets bypass the
//! VPN interface instead of looping into the tun inbound. It must run
//! *before* `connect` (a connected socket may already have routed
//! packets into the VPN), so TCP egress goes through
//! [`connect_tcp`], which creates the socket, protects its fd, then
//! connects. UDP egress binds first and protects before any send
//! ([`bind_udp`]).
//!
//! Unified egress socket factory — every outbound socket in the
//! kernel (proxy dials, DNS, urltest/speed-test, provider/rule-set
//! downloads, QUIC, endpoints, side connections such as the
//! shadowtls handshake server and UPnP/NAT-PMP gateway probes)
//! must be created through one of:
//! [`connect_tcp`] / [`connect_tcp_any`] / [`connect_tcp_resolved`]
//! / [`connect_tcp_std`] (TCP, protect before connect),
//! [`bind_udp`] / [`bind_udp_std`] (UDP egress with dialer
//! options, protect before send, non-blocking), or
//! [`bind_udp_exact`] / [`bind_udp_exact_std`] (caller-chosen UDP
//! bind, protect before send, non-blocking). Raw
//! `TcpStream::connect` / `UdpSocket::bind` / `quinn::Endpoint::client`
//! outside this module are leaks: they connect/send unprotected
//! and loop into the TUN. Inbound listeners use
//! [`bind_tcp_listener`] / [`bind_udp_listener`] instead (no
//! protect: they face clients, not the VPN egress), as do the
//! loopback script-relay pair and the ffi port-free probe, which
//! never send off-host.
//!
//! The registry is process-wide, like libbox's single registered
//! platform interface per process. The ffi layer installs the host
//! callback on service start and clears it on stop.
//!
//! Wiring (official `option/route.go` AutoDetectInterface +
//! libbox platform): the engine sets [`set_auto_detect_interface`]
//! from `route.auto_detect_interface` at start. A registered
//! host protector callback (Android `VpnService.protect`) is
//! ALWAYS applied to egress sockets, whether or not the config
//! sets `auto_detect_interface`: the host registering it means
//! kernel sockets must bypass its VPN interface, and gating it
//! on the config flag made every direct/DoH dial loop back into
//! the tun inbound (connect timeouts, RST aborts) for configs
//! that omit the flag, which the Go libbox build tolerated.
//! Interface binding (the desktop auto-detect mechanism,
//! [`set_default_interface`], fed by libbox
//! `UpdateDefaultInterface`; SO_BINDTODEVICE on Linux/Android)
//! still requires `auto_detect_interface`. Without a host there
//! is no interface
//! monitor in this kernel, so auto-detect with neither protector
//! nor pushed interface is a no-op (stated deviation: upstream
//! desktop builds watch the OS default route themselves).
//!
//! VPN lifecycle fail-closed (R5, intentional safety deviation
//! from upstream, user-confirmed 2026-12-22): once the host
//! reports a lifecycle via [`set_vpn_lifecycle`], every egress
//! socket is gated in [`protect_fd`] *before* connect/send,
//! independently per socket (no cached verdict):
//! `Running` requires the protector to succeed (`false`/error
//! or a missing protector aborts the dial, never a direct
//! fallback); `Stopping` refuses new dials outright;
//! `Stopped`/`Revoked` allow direct egress only after the host
//! confirms the VPN routes are withdrawn; `Starting` with
//! routes already capturing egress (reload over a live TUN)
//! requires protect success, waiting boundedly through a
//! transient protect failure (establish race) before erroring,
//! while `Starting` with routes confirmed absent (first start,
//! providers download before the TUN stage) may dial direct.
//! Hosts that never report a lifecycle keep the legacy
//! behaviour above (desktop / old hosts unchanged).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

/// Host callback: protect one egress socket fd. `Err` aborts the dial
/// (official: `AutoDetectInterfaceControl` error fails the dial).
/// The destination (when the dial site knows it) lets the host
/// explicitly select the network that can reach it before
/// protecting: Android `VpnService.protect` alone binds the
/// socket to the *default* network, so a LAN destination is
/// unreachable whenever the default network is cellular even
/// though Wi-Fi has the connected route (device report
/// 2026-12-22, iperf3 to a same-subnet host in direct mode).
pub type SocketProtector = Arc<dyn Fn(i32, Option<IpAddr>) -> io::Result<()> + Send + Sync>;

fn protector_slot() -> &'static Mutex<Option<SocketProtector>> {
    static SLOT: OnceLock<Mutex<Option<SocketProtector>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Install (or clear, with `None`) the process-wide socket protector.
pub fn set_socket_protector(protector: Option<SocketProtector>) {
    *protector_slot().lock().unwrap() = protector;
}

/// Clear the protector slot only if it still holds `protector`
/// (the exact `Arc` this owner installed). A stopping service
/// must not clear a newer service's protector when start/stop
/// overlap during reload. Returns whether the slot was cleared.
pub fn clear_socket_protector_if(protector: &SocketProtector) -> bool {
    let mut slot = protector_slot().lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, protector))
    {
        *slot = None;
        true
    } else {
        false
    }
}

pub fn socket_protector() -> Option<SocketProtector> {
    protector_slot().lock().unwrap().clone()
}

/// Host-reported VPN lifecycle (R5 fail-closed gate, see module
/// docs). `Unmanaged` is the default: no host has reported a
/// lifecycle, legacy protector behaviour applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnLifecycle {
    Unmanaged,
    Starting,
    Running,
    Stopping,
    Stopped,
    Revoked,
}

impl VpnLifecycle {
    /// Wire code for the ffi/JNI host surface
    /// (`sbffi_set_vpn_lifecycle`): 0 unmanaged, 1 starting,
    /// 2 running, 3 stopping, 4 stopped, 5 revoked.
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Unmanaged,
            1 => Self::Starting,
            2 => Self::Running,
            3 => Self::Stopping,
            4 => Self::Stopped,
            5 => Self::Revoked,
            _ => return None,
        })
    }
}

/// Lifecycle plus whether the host has confirmed the VPN
/// routes no longer capture egress (`routes_withdrawn`).
/// Direct egress in `Stopped`/`Revoked`/`Starting` is allowed
/// only with that confirmation; without it the gate fails
/// closed instead of leaking into a possibly-live TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VpnProtectState {
    pub lifecycle: VpnLifecycle,
    pub routes_withdrawn: bool,
}

impl Default for VpnProtectState {
    fn default() -> Self {
        Self {
            lifecycle: VpnLifecycle::Unmanaged,
            routes_withdrawn: false,
        }
    }
}

fn vpn_state_slot() -> &'static (Mutex<VpnProtectState>, Condvar) {
    static SLOT: OnceLock<(Mutex<VpnProtectState>, Condvar)> = OnceLock::new();
    SLOT.get_or_init(|| (Mutex::new(VpnProtectState::default()), Condvar::new()))
}

/// Report a lifecycle transition. Wakes dials waiting in
/// `Starting`. Callable from any host thread, including inside
/// platform callbacks: it takes no service/engine lock.
pub fn set_vpn_lifecycle(state: VpnProtectState) {
    let (lock, wake) = vpn_state_slot();
    *lock.lock().unwrap() = state;
    wake.notify_all();
}

pub fn vpn_lifecycle() -> VpnProtectState {
    *vpn_state_slot().0.lock().unwrap()
}

fn starting_wait_slot() -> &'static Mutex<Duration> {
    static SLOT: OnceLock<Mutex<Duration>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(Duration::from_secs(3)))
}

/// Bound for the `Starting` transient-failure wait. Kept below
/// the default 5s connect timeout, which wraps the gate.
pub fn set_vpn_starting_wait_timeout(timeout: Duration) {
    *starting_wait_slot().lock().unwrap() = timeout;
}

fn vpn_starting_wait_timeout() -> Duration {
    *starting_wait_slot().lock().unwrap()
}

fn auto_detect_slot() -> &'static AtomicBool {
    static SLOT: AtomicBool = AtomicBool::new(false);
    &SLOT
}

/// `route.auto_detect_interface` of the running service.
pub fn set_auto_detect_interface(enabled: bool) {
    auto_detect_slot().store(enabled, Ordering::Relaxed);
}

pub fn auto_detect_interface() -> bool {
    auto_detect_slot().load(Ordering::Relaxed)
}

/// Host default interface (libbox `UpdateDefaultInterface`):
/// name + index, either may be empty/0 when the host only knows
/// the network type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultInterface {
    pub name: String,
    pub index: i32,
}

fn bind_interface_slot() -> &'static Mutex<Option<String>> {
    static SLOT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// `route.default_interface`: bind every egress socket to this
/// interface (option/route.go DefaultInterface).
pub fn set_bind_interface(name: Option<String>) {
    *bind_interface_slot().lock().unwrap() = name.filter(|n| !n.is_empty());
}

pub fn bind_interface() -> Option<String> {
    bind_interface_slot().lock().unwrap().clone()
}

fn default_mark_slot() -> &'static std::sync::atomic::AtomicU32 {
    static SLOT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    &SLOT
}

/// `route.default_mark`: SO_MARK on every egress socket
/// (option/route.go DefaultMark, Linux/Android).
pub fn set_default_mark(mark: u32) {
    default_mark_slot().store(mark, Ordering::Relaxed);
}

pub fn default_mark() -> u32 {
    default_mark_slot().load(Ordering::Relaxed)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_socket_mark(fd: i32, mark: u32) -> io::Result<()> {
    if fd < 0 || mark == 0 {
        return Ok(());
    }
    // SAFETY: fd is a live socket owned by the caller.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_socket_mark(_fd: i32, mark: u32) -> io::Result<()> {
    if mark == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "route.default_mark (SO_MARK) is only supported on Linux/Android",
        ))
    }
}

fn default_interface_slot() -> &'static Mutex<DefaultInterface> {
    static SLOT: OnceLock<Mutex<DefaultInterface>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(DefaultInterface::default()))
}

pub fn set_default_interface(interface: DefaultInterface) {
    *default_interface_slot().lock().unwrap() = interface;
}

pub fn default_interface() -> DefaultInterface {
    default_interface_slot().lock().unwrap().clone()
}

/// Bind `fd` to the named interface (official desktop
/// auto-detect: `bindToDevice` in the dialer control func).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_to_interface(fd: i32, name: &str) -> io::Result<()> {
    if fd < 0 || name.is_empty() {
        return Ok(());
    }
    // SO_BINDTODEVICE takes the interface name (not NUL-terminated
    // length semantics: the kernel reads up to IFNAMSIZ).
    let bytes = name.as_bytes();
    // SAFETY: fd is a live socket owned by the caller; the name
    // buffer outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_to_interface(_fd: i32, _name: &str) -> io::Result<()> {
    // No SO_BINDTODEVICE equivalent wired (IP_BOUND_IF on Apple
    // platforms is not ported); the protector callback is the
    // supported host control there.
    Ok(())
}

/// option/outbound.go BindAddress (beta.4): an exact source
/// address, or a prefix meaning "pick a host source address
/// inside this prefix at dial time" (common/sourceaddr
/// Lookup via common/dialer/default.go localAddress).
/// A single-IP prefix (/32, /128) collapses to the exact
/// address; wider prefixes are stored masked, exactly like
/// BindAddress.UnmarshalText.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindAddress {
    Addr(IpAddr),
    Prefix { network: IpAddr, bits: u8 },
}

impl BindAddress {
    pub fn parse(text: &str) -> Option<BindAddress> {
        match text.split_once('/') {
            None => text.parse::<IpAddr>().ok().map(BindAddress::Addr),
            Some((addr, bits)) => {
                let addr: IpAddr = addr.parse().ok()?;
                let bits: u8 = bits.parse().ok()?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                if bits > max {
                    return None;
                }
                if bits == max {
                    return Some(BindAddress::Addr(addr));
                }
                let network = match addr {
                    IpAddr::V4(v4) => {
                        let mask = if bits == 0 {
                            0
                        } else {
                            u32::MAX << (32 - bits)
                        };
                        IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
                    }
                    IpAddr::V6(v6) => {
                        let mask = if bits == 0 {
                            0
                        } else {
                            u128::MAX << (128 - bits)
                        };
                        IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
                    }
                };
                Some(BindAddress::Prefix { network, bits })
            }
        }
    }

    /// The address part (netip Addr / Prefix.Addr()).
    pub fn addr(&self) -> IpAddr {
        match *self {
            BindAddress::Addr(addr) => addr,
            BindAddress::Prefix { network, .. } => network,
        }
    }

    pub fn is_ipv6(&self) -> bool {
        self.addr().is_ipv6()
    }
}

impl std::fmt::Display for BindAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindAddress::Addr(addr) => write!(f, "{addr}"),
            BindAddress::Prefix { network, bits } => write!(f, "{network}/{bits}"),
        }
    }
}

#[cfg(unix)]
fn interface_index(name: &str) -> u32 {
    match std::ffi::CString::new(name) {
        // SAFETY: NUL-terminated name; returns 0 on failure.
        Ok(c_name) => unsafe { libc::if_nametoindex(c_name.as_ptr()) },
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
fn interface_index(_name: &str) -> u32 {
    0
}

/// DialerOptions socket-level fields (option/outbound.go
/// AbstractDialerOptions), threaded to egress socket creation via
/// a task-local set by the engine per outbound leaf. Wire behavior
/// mirrors common/dialer/default.go: bind interface/address,
/// routing mark, reuse addr, protect_path, netns, connect timeout
/// (default 5s, constant/timeout.go), TCP keepalive (default idle
/// 5m / interval 75s), fast open, multipath, UDP fragment.
/// `udp_gso` gates the UDP_SEGMENT batch writer
/// ([`send_udp_batch`], sing bufio UDPConn / common/udpio
/// datagramBatchOffload): unset/true batches with GSO where
/// the platform supports it, false (or the
/// `SING_BOX_DISABLE_GSO` environment prohibition) falls
/// back to plain sendmmsg / single datagrams — same
/// datagrams on the wire either way.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DialerOptions {
    pub bind_interface: Option<String>,
    pub inet4_bind_address: Option<BindAddress>,
    pub inet6_bind_address: Option<BindAddress>,
    pub bind_address_no_port: bool,
    pub protect_path: Option<String>,
    pub routing_mark: u32,
    pub reuse_addr: bool,
    /// `netns` reference (option/outbound.go DialerOptions /
    /// option/inbound.go ListenOptions): a declared
    /// network_namespaces tag, or an undeclared system namespace
    /// name/path passed through unchanged (common/netns
    /// Manager.ResolvePath). Resolved at socket creation, since
    /// an unshare namespace only has a path after it is created.
    pub netns: Option<String>,
    pub connect_timeout: Option<Duration>,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    pub disable_tcp_keep_alive: bool,
    pub tcp_keep_alive: Option<Duration>,
    pub tcp_keep_alive_interval: Option<Duration>,
    pub tcp_keep_alive_count: Option<i32>,
    pub udp_gso: Option<bool>,
    pub udp_fragment: Option<bool>,
    /// option/outbound.go UDPFragmentDefault (json:"-"): direct
    /// in/outbound set it, so unset udp_fragment allows
    /// fragmentation there and disables it (DF) elsewhere
    /// (common/dialer/default.go, common/listener/listener_udp.go).
    pub udp_fragment_default: bool,
    pub network_strategy: Option<String>,
    pub network_type: Vec<String>,
    pub fallback_network_type: Vec<String>,
    pub fallback_delay: Option<Duration>,
}

impl DialerOptions {
    pub fn is_empty(&self) -> bool {
        // udp_fragment_default is an internal json:"-" flag
        // direct in/outbound set themselves (official IsEmpty
        // DeepEqual against only UDPFragmentDefault: true), so
        // it does not make the dialer non-empty.
        let mut this = self.clone();
        this.udp_fragment_default = false;
        this == DialerOptions::default()
    }
    /// Resolved namespace path for the `netns` reference, if set
    /// (common/netns ResolvePath + listener GetFromName: a
    /// relative name lives under /run/netns).
    pub fn effective_netns_path(&self) -> Option<String> {
        self.netns.as_deref().map(resolve_netns_path)
    }
    /// common/dialer/default.go localAddress: exact bind
    /// address as-is; a bind prefix resolves through the
    /// source-address table (host interface addresses,
    /// restricted to bind_interface when set) and errors
    /// when nothing matches. A link-local IPv6 pick carries
    /// the interface scope id (upstream WithZone).
    /// Deviation: enumeration is not netns-scoped (upstream
    /// bypasses the manager table under netns but still
    /// enumerates host interfaces in that case).
    fn bind_address(&self, addr: SocketAddr) -> io::Result<Option<SocketAddr>> {
        let bind = if addr.is_ipv6() {
            self.inet6_bind_address
        } else {
            self.inet4_bind_address
        };
        let Some(bind) = bind else {
            return Ok(None);
        };
        match bind {
            BindAddress::Addr(ip) => Ok(Some(SocketAddr::new(ip, 0))),
            BindAddress::Prefix { network, bits } => {
                let addresses = crate::egress::interface_addresses();
                let picked = crate::egress::select_source_address(
                    &addresses,
                    network,
                    bits,
                    self.bind_interface.as_deref(),
                )
                .ok_or_else(|| {
                    let message = match &self.bind_interface {
                        Some(interface) => {
                            format!("no source address matching {bind} on {interface}")
                        }
                        None => format!("no source address matching {bind}"),
                    };
                    io::Error::new(io::ErrorKind::AddrNotAvailable, message)
                })?;
                let socket = match picked.addr {
                    IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                        let scope = interface_index(&picked.interface_name);
                        SocketAddr::V6(std::net::SocketAddrV6::new(v6, 0, 0, scope))
                    }
                    ip => SocketAddr::new(ip, 0),
                };
                Ok(Some(socket))
            }
        }
    }
}

/// Declared network namespaces (common/netns Manager.paths):
/// tag -> path, with an unshare namespace mapping to "" until it
/// is created at start, then to /proc/<holder pid>/ns/net.
/// Process-wide like the other platform registries in this
/// module (one box per process, libbox model); the engine
/// installs it at construction (box.New) and updates unshare
/// entries when the manager starts.
fn netns_paths_slot() -> &'static Mutex<std::collections::HashMap<String, String>> {
    static SLOT: OnceLock<Mutex<std::collections::HashMap<String, String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn set_network_namespace_paths(paths: std::collections::HashMap<String, String>) {
    *netns_paths_slot().lock().unwrap() = paths;
}

pub fn update_network_namespace_path(tag: &str, path: String) {
    netns_paths_slot()
        .lock()
        .unwrap()
        .insert(tag.to_string(), path);
}

/// common/netns Manager.ResolvePath: a declared tag with a
/// non-empty path resolves to that path; anything else (an
/// undeclared system namespace name/path, or an unshare tag
/// before creation) passes through unchanged.
pub fn resolve_netns(name_or_path: &str) -> String {
    match netns_paths_slot().lock().unwrap().get(name_or_path) {
        Some(path) if !path.is_empty() => path.clone(),
        _ => name_or_path.to_string(),
    }
}

/// ResolvePath plus the listener's GetFromName rule
/// (common/listener listenNetworkNamespaceThread): a relative
/// name is a system namespace under /run/netns, an absolute
/// path is used as-is.
pub fn resolve_netns_path(name_or_path: &str) -> String {
    let resolved = resolve_netns(name_or_path);
    if resolved.starts_with('/') {
        resolved
    } else {
        format!("/run/netns/{resolved}")
    }
}

/// Go-style OS error text (lowercase strerror, no Rust
/// "(os error N)" suffix) for upstream-verbatim messages.
pub fn format_os_error(error: &io::Error) -> String {
    let text = error.to_string();
    let text = match text.rfind(" (os error ") {
        Some(index) if text.ends_with(')') => &text[..index],
        _ => &text,
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

tokio::task_local! {
    static CURRENT_DIALER: DialerOptions;
}

/// Run `future` with `options` as the egress dialer options.
/// The scope is unconditional: an empty `options` must clear any
/// outer task-local (e.g. a DNS remote server or detour leaf with
/// no dialer fields of its own must not inherit the dialing
/// node's bind_interface/network_type/routing_mark).
pub async fn with_dialer_options<F: std::future::Future>(
    options: DialerOptions,
    future: F,
) -> F::Output {
    CURRENT_DIALER.scope(options, future).await
}

pub fn current_dialer_options() -> DialerOptions {
    CURRENT_DIALER.try_with(|o| o.clone()).unwrap_or_default()
}

/// Route-action dialer override (adapter.InboundContext
/// NetworkStrategy/FallbackDelay from route/route-options/
/// bypass actions): wins over the outbound's own dialer fields
/// and route.default_* for this connection only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RouteDialerOverride {
    pub network_strategy: Option<String>,
    pub fallback_delay: Option<Duration>,
}

tokio::task_local! {
    static ROUTE_DIALER_OVERRIDE: RouteDialerOverride;
}

pub async fn with_route_dialer_override<F: std::future::Future>(
    route_override: RouteDialerOverride,
    future: F,
) -> F::Output {
    ROUTE_DIALER_OVERRIDE.scope(route_override, future).await
}

pub fn current_route_dialer_override() -> RouteDialerOverride {
    ROUTE_DIALER_OVERRIDE
        .try_with(|o| o.clone())
        .unwrap_or_default()
}

tokio::task_local! {
    static UDP_CONNECT: bool;
}

/// Route-options `udp_connect` (adapter.InboundContext
/// UDPConnect, route/conn.go NewPacketConnection): the
/// packet connection is dialed connected to the destination
/// instead of listened unconnected. Scoped by the engine
/// around the outbound leaf creation so the direct leaf can
/// connect its socket; the engine also pins the returned
/// packet conn to the destination for protocol outbounds.
pub async fn with_udp_connect<F: std::future::Future>(enabled: bool, future: F) -> F::Output {
    UDP_CONNECT.scope(enabled, future).await
}

pub fn current_udp_connect() -> bool {
    UDP_CONNECT.try_with(|enabled| *enabled).unwrap_or(false)
}

tokio::task_local! {
    static ROUTE_DESTINATION_IPS: Vec<std::net::IpAddr>;
}

/// 141: route `resolve` action result for a UDP packet
/// connection, scoped around leaf creation so the direct
/// leaf uses the explicitly resolved addresses instead of
/// re-resolving through its own/default resolver.
pub async fn with_route_destination_ips<F: std::future::Future>(
    ips: Vec<std::net::IpAddr>,
    future: F,
) -> F::Output {
    ROUTE_DESTINATION_IPS.scope(ips, future).await
}

pub fn current_route_destination_ips() -> Vec<std::net::IpAddr> {
    ROUTE_DESTINATION_IPS
        .try_with(|ips| ips.clone())
        .unwrap_or_default()
}

/// common/udpgso Disabled: a process-wide
/// `SING_BOX_DISABLE_GSO` prohibition takes precedence over
/// the per-dialer/listener `udp_gso` option; unset means
/// GSO batching is on.
pub fn udp_gso_disabled(enabled: Option<bool>) -> bool {
    fn env_disabled() -> bool {
        static DISABLED: OnceLock<bool> = OnceLock::new();
        *DISABLED.get_or_init(|| {
            std::env::var("SING_BOX_DISABLE_GSO")
                .ok()
                .is_some_and(|value| {
                    matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True")
                })
        })
    }
    env_disabled() || enabled == Some(false)
}

/// UDP_SEGMENT grouping (common/udpio batch_offload_linux.go
/// datagramBatchOffload, following sing's writer): a run of
/// consecutive same-destination datagrams whose first is the
/// segment size, later ones no larger (a shorter one ends
/// the run), at most 64 segments and 65507 bytes total,
/// coalesces into one GSO message. Returns
/// (start, end, segment_size) runs covering `packets`;
/// singleton runs send unsegmented.
pub fn udp_gso_groups(packets: &[(SocketAddr, &[u8])]) -> Vec<(usize, usize, usize)> {
    let mut groups = Vec::new();
    let mut start = 0;
    while start < packets.len() {
        let (destination, first) = packets[start];
        let mut end = start + 1;
        if !first.is_empty() {
            let segment = first.len();
            let mut length = segment;
            while end < packets.len() && end - start < 64 {
                let (next_destination, next) = packets[end];
                if next_destination != destination
                    || next.is_empty()
                    || next.len() > segment
                    || length + next.len() > 65507
                {
                    break;
                }
                length += next.len();
                end += 1;
                if next.len() < segment {
                    break;
                }
            }
        }
        groups.push((start, end, first.len()));
        start = end;
    }
    groups
}

/// Batch-send datagrams (sing bufio UDPConn
/// WritePacketBatch): one sendmmsg for the whole batch on
/// Linux/Android, with same-destination runs coalesced
/// under UDP_SEGMENT unless `disable_gso` (the
/// `udp_gso: false` / `SING_BOX_DISABLE_GSO` switch). A GSO
/// rejection (EINVAL/EIO/ENOPROTOOPT/EOPNOTSUPP) or an
/// oversize/busy group retries the unsent datagrams as
/// plain sendmmsg, mirroring datagramBatchOffload. Other
/// platforms send datagram by datagram.
pub async fn send_udp_batch(
    socket: &tokio::net::UdpSocket,
    packets: &[(SocketAddr, &[u8])],
    disable_gso: bool,
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut sent = 0;
        let mut gso = !disable_gso;
        while sent < packets.len() {
            socket.writable().await?;
            match socket.try_io(tokio::io::Interest::WRITABLE, || {
                sendmmsg_batch(socket, &packets[sent..], gso)
            }) {
                Ok(count) => {
                    if count == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "sendmmsg sent no datagrams",
                        ));
                    }
                    sent += count;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    // GSO group rejected before anything was
                    // sent: retry plain, like upstream.
                    if gso
                        && matches!(
                            error.raw_os_error(),
                            Some(libc::EINVAL)
                                | Some(libc::EPERM)
                                | Some(libc::EIO)
                                | Some(libc::ENOPROTOOPT)
                                | Some(libc::EOPNOTSUPP)
                                | Some(libc::EMSGSIZE)
                                | Some(libc::ENOBUFS)
                                | Some(libc::ENOMEM)
                        )
                    {
                        gso = false;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = disable_gso;
        for (destination, payload) in packets {
            socket.send_to(payload, destination).await?;
        }
        Ok(())
    }
}

/// One sendmmsg over `packets`; returns how many datagrams
/// were sent (a GSO group counts as its segment count).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn sendmmsg_batch(
    socket: &tokio::net::UdpSocket,
    packets: &[(SocketAddr, &[u8])],
    gso: bool,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let groups = if gso && packets.len() > 1 {
        udp_gso_groups(packets)
    } else {
        (0..packets.len()).map(|i| (i, i + 1, 0)).collect()
    };
    // Backing storage kept alive across the syscall.
    let mut names: Vec<libc::sockaddr_storage> = Vec::with_capacity(groups.len());
    let mut iovecs: Vec<Vec<libc::iovec>> = Vec::with_capacity(groups.len());
    let mut controls: Vec<[u8; 24]> = Vec::with_capacity(groups.len());
    let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(groups.len());
    for (start, end, segment) in &groups {
        let (destination, _) = packets[*start];
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let name_len = match destination {
            SocketAddr::V4(addr) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: addr.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(addr.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(addr) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: addr.port().to_be(),
                    sin6_flowinfo: addr.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: addr.ip().octets(),
                    },
                    sin6_scope_id: addr.scope_id(),
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin6 as *const libc::sockaddr_in6 as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        };
        names.push(storage);
        iovecs.push(
            packets[*start..*end]
                .iter()
                .map(|(_, payload)| libc::iovec {
                    iov_base: payload.as_ptr() as *mut libc::c_void,
                    iov_len: payload.len(),
                })
                .collect(),
        );
        let mut control = [0u8; 24];
        let segmented = end - start > 1;
        if segmented {
            // UDP_SEGMENT cmsg carrying the segment size
            // (u16, native endian).
            unsafe {
                let header = control.as_mut_ptr() as *mut libc::cmsghdr;
                (*header).cmsg_level = libc::IPPROTO_UDP;
                (*header).cmsg_type = libc::UDP_SEGMENT;
                (*header).cmsg_len = libc::CMSG_LEN(2) as _;
                let data = libc::CMSG_DATA(header);
                std::ptr::copy_nonoverlapping(
                    &(*segment as u16).to_ne_bytes() as *const u8,
                    data,
                    2,
                );
            }
        }
        controls.push(control);
        let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        message.msg_hdr.msg_namelen = name_len;
        message.msg_hdr.msg_iovlen = (end - start) as _;
        if segmented {
            message.msg_hdr.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
        }
        messages.push(message);
    }
    // Point headers at the backing storage now that the
    // vectors no longer reallocate.
    for (index, message) in messages.iter_mut().enumerate() {
        message.msg_hdr.msg_name =
            &mut names[index] as *mut libc::sockaddr_storage as *mut libc::c_void;
        message.msg_hdr.msg_iov = iovecs[index].as_mut_ptr();
        if message.msg_hdr.msg_controllen > 0 {
            message.msg_hdr.msg_control = controls[index].as_mut_ptr() as *mut libc::c_void;
        }
    }
    // SAFETY: every header points into names/iovecs/controls
    // and the caller's payloads, all alive for the call.
    let sent = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            messages.len() as libc::c_uint,
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(groups[..sent as usize]
        .iter()
        .map(|(start, end, _)| end - start)
        .sum())
}

/// Host network interface for network_type selection
/// (libbox UpdateDefaultInterface / getInterfaces).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostInterface {
    pub name: String,
    pub interface_type: String,
}

fn host_interfaces_slot() -> &'static Mutex<Vec<HostInterface>> {
    static SLOT: OnceLock<Mutex<Vec<HostInterface>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn set_host_interfaces(interfaces: Vec<HostInterface>) {
    *host_interfaces_slot().lock().unwrap() = interfaces;
}

pub fn host_interfaces() -> Vec<HostInterface> {
    host_interfaces_slot().lock().unwrap().clone()
}

fn interface_for_type(interface_type: &str) -> Option<String> {
    host_interfaces()
        .into_iter()
        .find(|i| i.interface_type == interface_type && !i.name.is_empty())
        .map(|i| i.name)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn setsockopt_i32(fd: i32, level: i32, name: i32, value: i32) -> io::Result<()> {
    if fd < 0 {
        return Ok(());
    }
    // SAFETY: fd is a live socket owned by the caller.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn setsockopt_i32(_fd: i32, _level: i32, _name: i32, _value: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialer socket option is only supported on Linux/Android",
    ))
}

/// Apply dialer socket options to an egress fd before connect.
fn apply_dialer_options(fd: i32, options: &DialerOptions, tcp: bool) -> io::Result<()> {
    if options.routing_mark != 0 {
        set_socket_mark(fd, options.routing_mark)?;
    }
    if let Some(name) = &options.bind_interface {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "`bind_interface` is only supported on Linux/Android",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        bind_to_interface(fd, name)?;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if options.reuse_addr {
            setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        if options.bind_address_no_port {
            setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1)?;
        }
        if tcp {
            if options.disable_tcp_keep_alive {
                setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0)?;
            } else {
                setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
                let idle = options
                    .tcp_keep_alive
                    .unwrap_or(Duration::from_secs(300))
                    .as_secs()
                    .max(1) as i32;
                let interval = options
                    .tcp_keep_alive_interval
                    .unwrap_or(Duration::from_secs(75))
                    .as_secs()
                    .max(1) as i32;
                setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle)?;
                setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval)?;
                // Go net.KeepAliveConfig Count 0 = system
                // default; only a positive count is applied.
                if let Some(count) = options.tcp_keep_alive_count.filter(|c| *c > 0) {
                    setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, count)?;
                }
            }
            if options.tcp_fast_open {
                // TCP_FASTOPEN_CONNECT: connect() sends SYN+data
                // when data is available; harmless before connect.
                setsockopt_i32(fd, libc::IPPROTO_TCP, 30, 1)?;
            }
        } else {
            // EnableUDPFragment / DisableUDPFragment (control):
            // unset resolves through udp_fragment_default, and
            // the disabled case still sets DF explicitly.
            // IP_MTU_DISCOVER DONT allows fragmentation, DO sets DF.
            let fragment = options.udp_fragment.unwrap_or(options.udp_fragment_default);
            // IP_PMTUDISC_DONT (0) fragments, IP_PMTUDISC_DO (2) sets DF.
            let value = if fragment { 0 } else { 2 };
            let _ = setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, value);
            let _ = setsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, value);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        if options.bind_address_no_port {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "`bind_address_no_port` is only supported on Linux",
            ));
        }
        if options.tcp_fast_open || options.tcp_multi_path {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_fast_open/tcp_multi_path are only supported on Linux/Android",
            ));
        }
        let _ = tcp;
    }
    if let Some(path) = &options.protect_path {
        protect_path_send(fd, path)?;
    }
    Ok(())
}

/// protect_path: send the socket fd over a unix stream socket to
/// the host protect server (SCM_RIGHTS), wait for its ack byte.
#[cfg(unix)]
fn protect_path_send(fd: i32, path: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut iov = libc::iovec {
        iov_base: [0u8; 1].as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as _;
    // SAFETY: cmsg buffer sized by CMSG_SPACE for one fd.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
        std::ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(header) as *mut i32, 1);
        if libc::sendmsg(stream.as_raw_fd(), &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut ack = [0u8; 1];
    use std::io::Read;
    let mut stream = stream;
    stream.read_exact(&mut ack)?;
    Ok(())
}

#[cfg(not(unix))]
fn protect_path_send(_fd: i32, _path: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`protect_path` is only supported on Unix",
    ))
}

/// Create a socket inside the referenced network namespace
/// (common/listener ListenNetworkNamespace): resolve the
/// reference through the declared namespaces, then setns on a
/// dedicated thread that exits afterwards — the socket keeps
/// the namespace it was created in, and no pooled (tokio
/// worker) thread is ever left in a foreign namespace, matching
/// upstream's LockOSThread goroutine that never unlocks.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn in_netns<T: Send>(
    name_or_path: &str,
    create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    use std::os::fd::AsRawFd;
    let resolved = resolve_netns(name_or_path);
    let path = resolve_netns_path(name_or_path);
    let target = std::fs::File::open(&path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("get netns {resolved}: {}", format_os_error(&e)),
        )
    })?;
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> io::Result<T> {
                // SAFETY: target fd is a namespace handle.
                if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    let e = io::Error::last_os_error();
                    return Err(io::Error::new(
                        e.kind(),
                        format!("set netns to {resolved}: {}", format_os_error(&e)),
                    ));
                }
                create()
            })
            .join()
            .map_err(|_| io::Error::other("netns socket creation thread panicked"))?
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn in_netns<T: Send>(
    _name_or_path: &str,
    _create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`netns` is only supported on Linux",
    ))
}

/// Run `create` inside the namespace referenced by `options`,
/// or directly when no `netns` is set.
fn with_netns<T: Send>(
    options: &DialerOptions,
    create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    match &options.netns {
        Some(name_or_path) => in_netns(name_or_path, create),
        None => create(),
    }
}

/// Apply egress control to `fd`: route.default_mark (SO_MARK),
/// route.default_interface binding, the host protector callback
/// whenever one is registered (see module docs: Android
/// `VpnService.protect` must not depend on the config's
/// `auto_detect_interface` flag), and default-interface binding
/// when `route.auto_detect_interface` is on and no protector is
/// registered. An error aborts the dial, as upstream.
///
/// With a host-reported VPN lifecycle (R5) the gate is
/// fail-closed per socket, before connect/send: see module
/// docs. The protector verdict is never cached across sockets.
pub fn protect_fd(fd: i32) -> io::Result<()> {
    protect_fd_for(fd, None)
}

/// [`protect_fd`] with the dial destination, forwarded to the
/// host protector for explicit network selection (see
/// [`SocketProtector`]).
pub fn protect_fd_for(fd: i32, destination: Option<IpAddr>) -> io::Result<()> {
    set_socket_mark(fd, default_mark())?;
    if let Some(name) = bind_interface() {
        bind_to_interface(fd, &name)?;
    }
    let state = vpn_lifecycle();
    match state.lifecycle {
        VpnLifecycle::Unmanaged => protect_fd_legacy(fd, destination),
        VpnLifecycle::Running => protect_fd_required(fd, destination),
        VpnLifecycle::Starting if state.routes_withdrawn => {
            // No VPN routes capture egress yet (first start:
            // providers/rule-sets download before the TUN stage
            // establishes the interface). Direct is safe; do not
            // call protect, which may legitimately fail before
            // establish and must not block startup downloads.
            Ok(())
        }
        VpnLifecycle::Starting => protect_fd_starting(fd, destination),
        VpnLifecycle::Stopping => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "egress blocked: VPN is stopping (no new dials)",
        )),
        VpnLifecycle::Stopped | VpnLifecycle::Revoked if state.routes_withdrawn => {
            // Host confirmed the VPN routes are gone: direct
            // egress cannot loop into a TUN that no longer
            // captures it. Protector is not consulted.
            Ok(())
        }
        VpnLifecycle::Stopped | VpnLifecycle::Revoked => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "egress blocked: VPN stopped/revoked but routes not confirmed withdrawn",
        )),
    }
}

/// Legacy gate (no lifecycle reported): registered protector
/// always applies; otherwise auto-detect interface binding.
fn protect_fd_legacy(fd: i32, destination: Option<IpAddr>) -> io::Result<()> {
    if let Some(protector) = socket_protector() {
        return protector(fd, destination);
    }
    if !auto_detect_interface() || bind_interface().is_some() {
        return Ok(());
    }
    let name = default_interface().name;
    if !name.is_empty() {
        return bind_to_interface(fd, &name);
    }
    // No host-pushed default interface (desktop/VM without a
    // platform monitor): self-detect from the kernel routing
    // table, as tun.NewDefaultInterfaceMonitor does upstream
    // (route/network.go). Android hosts push the interface via
    // the platform callback, which wins above.
    match detect_default_interface() {
        Some(name) => bind_to_interface(fd, &name),
        None => Ok(()),
    }
}

/// `Running` (or capture-active `Starting`): the protector
/// must exist and succeed for this socket. `false`/error or a
/// missing protector aborts the dial; there is no direct
/// fallback while VPN routes capture egress.
fn protect_fd_required(fd: i32, destination: Option<IpAddr>) -> io::Result<()> {
    match socket_protector() {
        Some(protector) => protector(fd, destination).map_err(|error| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("egress blocked: host protect failed for fd {fd}: {error}"),
            )
        }),
        None => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "egress blocked: VPN running but no host protect callback registered",
        )),
    }
}

/// `Starting` with routes already capturing egress (reload
/// over a live TUN, or an establish race): protect must
/// succeed. A transient failure waits boundedly for the host
/// to report `Running` (or another state) and retries this
/// socket's protect; on timeout the dial errors instead of
/// leaking unprotected. State changes to `Stopping` /
/// unconfirmed `Stopped`/`Revoked` abort immediately.
fn protect_fd_starting(fd: i32, destination: Option<IpAddr>) -> io::Result<()> {
    let deadline = std::time::Instant::now() + vpn_starting_wait_timeout();
    loop {
        match protect_fd_required(fd, destination) {
            Ok(()) => return Ok(()),
            Err(error) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "egress blocked: VPN starting, protect did not succeed within {:?}: {error}",
                            vpn_starting_wait_timeout()
                        ),
                    ));
                }
                let (lock, wake) = vpn_state_slot();
                let guard = lock.lock().unwrap();
                // Re-check under the lock so a transition that
                // raced the protect attempt is not slept through.
                let current = *guard;
                if current.lifecycle != VpnLifecycle::Starting || current.routes_withdrawn {
                    drop(guard);
                    return protect_fd_for(fd, destination);
                }
                let poll = remaining.min(Duration::from_millis(100));
                let (guard, _) = wake.wait_timeout(guard, poll).unwrap();
                let current = *guard;
                drop(guard);
                if current.lifecycle != VpnLifecycle::Starting || current.routes_withdrawn {
                    return protect_fd_for(fd, destination);
                }
                // Still Starting: loop and retry protect until
                // the deadline (host may have established the
                // interface without a state change reaching us
                // as Running yet).
            }
        }
    }
}

/// Default-route interface from /proc/net/route (Linux/Android):
/// the 00000000 destination row with the lowest metric.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_default_interface() -> Option<String> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[1] != "00000000" {
            continue;
        }
        let metric: u32 = fields[6].parse().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(known, _)| metric < *known) {
            best = Some((metric, fields[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn detect_default_interface() -> Option<String> {
    None
}

#[cfg(unix)]
fn raw_fd<T: std::os::fd::AsRawFd>(socket: &T) -> i32 {
    socket.as_raw_fd()
}

#[cfg(not(unix))]
fn raw_fd<T>(_socket: &T) -> i32 {
    // Windows hosts have no VpnService-style protect; the callback
    // receives -1 and is expected to no-op (deviation: libbox
    // desktop uses interface binding instead, not ported).
    -1
}

/// TCP connect with pre-connect fd protection and the current
/// dialer options (bind/mark/keepalive/timeout/network type).
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let options = current_dialer_options();
    if !options.network_type.is_empty() || !options.fallback_network_type.is_empty() {
        return connect_tcp_network_types(addr, &options).await;
    }
    connect_tcp_with(addr, &options).await
}

/// Connect to the first reachable address, racing later
/// addresses after a short stagger (Go `net.Dialer` Happy
/// Eyeballs fallback delay, 300ms). Trying addresses strictly
/// serially meant each blackholed IP burned the full 5s
/// connect timeout before the next was attempted: a node
/// domain resolving to several addresses (some blocked/dead)
/// exhausted a urltest probe's whole budget before reaching a
/// working address, so reachable nodes tested as dead. Every
/// attempt still goes through [`connect_tcp`], so each socket
/// is protected before its SYN. The current dialer options are
/// captured and re-applied inside each spawned attempt (the
/// task-local does not cross `spawn`).
pub async fn connect_tcp_any(addrs: &[SocketAddr]) -> io::Result<tokio::net::TcpStream> {
    match addrs {
        [] => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses to connect to",
        )),
        [only] => connect_tcp(*only).await,
        _ => {
            let options = current_dialer_options();
            let mut set = tokio::task::JoinSet::new();
            for (index, addr) in addrs.iter().enumerate() {
                let addr = *addr;
                let options = options.clone();
                set.spawn(async move {
                    if index > 0 {
                        tokio::time::sleep(Duration::from_millis(300 * index as u64)).await;
                    }
                    with_dialer_options(options, connect_tcp(addr)).await
                });
            }
            let mut last_err = None;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(stream)) => {
                        set.abort_all();
                        return Ok(stream);
                    }
                    Ok(Err(error)) => last_err = Some(error),
                    Err(_) => {}
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no addresses to connect to")
            }))
        }
    }
}

/// Blocking TCP connect for synchronous callers (script
/// $httpClient, UI direct probe): same pre-connect egress
/// protection as [`connect_tcp`]. `TcpStream::connect_timeout`
/// alone would send the SYN through the tun interface before
/// any protect could run.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn connect_tcp_std(addr: SocketAddr, timeout: Duration) -> io::Result<std::net::TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let options = current_dialer_options();
    let stream = with_netns(&options, move || {
        // SAFETY: plain socket creation; fd owned by the stream.
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd just created and owned here.
        Ok(unsafe { std::net::TcpStream::from_raw_fd(fd) })
    })?;
    let fd = stream.as_raw_fd();
    if let Some(bind) = options.bind_address(addr)? {
        // Best-effort parity with connect_tcp_with's bind.
        let (storage, len) = sockaddr_storage(bind);
        // SAFETY: storage holds a valid sockaddr of length len.
        if unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    apply_dialer_options(stream.as_raw_fd(), &options, true)?;
    stream.set_nodelay(true)?;
    protect_fd_for(stream.as_raw_fd(), Some(addr.ip()))?;
    stream.set_nonblocking(true)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr of length len.
    let rc = unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: poll on the owned fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, millis) };
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {addr} timeout"),
            ));
        }
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut err: i32 = 0;
        let mut err_len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: getsockopt SO_ERROR into local.
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut i32 as *mut libc::c_void,
                &mut err_len,
            );
        }
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn connect_tcp_std(addr: SocketAddr, timeout: Duration) -> io::Result<std::net::TcpStream> {
    // No pre-connect fd control ported here; the protector
    // callback is the Android/Linux mechanism above.
    let options = current_dialer_options();
    with_netns(&options, move || {
        std::net::TcpStream::connect_timeout(&addr, timeout)
    })
}

async fn connect_tcp_network_types(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    let strategy = options.network_strategy.as_deref().unwrap_or("default");
    let primary: Vec<String> = options
        .network_type
        .iter()
        .filter_map(|t| interface_for_type(t))
        .collect();
    let fallback: Vec<String> = options
        .fallback_network_type
        .iter()
        .filter_map(|t| interface_for_type(t))
        .collect();
    if primary.is_empty() && fallback.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no host interface of network_type {:?} / fallback {:?} (host must push interfaces)",
                options.network_type, options.fallback_network_type
            ),
        ));
    }
    let attempt = |interface: String| {
        let mut opts = options.clone();
        opts.bind_interface = Some(interface);
        opts.network_type.clear();
        opts.fallback_network_type.clear();
        async move { connect_tcp_with(addr, &opts).await }
    };
    match strategy {
        "hybrid" if !primary.is_empty() && !fallback.is_empty() => {
            tokio::select! {
                result = attempt(primary[0].clone()) => result,
                result = attempt(fallback[0].clone()) => result,
            }
        }
        "fallback" if !primary.is_empty() && !fallback.is_empty() => {
            let delay = options.fallback_delay.unwrap_or(Duration::from_secs(1));
            tokio::select! {
                result = attempt(primary[0].clone()) => {
                    match result {
                        Ok(stream) => Ok(stream),
                        Err(_) => attempt(fallback[0].clone()).await,
                    }
                }
                _ = tokio::time::sleep(delay) => {
                    tokio::select! {
                        result = attempt(primary[0].clone()) => result,
                        result = attempt(fallback[0].clone()) => result,
                    }
                }
            }
        }
        _ => {
            let mut last_err = None;
            for interface in primary.iter().chain(fallback.iter()) {
                match attempt(interface.clone()).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no network interface available")
            }))
        }
    }
}

async fn connect_tcp_with(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    let timeout = options.connect_timeout.unwrap_or(Duration::from_secs(5));
    let connect = async {
        if options.tcp_multi_path {
            return connect_mptcp(addr, options).await;
        }
        let make_socket = || {
            if addr.is_ipv6() {
                tokio::net::TcpSocket::new_v6()
            } else {
                tokio::net::TcpSocket::new_v4()
            }
        };
        let socket = with_netns(options, make_socket)?;
        if let Some(bind) = options.bind_address(addr)? {
            socket.bind(bind)?;
        }
        apply_dialer_options(raw_fd(&socket), options, true)?;
        // Go net.Dialer defaults TCP_NODELAY on; without it the
        // small handshake writes (TLS ClientHello, vless header,
        // inner ClientHello, HEAD) stall on Nagle + delayed ACK
        // at every stage, adding 40-200ms per round trip to
        // dials and urltest probes.
        socket.set_nodelay(true)?;
        protect_fd_for(raw_fd(&socket), Some(addr.ip()))?;
        socket.connect(addr).await
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect {addr} timeout"),
        )),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sin as *const libc::sockaddr_in as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let mut sin: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin.sin6_port = v6.port().to_be();
            sin.sin6_addr.s6_addr = v6.ip().octets();
            sin.sin6_scope_id = v6.scope_id();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sin as *const libc::sockaddr_in6 as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: storage was filled by recvmsg for its family.
    unsafe {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let sin = &*(storage as *const _ as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::new(ip.into(), u16::from_be(sin.sin_port)))
            }
            libc::AF_INET6 => {
                let sin = &*(storage as *const _ as *const libc::sockaddr_in6);
                let ip = std::net::Ipv6Addr::from(sin.sin6_addr.s6_addr);
                Some(SocketAddr::new(ip.into(), u16::from_be(sin.sin6_port)))
            }
            _ => None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_mptcp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    // IPPROTO_MPTCP (262): create the socket manually, connect
    // non-blocking, hand to tokio.
    let make = || -> io::Result<std::net::TcpStream> {
        let domain = if addr.is_ipv6() {
            libc::AF_INET6
        } else {
            libc::AF_INET
        };
        // SAFETY: plain socket creation.
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 262) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        use std::os::fd::FromRawFd;
        // SAFETY: fd just created and owned here.
        Ok(unsafe { std::net::TcpStream::from_raw_fd(fd) })
    };
    let stream = with_netns(options, make)?;
    use std::os::fd::AsRawFd;
    apply_dialer_options(stream.as_raw_fd(), options, true)?;
    stream.set_nodelay(true)?;
    protect_fd_for(stream.as_raw_fd(), Some(addr.ip()))?;
    stream.set_nonblocking(true)?;
    let connect_result = {
        let (storage, len) = match addr {
            SocketAddr::V4(v4) => {
                let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let mut sin: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin.sin6_port = v6.port().to_be();
                sin.sin6_addr.s6_addr = v6.ip().octets();
                sin.sin6_scope_id = v6.scope_id();
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in6 as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        };
        // SAFETY: storage holds a valid sockaddr of length len.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    match connect_result {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            // Own a dup in the blocking task: capturing the raw
            // fd would dangle (and possibly alias a reused fd)
            // if this future is cancelled and `stream` dropped
            // while poll is still running.
            let poll_stream = stream.try_clone()?;
            tokio::task::spawn_blocking(move || {
                let fd = poll_stream.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: poll on the dup owned by this task.
                let rc = unsafe { libc::poll(&mut pfd, 1, 5000) };
                if rc <= 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "mptcp connect timeout",
                    ));
                }
                let mut err: i32 = 0;
                let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
                // SAFETY: getsockopt SO_ERROR into local.
                unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        &mut err as *mut i32 as *mut libc::c_void,
                        &mut len,
                    );
                }
                if err == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(err))
                }
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        }
        Err(e) => return Err(e),
    }
    tokio::net::TcpStream::from_std(stream)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn connect_mptcp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`tcp_multi_path` is only supported on Linux/Android",
    ))
}

/// TCP connect to a host name through the same factory as
/// [`connect_tcp`]: resolve first (system resolver; callers with
/// an engine DNS layer resolve there and call [`connect_tcp_any`]
/// directly), then protect-before-connect per address. Side
/// connections (shadowtls handshake server, UPnP gateway, ...)
/// must use this instead of `TcpStream::connect((host, port))`,
/// which resolves AND connects with no fd protection, looping
/// into the TUN on Android.
pub async fn connect_tcp_resolved(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect_tcp(SocketAddr::new(ip, port)).await;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    connect_tcp_any(&addrs).await
}

/// UDP bind with fd protection before any send/connect, honoring
/// the current dialer options (bind address/interface/mark/netns).
pub async fn bind_udp(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(bind_udp_std(addr)?)
}

/// UDP bind at exactly `addr` (no dialer bind-address override)
/// with fd protection before any send, left non-blocking.
/// For caller-chosen binds (QUIC server/realm/endpoint sockets,
/// gateway probes) that still egress and therefore must be
/// protected, but must not be moved by dialer options.
pub fn bind_udp_exact_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr)?;
    protect_fd(raw_fd(&socket))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Async variant of [`bind_udp_exact_std`].
pub async fn bind_udp_exact(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(bind_udp_exact_std(addr)?)
}

/// Synchronous variant returning the std socket (QUIC endpoint
/// construction): same dialer options + pre-send fd protection
/// as [`bind_udp`]. The socket is left non-blocking, as quinn
/// requires.
pub fn bind_udp_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let options = current_dialer_options();
    let bind_addr = options.bind_address(addr)?.unwrap_or(addr);
    let make = || std::net::UdpSocket::bind(bind_addr);
    let socket = with_netns(&options, make)?;
    socket.set_nonblocking(true)?;
    let mut effective = options.clone();
    if effective.bind_interface.is_none() {
        if let Some(interface) = options
            .network_type
            .iter()
            .chain(options.fallback_network_type.iter())
            .find_map(|t| interface_for_type(t))
        {
            effective.bind_interface = Some(interface);
        } else if !options.network_type.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no host interface of network_type {:?} (host must push interfaces)",
                    options.network_type
                ),
            ));
        }
    }
    apply_dialer_options(raw_fd(&socket), &effective, false)?;
    protect_fd_for(raw_fd(&socket), Some(addr.ip()))?;
    Ok(socket)
}

/// Synchronous variant for std sockets (QUIC endpoint construction).
pub fn protect_std_udp(socket: &std::net::UdpSocket) -> io::Result<()> {
    protect_fd(raw_fd(socket))
}

/// Connection owner lookup result (official:
/// `experimental/libbox/platform.go` `ConnectionOwner`, consumed by
/// `route/rule/rule_item_process*.go` / `rule_item_package_name.go`).
#[derive(Debug, Clone, Default)]
pub struct ConnectionOwner {
    pub user_id: i32,
    pub user_name: String,
    pub process_path: String,
    pub package_names: Vec<String>,
}

impl ConnectionOwner {
    /// Process name derived from the path basename, as upstream
    /// process search reports both name and path.
    pub fn process_name(&self) -> Option<String> {
        let base = self
            .process_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default();
        if base.is_empty() {
            None
        } else {
            Some(base.to_string())
        }
    }
}

/// Bind a TCP listener honoring listen options (bind_interface,
/// routing_mark, reuse_addr, netns, keepalive, fast open,
/// multipath) — option/inbound.go ListenOptions.
pub async fn bind_tcp_listener(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    let make = || -> io::Result<std::net::TcpListener> {
        if options.tcp_multi_path {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let domain = if addr.is_ipv6() {
                    libc::AF_INET6
                } else {
                    libc::AF_INET
                };
                // SAFETY: plain socket creation.
                let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 262) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                use std::os::fd::FromRawFd;
                // SAFETY: fd just created and owned here.
                let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
                apply_dialer_options(raw_fd(&listener), options, true)?;
                let (storage, len) = sockaddr_storage(addr);
                // SAFETY: storage holds a valid sockaddr.
                let rc = unsafe {
                    libc::bind(
                        raw_fd(&listener),
                        &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                        len,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: bound listening socket fd.
                if unsafe { libc::listen(raw_fd(&listener), 1024) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                return Ok(listener);
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "`tcp_multi_path` is only supported on Linux/Android",
                ));
            }
        }
        let listener = std::net::TcpListener::bind(addr)?;
        Ok(listener)
    };
    // Socket options that must precede bind (reuse/mark/interface)
    // need a raw socket; use TcpSocket when options are set.
    if options.is_empty() {
        return tokio::net::TcpListener::bind(addr).await;
    }
    if options.tcp_multi_path {
        let listener = with_netns(options, make)?;
        listener.set_nonblocking(true)?;
        return tokio::net::TcpListener::from_std(listener);
    }
    let make_socket = || {
        if addr.is_ipv6() {
            tokio::net::TcpSocket::new_v6()
        } else {
            tokio::net::TcpSocket::new_v4()
        }
    };
    let socket = with_netns(options, make_socket)?;
    apply_dialer_options(raw_fd(&socket), options, true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// TCP listener from a config listen string ("127.0.0.1:9090",
/// ":9090", "localhost:9090") through the factory: resolve,
/// then [`bind_tcp_listener`] per address. Service listeners
/// (clash_api/v2ray_api/derp/...) use this instead of raw
/// `TcpListener::bind`.
pub async fn bind_tcp_listener_str(listen: &str) -> io::Result<tokio::net::TcpListener> {
    bind_tcp_listener_str_with_options(listen, &DialerOptions::default()).await
}

/// Like [`bind_tcp_listener_str`], honoring listen dialer
/// options (netns / bind_interface / routing mark ...):
/// service listen options carry them in `ListenOptions.dialer`
/// (common/netns: the listener lives in the named namespace).
pub async fn bind_tcp_listener_str_with_options(
    listen: &str,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    let (host, port) = common::addr::split_host_port(listen, 0);
    let host = if host.is_empty() { "0.0.0.0" } else { &host };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return bind_tcp_listener(SocketAddr::new(ip, port), options).await;
    }
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "listen host did not resolve");
    for addr in tokio::net::lookup_host((host, port)).await? {
        match bind_tcp_listener(addr, options).await {
            Ok(listener) => return Ok(listener),
            Err(error) => last_err = error,
        }
    }
    Err(last_err)
}

/// UDP listener from a config host/port through the factory
/// (resolved service, derp STUN, ...). Listener-facing: no
/// protect, like [`bind_udp_listener`].
pub async fn bind_udp_listener_host(host: &str, port: u16) -> io::Result<tokio::net::UdpSocket> {
    bind_udp_listener_host_with_options(host, port, &DialerOptions::default()).await
}

/// Like [`bind_udp_listener_host`], honoring listen dialer
/// options (netns / bind_interface / routing mark ...).
pub async fn bind_udp_listener_host_with_options(
    host: &str,
    port: u16,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    let host = if host.is_empty() { "0.0.0.0" } else { host };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return bind_udp_listener(SocketAddr::new(ip, port), options).await;
    }
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "listen host did not resolve");
    for addr in tokio::net::lookup_host((host, port)).await? {
        match bind_udp_listener(addr, options).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_err = error,
        }
    }
    Err(last_err)
}

/// Bind a UDP listener honoring listen options.
pub async fn bind_udp_listener(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    if options.is_empty() {
        return tokio::net::UdpSocket::bind(addr).await;
    }
    let make = || std::net::UdpSocket::bind(addr);
    let std_socket = with_netns(options, make)?;
    apply_dialer_options(raw_fd(&std_socket), options, false)?;
    std_socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_socket)
}

// ---- redirect / tproxy (official protocol/redirect,
// common/redir/tproxy_linux.go; Linux/Android only) ----

/// SO_ORIGINAL_DST (iptables REDIRECT): original destination
/// of an accepted TCP connection.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn original_destination(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let local = stream.local_addr()?;
    // SAFETY: fd is a live socket; storage zeroed then filled
    // by getsockopt with the sockaddr for the family.
    unsafe {
        if local.is_ipv6() {
            let mut storage: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                80, // IP6T_SO_ORIGINAL_DST
                &mut storage as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = std::net::Ipv6Addr::from(storage.sin6_addr.s6_addr);
            Ok(SocketAddr::new(ip.into(), u16::from_be(storage.sin6_port)))
        } else {
            let mut storage: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::SOL_IP,
                80, // SO_ORIGINAL_DST
                &mut storage as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = std::net::Ipv4Addr::from(u32::from_be(storage.sin_addr.s_addr));
            Ok(SocketAddr::new(ip.into(), u16::from_be(storage.sin_port)))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn original_destination(_stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "redirect inbound (SO_ORIGINAL_DST) is only supported on Linux/Android",
    ))
}

/// redir.TProxy sockopts on a listener socket before bind.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_tproxy_options(fd: i32, is_ipv6: bool, is_udp: bool) -> io::Result<()> {
    setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    setsockopt_i32(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    if is_ipv6 {
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
        // Dual-stack wildcard would collide with the IPv4
        // listener on the same port (auto_redirect binds
        // both families).
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    if is_udp {
        setsockopt_i32(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        if is_ipv6 {
            setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_tcp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    with_netns(options, move || bind_tproxy_tcp_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_tproxy_tcp_in(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    set_tproxy_options(fd, addr.is_ipv6(), false)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is the bound stream socket just created.
    if unsafe { libc::listen(fd, 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_tcp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_udp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    with_netns(options, move || bind_tproxy_udp_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_tproxy_udp_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    set_tproxy_options(fd, addr.is_ipv6(), true)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_udp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

/// UDP write-back socket for tproxy replies: transparent,
/// bound to the original destination so replies appear to
/// come from it (redir.TProxyWriteBack).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_writeback(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    with_netns(options, move || bind_tproxy_writeback_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_tproxy_writeback_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if addr.is_ipv6() {
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
    } else {
        setsockopt_i32(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    }
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_writeback(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

/// recvmsg with IP_RECVORIGDSTADDR: payload, source, original
/// destination (redir.GetOriginalDestinationFromOOB).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn recv_tproxy_udp(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::os::fd::AsRawFd;
    loop {
        socket.readable().await?;
        let fd = socket.as_raw_fd();
        let mut control = [0u8; 256];
        // SAFETY: msghdr/iovec point at live buffers for the
        // duration of the call; lengths are the buffer sizes.
        let result = unsafe {
            let mut storage: libc::sockaddr_storage = std::mem::zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = &mut storage as *mut _ as *mut libc::c_void;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = control.len() as _;
            let n = libc::recvmsg(fd, &mut msg, 0);
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                let source = sockaddr_from_storage(&storage);
                let mut original = None;
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    let level = (*cmsg).cmsg_level;
                    let ty = (*cmsg).cmsg_type;
                    let data = libc::CMSG_DATA(cmsg);
                    if level == libc::SOL_IP && ty == libc::IP_RECVORIGDSTADDR {
                        let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                        let ip = std::net::Ipv4Addr::new(
                            *data.add(4),
                            *data.add(5),
                            *data.add(6),
                            *data.add(7),
                        );
                        original = Some(SocketAddr::new(ip.into(), port));
                    } else if level == libc::SOL_IPV6 && ty == libc::IPV6_RECVORIGDSTADDR {
                        let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                        let mut octets = [0u8; 16];
                        std::ptr::copy_nonoverlapping(data.add(8), octets.as_mut_ptr(), 16);
                        let ip = std::net::Ipv6Addr::from(octets);
                        original = Some(SocketAddr::new(ip.into(), port));
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
                match (source, original) {
                    (Some(source), Some(original)) => Ok((n as usize, source, original)),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tproxy udp: original destination not found in OOB",
                    )),
                }
            }
        };
        match result {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn recv_tproxy_udp(
    _socket: &tokio::net::UdpSocket,
    _buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    #[test]
    fn bind_address_parse_official_forms() {
        // Bare address stays exact.
        assert_eq!(
            BindAddress::parse("192.168.1.10"),
            Some(BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        // Single-IP prefix collapses to the exact address.
        assert_eq!(
            BindAddress::parse("192.168.1.10/32"),
            Some(BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        assert_eq!(
            BindAddress::parse("2001:db8::1/128"),
            Some(BindAddress::Addr("2001:db8::1".parse().unwrap()))
        );
        // Wider prefixes are masked.
        assert_eq!(
            BindAddress::parse("192.168.1.10/24"),
            Some(BindAddress::Prefix {
                network: "192.168.1.0".parse().unwrap(),
                bits: 24
            })
        );
        assert_eq!(
            BindAddress::parse("2001:db8::1/32").unwrap().to_string(),
            "2001:db8::/32"
        );
        assert_eq!(BindAddress::parse("192.168.1.10/33"), None);
        assert_eq!(BindAddress::parse("2001:db8::1/129"), None);
        assert_eq!(BindAddress::parse("not-an-ip"), None);
        assert_eq!(BindAddress::parse("192.168.1.10/x"), None);
    }

    #[test]
    fn bind_address_prefix_without_source_errors() {
        // TEST-NET-3 prefix no host interface owns: dial-time
        // error, not a silent unbound socket.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("203.0.113.0/24"),
            ..Default::default()
        };
        let error = options
            .bind_address("198.51.100.1:443".parse().unwrap())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no source address matching 203.0.113.0/24"),
            "{error}"
        );
        // Exact bind and unset bind keep the old behavior.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("192.0.2.5"),
            ..Default::default()
        };
        assert_eq!(
            options
                .bind_address("198.51.100.1:443".parse().unwrap())
                .unwrap(),
            Some("192.0.2.5:0".parse().unwrap())
        );
        assert_eq!(
            DialerOptions::default()
                .bind_address("198.51.100.1:443".parse().unwrap())
                .unwrap(),
            None
        );
    }

    /// Process-wide registry: this is the only test touching it,
    /// and it restores the defaults at the end.
    #[test]
    fn auto_detect_gate_controls_protect_and_binding() {
        let calls = Arc::new(AtomicI32::new(0));
        let seen = calls.clone();
        set_socket_protector(Some(Arc::new(move |_fd, _dst| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })));
        // A registered host protector applies even with
        // auto_detect_interface off (Android VpnService.protect
        // must bypass the tun regardless of the config flag).
        set_auto_detect_interface(false);
        protect_fd(0).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        set_auto_detect_interface(true);
        protect_fd(0).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // No protector: bind to the host-pushed default interface.
        set_socket_protector(None);
        set_default_interface(DefaultInterface {
            name: "lo".into(),
            index: 1,
        });
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SO_BINDTODEVICE may require privilege on some
            // kernels; success or EPERM both prove the attempt.
            match protect_fd(socket.as_raw_fd()) {
                Ok(()) => {}
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
            }
            set_default_interface(DefaultInterface {
                name: "sbffi-no-such-iface".into(),
                index: 9999,
            });
            assert!(protect_fd(socket.as_raw_fd()).is_err());
        }
        set_auto_detect_interface(false);
        set_default_interface(DefaultInterface::default());
        set_socket_protector(None);
    }

    #[tokio::test]
    async fn connect_tcp_any_races_past_blackholed_first_address() {
        // Regression: serial per-IP connects burned the full 5s
        // connect timeout on a blackholed first address, so a
        // urltest probe died before reaching a working address.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let blackhole: SocketAddr = "10.255.255.1:65000".parse().unwrap();
        let started = std::time::Instant::now();
        let stream = connect_tcp_any(&[blackhole, good]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        assert!(connect_tcp_any(&[]).await.is_err());
    }

    #[tokio::test]
    async fn empty_dialer_options_clear_outer_scope() {
        // A leaf/remote with no dialer fields must not inherit
        // the outer node's bind_interface/network_type.
        let outer = DialerOptions {
            bind_interface: Some("wlan0".into()),
            network_type: vec!["wifi".into()],
            ..Default::default()
        };
        let seen = with_dialer_options(outer, async {
            let inner =
                with_dialer_options(DialerOptions::default(), async { current_dialer_options() })
                    .await;
            (inner, current_dialer_options())
        })
        .await;
        assert!(seen.0.is_empty(), "inner scope leaked: {:?}", seen.0);
        assert_eq!(seen.1.bind_interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn udp_gso_grouping_and_disable_switch() {
        // OUT-22: unset/true keep GSO, false disables
        // (common/udpgso Disabled; env prohibition wins and
        // is not set in the test environment).
        assert!(!udp_gso_disabled(None));
        assert!(!udp_gso_disabled(Some(true)));
        assert!(udp_gso_disabled(Some(false)));
        let a: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:54".parse().unwrap();
        let p4 = [0u8; 4];
        let p2 = [0u8; 2];
        let p8 = [0u8; 8];
        // Equal-size run + shorter tail coalesce; a larger
        // next datagram or a different destination breaks.
        let packets = [(a, &p4[..]), (a, &p4[..]), (a, &p2[..]), (a, &p4[..])];
        assert_eq!(udp_gso_groups(&packets), vec![(0, 3, 4), (3, 4, 4)]);
        let packets = [(a, &p4[..]), (a, &p8[..]), (b, &p8[..]), (b, &p8[..])];
        assert_eq!(
            udp_gso_groups(&packets),
            vec![(0, 1, 4), (1, 2, 8), (2, 4, 8)]
        );
        // 64-segment cap.
        let many: Vec<(SocketAddr, &[u8])> = (0..70).map(|_| (a, &p4[..])).collect();
        assert_eq!(udp_gso_groups(&many), vec![(0, 64, 4), (64, 70, 4)]);
    }

    #[tokio::test]
    async fn send_udp_batch_delivers_datagrams() {
        // OUT-22: batch send (GSO on and off) delivers each
        // datagram intact over loopback.
        for disable_gso in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = receiver.local_addr().unwrap();
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let payloads: Vec<Vec<u8>> = (0..5)
                .map(|i| vec![i as u8; if i == 4 { 3 } else { 64 }])
                .collect();
            let packets: Vec<(SocketAddr, &[u8])> = payloads
                .iter()
                .map(|payload| (destination, payload.as_slice()))
                .collect();
            match send_udp_batch(&sender, &packets, disable_gso).await {
                Ok(()) => {}
                // Sandboxed dev hosts may prohibit UDP sends
                // outright; CI exercises the real path.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
                Err(error) => panic!("send_udp_batch: {error}"),
            }
            let mut received = Vec::new();
            let mut buf = [0u8; 128];
            for _ in 0..payloads.len() {
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                received.push(buf[..n].to_vec());
            }
            assert_eq!(received, payloads, "disable_gso={disable_gso}");
        }
    }
}
