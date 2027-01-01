//! Host platform hooks (official: `experimental/libbox/platform.go`
//! `PlatformInterface`, `adapter/platform.go`).
//!
//! The egress socket protector mirrors libbox
//! `AutoDetectInterfaceControl(fd)`: on Android the host calls
//! `VpnService.protect(fd)` so kernel-originated sockets bypass the
//! VPN interface instead of looping into the tun inbound. It must run
//! *before* `connect` (a connected socket may already have routed
//! packets into the VPN), so TCP egress goes through
//! `net::connect_tcp`, which creates the socket, protects its fd, then
//! connects. UDP egress binds first and protects before any send
//! (`net::bind_udp`).
//!
//! Unified egress socket factory — every outbound socket in the
//! kernel (proxy dials, DNS, urltest/speed-test, provider/rule-set
//! downloads, QUIC, endpoints, side connections such as the
//! shadowtls handshake server and UPnP/NAT-PMP gateway probes)
//! must be created through one of:
//! `net::connect_tcp` / [`connect_tcp_any`] / [`connect_tcp_resolved`]
//! / [`connect_tcp_std`] (TCP, protect before connect),
//! `net::bind_udp` / [`bind_udp_std`] (UDP egress with dialer
//! options, protect before send, non-blocking), or
//! `net::bind_udp_exact` / `net::bind_udp_exact_std` (caller-chosen UDP
//! bind, protect before send, non-blocking). Raw
//! `TcpStream::connect` / `UdpSocket::bind` / `quinn::Endpoint::client`
//! outside this module are leaks: they connect/send unprotected
//! and loop into the TUN. Inbound listeners use
//! `net::bind_tcp_listener` / `net::bind_udp_listener` instead (no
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
use std::net::IpAddr;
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

/// Host callback: authenticated-encrypt (`seal = true`) or
/// decrypt (`seal = false`) one Tailscale identity record
/// under the given AAD. On Android the host keeps the key in
/// its platform keystore, so protected material never enters
/// the kernel store; the ffi layer installs this on service
/// start and clears it on stop, like the socket protector.
/// Errors must not carry the input bytes.
pub type HostStorageCrypto = Arc<dyn Fn(bool, &[u8], &[u8]) -> io::Result<Vec<u8>> + Send + Sync>;

fn storage_crypto_slot() -> &'static Mutex<Option<HostStorageCrypto>> {
    static SLOT: OnceLock<Mutex<Option<HostStorageCrypto>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Install (or clear, with `None`) the process-wide host
/// storage crypto provider.
pub fn set_host_storage_crypto(crypto: Option<HostStorageCrypto>) {
    *storage_crypto_slot().lock().unwrap() = crypto;
}

/// Clear the storage crypto slot only if it still holds
/// `crypto` (the exact `Arc` this owner installed), so a
/// stopping service cannot clear a newer service's provider.
/// Returns whether the slot was cleared.
pub fn clear_host_storage_crypto_if(crypto: &HostStorageCrypto) -> bool {
    let mut slot = storage_crypto_slot().lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, crypto))
    {
        *slot = None;
        true
    } else {
        false
    }
}

pub fn host_storage_crypto() -> Option<HostStorageCrypto> {
    storage_crypto_slot().lock().unwrap().clone()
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
    /// Service generation this report belongs to
    /// (monotonic, claimed at each start). A report tagged
    /// with an older generation than the current one is a
    /// late callback from a superseded service (host
    /// Stopping/Stopped/Revoked arriving after a restart
    /// already reported Running) and is ignored. `0` is
    /// the legacy untagged report from old hosts: applied,
    /// preserving the current generation.
    pub generation: u64,
}

impl Default for VpnProtectState {
    fn default() -> Self {
        Self {
            lifecycle: VpnLifecycle::Unmanaged,
            routes_withdrawn: false,
            generation: 0,
        }
    }
}

// Reports, ownership claims and the host's stop intent share one lock.
// A reload's own Stopping is not a host cancellation, even when a
// concurrent host report has exactly the same state and withdrawal bit.
#[derive(Default)]
struct VpnGate {
    state: VpnProtectState,
    newest: u64,
    host_stop: u64,
}

fn vpn_state_slot() -> &'static (Mutex<VpnGate>, Condvar) {
    static SLOT: OnceLock<(Mutex<VpnGate>, Condvar)> = OnceLock::new();
    SLOT.get_or_init(|| (Mutex::new(VpnGate::default()), Condvar::new()))
}

/// Engine logger for gate transitions. eprintln never
/// reaches the Android device log (the host captures the
/// engine log ring / host sink only), which left device
/// .70's Running -> Stopping flip unattributable. The ffi
/// layer registers the active engine's logger here; with
/// none registered (desktop/tests) gate lines fall back
/// to eprintln. Logging always happens after the gate
/// lock is dropped: the host sink is synchronous and may
/// re-enter lifecycle reporting.
fn gate_logger_slot() -> &'static Mutex<Option<Arc<common::Logger>>> {
    static SLOT: OnceLock<Mutex<Option<Arc<common::Logger>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

pub fn set_gate_logger(logger: Option<Arc<common::Logger>>) {
    *gate_logger_slot().lock().unwrap() = logger;
}

/// Clear the gate logger only if it is still this engine's:
/// teardown of a superseded service must not mute the
/// logger a newer start already registered.
pub fn clear_gate_logger(logger: &Arc<common::Logger>) {
    let mut slot = gate_logger_slot().lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, logger))
    {
        *slot = None;
    }
}

fn gate_log(message: String) {
    let logger = gate_logger_slot().lock().unwrap().clone();
    match logger {
        Some(logger) => logger.log_tagged(common::LogLevel::Info, "gate", message),
        None => eprintln!("sing-box gate: {message}"),
    }
}

/// Newest claim or accepted tagged report, never a rejected report.
pub fn vpn_generation() -> u64 {
    vpn_state_slot().0.lock().unwrap().newest
}

/// Low-level claim for callers that publish their own lifecycle.
pub fn claim_vpn_generation() -> u64 {
    let mut gate = vpn_state_slot().0.lock().unwrap();
    gate.newest += 1;
    gate.newest
}

/// Captured before reload precheck. Only accepted host stop, terminal
/// and revoke reports invalidate a pending start. No service lock is
/// needed by the host, including during callbacks and bounded drains.
#[derive(Clone, Copy)]
pub struct VpnStartIntent(u64);

impl VpnStartIntent {
    pub fn capture() -> Self {
        Self(vpn_state_slot().0.lock().unwrap().host_stop)
    }

    /// Validate cancellation, claim and publish Starting atomically.
    /// A refused start must leave the old generation able to finish.
    pub fn claim(self) -> Result<u64, &'static str> {
        let (lock, wake) = vpn_state_slot();
        let mut gate = lock.lock().unwrap();
        // Only a host stop/revoke reported *after* capture
        // cancels this start. Already being in
        // Stopping/Revoked at claim time is the normal
        // stop-then-start path whose Stopped report was
        // lost or never sent (queued restart): refusing
        // here deadlocked the gate in Stopping forever
        // (device .66-.69, egress blocked on every dial).
        // The pre-gate behavior (.62) self-healed because
        // the new Starting overwrote the stale Stopping.
        if gate.host_stop != self.0 {
            let message = format!(
                "claim rejected host_stop changed state={:?} generation={}",
                gate.state.lifecycle, gate.state.generation
            );
            drop(gate);
            gate_log(message);
            return Err("VPN start cancelled by host stop or revoke");
        }
        let generation = gate
            .newest
            .checked_add(1)
            .ok_or("VPN generation exhausted")?;
        gate.newest = generation;
        if gate.state.lifecycle != VpnLifecycle::Unmanaged {
            gate.state = VpnProtectState {
                lifecycle: VpnLifecycle::Starting,
                // Never inherit routes_withdrawn from
                // Running/Stopping/Revoked: Starting +
                // withdrawn allows direct egress, and a
                // stop report's withdrawal confirmation
                // does not prove the new TUN routes are
                // absent. Force protect/wait instead.
                routes_withdrawn: gate.state.routes_withdrawn
                    && !matches!(
                        gate.state.lifecycle,
                        VpnLifecycle::Running | VpnLifecycle::Stopping | VpnLifecycle::Revoked
                    ),
                generation,
            };
            let message = format!(
                "claim accepted state=Starting generation={generation} routes_withdrawn={}",
                gate.state.routes_withdrawn
            );
            drop(gate);
            wake.notify_all();
            gate_log(message);
        }
        Ok(generation)
    }

    pub fn is_current(self, generation: u64) -> bool {
        let gate = vpn_state_slot().0.lock().unwrap();
        gate.host_stop == self.0 && gate.newest == generation
    }
}

/// Only kernel teardown and failed starts use these writes. Unlike
/// host reports, they cannot advance generation or cancel a reload.
/// An automatic teardown may not overwrite a stop/revoke observed
/// before entry, nor a host decision made during its drain. Explicit
/// service.stop still completes the normal Stopping -> Stopped path.
pub fn vpn_teardown(
    generation: u64,
    phase: VpnLifecycle,
    automatic: Option<VpnStartIntent>,
) -> bool {
    let (lock, wake) = vpn_state_slot();
    let mut gate = lock.lock().unwrap();
    if generation != gate.newest
        || gate.state.lifecycle == VpnLifecycle::Unmanaged
        || !matches!(phase, VpnLifecycle::Stopping | VpnLifecycle::Stopped)
        || automatic.is_some_and(|intent| {
            gate.host_stop != intent.0
                || (phase == VpnLifecycle::Stopping
                    && matches!(
                        gate.state.lifecycle,
                        VpnLifecycle::Stopping | VpnLifecycle::Revoked
                    ))
        })
    {
        return false;
    }
    let previous = gate.state;
    gate.state = VpnProtectState {
        lifecycle: phase,
        routes_withdrawn: gate.state.routes_withdrawn
            && gate.state.lifecycle != VpnLifecycle::Running,
        generation,
    };
    let message = format!(
        "teardown {:?}/{} -> {:?}/{} routes_withdrawn={}",
        previous.lifecycle, previous.generation, phase, generation, gate.state.routes_withdrawn
    );
    drop(gate);
    wake.notify_all();
    gate_log(message);
    true
}

/// Report a lifecycle transition. Wakes dials waiting in
/// `Starting`. Callable from any host thread, including inside
/// platform callbacks: it takes no service/engine lock.
/// Returns false when the report was ignored as a late
/// old-generation callback (see [`VpnProtectState::generation`])
/// or as a same-generation resurrection: once the gate
/// reaches `Stopping`/`Stopped`/`Revoked`, a late
/// same-generation (or untagged) `Starting`/`Running` must
/// not flip it back open. A `Starting`/`Running` tagged
/// with a strictly newer *claimed* generation (greater
/// than the current state's generation, not beyond the
/// claim watermark) does override `Stopping`/`Revoked`:
/// legitimate restarts whose `Stopped` report was lost
/// (queued restart) otherwise deadlock the gate in
/// `Stopping` with every dial egress-blocked (device
/// .66-.69). The override forces `routes_withdrawn=false`
/// so the new generation protects/waits instead of
/// inheriting a stop report's direct-egress confirmation.
/// An unclaimed future generation is still rejected and
/// never advances the watermark. A host stop landing in a
/// reload's stop half is protected by the start intent's
/// host_stop delta, not by stickiness.
/// `Running -> Starting -> Running` within one generation
/// stays legal (reload re-establishes the TUN), as does an
/// explicit `Unmanaged` reset by a host opting out of gate
/// management entirely.
pub fn set_vpn_lifecycle(state: VpnProtectState) -> bool {
    report_vpn_lifecycle(state).is_some()
}

/// Return the predecessor of an accepted host update under the same
/// lock, so only the first transition into Revoked schedules a reset.
pub fn report_vpn_lifecycle(mut state: VpnProtectState) -> Option<VpnLifecycle> {
    let (lock, wake) = vpn_state_slot();
    let mut gate = lock.lock().unwrap();
    let current = gate.state;
    let newest = gate.newest;
    if state.generation != 0 && state.generation < newest {
        let message = format!(
            "report rejected old-generation state={:?} generation={} current={:?}/{}",
            state.lifecycle, state.generation, current.lifecycle, current.generation
        );
        drop(gate);
        gate_log(message);
        return None;
    }
    // A generation beyond the claim watermark was never
    // claimed by a start: accepting it would poison the
    // watermark (the real owner's teardown then fails the
    // generation check and the gate sticks) and let a
    // stray tracker value flip the live gate. Reject
    // every lifecycle, not just resurrection attempts;
    // legitimate reports are untagged or tagged with a
    // claimed generation (<= newest).
    if state.generation > newest {
        let message = format!(
            "report rejected future-generation state={:?} generation={} current={:?}/{} newest={}",
            state.lifecycle, state.generation, current.lifecycle, current.generation, newest
        );
        drop(gate);
        gate_log(message);
        return None;
    }
    // An untagged terminal report carries no proof it
    // belongs to the live generation: generation 0 used
    // to be assigned the newest generation, so a stale
    // teardown settle / duplicate stop broadcast from a
    // superseded host generation flipped a Running gate
    // to Stopping with no user stop and every dial
    // egress-blocked until process death (device .70:
    // DNS/urltest fine, then stopping at ~68s, no reload
    // or ffi stop in the log). The owning generation's
    // stop is tagged (or arrives via kernel service
    // stop, whose teardown writes Stopping itself), so
    // refuse untagged Stopping/Stopped/Revoked while a
    // claimed generation is Starting/Running. Untagged
    // Starting/Running stays legal (openTun reports
    // before the host can capture the generation).
    if state.generation == 0
        && newest > 0
        && matches!(
            state.lifecycle,
            VpnLifecycle::Stopping | VpnLifecycle::Stopped | VpnLifecycle::Revoked
        )
        && matches!(
            current.lifecycle,
            VpnLifecycle::Starting | VpnLifecycle::Running
        )
    {
        let message = format!(
            "report rejected untagged-terminal state={:?} current={:?}/{}",
            state.lifecycle, current.lifecycle, current.generation
        );
        drop(gate);
        gate_log(message);
        return None;
    }
    let tagged = state.generation != 0;
    if state.generation == 0 {
        state.generation = newest;
    }
    if matches!(
        state.lifecycle,
        VpnLifecycle::Starting | VpnLifecycle::Running
    ) {
        let self_heal = matches!(
            current.lifecycle,
            VpnLifecycle::Stopping | VpnLifecycle::Revoked
        ) && state.generation > current.generation
            && state.generation <= newest;
        if self_heal {
            state.routes_withdrawn = false;
        } else if matches!(
            current.lifecycle,
            VpnLifecycle::Stopping | VpnLifecycle::Revoked
        ) || (current.lifecycle == VpnLifecycle::Stopped
            && state.generation == current.generation)
        {
            let message = format!(
                "report rejected resurrection state={:?} generation={} current={:?}/{}",
                state.lifecycle, state.generation, current.lifecycle, current.generation
            );
            drop(gate);
            gate_log(message);
            return None;
        }
    }
    // host_stop cancels pending starts, so only a real
    // transition into a terminal lifecycle counts.
    // Re-reporting the same terminal state (duplicate stop
    // broadcast, reload's Stopped confirmation after the
    // kernel teardown already wrote Stopped) is idempotent:
    // counting it killed normal starts whose intent was
    // captured before the duplicate arrived.
    if matches!(
        state.lifecycle,
        VpnLifecycle::Stopping | VpnLifecycle::Stopped | VpnLifecycle::Revoked
    ) && current.lifecycle != state.lifecycle
    {
        gate.host_stop = gate.host_stop.wrapping_add(1);
    }
    gate.newest = state.generation;
    gate.state = state;
    let message = format!(
        "report accepted {:?}/{} -> {:?}/{} routes_withdrawn={} tagged={}",
        current.lifecycle,
        current.generation,
        state.lifecycle,
        state.generation,
        state.routes_withdrawn,
        tagged
    );
    drop(gate);
    wake.notify_all();
    gate_log(message);
    Some(current.lifecycle)
}

pub fn vpn_lifecycle() -> VpnProtectState {
    vpn_state_slot().0.lock().unwrap().state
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
/// name + index. The default (empty name, index -1) is the
/// "no default network" state; index -1 from the host
/// clears the network identity the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultInterface {
    pub name: String,
    pub index: i32,
}

impl Default for DefaultInterface {
    fn default() -> Self {
        Self {
            name: String::new(),
            index: -1,
        }
    }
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
pub fn set_socket_mark(fd: i32, mark: u32) -> io::Result<()> {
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
pub fn set_socket_mark(_fd: i32, mark: u32) -> io::Result<()> {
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
pub fn bind_to_interface(fd: i32, name: &str) -> io::Result<()> {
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

// sing/common/control/bind_darwin.go chooses the option by socket family.
#[cfg(target_vendor = "apple")]
pub fn bind_to_interface(fd: i32, name: &str) -> io::Result<()> {
    if fd < 0 || name.is_empty() {
        return Ok(());
    }
    let index = interface_index(name);
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("network interface {name:?} not found"),
        ));
    }
    // SAFETY: the zeroed storage has space for either socket address.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::getsockname(fd, std::ptr::addr_of_mut!(addr).cast(), &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (level, option) = match i32::from(addr.ss_family) {
        libc::AF_INET => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
        libc::AF_INET6 => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an IP socket",
            ))
        }
    };
    // SAFETY: index is a live unsigned interface index for this call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            std::ptr::addr_of!(index).cast(),
            std::mem::size_of_val(&index) as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub fn bind_to_interface(_fd: i32, _name: &str) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn interface_index(name: &str) -> u32 {
    match std::ffi::CString::new(name) {
        // SAFETY: NUL-terminated name; returns 0 on failure.
        Ok(c_name) => unsafe { libc::if_nametoindex(c_name.as_ptr()) },
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
pub fn interface_index(_name: &str) -> u32 {
    0
}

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

/// Sync the host interface table with a default-interface
/// publication: the pushed default becomes the first entry
/// of its type, and any stale entry with the same name or
/// the previous default's name is dropped. The table is
/// otherwise only refreshed by refresh_platform_state, so
/// after a network switch network_type dials kept binding
/// the old interface (SO_BINDTODEVICE blackhole, device
/// .72). An empty name (no default network) clears the
/// table: network_type dials then fail explicitly instead
/// of binding a stale interface.
pub fn sync_default_host_interface(name: &str, interface_type: &str, previous_name: &str) {
    let mut interfaces = host_interfaces_slot().lock().unwrap();
    if name.is_empty() {
        interfaces.clear();
        return;
    }
    interfaces.retain(|i| i.name != name && i.name != previous_name);
    interfaces.insert(
        0,
        HostInterface {
            name: name.to_string(),
            interface_type: interface_type.to_string(),
        },
    );
}

pub fn interface_for_type(interface_type: &str) -> Option<String> {
    host_interfaces()
        .into_iter()
        .find(|i| i.interface_type == interface_type && !i.name.is_empty())
        .map(|i| i.name)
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
    protect_fd_deadline(fd, destination, None)
}

fn protect_fd_deadline(
    fd: i32,
    destination: Option<IpAddr>,
    starting_deadline: Option<std::time::Instant>,
) -> io::Result<()> {
    // No birth-generation residual check here: lifecycle
    // transitions are serialized (official daemon
    // lifecycleAccess / FlClash queue), so the globals
    // below always belong to the current generation, and
    // the lifecycle gate underneath still fails closed
    // while Stopping or stopped-with-routes. A task
    // carrying an older scope binding (pooled dial,
    // singleflight follower, manager callback) must not
    // be misjudged as residual and blocked after restart.
    set_socket_mark(fd, default_mark())?;
    let state = vpn_lifecycle();
    // SO_BINDTODEVICE + VpnService.protect conflict: the
    // device binding pins egress to one interface while
    // protect() selects the underlying network by fwmark;
    // when the bound interface is stale (network switch,
    // Wi-Fi interface while on cellular) SYNs blackhole
    // with no reply on every dial (device .72: direct,
    // domestic HTTP and vmess urltest all dial-timeout
    // while gate was Running). When a host protector will
    // run for this socket, it owns network selection —
    // skip the global route.default_interface binding.
    // Explicit per-dialer bind_interface (network_type
    // attempts) is applied by the dialer itself and is
    // not touched here.
    let protector_will_run = socket_protector().is_some()
        && matches!(
            state.lifecycle,
            VpnLifecycle::Running | VpnLifecycle::Unmanaged
        )
        || (socket_protector().is_some()
            && state.lifecycle == VpnLifecycle::Starting
            && !state.routes_withdrawn);
    if !protector_will_run {
        if let Some(name) = bind_interface() {
            bind_to_interface(fd, &name)?;
        }
    }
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
        VpnLifecycle::Starting => protect_fd_starting(fd, destination, starting_deadline),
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
        Some(protector) => {
            let result = protector(fd, destination);
            // First calls + failures into the device log:
            // "protect ran and said ok, still no reply"
            // vs "protect never ran" was indistinguishable
            // from device logs (.72 data-plane blackhole).
            static PROTECT_CALLS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let call = PROTECT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if call <= 5 || result.is_err() {
                gate_log(format!(
                    "protect#{call} fd={fd} dst={destination:?} ok={} mark={} bind_interface={:?} default_interface={:?}",
                    result.is_ok(),
                    default_mark(),
                    bind_interface(),
                    default_interface().name
                ));
            }
            // route/network.go ProtectFunc returns the platform error
            // unchanged. JNI false is already PermissionDenied at the FFI
            // boundary. Never turn an error into permission to connect.
            result
        }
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
fn protect_fd_starting(
    fd: i32,
    destination: Option<IpAddr>,
    starting_deadline: Option<std::time::Instant>,
) -> io::Result<()> {
    // The deadline is minted once per dial and carried
    // through state-change re-entry: repeated Starting
    // flapping (continuous reload) must not extend the
    // bounded wait indefinitely and pin the dial thread.
    let deadline = starting_deadline
        .unwrap_or_else(|| std::time::Instant::now() + vpn_starting_wait_timeout());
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
                let current = guard.state;
                if current.lifecycle != VpnLifecycle::Starting || current.routes_withdrawn {
                    drop(guard);
                    return protect_fd_deadline(fd, destination, Some(deadline));
                }
                let poll = remaining.min(Duration::from_millis(100));
                let (guard, _) = wake.wait_timeout(guard, poll).unwrap();
                let current = guard.state;
                drop(guard);
                if current.lifecycle != VpnLifecycle::Starting || current.routes_withdrawn {
                    return protect_fd_deadline(fd, destination, Some(deadline));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    /// Process-wide storage crypto registry: set/get, and
    /// clear_if only clears the exact installed `Arc`.
    #[test]
    fn host_storage_crypto_registry_set_and_clear_if() {
        let crypto: HostStorageCrypto = Arc::new(|seal, aad, input| {
            let mut out = input.to_vec();
            out.extend_from_slice(aad);
            if seal {
                out.push(1);
            }
            Ok(out)
        });
        let other: HostStorageCrypto = Arc::new(|_, _, _| Ok(Vec::new()));
        set_host_storage_crypto(Some(crypto.clone()));
        let installed = host_storage_crypto().expect("installed");
        assert!(Arc::ptr_eq(&installed, &crypto));
        assert_eq!(installed(true, b"aad", b"in").unwrap(), b"inaad\x01");
        assert!(!clear_host_storage_crypto_if(&other));
        assert!(host_storage_crypto().is_some());
        assert!(clear_host_storage_crypto_if(&crypto));
        assert!(host_storage_crypto().is_none());
        set_host_storage_crypto(None);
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
            name: if cfg!(target_vendor = "apple") {
                "lo0"
            } else {
                "lo"
            }
            .into(),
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

        // Generation-tagged reports: late old-generation
        // Stopped/Revoked are ignored, current and legacy
        // untagged reports apply.
        // Claim twice so generation - 1 is a real older
        // generation, not the legacy untagged 0.
        let _ = claim_vpn_generation();
        let generation = claim_vpn_generation();
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Running,
            routes_withdrawn: false,
            generation,
        }));
        assert!(!set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Stopped,
            routes_withdrawn: true,
            generation: generation - 1,
        }));
        assert_eq!(vpn_lifecycle().lifecycle, VpnLifecycle::Running);
        assert!(!set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Revoked,
            routes_withdrawn: true,
            generation: generation - 1,
        }));
        assert_eq!(vpn_lifecycle().lifecycle, VpnLifecycle::Running);
        // Untagged terminal reports must not flip a live
        // claimed generation to Stopping/Stopped/Revoked
        // (stale teardown settle / duplicate stop broadcast
        // from a superseded host generation, device .70).
        for terminal in [
            VpnLifecycle::Stopping,
            VpnLifecycle::Stopped,
            VpnLifecycle::Revoked,
        ] {
            assert!(!set_vpn_lifecycle(VpnProtectState {
                lifecycle: terminal,
                routes_withdrawn: true,
                generation: 0,
            }));
            assert_eq!(vpn_lifecycle().lifecycle, VpnLifecycle::Running);
        }
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Stopped,
            routes_withdrawn: true,
            generation,
        }));
        assert_eq!(vpn_lifecycle().lifecycle, VpnLifecycle::Stopped);
        // Same-generation resurrection is refused, tagged or
        // untagged: Stopping/Stopped/Revoked never flips back
        // to Starting/Running; only a newer claimed
        // generation may start again.
        for condemned in [
            VpnLifecycle::Stopping,
            VpnLifecycle::Stopped,
            VpnLifecycle::Revoked,
        ] {
            assert!(set_vpn_lifecycle(VpnProtectState {
                lifecycle: condemned,
                routes_withdrawn: true,
                generation,
            }));
            for resurrect in [VpnLifecycle::Starting, VpnLifecycle::Running] {
                assert!(!set_vpn_lifecycle(VpnProtectState {
                    lifecycle: resurrect,
                    routes_withdrawn: false,
                    generation,
                }));
                assert!(!set_vpn_lifecycle(VpnProtectState {
                    lifecycle: resurrect,
                    routes_withdrawn: false,
                    generation: 0,
                }));
                assert_eq!(vpn_lifecycle().lifecycle, condemned);
            }
        }
        // A strictly newer claimed generation self-heals
        // Stopping/Revoked (lost Stopped report, queued
        // restart) and forces routes_withdrawn=false so
        // the new generation cannot inherit direct egress.
        let mut condemned_generation = generation;
        for condemned in [VpnLifecycle::Stopping, VpnLifecycle::Revoked] {
            assert!(set_vpn_lifecycle(VpnProtectState {
                lifecycle: condemned,
                routes_withdrawn: true,
                generation: condemned_generation,
            }));
            let claimed = claim_vpn_generation();
            condemned_generation = claimed;
            assert!(set_vpn_lifecycle(VpnProtectState {
                lifecycle: VpnLifecycle::Starting,
                routes_withdrawn: true,
                generation: claimed,
            }));
            assert_eq!(vpn_lifecycle().lifecycle, VpnLifecycle::Starting);
            assert!(!vpn_lifecycle().routes_withdrawn);
            assert!(set_vpn_lifecycle(VpnProtectState {
                lifecycle: VpnLifecycle::Stopped,
                routes_withdrawn: true,
                generation: claimed,
            }));
        }
        let restarted = claim_vpn_generation();
        assert!(restarted > generation);
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Starting,
            routes_withdrawn: true,
            generation: restarted,
        }));
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Running,
            routes_withdrawn: false,
            generation: restarted,
        }));
        // Reload within the generation: Running -> Starting
        // -> Running stays legal.
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Starting,
            routes_withdrawn: false,
            generation: 0,
        }));
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Running,
            routes_withdrawn: false,
            generation: 0,
        }));
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Stopped,
            routes_withdrawn: true,
            generation: restarted,
        }));
        // Legacy untagged report applies and preserves the
        // current generation.
        assert!(set_vpn_lifecycle(VpnProtectState {
            lifecycle: VpnLifecycle::Unmanaged,
            routes_withdrawn: false,
            generation: 0,
        }));
        assert_eq!(vpn_lifecycle().generation, restarted);

        // A task carrying a closed generation's scope
        // binding is not misjudged as residual: after a
        // restart (reset_tasks) its dials go through the
        // current generation's gate like any other work.
        // Serialization, not birth-generation checks, is
        // what keeps generations apart.
        let scope = runtime::EngineScope::new();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(runtime::with_engine_scope(
            scope.clone(),
            Box::pin(async move {
                protect_fd(0).unwrap();
                scope.close_tasks();
                scope.reset_tasks();
                protect_fd(0).unwrap();
            }),
        ));
    }
}

#[cfg(all(test, target_vendor = "apple"))]
#[test]
fn batch115_apple_binds_the_actual_socket_family() {
    use std::os::fd::AsRawFd;
    for (bind, level, key) in [
        ("127.0.0.1:0", libc::IPPROTO_IP, libc::IP_BOUND_IF),
        ("[::1]:0", libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
    ] {
        let socket = std::net::UdpSocket::bind(bind).unwrap();
        bind_to_interface(socket.as_raw_fd(), "lo0").unwrap();
        let mut index = 0u32;
        let mut len = std::mem::size_of_val(&index) as libc::socklen_t;
        // SAFETY: getsockopt writes the interface index into a u32.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    level,
                    key,
                    std::ptr::addr_of_mut!(index).cast(),
                    &mut len,
                )
            },
            0
        );
        assert_ne!(index, 0);
        assert_eq!(index, interface_index("lo0"));
        assert!(bind_to_interface(socket.as_raw_fd(), "no-such-lab0").is_err());
    }
}
