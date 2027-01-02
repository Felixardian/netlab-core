// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use std::sync::Condvar;

/// Hub event push: (topic, params) to subscribed sessions.
pub(crate) type EventSink = Arc<dyn Fn(&str, Value) + Send + Sync>;

pub(crate) struct ServiceInner {
    pub(crate) config: ServiceConfig,
    pub(crate) callbacks: SbPlatformCallbacks,
    pub(crate) engine: Option<Arc<Engine>>,
    /// True when `engine` is a pre-start preview built for
    /// snapshots/selection (E18): start drops and rebuilds
    /// it so host side effects (local-DNS probe, hooks for
    /// the running generation) happen at start, not at the
    /// first read-only snapshot.
    pub(crate) engine_preview: bool,
    pub(crate) runtime: Option<tokio::runtime::Runtime>,
    pub(crate) tun_handles: HashMap<String, tunnel::tun_shell::TunHandle>,
    pub(crate) listen_addrs: HashMap<String, std::net::SocketAddr>,
    pub(crate) started_at: Option<i64>,
    pub(crate) network_paused: bool,
    pub(crate) host_environment: HostEnvironment,
    pub(crate) working_directory: Option<String>,
    /// Process cwd before start switched into
    /// `working_directory`; restored on stop/failure so a
    /// service does not permanently move the host process
    /// (E19).
    pub(crate) previous_cwd: Option<std::path::PathBuf>,
    /// This service claimed the process-global platform
    /// state (VPN lifecycle, protector slot, interface
    /// globals, cwd) at start. Only the claiming service
    /// may clear it: stopping a never-started or superseded
    /// service must not break the running one (E19).
    pub(crate) globals_claimed: bool,
    /// Generation claimed at the latest start (0 before
    /// the first). Kernel lifecycle transitions and host
    /// reports are tagged with it; late reports from older
    /// generations are ignored by the platform gate.
    pub(crate) generation: u64,
    /// The exact protector Arc this service installed in the
    /// process-wide slot; stop clears only its own (a reload's
    /// new service may already have installed a newer one).
    pub(crate) installed_protector: Option<::platform::SocketProtector>,
    /// The exact host storage crypto Arc this service
    /// installed; stop clears only its own, like the
    /// protector.
    pub(crate) installed_storage_crypto: Option<::platform::HostStorageCrypto>,
    /// Hub handle id naming this service (0 until registered
    /// by hub dispatch / the shim's service.create).
    pub(crate) hub_handle: u64,
    /// Hub-created services push log/clash_mode/select here
    /// (topic, params) for subscribed sessions instead of the
    /// platform callbacks' on_* fields. None for shim-created
    /// services, which keep the C callbacks.
    pub(crate) event_sink: Option<EventSink>,
    /// TUN descriptors adopted via `tun.adoptFd`, by inbound
    /// tag. Start uses these instead of the open_tun
    /// callback for the named tag (the host already applied
    /// the TunOptions when it created the descriptor).
    /// Single-use: start consumes the map and stop clears
    /// whatever remains; the host re-adopts per start.
    #[cfg(unix)]
    pub(crate) adopted_tun_fds: HashMap<String, Arc<std::os::fd::OwnedFd>>,
    /// In-flight `with_running_engine` operations (urltest,
    /// provider/rule-set refresh, DNS query, probes): they
    /// run with the service lock dropped, so stop must close
    /// this gate and wait for them to drain before tearing
    /// the runtime/engine down under them (E6).
    pub(crate) running_ops: Arc<RunningOps>,
    /// Host-callback gate of the current engine generation
    /// (installed by ensure_engine). Stop closes it after
    /// teardown so residual work — tasks past the bounded
    /// waits, spawn_blocking, detached threads; TaskTracker
    /// zero is not silence (E7) — can no longer call host
    /// callbacks, the event sink/session, or open_tun with a
    /// user_data the host may have freed at destroy.
    pub(crate) host_gate: Option<Arc<HostGate>>,
}

/// One engine generation's permission to call into the
/// host. Every closure the ffi layer installs into the
/// engine (log/mode/select hooks, event sink, owner finder,
/// local-DNS exchange/lookup, socket protector, open_tun)
/// captures a clone and checks it before invoking the host.
/// Stop closes the gate once teardown finishes; a fresh
/// engine generation gets a fresh gate, so a reload's new
/// callbacks work while the old generation stays muted.
pub(crate) struct HostGate {
    alive: std::sync::atomic::AtomicBool,
}

impl HostGate {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            alive: std::sync::atomic::AtomicBool::new(true),
        })
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn close(&self) {
        self.alive.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Opaque service handle (libbox `CommandServer`).
pub struct SbService {
    pub(crate) inner: Mutex<ServiceInner>,
}

/// Gate + drain counter for `with_running_engine`
/// operations. Stop closes the gate (new operations are
/// refused) and waits, bounded, for the in-flight count to
/// reach zero; start reopens it. The wait is bounded so a
/// wedged operation (e.g. stuck in a host callback) cannot
/// hang stop forever — a timeout is reported, never silent
/// (E7), and the host-callback gate then prevents residual
/// work from calling into the host.
pub(crate) struct RunningOps {
    state: Mutex<RunningOpsState>,
    drained: Condvar,
}

struct RunningOpsState {
    accepting: bool,
    in_flight: usize,
}

/// RAII slot held for the whole operation body.
pub(crate) struct RunningOpGuard(Arc<RunningOps>);

impl Drop for RunningOpGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_flight -= 1;
        if state.in_flight == 0 {
            self.0.drained.notify_all();
        }
    }
}

impl RunningOps {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RunningOpsState {
                accepting: true,
                in_flight: 0,
            }),
            drained: Condvar::new(),
        })
    }

    /// Take an operation slot; `None` once stop has closed
    /// the gate.
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<RunningOpGuard> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.accepting {
            return None;
        }
        state.in_flight += 1;
        Some(RunningOpGuard(self.clone()))
    }

    pub(crate) fn reopen(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accepting = true;
    }

    /// Close the gate without waiting (start-failure
    /// rollback, E20): no operation may acquire a slot
    /// against a service that never reached started state.
    pub(crate) fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accepting = false;
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
    }

    /// Close the gate and wait up to `timeout` for in-flight
    /// operations to drain. `false` = timed out with
    /// operations still running (caller must report it).
    pub(crate) fn close_and_wait(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.accepting = false;
        while state.in_flight > 0 {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, timed_out) = self
                .drained
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = next;
            if timed_out.timed_out() && state.in_flight > 0 {
                return false;
            }
        }
        true
    }
}

/// TunPlatform backed by the host `open_tun` callback: delivers the
/// complete TunOptions as JSON (libbox `TunOptions` fields plus the
/// raw sing-box fields the host may need) and wraps the returned
/// fd as a packet channel.
pub(crate) struct CallbackTunPlatform {
    pub(crate) vpn_start: (::platform::host::VpnStartIntent, u64),
    pub(crate) callbacks: SbPlatformCallbacks,
    /// Generation gate: a residual TUN (re)open after stop
    /// must not call the host open_tun callback (E7).
    pub(crate) host_gate: Option<Arc<HostGate>>,
    /// Descriptors adopted via `tun.adoptFd`, by inbound tag;
    /// these win over the open_tun callback for their tag.
    /// Single-use: open removes the tag, so a TUN reopen
    /// within one start (or any later start, which gets a
    /// fresh platform) can never dup a descriptor the
    /// host may already have closed.
    #[cfg(unix)]
    pub(crate) adopted_tun_fds: Mutex<HashMap<String, Arc<std::os::fd::OwnedFd>>>,
}

/// experimental/libbox/tun.go newTunOptions only exports DNS to the
/// host when automatic routing and DNS are both enabled.
pub(crate) fn effective_dns_address(options: &TunOptions) -> Result<Vec<String>, CoreError> {
    if !options.auto_route || options.effective_dns_mode() == "disabled" {
        return Ok(Vec::new());
    }
    Ok(options
        .dns_servers()?
        .into_iter()
        .map(|a| a.to_string())
        .collect())
}

pub(crate) fn tun_options_json(tag: &str, options: &TunOptions) -> Result<Value, CoreError> {
    use ::platform::tun_routes::RouteTarget;
    // Keep raw prefixes for API 33+ and pass the subtracted ranges separately.
    let target = if cfg!(target_os = "macos") {
        RouteTarget::AppleExtension
    } else {
        RouteTarget::Android
    };
    tun_options_for_host(tag, options, target, options.effective_mtu())
}

fn tun_options_for_host(
    tag: &str,
    options: &TunOptions,
    target: ::platform::tun_routes::RouteTarget,
    effective_mtu: u32,
) -> Result<Value, CoreError> {
    let ranges = ::platform::tun_routes::route_ranges(options, target)?
        .into_iter()
        .map(|(ip, bits)| format!("{ip}/{bits}"))
        .collect::<Vec<_>>();
    let dns_mode = options.effective_dns_mode();
    let http_proxy = options
        .platform
        .as_ref()
        .and_then(|p| p.http_proxy.as_ref())
        .filter(|proxy| proxy.enabled);
    Ok(json!({
        "tag": tag,
        "interface_name": options.interface_name,
        "mtu": options.mtu,
        "effective_mtu": effective_mtu,
        "address": options.address,
        "dns_mode": dns_mode,
        "dns_address": effective_dns_address(options)?,
        "auto_route": options.auto_route,
        "auto_redirect": options.auto_redirect,
        "auto_redirect_input_mark": options.auto_redirect_input_mark,
        "auto_redirect_output_mark": options.auto_redirect_output_mark,
        "auto_redirect_reset_mark": options.auto_redirect_reset_mark,
        "auto_redirect_nfqueue": options.auto_redirect_nfqueue,
        "strict_route": options.strict_route,
        "route_address": options.route_address,
        "route_range": ranges,
        "route_exclude_address": options.route_exclude_address,
        "route_address_set": options.route_address_set,
        "route_exclude_address_set": options.route_exclude_address_set,
        "include_package": options.include_package,
        "exclude_package": options.exclude_package,
        "include_interface": options.include_interface,
        "exclude_interface": options.exclude_interface,
        "include_uid": options.include_uid,
        "exclude_uid": options.exclude_uid,
        "include_android_user": options.include_android_user,
        "include_uid_range": options.include_uid_range,
        "exclude_uid_range": options.exclude_uid_range,
        "iproute2_table_index": options.iproute2_table_index,
        "iproute2_rule_index": options.iproute2_rule_index,
        "stack": options.effective_stack(),
        "udp_timeout": options.udp_timeout,
        "udp_mapping": options.udp_mapping,
        "udp_filtering": options.udp_filtering,
        "udp_nat_max": options.udp_nat_max,
        "http_proxy_enabled": http_proxy.map(|p| p.enabled).unwrap_or(false),
        "http_proxy_server": http_proxy.and_then(|p| p.server.clone()),
        "http_proxy_server_port": http_proxy.and_then(|p| p.server_port),
        "http_proxy_bypass_domain": http_proxy.map(|p| p.bypass_domain.clone()).unwrap_or_default(),
        "http_proxy_match_domain": http_proxy.map(|p| p.match_domain.clone()).unwrap_or_default(),
    }))
}

impl CallbackTunPlatform {
    fn check_vpn_start(&self) -> Result<(), CoreError> {
        let (intent, generation) = self.vpn_start;
        if !intent.is_current(generation) {
            return Err(common::msg("VPN start cancelled during TUN setup"));
        }
        Ok(())
    }
}

impl TunPlatform for CallbackTunPlatform {
    fn handled_fields(&self) -> &'static [&'static str] {
        // Android auto_redirect v1: the host owns the root
        // netfilter installation (official sing-tun runs the
        // whole core as root; here the app process cannot).
        // The kernel exports the fields via tun_options_json
        // and the host either installs via its root helper
        // or logs and falls back to plain TUN. Default off
        // in the client; never silently claim redirect.
        #[cfg(target_os = "android")]
        {
            &[
                "auto_redirect",
                "auto_redirect_input_mark",
                "auto_redirect_output_mark",
                "auto_redirect_reset_mark",
                "auto_redirect_nfqueue",
                "auto_redirect_iproute2_fallback_rule_index",
            ]
        }
        #[cfg(not(target_os = "android"))]
        {
            &[]
        }
    }

    fn validate_tun(&self, tag: &str, options: &TunOptions) -> Result<(), CoreError> {
        // Validate before an adopted descriptor can be removed from its map.
        effective_dns_address(options)?;
        if cfg!(target_os = "android") {
            let fields = [
                (options.iproute2_table_index != 0, "iproute2_table_index"),
                (options.iproute2_rule_index != 0, "iproute2_rule_index"),
                (!options.include_interface.is_empty(), "include_interface"),
                (!options.exclude_interface.is_empty(), "exclude_interface"),
                (!options.include_uid.is_empty(), "include_uid"),
                (!options.exclude_uid.is_empty(), "exclude_uid"),
                (!options.include_uid_range.is_empty(), "include_uid_range"),
                (!options.exclude_uid_range.is_empty(), "exclude_uid_range"),
            ]
            .into_iter()
            .filter_map(|(set, name)| set.then_some(name))
            .collect::<Vec<_>>();
            if !fields.is_empty() {
                return Err(common::msg(format!(
                    "tun inbound {tag}: unsupported by Android VpnService: {}",
                    fields.join(", ")
                )));
            }
        }
        Ok(())
    }

    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        self.open_tun_batched(tag, options, None)
    }

    fn supports_burst_ingress(&self) -> bool {
        true
    }

    fn open_tun_batched(
        &self,
        tag: &str,
        options: &TunOptions,
        bursts: Option<common::inbound::BurstTx>,
    ) -> Result<PacketChannel, CoreError> {
        if let Some(gate) = &self.host_gate {
            if !gate.is_alive() {
                return Err(common::msg(format!(
                    "tun inbound {tag}: service stopped; host open_tun not called"
                )));
            }
        }
        self.check_vpn_start()?;
        #[cfg(unix)]
        if let Some(fd) = self
            .adopted_tun_fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag)
        {
            use std::os::fd::AsRawFd;
            // Single-use: packet_channel_from_fd dups for
            // the TUN pumps, and the adopted descriptor
            // itself drops here. Reusing it at the next
            // start dup'd a dead fd after the host closed
            // its side on stop/revoke.
            return tunnel::tun_shell::packet_channel_from_fd_batched(fd.as_raw_fd(), bursts);
        }
        let open_tun = self.callbacks.open_tun.ok_or_else(|| {
            common::msg(format!(
                "tun inbound {tag}: host did not register an open_tun callback \
                 (libbox PlatformInterface.OpenTun); auto_route/strict_route/package \
                 filters are host-owned and cannot be applied by the kernel alone"
            ))
        })?;
        let tag_c = CString::new(tag).unwrap_or_default();
        let options_c =
            CString::new(tun_options_json(tag, options)?.to_string()).unwrap_or_default();
        let mut fd: i32 = -1;
        // SAFETY: host callback contract; strings live for the call.
        let code = unsafe {
            open_tun(
                self.callbacks.user_data,
                tag_c.as_ptr(),
                options_c.as_ptr(),
                &mut fd,
            )
        };
        if code != 0 || fd < 0 {
            return Err(common::msg(format!(
                "tun inbound {tag}: host open_tun failed (code {code}, fd {fd})"
            )));
        }
        // The host owns this borrowed descriptor. If stop landed
        // inside open_tun, do not dup or close it on the host's behalf.
        self.check_vpn_start()?;
        tunnel::tun_shell::packet_channel_from_fd_batched(fd, bursts)
    }
}

#[cfg(test)]
mod running_ops_tests {
    use super::*;

    /// Adopted TUN descriptors are single-use: the first
    /// open consumes the tag, a second open falls through
    /// to the host callback instead of dup'ing the same
    /// (possibly already closed) descriptor again.
    #[cfg(unix)]
    #[test]
    fn adopted_tun_fd_is_single_use() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let mut adopted = HashMap::new();
        adopted.insert(
            "tun-in".to_string(),
            Arc::new(std::os::fd::OwnedFd::from(file)),
        );
        let platform = CallbackTunPlatform {
            vpn_start: (
                ::platform::host::VpnStartIntent::capture(),
                ::platform::vpn_generation(),
            ),
            callbacks: SbPlatformCallbacks::default(),
            host_gate: None,
            adopted_tun_fds: Mutex::new(adopted),
        };
        let options = TunOptions::default();
        let channel = platform
            .open_tun("tun-in", &options)
            .expect("first open consumes the adopted fd");
        drop(channel);
        assert!(
            platform.adopted_tun_fds.lock().unwrap().is_empty(),
            "adopted fd removed on open"
        );
        let error = platform
            .open_tun("tun-in", &options)
            .err()
            .expect("second open must not reuse the adopted fd")
            .to_string();
        assert!(
            error.contains("open_tun callback"),
            "second open falls through to the host callback: {error}"
        );
    }

    #[test]
    fn gate_refuses_new_ops_and_drains() {
        let ops = RunningOps::new();
        let guard = ops.try_acquire().expect("open gate acquires");
        assert!(
            !ops.close_and_wait(Duration::from_millis(50)),
            "in-flight op blocks drain"
        );
        assert!(ops.try_acquire().is_none(), "closed gate refuses new ops");
        drop(guard);
        assert!(
            ops.close_and_wait(Duration::from_secs(1)),
            "drained after guard drop"
        );
        ops.reopen();
        assert!(ops.try_acquire().is_some(), "reopened gate acquires");
    }
}
