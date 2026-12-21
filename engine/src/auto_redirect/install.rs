// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Install / state / DNS native
// ----------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend {
    Nftables,
    Iptables,
}

pub struct RedirectState {
    pub(crate) options: TunOptions,
    pub(crate) name: String,
    pub(crate) table: i64,
    pub(crate) rule_start: i64,
    pub(crate) backend: Backend,
    pub(crate) nfqueue: Mutex<Option<NfqueueHandler>>,
    pub(crate) addresses: Mutex<RouteAddresses>,
    pub(crate) local: Mutex<(Vec<String>, Vec<String>)>,
    pub(crate) stop_monitor: Arc<AtomicBool>,
    /// State-wait signal for the monitor thread: close()
    /// sets it and notifies, so the thread wakes on stop
    /// instead of after a fixed sleep.
    pub(crate) stop_signal: Arc<(Mutex<bool>, std::sync::Condvar)>,
    pub(crate) netns: bool,
}

impl RedirectState {
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Live route_*_set update (UpdateRouteAddressSet).
    pub fn update_sets(&self, context: &AutoRedirectContext) -> Result<(), CoreError> {
        let addresses = route_addresses(&self.options, context);
        match self.backend {
            Backend::Nftables => {
                let (include4, include6) = split_family(&addresses.include);
                let (exclude4, exclude6) = split_family(&addresses.exclude);
                if addresses.has_include {
                    nft_set_update("inet4_route_address_set", &include4)?;
                    nft_set_update("inet6_route_address_set", &include6)?;
                }
                if addresses.has_exclude {
                    nft_set_update("inet4_route_exclude_address_set", &exclude4)?;
                    nft_set_update("inet6_route_exclude_address_set", &exclude6)?;
                }
            }
            Backend::Iptables => {
                if let Some(handler) = self.nfqueue.lock().unwrap().as_ref() {
                    *handler.filter.write().unwrap() = AddressFilter::build(&addresses);
                }
            }
        }
        *self.addresses.lock().unwrap() = addresses;
        Ok(())
    }

    pub fn close(&self) {
        self.stop_monitor.store(true, Ordering::Relaxed);
        {
            let (lock, signal) = &*self.stop_signal;
            *lock.lock().unwrap() = true;
            signal.notify_all();
        }
        // Rules first (queue bypass covers packets in
        // flight), then unbind the queue.
        match self.backend {
            Backend::Nftables => {
                let _ = run("nft", &["delete", "table", "inet", "sing-box"], None);
                if !self.netns {
                    docker_nft_reconcile(&self.name, true);
                }
            }
            Backend::Iptables => {
                iptables_cleanup();
                if !self.netns {
                    docker_iptables_reconcile(&self.name, true);
                }
            }
        }
        remove_fwmark_rules(&self.options, self.table, self.rule_start);
        if let Some(mut handler) = self.nfqueue.lock().unwrap().take() {
            handler.close();
        }
    }
}

impl Drop for RedirectState {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) fn fwmark_priorities(options: &TunOptions, rule_start: i64) -> (i64, i64) {
    // (input, output-goto) priorities. The configured
    // fallback index replaces the input rule priority
    // (existing behavior); output goto sits just above it.
    let input = if options.auto_redirect_iproute2_fallback_rule_index != 0 {
        options.auto_redirect_iproute2_fallback_rule_index
    } else {
        rule_start - 1
    };
    (input, input - 1)
}

pub(crate) fn install_fwmark_rules(
    options: &TunOptions,
    table: i64,
    rule_start: i64,
) -> Result<(), CoreError> {
    let (input_mark, output_mark, _) = effective_marks(options);
    let (input_priority, output_priority) = fwmark_priorities(options, rule_start);
    let nop = rule_start + 10;
    for family in ["-4", "-6"] {
        // Bypass/output-marked traffic skips the tun rules
        // entirely (true kernel bypass): goto the nop rule,
        // then main-table routing decides.
        run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                &output_priority.to_string(),
                "fwmark",
                &format!("{output_mark:#x}"),
                "goto",
                &nop.to_string(),
            ],
            None,
        )?;
        run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                &input_priority.to_string(),
                "fwmark",
                &format!("{input_mark:#x}"),
                "table",
                &table.to_string(),
            ],
            None,
        )?;
    }
    Ok(())
}

pub(crate) fn remove_fwmark_rules(options: &TunOptions, table: i64, rule_start: i64) {
    let (input_mark, output_mark, _) = effective_marks(options);
    let (input_priority, output_priority) = fwmark_priorities(options, rule_start);
    let nop = rule_start + 10;
    for family in ["-4", "-6"] {
        ip_best_effort(&[
            family,
            "rule",
            "del",
            "priority",
            &output_priority.to_string(),
            "fwmark",
            &format!("{output_mark:#x}"),
            "goto",
            &nop.to_string(),
        ]);
        ip_best_effort(&[
            family,
            "rule",
            "del",
            "priority",
            &input_priority.to_string(),
            "fwmark",
            &format!("{input_mark:#x}"),
            "table",
            &table.to_string(),
        ]);
    }
}

/// Install auto_redirect: nfqueue handler first (queue rules
/// bypass until bound), then netfilter + fwmark rules.
/// Backend: nftables unless DISABLE_NFTABLES or the nft
/// probe fails and iptables exists (initializeBackend).
pub fn install(
    options: &TunOptions,
    name: &str,
    table: i64,
    rule_start: i64,
    port: u16,
    context: &AutoRedirectContext,
    tag: &str,
) -> Result<Arc<RedirectState>, CoreError> {
    let judge = context.judge.clone().ok_or_else(|| {
        msg("linux tun auto_redirect: judge callback not set (engine must provide JudgeFlow)")
    })?;
    let disable_nftables = std::env::var("DISABLE_NFTABLES")
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "True"))
        .unwrap_or(false);
    let addresses = route_addresses(options, context);
    let local = local_addresses(name);
    let mut backend = if disable_nftables {
        Backend::Iptables
    } else {
        Backend::Nftables
    };
    if backend == Backend::Nftables {
        let ruleset = render_nft(options, name, port, context, &local);
        let probe = run("nft", &["-c", "-f", "-"], Some(&ruleset));
        if let Err(error) = probe {
            if options.netns.is_some() || options.exclude_mptcp {
                return Err(msg(format!(
                    "auto_redirect: missing nftables support: {error}"
                )));
            }
            if run_ok("iptables", &["-w", "-t", "nat", "-S"]) {
                if let Some(logger) = &context.logger {
                    logger.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("inbound", "tun", tag),
                        format!(
                            "auto_redirect: nftables not available, fallback to iptables: {error}"
                        ),
                    );
                }
                backend = Backend::Iptables;
            } else {
                return Err(error);
            }
        }
    }
    if backend == Backend::Iptables {
        if options.exclude_mptcp {
            return Err(msg("exclude_mptcp requires nftables"));
        }
        if options.netns.is_some() {
            return Err(msg("auto_redirect in network namespace requires nftables"));
        }
        let enable4 = options.address.iter().any(|a| !a.contains(':'));
        let enable6 = options.address.iter().any(|a| a.contains(':'));
        if enable4 && !run_ok("iptables", &["-w", "-t", "nat", "-S"]) {
            return Err(msg("auto_redirect: iptables is required"));
        }
        if enable6 && !run_ok("ip6tables", &["-w", "-t", "nat", "-S"]) {
            return Err(msg("auto_redirect: ip6tables is required"));
        }
    }
    // Forwarding for forwarded (gateway) traffic
    // (enableForwarding; best-effort sysctls).
    if options.address.iter().any(|a| !a.contains(':')) {
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    }
    if options.address.iter().any(|a| a.contains(':')) {
        overrule_accept_ra();
        let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    }
    let dns_rewrite = if backend == Backend::Iptables && dns_mode(options) == "hijack" {
        Some(dns_servers(options))
    } else {
        None
    };
    let tun_prefixes: Vec<(IpAddr, u8)> = options
        .address
        .iter()
        .filter_map(|text| {
            let (addr, bits) = text.split_once('/')?;
            Some((addr.parse().ok()?, bits.parse().ok()?))
        })
        .collect();
    let handler = NfqueueHandler::start(
        effective_nfqueue(options),
        effective_marks(options),
        judge,
        tag.to_string(),
        backend == Backend::Iptables,
        dns_rewrite,
        &addresses,
        tun_prefixes,
    )?;
    let state = Arc::new(RedirectState {
        options: options.clone(),
        name: name.to_string(),
        table,
        rule_start,
        backend,
        nfqueue: Mutex::new(Some(handler)),
        addresses: Mutex::new(addresses),
        local: Mutex::new(local),
        stop_monitor: Arc::new(AtomicBool::new(false)),
        stop_signal: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
        netns: options.netns.is_some(),
    });
    let setup = (|| -> Result<(), CoreError> {
        match backend {
            Backend::Nftables => {
                let _ = run("nft", &["delete", "table", "inet", "sing-box"], None);
                let local = state.local.lock().unwrap().clone();
                run(
                    "nft",
                    &["-f", "-"],
                    Some(&render_nft(options, name, port, context, &local)),
                )?;
                if !state.netns {
                    docker_nft_reconcile(name, false);
                }
            }
            Backend::Iptables => {
                iptables_install(options, name, port, context)?;
                if !state.netns {
                    docker_iptables_reconcile(name, false);
                }
            }
        }
        install_fwmark_rules(options, table, rule_start)
    })();
    if let Err(error) = setup {
        state.close();
        return Err(error);
    }
    // Monitor: Docker DOCKER-USER + local-address set
    // reconcile (poll instead of nftables monitor).
    {
        let weak = Arc::downgrade(&state);
        let stop_signal = state.stop_signal.clone();
        std::thread::spawn(move || loop {
            // 5s reconcile cadence, waited on the stop signal
            // so close() wakes the thread at once instead of
            // after a fixed sleep.
            {
                let (lock, signal) = &*stop_signal;
                let stopped = lock.lock().unwrap();
                let (stopped, _) = signal
                    .wait_timeout_while(stopped, std::time::Duration::from_secs(5), |stopped| {
                        !*stopped
                    })
                    .unwrap();
                if *stopped {
                    break;
                }
            }
            let Some(state) = weak.upgrade() else {
                break;
            };
            if !state.netns {
                match state.backend {
                    Backend::Nftables => docker_nft_reconcile(&state.name, false),
                    Backend::Iptables => docker_iptables_reconcile(&state.name, false),
                }
            }
            if state.backend == Backend::Nftables {
                let current = local_addresses(&state.name);
                let mut stored = state.local.lock().unwrap();
                if *stored != current {
                    let _ = nft_set_update("inet4_local_address_set", &current.0);
                    let _ = nft_set_update("inet6_local_address_set", &current.1);
                    *stored = current;
                }
            }
        });
    }
    if let Some(logger) = &context.logger {
        logger.log_tagged(
            common::LogLevel::Info,
            &common::instance_log_tag("inbound", "tun", tag),
            format!(
                "auto_redirect: backend={backend:?} mark_mode={} nfqueue={} port={port}",
                !options.auto_redirect_disable_mark_mode,
                effective_nfqueue(options)
            ),
        );
    }
    Ok(state)
}

pub(crate) fn overrule_accept_ra() {
    if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
        for entry in entries.flatten() {
            if entry.file_name() == "all" {
                continue;
            }
            let path = entry.path().join("accept_ra");
            if std::fs::read_to_string(&path)
                .map(|content| content.trim() == "1")
                .unwrap_or(false)
            {
                let _ = std::fs::write(&path, "2");
            }
        }
    }
}

/// DNS native/hijack system-resolver setup
/// (`setSearchDomainForSystemdResolved`): point
/// systemd-resolved at the tun DNS servers for all domains.
/// No resolvectl = no-op, as upstream. Native mode differs
/// from hijack only in interception: native relies on this
/// resolver takeover, hijack additionally DNATs port 53.
pub fn dns_resolved_setup(options: &TunOptions, name: &str) {
    if dns_mode(options) == "disabled" || options.netns.is_some() {
        return;
    }
    if !run_ok("resolvectl", &["--version"])
        && Command::new("resolvectl")
            .arg("--version")
            .output()
            .is_err()
    {
        return;
    }
    let (dns4, dns6) = dns_servers(options);
    let servers: Vec<String> = [dns4, dns6]
        .into_iter()
        .flatten()
        .map(|addr| addr.to_string())
        .collect();
    if servers.is_empty() {
        return;
    }
    let name = name.to_string();
    std::thread::spawn(move || {
        let _ = run("resolvectl", &["dnsovertls", &name, "no"], None);
        let _ = run("resolvectl", &["domain", &name, "~."], None);
        let _ = run("resolvectl", &["default-route", &name, "true"], None);
        let mut args: Vec<&str> = vec!["dns", &name];
        args.extend(servers.iter().map(|s| s.as_str()));
        let _ = run("resolvectl", &args, None);
    });
}

pub fn dns_resolved_teardown(options: &TunOptions, name: &str) {
    if dns_mode(options) == "disabled" || options.netns.is_some() {
        return;
    }
    let _ = run("resolvectl", &["revert", name], None);
}
