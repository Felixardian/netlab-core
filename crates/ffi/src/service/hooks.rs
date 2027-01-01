#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

/// Default-network facts carried by one `get_interfaces`
/// entry marked `"default": true`. The host marks exactly
/// the interface its default-network monitor selected;
/// without the mark the kernel cannot tell which of
/// several interfaces (Wi-Fi + cellular both up) is the
/// default, so `network_type` stayed unset on cold start
/// (the monitor's first publication is dropped before the
/// native handle exists) and every `network_type` rule
/// missed until the network changed while running.
pub(crate) struct DefaultNetwork {
    pub(crate) name: String,
    pub(crate) index: i32,
    pub(crate) network_type: String,
    pub(crate) metered: Option<bool>,
    pub(crate) constrained: Option<bool>,
}

fn interface_type(value: &Value) -> String {
    match value {
        Value::Number(n) => match n.as_i64() {
            Some(0) => "wifi",
            Some(1) => "cellular",
            Some(2) => "ethernet",
            _ => "other",
        }
        .into(),
        Value::String(t) => common::normalize_network_type(t).unwrap_or_else(|| "other".into()),
        _ => "other".into(),
    }
}

fn interface_ips(interface: &Value, field: &str) -> Vec<std::net::IpAddr> {
    interface[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let text = item.as_str()?;
            text.split('/').next()?.parse().ok()
        })
        .collect()
}

/// `None`: no entry carries a `default` marker (older
/// host) — leave the pushed environment alone.
/// `Some(None)`: markers present, none is the default —
/// the default network is gone, clear the type.
/// `Some(Some(..))`: the marked default interface.
pub(crate) fn default_network_from_interfaces(
    interfaces: &[Value],
) -> Option<Option<DefaultNetwork>> {
    // A successful empty enumeration is different from a failed callback.
    let mut marked = interfaces.is_empty();
    for interface in interfaces {
        match interface.get("default") {
            Some(Value::Bool(true)) => {
                let name = interface["name"].as_str().unwrap_or_default();
                if name.is_empty() {
                    return Some(None);
                }
                let index = match interface.get("index") {
                    None => -1, // legacy host without an index
                    Some(v) => match v.as_i64().and_then(|i| i32::try_from(i).ok()) {
                        Some(index) if index >= 0 => index,
                        _ => return Some(None),
                    },
                };
                return Some(Some(DefaultNetwork {
                    name: name.to_string(),
                    index,
                    network_type: interface_type(&interface["type"]),
                    metered: interface["metered"]
                        .as_bool()
                        .or_else(|| interface["is_expensive"].as_bool()),
                    constrained: interface["constrained"]
                        .as_bool()
                        .or_else(|| interface["is_constrained"].as_bool()),
                }));
            }
            Some(Value::Bool(false)) => marked = true,
            _ => {}
        }
    }
    marked.then_some(None)
}

impl ServiceInner {
    pub(crate) fn install_hooks(&self, engine: &Arc<Engine>, gate: &Arc<HostGate>) {
        let callbacks = self.callbacks;
        // Hub-created services push these as events to
        // subscribed sessions; the platform callbacks' on_*
        // fields are then ignored. Shim-created services
        // (no event sink) keep the C callbacks.
        if let Some(sink) = &self.event_sink {
            let log_sink = sink.clone();
            let log_gate = gate.clone();
            engine
                .logger()
                .set_host_sink(Some(Arc::new(move |level, message| {
                    if log_gate.is_alive() {
                        log_sink("log", json!({"level": level as i32, "message": message}));
                    }
                })));
            let mode_sink = sink.clone();
            let mode_gate = gate.clone();
            engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                if mode_gate.is_alive() {
                    mode_sink("clash_mode", json!({"mode": mode}));
                }
            })));
            let select_sink = sink.clone();
            let select_gate = gate.clone();
            engine.set_select_hook(Some(Arc::new(move |group, member| {
                if select_gate.is_alive() {
                    select_sink("select", json!({"group": group, "member": member}));
                }
            })));
        } else {
            if let Some(on_log) = callbacks.on_log {
                let user_data = callbacks.user_data as usize;
                let log_gate = gate.clone();
                engine
                    .logger()
                    .set_host_sink(Some(Arc::new(move |level, message| {
                        if !log_gate.is_alive() {
                            return;
                        }
                        if let Ok(cmessage) = CString::new(message.replace('\0', " ")) {
                            // SAFETY: host contract (user_data outlives service).
                            unsafe {
                                on_log(user_data as *mut c_void, level as i32, cmessage.as_ptr())
                            };
                        }
                    })));
            }
            if let Some(on_clash_mode) = callbacks.on_clash_mode {
                let user_data = callbacks.user_data as usize;
                let mode_gate = gate.clone();
                engine.set_clash_mode_hook(Some(Arc::new(move |mode| {
                    if !mode_gate.is_alive() {
                        return;
                    }
                    if let Ok(cmode) = CString::new(mode) {
                        // SAFETY: host contract.
                        unsafe { on_clash_mode(user_data as *mut c_void, cmode.as_ptr()) };
                    }
                })));
            }
            if let Some(on_select) = callbacks.on_select {
                let user_data = callbacks.user_data as usize;
                let select_gate = gate.clone();
                engine.set_select_hook(Some(Arc::new(move |group, member| {
                    if !select_gate.is_alive() {
                        return;
                    }
                    if let (Ok(cgroup), Ok(cmember)) = (CString::new(group), CString::new(member)) {
                        // SAFETY: host contract.
                        unsafe {
                            on_select(user_data as *mut c_void, cgroup.as_ptr(), cmember.as_ptr())
                        };
                    }
                })));
            }
        }
        if let Some(find_owner) = callbacks.find_connection_owner {
            let user_data = callbacks.user_data as usize;
            let owner_gate = gate.clone();
            engine.set_owner_finder(Some(Arc::new(
                move |ip_protocol, source, source_port, destination, destination_port| {
                    if !owner_gate.is_alive() {
                        return None;
                    }
                    let source_c = CString::new(source).ok()?;
                    let destination_c = CString::new(destination).ok()?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe {
                            find_owner(
                                user,
                                ip_protocol,
                                source_c.as_ptr(),
                                source_port,
                                destination_c.as_ptr(),
                                destination_port,
                                buf,
                                cap,
                            )
                        }
                    })
                    .ok()??;
                    let value: Value = serde_json::from_str(&text).ok()?;
                    Some(ConnectionOwner {
                        user_id: value["user_id"].as_i64().unwrap_or(-1) as i32,
                        user_name: value["user_name"].as_str().unwrap_or_default().to_string(),
                        process_path: value["process_path"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        package_names: value["package_names"]
                            .as_array()
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                },
            )));
        }
    }

    pub(crate) fn install_local_dns(&self, engine: &Arc<Engine>, gate: &Arc<HostGate>) {
        let callbacks = self.callbacks;
        engine.set_require_local_dns_transport(cfg!(target_os = "android"));
        let Some(raw_fn) = callbacks.local_dns_raw else {
            engine.set_local_dns_transport(None);
            return;
        };
        // SAFETY: host callback contract.
        let raw_code = unsafe { raw_fn(callbacks.user_data) };
        if raw_code < 0 {
            engine.set_local_dns_transport(None);
            return;
        }
        let user_data = callbacks.user_data as usize;
        let exchange_gate = gate.clone();
        let exchange = callbacks.local_dns_exchange.map(|exchange_fn| {
            Arc::new(move |query: &[u8]| -> Result<Vec<u8>, String> {
                // spawn_blocking callers cannot be cancelled;
                // after stop this must not reach the host (E7).
                if !exchange_gate.is_alive() {
                    return Err("service stopped; host local DNS not called".into());
                }
                let mut cap = 4096usize;
                for _ in 0..2 {
                    let mut buf = vec![0u8; cap];
                    let mut out_len = 0usize;
                    // SAFETY: host callback contract; buffers live
                    // for the call.
                    let code = unsafe {
                        exchange_fn(
                            user_data as *mut c_void,
                            query.as_ptr(),
                            query.len(),
                            buf.as_mut_ptr(),
                            buf.len(),
                            &mut out_len,
                        )
                    };
                    match code {
                        0 => {
                            if out_len > buf.len() {
                                return Err(
                                    "LocalDNSTransport exchange returned oversized length".into()
                                );
                            }
                            buf.truncate(out_len);
                            return Ok(buf);
                        }
                        2 if out_len > cap && out_len <= 65535 => cap = out_len,
                        _ => {
                            return Err(format!("LocalDNSTransport exchange failed (code {code})"))
                        }
                    }
                }
                Err("LocalDNSTransport exchange buffer size keeps growing".into())
            }) as common::LocalDnsExchangeFn
        });
        let lookup_gate = gate.clone();
        let lookup = callbacks.local_dns_lookup.map(|lookup_fn| {
            Arc::new(
                move |network: &str, domain: &str| -> Result<Vec<std::net::IpAddr>, String> {
                    if !lookup_gate.is_alive() {
                        return Err("service stopped; host local DNS not called".into());
                    }
                    let network_c =
                        CString::new(network).map_err(|_| "invalid network".to_string())?;
                    let domain_c =
                        CString::new(domain).map_err(|_| "invalid domain".to_string())?;
                    let text = call_buffer_callback(user_data as *mut c_void, |user, buf, cap| {
                        // SAFETY: host callback contract.
                        unsafe { lookup_fn(user, network_c.as_ptr(), domain_c.as_ptr(), buf, cap) }
                    })?
                    .unwrap_or_default();
                    let mut addrs = Vec::new();
                    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        addrs.push(line.parse::<std::net::IpAddr>().map_err(|_| {
                            format!("LocalDNSTransport lookup returned invalid address: {line}")
                        })?);
                    }
                    Ok(addrs)
                },
            ) as common::LocalDnsLookupFn
        });
        engine.set_local_dns_transport(Some(common::LocalDnsTransport {
            raw: raw_code != 0,
            exchange,
            lookup,
        }));
    }

    /// Install this service's protector, remembering the exact
    /// Arc for ownership-aware clearing. With no callback the
    /// slot is left alone: another live service's protector must
    /// not be cleared by this service starting without one.
    pub(crate) fn install_protector(&mut self) {
        self.clear_own_protector();
        if let Some(protect) = self.callbacks.protect_socket {
            let user_data = self.callbacks.user_data as usize;
            // A residual dial may hold this protector Arc past
            // stop (the slot is cleared, clones are not): the
            // gate keeps it from calling the host (E7) and
            // fails closed like a protect failure.
            let gate = self.host_gate.clone();
            let protector: ::platform::SocketProtector = Arc::new(move |fd, destination| {
                if let Some(gate) = &gate {
                    if !gate.is_alive() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("service stopped; host protect_socket not called for fd {fd}"),
                        ));
                    }
                }
                let destination = destination
                    .map(|ip| std::ffi::CString::new(ip.to_string()).unwrap_or_default());
                let destination_ptr = destination
                    .as_ref()
                    .map_or(std::ptr::null(), |text| text.as_ptr());
                // SAFETY: host callback contract; the CString
                // lives for the call.
                let code = unsafe { protect(user_data as *mut c_void, fd, destination_ptr) };
                if code == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("host protect_socket failed for fd {fd} (code {code})"),
                    ))
                }
            });
            ::platform::set_socket_protector(Some(protector.clone()));
            self.installed_protector = Some(protector);
        }
    }

    pub(crate) fn clear_own_protector(&mut self) {
        if let Some(protector) = self.installed_protector.take() {
            ::platform::clear_socket_protector_if(&protector);
        }
    }

    /// Install this service's host storage crypto provider
    /// (native Tailscale identity), remembering the exact
    /// Arc for ownership-aware clearing. Both callbacks must
    /// be present; with either missing the slot is left
    /// alone and a persistent identity on Android fails
    /// explicitly at endpoint preflight. The closure fails
    /// closed once the service stops, like the protector:
    /// residual work must not call the host, and error text
    /// never carries the record bytes.
    pub(crate) fn install_storage_crypto(&mut self) {
        self.clear_own_storage_crypto();
        let (Some(seal), Some(open)) =
            (self.callbacks.tailscale_seal, self.callbacks.tailscale_open)
        else {
            return;
        };
        let user_data = self.callbacks.user_data as usize;
        let gate = self.host_gate.clone();
        let crypto: ::platform::HostStorageCrypto = Arc::new(move |sealing, aad, input| {
            if let Some(gate) = &gate {
                if !gate.is_alive() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "service stopped; host tailscale storage crypto not called",
                    ));
                }
            }
            let call = if sealing { seal } else { open };
            // Identity records are a few KiB; the cap only
            // guards against a host demanding a huge buffer.
            let mut cap = input.len().saturating_add(512);
            for _ in 0..2 {
                let mut buf = vec![0u8; cap];
                let mut out_len = 0usize;
                // SAFETY: host callback contract; buffers live
                // for the call.
                let code = unsafe {
                    call(
                        user_data as *mut c_void,
                        aad.as_ptr(),
                        aad.len(),
                        input.as_ptr(),
                        input.len(),
                        buf.as_mut_ptr(),
                        buf.len(),
                        &mut out_len,
                    )
                };
                match code {
                    0 => {
                        if out_len > buf.len() {
                            buf.fill(0);
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "host tailscale storage crypto returned oversized length",
                            ));
                        }
                        buf.truncate(out_len);
                        return Ok(buf);
                    }
                    2 if out_len > cap && out_len <= 64 * 1024 => {
                        buf.fill(0);
                        cap = out_len;
                    }
                    _ => {
                        buf.fill(0);
                        return Err(std::io::Error::other(format!(
                            "host tailscale storage crypto failed (code {code})"
                        )));
                    }
                }
            }
            Err(std::io::Error::other(
                "host tailscale storage crypto buffer size keeps growing",
            ))
        });
        ::platform::set_host_storage_crypto(Some(crypto.clone()));
        self.installed_storage_crypto = Some(crypto);
    }

    pub(crate) fn clear_own_storage_crypto(&mut self) {
        if let Some(crypto) = self.installed_storage_crypto.take() {
            ::platform::clear_host_storage_crypto_if(&crypto);
        }
    }

    /// Pull wifi state + interface list from the host into the
    /// engine host environment (libbox ReadWIFIState /
    /// GetInterfaces; upstream monitors push instead — the host
    /// calls sbffi_refresh_platform_state on network change, or
    /// sbffi_update_default_interface for the monitor event).
    pub(crate) fn refresh_platform_state_locked(&mut self, engine: &Arc<Engine>) {
        let previous_default = ::platform::default_interface();
        let was_paused = self.network_paused;
        let mut env = self.host_environment.clone();
        let mut wifi_updated = false;
        if let Some(read_wifi) = self.callbacks.read_wifi_state {
            let mut ssid = vec![0u8; 256];
            let mut bssid = vec![0u8; 256];
            // SAFETY: host callback contract.
            let code = unsafe {
                read_wifi(
                    self.callbacks.user_data,
                    ssid.as_mut_ptr() as *mut c_char,
                    ssid.len() as i32,
                    bssid.as_mut_ptr() as *mut c_char,
                    bssid.len() as i32,
                )
            };
            if code == 0 {
                let read = |buf: &[u8]| {
                    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
                    String::from_utf8_lossy(&buf[..end]).to_string()
                };
                wifi_updated = true;
                let ssid = read(&ssid);
                let bssid = read(&bssid);
                env.wifi_ssid = if ssid.is_empty() { None } else { Some(ssid) };
                env.wifi_bssid = if bssid.is_empty() { None } else { Some(bssid) };
            }
        }
        if let Some(get_interfaces) = self.callbacks.get_interfaces {
            if let Ok(Some(text)) =
                call_buffer_callback(self.callbacks.user_data, |user, buf, cap| {
                    // SAFETY: host callback contract.
                    unsafe { get_interfaces(user, buf, cap) }
                })
            {
                if let Ok(Value::Array(mut interfaces)) = serde_json::from_str::<Value>(&text) {
                    // libbox NetworkInterfaces keeps the first occurrence by
                    // name. Project the same snapshot into routing and dialers.
                    let mut names = std::collections::HashSet::new();
                    interfaces.retain(|it| {
                        it["name"]
                            .as_str()
                            .is_some_and(|n| !n.is_empty() && names.insert(n.to_string()))
                    });
                    let current = default_network_from_interfaces(&interfaces);
                    let changed = matches!(&current,Some(Some(d)) if d.name!=previous_default.name || d.index!=previous_default.index || env.network_type.as_ref()!=Some(&d.network_type));
                    if changed {
                        let wifi =
                            wifi_updated.then(|| (env.wifi_ssid.take(), env.wifi_bssid.take()));
                        env.clear_network_fields();
                        if let Some((ssid, bssid)) = wifi {
                            env.wifi_ssid = ssid;
                            env.wifi_bssid = bssid;
                        }
                    }
                    let addresses_reported = interfaces.iter().any(|it| it["addresses"].is_array());
                    env.host_interfaces = interfaces
                        .iter()
                        .map(|it| {
                            (
                                it["name"].as_str().unwrap_or_default().to_string(),
                                interface_type(&it["type"]),
                                interface_ips(it, "addresses"),
                            )
                        })
                        .collect();
                    if addresses_reported {
                        env.interface_addresses = env
                            .host_interfaces
                            .iter()
                            .flat_map(|(_, _, ips)| ips.iter().copied())
                            .collect();
                    }
                    ::platform::set_host_interfaces(
                        env.host_interfaces
                            .iter()
                            .map(|(name, ty, _)| ::platform::HostInterface {
                                name: name.clone(),
                                interface_type: ty.clone(),
                            })
                            .collect(),
                    );
                    match current {
                        Some(Some(default)) => {
                            self.network_paused = false;
                            if default.network_type != "wifi" {
                                env.wifi_ssid = None;
                                env.wifi_bssid = None;
                            }
                            env.network_type = Some(default.network_type);
                            if default.metered.is_some() {
                                env.network_is_expensive = default.metered;
                            }
                            if default.constrained.is_some() {
                                env.network_is_constrained = default.constrained;
                            }
                            if let Some(entry) =
                                interfaces.iter().find(|it| it["name"] == default.name)
                            {
                                if entry["dns_server"].is_array() {
                                    env.dns_servers = interface_ips(entry, "dns_server");
                                }
                                if let Some(domains) = entry["dns_search_domain"].as_array() {
                                    env.dns_search_domains = domains
                                        .iter()
                                        .filter_map(|s| s.as_str().map(str::to_owned))
                                        .collect();
                                }
                            }
                            ::platform::set_default_interface(::platform::DefaultInterface {
                                name: default.name,
                                index: default.index,
                            });
                        }
                        Some(None) => {
                            self.network_paused = true;
                            env.clear_network_fields();
                            ::platform::set_default_interface(
                                ::platform::DefaultInterface::default(),
                            );
                        }
                        None => {}
                    }
                }
            }
        }
        env.normalize_network_types();
        // Same ResetNetwork matrix as the other
        // entrances: type/SSID/BSSID/expensive/
        // constrained, plus the default interface
        // name/index itself (same type+SSID on a
        // different interface is still a switch).
        let network_changed = self.host_environment.network_identity_changed(&env)
            || self.host_environment.interface_addresses != env.interface_addresses
            || self.host_environment.dns_servers != env.dns_servers
            || self.host_environment.dns_search_domains != env.dns_search_domains
            || previous_default != ::platform::default_interface()
            || was_paused != self.network_paused;
        self.host_environment = env.clone();
        engine.set_host_environment(env);
        engine.set_network_paused(self.network_paused);
        // ResetNetwork only while running: the pre-start
        // refresh (cold start) has no connections to close,
        // and its urltest force-recheck would read as a
        // startup speed test, which the user turned off.
        if network_changed && self.started_at.is_some() {
            engine.reset_network();
        }
    }
}

#[cfg(test)]
mod default_network_tests {
    use super::*;

    #[test]
    fn marked_default_interface_yields_network_type() {
        let interfaces = vec![
            json!({"name": "rmnet0", "index": 9, "type": 1, "default": false, "metered": true}),
            json!({"name": "wlan0", "index": 3, "type": 0, "default": true, "metered": false}),
        ];
        let default = default_network_from_interfaces(&interfaces)
            .expect("markers present")
            .expect("one default");
        assert_eq!(default.name, "wlan0");
        assert_eq!(default.index, 3);
        assert_eq!(default.network_type, "wifi");
        assert_eq!(default.metered, Some(false));
    }

    #[test]
    fn string_types_normalize_and_unmarked_hosts_are_left_alone() {
        let cellular = vec![json!({"name": "rmnet0", "type": "cellular", "default": true})];
        assert_eq!(
            default_network_from_interfaces(&cellular)
                .unwrap()
                .unwrap()
                .network_type,
            "cellular"
        );
        // No markers at all: older host, do not touch env.
        let unmarked = vec![json!({"name": "wlan0", "type": 0})];
        assert!(default_network_from_interfaces(&unmarked).is_none());
        // Markers but no default: network gone, clear type.
        let gone = vec![json!({"name": "wlan0", "type": 0, "default": false})];
        assert!(matches!(default_network_from_interfaces(&gone), Some(None)));
    }
}

#[cfg(test)]
mod batch115 {
    use super::*;
    #[test]
    fn explicit_loss_is_authoritative_but_legacy_snapshots_still_work() {
        assert!(matches!(default_network_from_interfaces(&[]), Some(None)));
        for item in [
            json!({"name":"wifi0","index":-1,"default":true}),
            json!({"name":"","index":3,"default":true}),
            json!({"name":"wifi0","index":4294967296_i64,"default":true}),
        ] {
            assert!(matches!(
                default_network_from_interfaces(&[item]),
                Some(None)
            ));
        }
        assert!(default_network_from_interfaces(&[json!({"name":"wifi0"})]).is_none());
        assert_eq!(
            default_network_from_interfaces(&[json!({"name":"wifi0","default":true,"type":0})])
                .unwrap()
                .unwrap()
                .network_type,
            "wifi"
        );
    }
}

#[cfg(test)]
mod batch115_callback {
    use super::*;
    unsafe extern "C" fn protect(_: *mut c_void, fd: i32, addr: *const c_char) -> i32 {
        if fd == 42
            && !addr.is_null()
            && unsafe { std::ffi::CStr::from_ptr(addr) }.to_bytes() == b"192.0.2.2"
        {
            0
        } else {
            -1
        }
    }
    unsafe extern "C" fn snapshot(user: *mut c_void, buf: *mut c_char, cap: i32) -> i32 {
        let bytes = unsafe { &*user.cast::<String>() }.as_bytes();
        if cap > bytes.len() as i32 {
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast(), bytes.len());
                *buf.add(bytes.len()) = 0;
            }
        }
        bytes.len() as i32
    }
    #[test]
    fn enumeration_protect_and_network_switch() {
        let mut data = String::from(
            r#"[{"name":"wifi0","type":0,"index":3,"default":true,"dns_server":["192.0.2.53"],"dns_search_domain":["lab.invalid"],"addresses":["192.0.2.3/24"]},{"name":"wifi0","type":1,"index":4,"addresses":["192.0.2.4/24"]}]"#,
        );
        let callbacks = SbPlatformCallbacks {
            user_data: std::ptr::addr_of_mut!(data).cast(),
            get_interfaces: Some(snapshot),
            protect_socket: Some(protect),
            ..Default::default()
        };
        let ptr = unsafe { impl_service_create(c"{}".as_ptr(), &callbacks, std::ptr::null_mut()) };
        assert!(!ptr.is_null());
        // Unstarted private service. No real descriptor or socket is used.
        let svc = unsafe { Box::from_raw(ptr) };
        let ptr = std::ptr::from_ref(svc.as_ref()).cast_mut();
        let engine = Engine::new(option::parse("{}").unwrap());
        {
            let mut i = svc.inner.lock().unwrap();
            i.host_gate = Some(HostGate::new());
            i.install_protector();
            let hook = ::platform::socket_protector().unwrap();
            hook(42, Some("192.0.2.2".parse().unwrap())).unwrap();
            assert_eq!(
                hook(43, None).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            i.host_gate.as_ref().unwrap().close();
            assert!(hook(42, Some("192.0.2.2".parse().unwrap())).is_err());
            i.clear_own_protector();
            i.refresh_platform_state_locked(&engine);
            assert_eq!(::platform::host_interfaces().len(), 1);
            assert_eq!(i.host_environment.interface_addresses.len(), 1);
            assert_eq!(i.host_environment.host_interfaces.len(), 1);
            assert_eq!(i.host_environment.dns_servers[0].to_string(), "192.0.2.53");
            assert_eq!(i.host_environment.dns_search_domains, ["lab.invalid"]);
            i.host_environment.wifi_ssid = Some("lab".into());
            i.host_environment.wifi_bssid = Some("02:00:00:00:00:01".into());
            i.host_environment.network_is_constrained = Some(true);
        }
        let update = |name: &std::ffi::CStr, index, ty| unsafe {
            impl_update_default_interface(ptr, name.as_ptr(), index, ty, 1, 0, std::ptr::null_mut())
        };
        assert_eq!(update(c"cell0", 7, 1), SBFFI_OK);
        assert_eq!(update(c"cell0", 7, 1), SBFFI_OK);
        {
            let i = svc.inner.lock().unwrap();
            assert!(
                i.host_environment.wifi_ssid.is_none() && i.host_environment.wifi_bssid.is_none()
            );
            assert_eq!(i.host_environment.network_type.as_deref(), Some("cellular"));
            assert!(i.host_environment.interface_addresses.is_empty());
            assert!(i.host_environment.dns_servers.is_empty());
        }
        assert_eq!(update(c"", -1, 3), SBFFI_OK);
        assert!(svc.inner.lock().unwrap().network_paused);
        assert_eq!(::platform::default_interface().index, -1);
        data.clear();
        data.push_str(r#"[{"name":"wifi1","type":"wifi","index":8,"default":true,"addresses":["198.51.100.1/24"]}]"#);
        let mut i = svc.inner.lock().unwrap();
        i.refresh_platform_state_locked(&engine);
        assert!(!i.network_paused);
        assert_eq!(i.host_environment.network_type.as_deref(), Some("wifi"));
        assert_eq!(
            i.host_environment.interface_addresses[0].to_string(),
            "198.51.100.1"
        );
        data.clear();
        data.push_str("[]");
        i.refresh_platform_state_locked(&engine);
        assert!(i.network_paused);
        assert!(i.host_environment.interface_addresses.is_empty());
        assert!(i.host_environment.host_interfaces.is_empty());
        assert_eq!(::platform::default_interface().index, -1);
    }
}
