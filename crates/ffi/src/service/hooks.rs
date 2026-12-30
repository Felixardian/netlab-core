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

/// `None`: no entry carries a `default` marker (older
/// host) — leave the pushed environment alone.
/// `Some(None)`: markers present, none is the default —
/// the default network is gone, clear the type.
/// `Some(Some(..))`: the marked default interface.
pub(crate) fn default_network_from_interfaces(
    interfaces: &[Value],
) -> Option<Option<DefaultNetwork>> {
    let mut marked = false;
    for interface in interfaces {
        match interface.get("default") {
            Some(Value::Bool(true)) => {
                let network_type = match &interface["type"] {
                    Value::String(text) => {
                        common::normalize_network_type(text).unwrap_or_else(|| "other".into())
                    }
                    Value::Number(n) => match n.as_i64() {
                        Some(0) => "wifi".into(),
                        Some(1) => "cellular".into(),
                        Some(2) => "ethernet".into(),
                        _ => "other".into(),
                    },
                    _ => "other".into(),
                };
                return Some(Some(DefaultNetwork {
                    name: interface["name"].as_str().unwrap_or_default().to_string(),
                    index: interface["index"]
                        .as_i64()
                        .and_then(|v| i32::try_from(v).ok())
                        .unwrap_or(-1),
                    network_type,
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

    /// Pull wifi state + interface list from the host into the
    /// engine host environment (libbox ReadWIFIState /
    /// GetInterfaces; upstream monitors push instead — the host
    /// calls sbffi_refresh_platform_state on network change, or
    /// sbffi_update_default_interface for the monitor event).
    pub(crate) fn refresh_platform_state_locked(&mut self, engine: &Arc<Engine>) {
        let previous_default = ::platform::default_interface();
        let was_paused = self.network_paused;
        let mut env = self.host_environment.clone();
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
                if let Ok(Value::Array(interfaces)) = serde_json::from_str::<Value>(&text) {
                    let mut addresses = Vec::new();
                    let mut addresses_reported = false;
                    for interface in &interfaces {
                        if let Some(items) = interface["addresses"].as_array() {
                            addresses_reported = true;
                            for item in items {
                                if let Some(text) = item.as_str() {
                                    let ip_text = text.split('/').next().unwrap_or(text);
                                    if let Ok(ip) = ip_text.parse() {
                                        addresses.push(ip);
                                    }
                                }
                            }
                        }
                    }
                    // Replace (not only extend): addresses
                    // from the previous network must not
                    // linger after a switch. Hosts that omit
                    // the field entirely leave the pushed
                    // values alone.
                    if addresses_reported {
                        env.interface_addresses = addresses;
                    }
                    let host_interfaces: Vec<::platform::HostInterface> = interfaces
                        .iter()
                        .filter_map(|interface| {
                            let name = interface["name"].as_str()?.to_string();
                            let interface_type = match &interface["type"] {
                                Value::String(text) => common::normalize_network_type(text)
                                    .unwrap_or_else(|| "other".into()),
                                Value::Number(n) => match n.as_i64() {
                                    Some(0) => "wifi".into(),
                                    Some(1) => "cellular".into(),
                                    Some(2) => "ethernet".into(),
                                    _ => "other".into(),
                                },
                                _ => "other".into(),
                            };
                            Some(::platform::HostInterface {
                                name,
                                interface_type,
                            })
                        })
                        .collect();
                    // Always replace the slot, empty
                    // included: a stale interface list from
                    // the previous network must not survive.
                    ::platform::set_host_interfaces(host_interfaces);
                    // Cold start: the monitor's first
                    // default-interface publication happens
                    // before the native handle exists and is
                    // dropped host-side, so derive
                    // network_type from the marked default
                    // interface here — refresh runs before
                    // engine start, so the first dial already
                    // matches network_type rules.
                    match default_network_from_interfaces(&interfaces) {
                        Some(Some(default)) if default.index >= 0 || !default.name.is_empty() => {
                            self.network_paused = false;
                            env.network_type = Some(default.network_type);
                            if let Some(metered) = default.metered {
                                env.network_is_expensive = Some(metered);
                            }
                            if let Some(constrained) = default.constrained {
                                env.network_is_constrained = Some(constrained);
                            }
                            if !default.name.is_empty() {
                                ::platform::set_default_interface(::platform::DefaultInterface {
                                    name: default.name,
                                    index: default.index,
                                });
                            }
                        }
                        Some(_) => {
                            // Markers present but no default
                            // (or index -1/none): the default
                            // network is gone — clear the
                            // identity and pause work until wake.
                            self.network_paused = true;
                            env.network_type = None;
                            env.network_is_expensive = None;
                            env.network_is_constrained = None;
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
