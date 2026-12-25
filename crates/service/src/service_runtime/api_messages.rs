// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- api server streaming (`daemon/started_service.go`
// Subscribe* + `service/api/web_bridge_websocket.go`) ----
//
// The Go daemon pushes from observers (log/groups/clash-mode/
// connection event channels). This runtime has no observer
// plumbing in the engine, so producers poll the same state
// the observers would report (250ms, the official
// groupsPushMinInterval) and send only on change; the wire
// messages and their ordering follow the official code.
// Deviations: Status.goroutines reports the OS thread
// count (NumGoroutine equivalent, as clash/observability
// already do); SubscribeServiceStatus only ever reports
// STARTED (the api service only serves once started).

pub(crate) const GRPC_NOT_FOUND: i32 = 5;

/// Methods whose response is a server stream (started_service.proto).
pub(crate) fn api_is_streaming_method(method: &str) -> bool {
    method.starts_with("Subscribe")
        || matches!(
            method,
            "StartNetworkQualityTest"
                | "StartSTUNTest"
                | "StartTailscalePing"
                | "StartTailscaleSSHSession"
                | "SendTaildropFiles"
                | "DownloadTaildropFile"
                | "ProvideUSBDevices"
                | "Watch"
        )
}

pub(crate) fn log_level_proto(level: LogLevel) -> i32 {
    // daemon LogLevel enum: PANIC0 FATAL1 ERROR2 WARN3 INFO4
    // DEBUG5 TRACE6.
    match level {
        LogLevel::Panic => 0,
        LogLevel::Fatal => 1,
        LogLevel::Error => 2,
        LogLevel::Warn => 3,
        LogLevel::Info => 4,
        LogLevel::Debug => 5,
        LogLevel::Trace => 6,
    }
}

/// constant/proxy.go type names for Group/GroupItem.type.
pub(crate) fn api_outbound_type(engine: &ServiceManager, tag: &str) -> Option<&'static str> {
    if let Some(endpoint) = engine.host().endpoint_clone(tag) {
        return Some(endpoint.type_name());
    }
    Some(match engine.host().kind_clone(tag)? {
        common::OutboundKind::Direct { .. } => "direct",
        common::OutboundKind::Block => "block",
        common::OutboundKind::Pass => "pass",
        common::OutboundKind::Socks { .. } => "socks",
        common::OutboundKind::Selector { .. } => "selector",
        common::OutboundKind::UrlTest { .. } => "urltest",
        common::OutboundKind::LoadBalance { .. } => "loadbalance",
        common::OutboundKind::Shadowsocks { .. } => "shadowsocks",
        common::OutboundKind::Vless { .. } => "vless",
        common::OutboundKind::Vmess { .. } => "vmess",
        common::OutboundKind::Trojan { .. } => "trojan",
        common::OutboundKind::AnyTls { .. } => "anytls",
        common::OutboundKind::ShadowTls { .. } => "shadowtls",
        common::OutboundKind::Hysteria2 { .. } => "hysteria2",
        common::OutboundKind::Tuic { .. } => "tuic",
        common::OutboundKind::Ssh { .. } => "ssh",
        common::OutboundKind::Http { .. } => "http",
        common::OutboundKind::Naive { .. } => "naive",
        common::OutboundKind::Snell { .. } => "snell",
        common::OutboundKind::Hysteria { .. } => "hysteria",
        common::OutboundKind::Cns { .. } => "cns",
        common::OutboundKind::Tor { .. } => "tor",
        common::OutboundKind::Bridge { .. } => "bridge",
        common::OutboundKind::Tailcat(_) => "tailcat",
    })
}

pub(crate) fn api_all_outbound_tags(engine: &ServiceManager) -> Vec<String> {
    let mut tags: Vec<String> = engine
        .options
        .outbounds
        .iter()
        .map(|o| o.tag.clone())
        .collect();
    let mut dynamic: Vec<String> = engine.host().dynamic_outbound_tags();
    dynamic.sort();
    tags.extend(dynamic);
    tags
}

pub(crate) fn api_member_delay(engine: &ServiceManager, group: &str, tag: &str) -> Option<u16> {
    engine
        .host()
        .manual_delays(group)
        .get(tag)
        .copied()
        .or_else(|| engine.host().urltest_latencies(group).get(tag).copied())
        .or_else(|| engine.host().loadbalance_latencies(group).get(tag).copied())
}

pub(crate) fn api_group_item(
    engine: &ServiceManager,
    delay: Option<u16>,
    tag: &str,
) -> Option<Vec<u8>> {
    use proto_wire as pw;
    let type_name = api_outbound_type(engine, tag)?;
    let mut item = Vec::new();
    pw::string(&mut item, 1, tag);
    pw::string(&mut item, 2, type_name);
    // daemon readGroups: urlTestTime (3) is
    // history.Time.Unix() (seconds), urlTestDelay (4) the
    // recorded delay; both only with a history entry. The
    // history store keys by real tag; fall back to the
    // member tag like proxyInfo does.
    let real = engine.host().real_tag(tag);
    let entry = if real.is_empty() {
        None
    } else {
        engine.host().urltest_history_entry(&real)
    }
    .or_else(|| engine.host().urltest_history_entry(tag));
    if let Some(Some((unix_ms, history_delay))) = entry {
        pw::int64(&mut item, 3, unix_ms / 1000);
        pw::int32(&mut item, 4, history_delay as i32);
    } else if let Some(delay) = delay {
        pw::int32(&mut item, 4, delay as i32);
    }
    Some(item)
}

/// Delay per member tag across all groups (first group wins).
pub(crate) fn api_all_delays(engine: &ServiceManager) -> HashMap<String, u16> {
    let mut delays = HashMap::new();
    for group in api_all_outbound_tags(engine) {
        for (tag, delay) in engine
            .host()
            .manual_delays(&group)
            .into_iter()
            .chain(engine.host().urltest_latencies(&group))
            .chain(engine.host().loadbalance_latencies(&group))
        {
            delays.entry(tag).or_insert(delay);
        }
    }
    delays
}

pub(crate) fn api_group_expand_map() -> &'static Mutex<HashMap<(usize, String), bool>> {
    static MAP: std::sync::OnceLock<Mutex<HashMap<(usize, String), bool>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn api_groups_message(engine: &ServiceManager) -> Vec<u8> {
    use proto_wire as pw;
    // daemon readGroups: groups with no resolvable items are
    // skipped; selectable only for selector.
    let mut out = Vec::new();
    for tag in api_all_outbound_tags(engine) {
        let kind = engine.host().kind_clone(&tag);
        let (selectable, selected) = match &kind {
            Some(common::OutboundKind::Selector { default, .. }) => {
                let members = engine.host().group_members(&tag);
                let selected = engine
                    .host()
                    .selection(&tag)
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned())
                    .unwrap_or_default();
                (true, selected)
            }
            Some(common::OutboundKind::UrlTest { .. }) => (
                false,
                engine
                    .host()
                    .urltest_selected(&tag)
                    .or_else(|| engine.host().group_members(&tag).first().cloned())
                    .unwrap_or_default(),
            ),
            Some(common::OutboundKind::LoadBalance { .. }) => (
                false,
                engine
                    .host()
                    .group_members(&tag)
                    .first()
                    .cloned()
                    .unwrap_or_default(),
            ),
            _ => continue,
        };
        let items: Vec<Vec<u8>> = engine
            .host()
            .group_members(&tag)
            .iter()
            .filter_map(|member| {
                api_group_item(engine, api_member_delay(engine, &tag, member), member)
            })
            .collect();
        if items.is_empty() {
            continue;
        }
        let mut group = Vec::new();
        pw::string(&mut group, 1, &tag);
        pw::string(
            &mut group,
            2,
            api_outbound_type(engine, &tag).unwrap_or_default(),
        );
        pw::boolean(&mut group, 3, selectable);
        pw::string(&mut group, 4, &selected);
        let expand = api_group_expand_map()
            .lock()
            .unwrap()
            .get(&(engine as *const ServiceManager as usize, tag.clone()))
            .copied()
            .or_else(|| engine.load_group_expand(&tag))
            .unwrap_or(false);
        pw::boolean(&mut group, 5, expand);
        for item in items {
            pw::message(&mut group, 6, &item);
        }
        pw::message(&mut out, 1, &group);
    }
    out
}

pub(crate) fn api_outbounds_message(engine: &ServiceManager) -> Vec<u8> {
    use proto_wire as pw;
    // daemon SubscribeOutbounds: outbounds then endpoints.
    let delays = api_all_delays(engine);
    let mut out = Vec::new();
    for tag in api_all_outbound_tags(engine) {
        if let Some(item) = api_group_item(engine, delays.get(&tag).copied(), &tag) {
            pw::message(&mut out, 1, &item);
        }
    }
    for endpoint in &engine.options.endpoints {
        if let Some(item) =
            api_group_item(engine, delays.get(&endpoint.tag).copied(), &endpoint.tag)
        {
            pw::message(&mut out, 1, &item);
        }
    }
    let mut dynamic_tags: Vec<String> = engine.host().dynamic_endpoint_tags();
    dynamic_tags.sort();
    for tag in dynamic_tags {
        if let Some(item) = api_group_item(engine, delays.get(&tag).copied(), &tag) {
            pw::message(&mut out, 1, &item);
        }
    }
    out
}

pub(crate) fn api_status_message(engine: &ServiceManager, uplink: i64, downlink: i64) -> Vec<u8> {
    use proto_wire as pw;
    // daemon readStatus + SubscribeStatus delta accounting.
    let (up_total, down_total) = engine.traffic_totals();
    let connections = engine.host().connection_count() as i32;
    let mut out = Vec::new();
    pw::uint64(&mut out, 1, process_rss_bytes().unwrap_or(0));
    // goroutines (2): OS thread count, the NumGoroutine
    // equivalent clash/observability/v2ray already report.
    pw::int32(&mut out, 2, crate::services::process_thread_count() as i32);
    pw::int32(&mut out, 3, connections);
    pw::int32(&mut out, 4, connections);
    pw::boolean(&mut out, 5, true);
    pw::int64(&mut out, 6, uplink);
    pw::int64(&mut out, 7, downlink);
    pw::int64(&mut out, 8, up_total as i64);
    pw::int64(&mut out, 9, down_total as i64);
    out
}

pub(crate) fn api_connection_proto(
    engine: &ServiceManager,
    info: &adapter::ConnectionInfo,
) -> Vec<u8> {
    use proto_wire as pw;
    // daemon buildConnectionProto; fields this runtime does
    // not track (protocol/user/rule/processInfo) stay empty.
    let mut out = Vec::new();
    pw::string(&mut out, 1, &info.id);
    pw::string(&mut out, 2, &info.inbound);
    if let Some(inbound) = engine
        .options
        .inbounds
        .iter()
        .find(|i| i.tag == info.inbound)
    {
        pw::string(&mut out, 3, inbound.type_name());
    }
    let ip_version = if info.host.parse::<std::net::Ipv6Addr>().is_ok() {
        6
    } else if info.host.parse::<std::net::Ipv4Addr>().is_ok() {
        4
    } else {
        0
    };
    pw::int32(&mut out, 4, ip_version);
    pw::string(&mut out, 5, &info.network);
    pw::string(&mut out, 6, info.source.as_deref().unwrap_or_default());
    let destination = if info.host.contains(':') && !info.host.starts_with('[') {
        format!("[{}]:{}", info.host, info.destination_port)
    } else {
        format!("{}:{}", info.host, info.destination_port)
    };
    pw::string(&mut out, 7, &destination);
    if ip_version == 0 {
        pw::string(&mut out, 8, &info.host);
    }
    pw::int64(&mut out, 12, info.start_unix as i64 * 1000);
    pw::int64(&mut out, 16, info.upload.load(Ordering::Relaxed) as i64);
    pw::int64(&mut out, 17, info.download.load(Ordering::Relaxed) as i64);
    pw::string(&mut out, 19, &info.outbound);
    if let Some(type_name) = api_outbound_type(engine, &info.outbound) {
        pw::string(&mut out, 20, type_name);
    }
    pw::string(&mut out, 21, &info.outbound);
    out
}

pub(crate) struct ApiConnSnapshot {
    pub(crate) uplink: i64,
    pub(crate) downlink: i64,
    pub(crate) had_traffic: bool,
    pub(crate) info: Arc<adapter::ConnectionInfo>,
}

pub(crate) fn api_connection_event(
    event_type: i32,
    id: &str,
    connection: Option<&[u8]>,
    uplink_delta: i64,
    downlink_delta: i64,
    closed_at_ms: i64,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut event = Vec::new();
    pw::int32(&mut event, 1, event_type);
    pw::string(&mut event, 2, id);
    if let Some(connection) = connection {
        pw::message(&mut event, 3, connection);
    }
    pw::int64(&mut event, 4, uplink_delta);
    pw::int64(&mut event, 5, downlink_delta);
    pw::int64(&mut event, 6, closed_at_ms);
    event
}

pub(crate) fn api_usbip_status_message(engine: &ServiceManager) -> Vec<u8> {
    use proto_wire as pw;
    // daemon SubscribeUSBIPServerStatus: dynamic usbip-server
    // services only, with their provided devices.
    let mut out = Vec::new();
    for service in &engine.options.services {
        if service.service_type != "usbip-server" || service.usbip_provider != "dynamic" {
            continue;
        }
        let mut server = Vec::new();
        pw::string(&mut server, 1, &service.tag);
        for provided in usbip_dynamic_host(engine, &service.tag).list() {
            let device = &provided.info;
            let mut descriptor = Vec::new();
            pw::string(&mut descriptor, 1, &device.bus_id);
            pw::uint64(&mut descriptor, 2, device.bus_num as u64);
            pw::uint64(&mut descriptor, 3, device.dev_num as u64);
            pw::uint64(&mut descriptor, 4, device.speed as u64);
            pw::uint64(&mut descriptor, 5, device.vendor_id as u64);
            pw::uint64(&mut descriptor, 6, device.product_id as u64);
            pw::uint64(&mut descriptor, 7, device.bcd_device as u64);
            pw::uint64(&mut descriptor, 8, device.device_class as u64);
            pw::uint64(&mut descriptor, 9, device.device_sub_class as u64);
            pw::uint64(&mut descriptor, 10, device.device_protocol as u64);
            pw::uint64(&mut descriptor, 11, device.configuration_value as u64);
            pw::uint64(&mut descriptor, 12, device.num_configurations as u64);
            for (class, sub_class, protocol) in &device.interfaces {
                let mut interface = Vec::new();
                pw::uint64(&mut interface, 1, *class as u64);
                pw::uint64(&mut interface, 2, *sub_class as u64);
                pw::uint64(&mut interface, 3, *protocol as u64);
                pw::message(&mut descriptor, 13, &interface);
            }
            if !provided.serial.is_empty() {
                pw::string(&mut descriptor, 14, &provided.serial);
            }
            if !provided.product.is_empty() {
                pw::string(&mut descriptor, 15, &provided.product);
            }
            let mut shared = Vec::new();
            pw::message(&mut shared, 1, &descriptor);
            pw::string(&mut shared, 2, &device.bus_id);
            pw::string(&mut shared, 3, &device.bus_id);
            // backend USB_BACKEND_DYNAMIC=2; state ATTACHED=1
            // while an import session is forwarding, else IDLE.
            pw::int32(&mut shared, 4, 2);
            if provided.attached.load(Ordering::Relaxed) {
                pw::int32(&mut shared, 5, 1);
            }
            pw::message(&mut server, 2, &shared);
        }
        pw::message(&mut out, 1, &server);
    }
    out
}

pub(crate) async fn api_sleep_or_closed(
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    duration: Duration,
) -> bool {
    // Returns false when the client went away.
    let deadline = Instant::now() + duration;
    loop {
        if tx.is_closed() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
    }
}

pub(crate) fn api_interval(request: &[u8]) -> Duration {
    // SubscribeStatus/SubscribeConnections interval is
    // nanoseconds; <= 0 defaults to 1s (started_service.go).
    // Clamped to >= 10ms so a tiny interval cannot busy-loop.
    let mut reader = proto_wire::Reader::new(request);
    let nanos = reader.varint_field(1).unwrap_or(0) as i64;
    if nanos <= 0 {
        Duration::from_secs(1)
    } else {
        Duration::from_nanos(nanos as u64).max(Duration::from_millis(10))
    }
}

pub(crate) fn vpn_state_text(state: &str) -> &'static str {
    // experimental/locale/locale.go VPNStateText (en default;
    // accept-language locale selection is not ported).
    match state {
        "connecting" => "Connecting",
        "auth-pending" => "Authentication required",
        "connected" => "Connected",
        "error" => "Error",
        _ => "Unknown",
    }
}

/// One Subscribe{OpenConnect,OpenVPN,IKEv2}Status update
/// (daemon/started_service.go subscribeEndpointStatus +
/// *EndpointStatusToProto). Endpoints that have not started
/// yet report connecting, like the official client state.
#[doc(hidden)]
pub fn api_endpoint_status_message(engine: &ServiceManager, endpoint_type: &str) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    for endpoint in engine
        .host()
        .all_endpoints()
        .iter()
        .filter(|e| e.type_name() == endpoint_type)
    {
        let record = engine
            .endpoint_status
            .lock()
            .unwrap()
            .get(&endpoint.tag)
            .cloned()
            .unwrap_or_else(|| EndpointStatusRecord {
                state: "connecting".into(),
                ..Default::default()
            });
        // A pending interactive challenge is auth-pending
        // (adapter.VPNStatus.State), whatever the recorded
        // connect state says.
        let challenge = api_pending_challenge(engine, &endpoint.tag);
        let state = if challenge.is_some() {
            "auth-pending"
        } else {
            record.state.as_str()
        };
        let mut status = Vec::new();
        pw::string(&mut status, 1, &endpoint.tag);
        pw::string(&mut status, 2, state);
        pw::string(&mut status, 3, vpn_state_text(state));
        // Field 4 is authChallenge/challenge (openconnect/
        // openvpn) and error (ikev2); 5 is error (openconnect/
        // openvpn) and lastError (ikev2); 6 is tunnelInfo.
        if endpoint_type == "ikev2-client" {
            if !record.error.is_empty() {
                pw::string(&mut status, 4, &record.error);
            }
            if !record.last_error.is_empty() {
                pw::string(&mut status, 5, &record.last_error);
            }
        } else {
            if let Some(challenge) = &challenge {
                let proto = if endpoint_type == "openvpn-client" {
                    api_openvpn_challenge_proto(challenge)
                } else {
                    api_openconnect_challenge_proto(challenge)
                };
                pw::message(&mut status, 4, &proto);
            }
            if !record.error.is_empty() {
                pw::string(&mut status, 5, &record.error);
            }
        }
        if state == "connected" {
            let ipv4: Vec<&String> = record
                .addresses
                .iter()
                .filter(|a| !a.contains(':'))
                .collect();
            let ipv6: Vec<&String> = record
                .addresses
                .iter()
                .filter(|a| a.contains(':'))
                .collect();
            let mut tunnel = Vec::new();
            match &endpoint.kind {
                common::EndpointKind::OpenConnect(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(
                        &mut tunnel,
                        2,
                        if options.flavor.is_empty() {
                            "anyconnect"
                        } else {
                            &options.flavor
                        },
                    );
                    // CSTP-only here (DTLS unimplemented).
                    pw::string(&mut tunnel, 3, "tcp");
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 4, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    // tunnelInfo.dns (field 6, between ipv6
                    // and mtu in started_service.proto).
                    for dns in &record.dns {
                        pw::string(&mut tunnel, 6, dns);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 7, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 8, record.connected_since as i64);
                    }
                }
                common::EndpointKind::OpenVpnClient(options) => {
                    let server = if !options.server.is_empty() {
                        options.server.clone()
                    } else {
                        options
                            .servers
                            .first()
                            .map(|remote| remote.server.clone())
                            .unwrap_or_default()
                    };
                    pw::string(&mut tunnel, 1, &server);
                    pw::string(
                        &mut tunnel,
                        3,
                        if options.network.is_empty() {
                            "udp"
                        } else {
                            &options.network
                        },
                    );
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 4, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    for dns in &record.dns {
                        pw::string(&mut tunnel, 6, dns);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 7, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 8, record.connected_since as i64);
                    }
                    if !options.cipher.is_empty() {
                        pw::string(&mut tunnel, 9, &options.cipher);
                    }
                }
                common::EndpointKind::IkeV2Client(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(
                        &mut tunnel,
                        2,
                        if options.transport.is_empty() {
                            "udp"
                        } else {
                            &options.transport
                        },
                    );
                    for address in &ipv4 {
                        pw::string(&mut tunnel, 5, address);
                    }
                    for address in &ipv6 {
                        pw::string(&mut tunnel, 6, address);
                    }
                    // IKEv2 tunnelInfo.dns is field 7 (ipv4/ipv6
                    // sit at 5/6, mtu at 8).
                    for dns in &record.dns {
                        pw::string(&mut tunnel, 7, dns);
                    }
                    if record.mtu > 0 {
                        pw::uint32(&mut tunnel, 8, record.mtu);
                    }
                    if record.connected_since > 0 {
                        pw::int64(&mut tunnel, 9, record.connected_since as i64);
                    }
                }
                _ => {}
            }
            pw::message(&mut status, 6, &tunnel);
        }
        pw::message(&mut out, 1, &status);
    }
    out
}

/// Pending interactive-auth challenge for an endpoint tag,
/// if its broker has one (auth-pending state).
#[doc(hidden)]
pub fn api_pending_challenge(
    engine: &ServiceManager,
    tag: &str,
) -> Option<adapter::VpnAuthChallenge> {
    engine
        .vpn_auth_brokers
        .lock()
        .unwrap()
        .get(tag)
        .and_then(|broker| broker.pending())
}

/// VPNAuthForm proto (daemon vpnAuthFormToProto; label
/// falls back to the field name here — locale field labels
/// are not ported, matching vpn_state_text).
pub(crate) fn api_auth_form_proto(form: &adapter::VpnAuthForm) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    for field in &form.fields {
        let mut proto = Vec::new();
        pw::string(&mut proto, 1, &field.submission_key);
        pw::string(&mut proto, 2, &field.name);
        pw::string(
            &mut proto,
            3,
            if field.label.is_empty() {
                &field.name
            } else {
                &field.label
            },
        );
        pw::string(&mut proto, 4, &field.kind);
        pw::string(&mut proto, 5, &field.value);
        for choice in &field.options {
            let mut option = Vec::new();
            pw::string(&mut option, 1, &choice.value);
            pw::string(&mut option, 2, &choice.label);
            pw::message(&mut proto, 6, &option);
        }
        pw::message(&mut out, 1, &proto);
    }
    out
}

/// OpenConnectAuthChallenge proto (legacy status shape,
/// daemon/started_service_vpn_legacy.go).
pub(crate) fn api_openconnect_challenge_proto(challenge: &adapter::VpnAuthChallenge) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::string(&mut out, 1, &challenge.id);
    pw::string(&mut out, 2, &challenge.banner);
    pw::string(&mut out, 3, &challenge.message);
    pw::string(&mut out, 4, &challenge.error);
    if let Some(form) = &challenge.form {
        pw::message(&mut out, 5, &api_auth_form_proto(form));
    } else if let Some(browser) = &challenge.browser {
        let mut proto = Vec::new();
        pw::string(&mut proto, 1, &browser.url);
        pw::string(&mut proto, 2, &browser.cookie_final_url);
        for name in &browser.cookie_names {
            pw::string(&mut proto, 3, name);
        }
        for name in browser
            .header_required
            .iter()
            .chain(browser.header_alternatives.iter())
        {
            pw::string(&mut proto, 4, name);
        }
        for prefix in &browser.callback_prefixes {
            pw::string(&mut proto, 5, prefix);
        }
        for name in &browser.cookie_early_names {
            pw::string(&mut proto, 6, name);
        }
        pw::string(&mut proto, 7, &browser.cache_id);
        pw::message(&mut out, 6, &proto);
    }
    out
}

/// OpenVPNChallenge proto (legacy status shape; kind
/// derivation mirrors legacyOpenVPNStatus).
pub(crate) fn api_openvpn_challenge_proto(challenge: &adapter::VpnAuthChallenge) -> Vec<u8> {
    use proto_wire as pw;
    let mut kind = "message";
    let mut username = challenge.username.clone();
    let mut secret_message = String::new();
    let mut echo = false;
    if !challenge.open_url.is_empty() {
        kind = "open-url";
    } else if let Some(form) = &challenge.form {
        kind = "secret";
        for field in &form.fields {
            match field.submission_key.as_str() {
                "username" => {
                    kind = "credentials";
                    username = field.value.clone();
                }
                "secret" => {
                    secret_message = field.label.clone();
                    echo = field.kind == "text";
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    pw::string(&mut out, 1, &challenge.id);
    pw::string(&mut out, 2, kind);
    pw::string(&mut out, 3, &username);
    pw::string(&mut out, 4, &challenge.message);
    pw::string(&mut out, 5, &challenge.open_url);
    pw::string(&mut out, 6, &secret_message);
    pw::boolean(&mut out, 7, echo);
    pw::string(&mut out, 8, &challenge.error);
    pw::int64(&mut out, 9, challenge.deadline);
    out
}

/// VPNAuthChallenge proto (generic VPN status shape,
/// daemon/started_service_vpn.go vpnEndpointStatusToProto).
pub(crate) fn api_vpn_challenge_proto(
    challenge: &adapter::VpnAuthChallenge,
    endpoint_tag: &str,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::string(&mut out, 1, &challenge.id);
    pw::string(&mut out, 2, &challenge.banner);
    pw::string(&mut out, 3, &challenge.message);
    pw::string(&mut out, 4, &challenge.error);
    if let Some(form) = &challenge.form {
        pw::message(&mut out, 5, &api_auth_form_proto(form));
    } else if !challenge.open_url.is_empty() {
        pw::string(&mut out, 7, &challenge.open_url);
    } else if let Some(browser) = &challenge.browser {
        let mut proto = Vec::new();
        pw::string(&mut proto, 1, &browser.url);
        // VPNBrowserStorageID(cacheID, endpointTag).
        let storage_id = if browser.cache_id.is_empty() {
            endpoint_tag.to_string()
        } else {
            format!("{}:{}", browser.cache_id, endpoint_tag)
        };
        pw::string(&mut proto, 2, &storage_id);
        if !browser.callback_prefixes.is_empty() {
            let mut callback = Vec::new();
            for prefix in &browser.callback_prefixes {
                pw::string(&mut callback, 1, prefix);
            }
            pw::message(&mut proto, 3, &callback);
        } else if !browser.cookie_final_url.is_empty() || !browser.cookie_names.is_empty() {
            let mut cookies = Vec::new();
            pw::string(&mut cookies, 1, &browser.cookie_final_url);
            for name in &browser.cookie_names {
                pw::string(&mut cookies, 2, name);
            }
            for name in &browser.cookie_early_names {
                pw::string(&mut cookies, 3, name);
            }
            pw::message(&mut proto, 4, &cookies);
        } else if !browser.header_required.is_empty() || !browser.header_alternatives.is_empty() {
            let mut headers = Vec::new();
            for name in &browser.header_required {
                pw::string(&mut headers, 1, name);
            }
            for name in &browser.header_alternatives {
                pw::string(&mut headers, 2, name);
            }
            pw::message(&mut proto, 5, &headers);
        }
        pw::message(&mut out, 6, &proto);
    }
    pw::int64(&mut out, 8, challenge.deadline);
    pw::string(&mut out, 9, &challenge.username);
    out
}

/// One SubscribeVPNStatus update (daemon
/// SubscribeVPNStatus: every VPN endpoint — openconnect,
/// openvpn-client, ikev2-client — with generic tunnelInfo
/// and authChallenge shapes).
#[doc(hidden)]
pub fn api_vpn_status_message(engine: &ServiceManager) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    for endpoint in engine.host().all_endpoints() {
        let protocol_name = match endpoint.type_name() {
            "openconnect" => "OpenConnect",
            "openvpn-client" => "OpenVPN",
            "ikev2-client" => "IKEv2",
            _ => continue,
        };
        let record = engine
            .endpoint_status
            .lock()
            .unwrap()
            .get(&endpoint.tag)
            .cloned()
            .unwrap_or_else(|| EndpointStatusRecord {
                state: "connecting".into(),
                ..Default::default()
            });
        let challenge = api_pending_challenge(engine, &endpoint.tag);
        let state = if challenge.is_some() {
            "auth-pending"
        } else {
            record.state.as_str()
        };
        let mut status = Vec::new();
        pw::string(&mut status, 1, &endpoint.tag);
        pw::string(&mut status, 2, endpoint.type_name());
        pw::string(&mut status, 3, protocol_name);
        pw::string(&mut status, 4, state);
        pw::string(&mut status, 5, vpn_state_text(state));
        pw::string(&mut status, 6, &record.error);
        pw::string(&mut status, 7, &record.last_error);
        if state == "connected" {
            let mut tunnel = Vec::new();
            match &endpoint.kind {
                common::EndpointKind::OpenConnect(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(&mut tunnel, 2, "tcp");
                    pw::string(
                        &mut tunnel,
                        4,
                        if options.flavor.is_empty() {
                            "anyconnect"
                        } else {
                            &options.flavor
                        },
                    );
                }
                common::EndpointKind::OpenVpnClient(options) => {
                    let server = if !options.server.is_empty() {
                        options.server.clone()
                    } else {
                        options
                            .servers
                            .first()
                            .map(|remote| remote.server.clone())
                            .unwrap_or_default()
                    };
                    pw::string(&mut tunnel, 1, &server);
                    pw::string(
                        &mut tunnel,
                        3,
                        if options.network.is_empty() {
                            "udp"
                        } else {
                            &options.network
                        },
                    );
                    pw::string(&mut tunnel, 5, &options.cipher);
                }
                common::EndpointKind::IkeV2Client(options) => {
                    pw::string(&mut tunnel, 1, &options.server);
                    pw::string(
                        &mut tunnel,
                        2,
                        if options.transport.is_empty() {
                            "udp"
                        } else {
                            &options.transport
                        },
                    );
                }
                _ => {}
            }
            for address in record.addresses.iter().filter(|a| !a.contains(':')) {
                pw::string(&mut tunnel, 9, address);
            }
            for address in record.addresses.iter().filter(|a| a.contains(':')) {
                pw::string(&mut tunnel, 10, address);
            }
            for dns in &record.dns {
                pw::string(&mut tunnel, 11, dns);
            }
            if record.mtu > 0 {
                pw::uint32(&mut tunnel, 12, record.mtu);
            }
            if record.connected_since > 0 {
                pw::int64(&mut tunnel, 13, record.connected_since as i64);
            }
            pw::message(&mut status, 8, &tunnel);
        }
        if let Some(challenge) = &challenge {
            pw::message(
                &mut status,
                9,
                &api_vpn_challenge_proto(challenge, &endpoint.tag),
            );
        }
        pw::message(&mut out, 1, &status);
    }
    out
}
