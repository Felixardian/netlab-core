// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Hub event push: (topic, params) to subscribed sessions.
pub(crate) type EventSink = Arc<dyn Fn(&str, Value) + Send + Sync>;

pub(crate) struct ServiceInner {
    pub(crate) config: String,
    pub(crate) callbacks: SbPlatformCallbacks,
    pub(crate) engine: Option<Arc<Engine>>,
    pub(crate) runtime: Option<tokio::runtime::Runtime>,
    pub(crate) tun_handles: HashMap<String, proto::inbound::tun::TunHandle>,
    pub(crate) listen_addrs: HashMap<String, std::net::SocketAddr>,
    pub(crate) started_at: Option<i64>,
    pub(crate) host_environment: HostEnvironment,
    pub(crate) working_directory: Option<String>,
    /// The exact protector Arc this service installed in the
    /// process-wide slot; stop clears only its own (a reload's
    /// new service may already have installed a newer one).
    pub(crate) installed_protector: Option<::platform::SocketProtector>,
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
    #[cfg(unix)]
    pub(crate) adopted_tun_fds: HashMap<String, Arc<std::os::fd::OwnedFd>>,
}

/// Opaque service handle (libbox `CommandServer`).
pub struct SbService {
    pub(crate) inner: Mutex<ServiceInner>,
}

/// TunPlatform backed by the host `open_tun` callback: delivers the
/// complete TunOptions as JSON (libbox `TunOptions` fields plus the
/// raw sing-box fields the host may need) and wraps the returned
/// fd as a packet channel.
pub(crate) struct CallbackTunPlatform {
    pub(crate) callbacks: SbPlatformCallbacks,
    /// Descriptors adopted via `tun.adoptFd`, by inbound tag;
    /// these win over the open_tun callback for their tag.
    #[cfg(unix)]
    pub(crate) adopted_tun_fds: HashMap<String, Arc<std::os::fd::OwnedFd>>,
}

/// Effective TUN DNS server addresses (libbox
/// TunOptions.GetDNSServerAddress -> sing-tun
/// Options.DNSServerAddress): explicit dns_address, else the
/// hijack address synthesized as tun address + 1 per family
/// (Inet4DNSAddress/Inet6DNSAddress). Empty when dns_mode is
/// disabled.
pub(crate) fn effective_dns_address(options: &TunOptions) -> Vec<String> {
    let dns_mode = if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        options.dns_mode.as_str()
    };
    if dns_mode == "disabled" {
        return Vec::new();
    }
    if !options.dns_address.is_empty() {
        return options.dns_address.clone();
    }
    let mut out = Vec::new();
    for want_v6 in [false, true] {
        if let Some(prefix) = options.address.iter().find(|p| p.contains(':') == want_v6) {
            if let Some(next) = next_address_in_prefix(prefix) {
                out.push(next.to_string());
            }
        }
    }
    out
}

pub(crate) fn next_address_in_prefix(prefix: &str) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (addr, bits) = prefix.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            if bits >= 32 {
                return None;
            }
            let next = u32::from(v4).checked_add(1)?;
            let mask = u32::MAX << (32 - bits);
            (next & mask == u32::from(v4) & mask).then(|| IpAddr::V4(Ipv4Addr::from(next)))
        }
        IpAddr::V6(v6) => {
            if bits >= 128 {
                return None;
            }
            let next = u128::from(v6).checked_add(1)?;
            let mask = u128::MAX << (128 - bits);
            (next & mask == u128::from(v6) & mask).then(|| IpAddr::V6(Ipv6Addr::from(next)))
        }
    }
}

pub(crate) fn tun_options_json(tag: &str, options: &TunOptions) -> Value {
    // libbox tun.go TunOptions mapping + full raw fields. Address /
    // route lists stay CIDR strings; the host splits prefix/mask
    // (RoutePrefix) itself.
    let dns_mode = if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        options.dns_mode.as_str()
    };
    let effective_mtu = options.effective_mtu();
    let http_proxy = options
        .platform
        .as_ref()
        .and_then(|p| p.http_proxy.as_ref());
    json!({
        "tag": tag,
        "interface_name": options.interface_name,
        "mtu": options.mtu,
        "effective_mtu": effective_mtu,
        "address": options.address,
        "dns_mode": dns_mode,
        "dns_address": effective_dns_address(options),
        "auto_route": options.auto_route,
        "strict_route": options.strict_route,
        "route_address": options.route_address,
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
    })
}

impl TunPlatform for CallbackTunPlatform {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        #[cfg(unix)]
        if let Some(fd) = self.adopted_tun_fds.get(tag) {
            use std::os::fd::AsRawFd;
            // packet_channel_from_fd dups, so the adopted
            // descriptor stays owned by the service and can
            // serve the next start too.
            return proto::inbound::tun::packet_channel_from_fd(fd.as_raw_fd());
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
            CString::new(tun_options_json(tag, options).to_string()).unwrap_or_default();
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
        proto::inbound::tun::packet_channel_from_fd(fd)
    }
}
