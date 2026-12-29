// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Dial the usbip server honoring domain_resolver, detour and
/// the full DialerOptions (service/usbip/client.go).
pub(crate) async fn usbip_client_connect(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<BoxStream, CoreError> {
    let server = service.server.clone().unwrap_or_default();
    let port = service.server_port.unwrap_or(3240);
    if let Some(detour) = service.detour.as_deref() {
        if !service
            .domain_resolver
            .as_ref()
            .is_some_and(|r| r.explicit_for_detour())
            || common::is_ip(&server)
        {
            let target = common::Target {
                host: server,
                port,
                network: "tcp".into(),
                inbound: service.tag.clone(),
                meta: Default::default(),
            };
            return engine.host().dial_detour(Some(detour), &target).await;
        }
    }
    let resolver = &service.domain_resolver;
    let default_resolver = engine.options.route.default_domain_resolver.as_ref();
    let server_tag = resolver
        .as_ref()
        .and_then(|r| r.server_tag())
        .or_else(|| default_resolver.and_then(|r| r.server_tag()));
    let strategy = resolver
        .as_ref()
        .and_then(|r| r.strategy.as_deref())
        .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
    let ips = engine
        .host()
        .resolve_domain(&server, server_tag, strategy, &service.tag, true)
        .await?;
    let mut last_err = msg("usbip-client: server did not resolve");
    for ip in ips {
        let target = common::Target {
            host: ip.to_string(),
            port,
            network: "tcp".into(),
            inbound: service.tag.clone(),
            meta: Default::default(),
        };
        let host = engine.host();
        let dial = net::with_dialer_options(
            service.dialer.clone(),
            host.dial_detour(service.detour.as_deref(), &target),
        );
        match dial.await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Parse vhci_hcd status file rows
/// (`hub port sta spd dev sockfd local_busid`); returns the
/// first free (VDEV_ST_NOTASSIGNED=1) port.
pub(crate) fn vhci_free_port(status: &str) -> Option<u32> {
    for line in status.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let Ok(port) = fields[1].parse::<u32>() else {
            continue;
        };
        if fields[2] == "1" {
            return Some(port);
        }
    }
    None
}

/// Attach one imported device through Linux vhci_hcd
/// (sing-usbip client VHCI): raw socket fd handed to the
/// kernel via the sysfs attach file, which then speaks the
/// URB protocol itself. Requires a direct connection (a
/// detour/dialer socket has no usable raw fd) and root.
pub(crate) async fn usbip_vhci_attach(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
    device: &UsbDeviceInfo,
) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (engine, service);
        engine.log_tagged(
            LogLevel::Warn,
            &common::instance_log_tag("service", "usbip-client", &service.tag),
            format!(
                "usbip-client: VHCI attach for {} is only supported on Linux",
                device.bus_id
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if service.detour.is_some() || !service.dialer.is_empty() {
            engine.log_tagged(
                LogLevel::Warn, &common::instance_log_tag("service", "usbip-client", &service.tag),
                format!(
                    "usbip-client: cannot VHCI-attach {} through detour/dialer options (no raw socket fd)",
                    device.bus_id
                ),
            );
            return;
        }
        let status_path = "/sys/devices/platform/vhci_hcd.0/status";
        let status = match std::fs::read_to_string(status_path) {
            Ok(status) => status,
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("service", "usbip-client", &service.tag),
                    format!(
                        "usbip-client: vhci_hcd not available for {}: {e}",
                        device.bus_id
                    ),
                );
                return;
            }
        };
        let Some(vhci_port) = vhci_free_port(&status) else {
            engine.log_tagged(
                LogLevel::Warn,
                &common::instance_log_tag("service", "usbip-client", &service.tag),
                format!("usbip-client: no free vhci port for {}", device.bus_id),
            );
            return;
        };
        // Fresh direct connection for the import.
        let server = service.server.clone().unwrap_or_default();
        let port = service.server_port.unwrap_or(3240);
        let resolver = &service.domain_resolver;
        let default_resolver = engine.options.route.default_domain_resolver.as_ref();
        let server_tag = resolver
            .as_ref()
            .and_then(|r| r.server_tag())
            .or_else(|| default_resolver.and_then(|r| r.server_tag()));
        let strategy = resolver
            .as_ref()
            .and_then(|r| r.strategy.as_deref())
            .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
        let ips = match engine
            .host()
            .resolve_domain(&server, server_tag, strategy, &service.tag, true)
            .await
        {
            Ok(ips) => ips,
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("service", "usbip-client", &service.tag),
                    format!("usbip-client: resolve for VHCI attach failed: {e}"),
                );
                return;
            }
        };
        let mut stream = None;
        for ip in ips {
            if let Ok(connected) =
                tokio::net::TcpStream::connect(std::net::SocketAddr::new(ip, port)).await
            {
                stream = Some(connected);
                break;
            }
        }
        let Some(mut stream) = stream else {
            engine.log_tagged(
                LogLevel::Warn,
                &common::instance_log_tag("service", "usbip-client", &service.tag),
                format!(
                    "usbip-client: connect for VHCI attach of {} failed",
                    device.bus_id
                ),
            );
            return;
        };
        let mut request = usbip_header(USBIP_OP_REQ_IMPORT, 0).to_vec();
        let mut bus_id = [0u8; 32];
        let bus_bytes = device.bus_id.as_bytes();
        bus_id[..bus_bytes.len().min(31)].copy_from_slice(&bus_bytes[..bus_bytes.len().min(31)]);
        request.extend_from_slice(&bus_id);
        if stream.write_all(&request).await.is_err() {
            return;
        }
        let mut header = [0u8; 8];
        if stream.read_exact(&mut header).await.is_err() {
            return;
        }
        let status_code = u32::from_be_bytes(header[4..8].try_into().unwrap());
        if status_code != 0 {
            engine.log_tagged(
                LogLevel::Warn,
                &common::instance_log_tag("service", "usbip-client", &service.tag),
                format!(
                    "usbip-client: import {} failed with status {status_code}",
                    device.bus_id
                ),
            );
            return;
        }
        let mut device_buf = vec![0u8; 312];
        if stream.read_exact(&mut device_buf).await.is_err() {
            return;
        }
        let devid = (device.bus_num << 16) | device.dev_num;
        let attach = format!(
            "{} {} {} {}",
            vhci_port,
            stream.as_raw_fd(),
            devid,
            device.speed
        );
        match std::fs::write("/sys/devices/platform/vhci_hcd.0/attach", &attach) {
            Ok(()) => {
                engine.log_tagged(
                    LogLevel::Info,
                    &common::instance_log_tag("service", "usbip-client", &service.tag),
                    format!(
                        "usbip-client: attached {} to vhci port {vhci_port}",
                        device.bus_id
                    ),
                );
                // The kernel owns the socket now; keep the fd
                // open until the port leaves the used state.
                runtime::spawn_scoped(async move {
                    let _stream = stream;
                    loop {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let Ok(status) = std::fs::read_to_string(status_path) else {
                            break;
                        };
                        let still_used = status.lines().any(|line| {
                            let fields: Vec<&str> = line.split_whitespace().collect();
                            fields.len() >= 3
                                && fields[1] == vhci_port.to_string()
                                && fields[2] != "1"
                        });
                        if !still_used {
                            break;
                        }
                    }
                });
            }
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("service", "usbip-client", &service.tag),
                    format!("usbip-client: vhci attach {} failed: {e}", device.bus_id),
                );
            }
        }
    }
}

pub(crate) async fn start_usbip_client(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    let Some(server) = &service.server else {
        return Err(msg("usbip-client: missing server"));
    };
    let port = service.server_port.unwrap_or(3240);
    let server = server.clone();
    let matches = service.usbip_devices.clone();
    let client_service = service.clone();
    let engine = engine.clone();
    runtime::spawn_scoped(async move {
        // Host keep-alive: former Arc<Engine> capture
        let _host_keepalive = engine.host();
        // The client lists devices and VHCI-attaches matches
        // on Linux (direct connections only). The server
        // domain resolves through domain_resolver/domain_strategy
        // (dialer semantics), falling back to route default
        // resolver server for a strategy-only resolver, and the
        // dial honors detour + DialerOptions
        // (service/usbip/client.go dialer.NewWithOptions).
        let connect_result = usbip_client_connect(&engine, &client_service).await;
        match connect_result {
            Ok(mut stream) => {
                let request = usbip_header(USBIP_OP_REQ_DEVLIST, 0);
                if stream.write_all(&request).await.is_err() {
                    return;
                }
                let mut header = [0u8; 8];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                let mut count_buf = [0u8; 4];
                if stream.read_exact(&mut count_buf).await.is_err() {
                    return;
                }
                let count = u32::from_be_bytes(count_buf).min(4096);
                for _ in 0..count {
                    let mut device_buf = vec![0u8; 312];
                    if stream.read_exact(&mut device_buf).await.is_err() {
                        return;
                    }
                    let Some(device) = usbip_decode_device(&device_buf) else {
                        return;
                    };
                    let interface_count = device_buf[311] as usize;
                    let mut interfaces = vec![0u8; interface_count * 4];
                    if stream.read_exact(&mut interfaces).await.is_err() {
                        return;
                    }
                    let matched = matches.is_empty()
                        || matches.iter().any(|m| {
                            (m.bus_id.is_empty() || m.bus_id == device.bus_id)
                                && (m.vendor_id == 0 || m.vendor_id == device.vendor_id)
                                && (m.product_id == 0 || m.product_id == device.product_id)
                        });
                    engine.log_tagged(
                        LogLevel::Info,
                        &common::instance_log_tag("service", "usbip-client", &client_service.tag),
                        format!(
                            "usbip-client: device {} {:04x}:{:04x} {}",
                            device.bus_id,
                            device.vendor_id,
                            device.product_id,
                            if matched { "matched" } else { "not matched" }
                        ),
                    );
                    if matched {
                        usbip_vhci_attach(&engine, &client_service, &device).await;
                    }
                }
            }
            Err(e) => {
                engine.log_tagged(
                    LogLevel::Warn,
                    &common::instance_log_tag("service", "usbip-client", &client_service.tag),
                    format!("usbip-client: connect {server}:{port} failed: {e}"),
                );
            }
        }
    });
    Ok(())
}
