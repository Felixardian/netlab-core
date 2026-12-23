use super::config::read_merged_options;
use super::{fatal, unimplemented, usage_err, Global};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

/// cmd_tools.go createPreStartedClient: missing default
/// config.json is tolerated (empty options), any other config
/// error is fatal. Then box PreStart (no inbounds/services).
fn tools_engine(global: &Global) -> Result<std::sync::Arc<engine::Engine>, String> {
    let options = match read_merged_options(global) {
        Ok(options) => options,
        Err(e)
            if global.directories.is_empty()
                && global.configs.len() <= 1
                && !Path::new("config.json").exists() =>
        {
            let _ = e;
            option::parse("{}").map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e),
    };
    Ok(engine::Engine::new(options))
}

pub(super) fn tools_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

pub(super) fn parse_host_port(address: &str, default_port: u16) -> (String, u16) {
    // metadata.ParseSocksaddr subset: host:port, [v6]:port, bare host.
    let address = address.trim();
    if let Some(rest) = address.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match address.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (address.to_string(), default_port),
    }
}

pub(super) fn cmd_tools(global: &Global, args: &[String]) -> ExitCode {
    // cmd_tools.go: persistent -o/--outbound.
    let mut outbound = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-o" | "--outbound" => match iter.next() {
                Some(v) => outbound = v.clone(),
                None => return usage_err("flag needs an argument: -o"),
            },
            _ => {
                if let Some(v) = arg.strip_prefix("--outbound=") {
                    outbound = v.to_string();
                } else {
                    rest.push(arg.clone());
                }
            }
        }
    }
    let Some(sub) = rest.first().map(String::as_str) else {
        return usage_err("tools <connect|fetch|networkquality|stun|synctime> [-o outbound]");
    };
    let sub_args = &rest[1..];
    let flag_value = |name: &str, short: &str| -> Option<String> {
        let mut iter = sub_args.iter();
        while let Some(arg) = iter.next() {
            if arg == name || arg == short {
                return iter.next().cloned();
            }
            if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
        }
        None
    };
    let positional: Vec<&String> = sub_args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !a.starts_with('-')
                && (*i == 0
                    || !matches!(
                        sub_args[i - 1].as_str(),
                        "-n" | "--network"
                            | "-s"
                            | "--server"
                            | "-f"
                            | "--format"
                            | "--config-url"
                            | "--max-runtime"
                    ))
        })
        .map(|(_, a)| a)
        .collect();
    match sub {
        "ebpf" => unimplemented(
            "tools ebpf",
            "eBPF diagnostics require the eBPF kernel module (with_ebpf build), unimplemented",
        ),
        "connect" => {
            // cmd_tools_connect.go: -n tcp|udp, stdin<->conn copy.
            let network = flag_value("--network", "-n").unwrap_or_else(|| "tcp".into());
            if network != "tcp" && network != "udp" {
                return fatal(&format!("unknown network: {network}"));
            }
            let Some(address) = positional.first() else {
                return usage_err("tools connect <address> [-n tcp|udp]");
            };
            let (host, port) = parse_host_port(address, 0);
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                let target = common::Target {
                    host: host.clone(),
                    port,
                    network: network.clone(),
                    inbound: "tools".into(),
                    meta: Default::default(),
                };
                if network == "tcp" {
                    let stream = engine
                        .dial_via(&outbound, &target)
                        .await
                        .map_err(|e| format!("connect to server: {e}"))?;
                    let (mut read_half, mut write_half) = tokio::io::split(stream);
                    let upload = tokio::spawn(async move {
                        let mut stdin = tokio::io::stdin();
                        let _ = tokio::io::copy(&mut stdin, &mut write_half).await;
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut write_half).await;
                    });
                    let mut stdout = tokio::io::stdout();
                    let _ = tokio::io::copy(&mut read_half, &mut stdout).await;
                    upload.abort();
                } else {
                    let conn = engine
                        .listen_packet_via(&outbound, &target)
                        .await
                        .map_err(|e| format!("connect to server: {e}"))?;
                    let destination = common::UdpAddr::new(host.clone(), port);
                    let upload_conn = conn.clone();
                    let upload = tokio::spawn(async move {
                        use tokio::io::AsyncReadExt as _;
                        let mut stdin = tokio::io::stdin();
                        let mut buf = vec![0u8; 65535];
                        loop {
                            match stdin.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if upload_conn.send_to(&buf[..n], &destination).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    let mut stdout = std::io::stdout();
                    while let Ok((_, payload)) = conn.recv_from().await {
                        if stdout.write_all(&payload).is_err() {
                            break;
                        }
                        let _ = stdout.flush();
                    }
                    upload.abort();
                }
                Ok::<(), String>(())
            });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e),
            }
        }
        "fetch" => {
            // cmd_tools_fetch.go: GET each URL through the
            // outbound, body to stdout, redirects followed
            // (http.Client default), UA curl/7.88.0.
            if positional.is_empty() {
                return usage_err("tools fetch <url>...");
            }
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let urls: Vec<String> = positional.iter().map(|u| u.to_string()).collect();
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                for url in &urls {
                    tools_fetch_one(&engine, &outbound, url).await?;
                }
                Ok::<(), String>(())
            });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e),
            }
        }
        "synctime" => {
            // cmd_tools_synctime.go: NTP exchange through the
            // outbound, print local time in Go layout, -w writes
            // the system clock.
            let server = flag_value("--server", "-s").unwrap_or_else(|| "time.apple.com".into());
            let format =
                flag_value("--format", "-f").unwrap_or_else(|| "2006-01-02 15:04:05 -0700".into());
            let write = sub_args.iter().any(|a| a == "-w" || a == "--write");
            let (host, port) = parse_host_port(&server, 123);
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                let target = common::Target {
                    host: host.clone(),
                    port,
                    network: "udp".into(),
                    inbound: "tools".into(),
                    meta: Default::default(),
                };
                let conn = engine
                    .listen_packet_via(&outbound, &target)
                    .await
                    .map_err(|e| e.to_string())?;
                let destination = common::UdpAddr::new(host.clone(), port);
                // sing common/ntp Exchange: client request,
                // transmit timestamp of the response.
                let mut request = [0u8; 48];
                request[0] = 0x1b;
                conn.send_to(&request, &destination)
                    .await
                    .map_err(|e| e.to_string())?;
                let response =
                    tokio::time::timeout(std::time::Duration::from_secs(10), conn.recv_from())
                        .await
                        .map_err(|_| "ntp exchange timeout".to_string())?
                        .map_err(|e| e.to_string())?
                        .1;
                if response.len() < 48 {
                    return Err("ntp response too short".into());
                }
                let seconds = u32::from_be_bytes(response[40..44].try_into().unwrap()) as i64;
                let fraction = u32::from_be_bytes(response[44..48].try_into().unwrap()) as f64
                    / 4_294_967_296.0;
                // NTP epoch 1900 -> Unix epoch 1970.
                let unix = seconds - 2_208_988_800;
                Ok::<(i64, f64), String>((unix, fraction))
            });
            match result {
                Ok((unix, fraction)) => {
                    if write {
                        if let Err(e) = set_system_time(unix, fraction) {
                            return fatal(&format!("write time to system: {e}"));
                        }
                    }
                    print!("{}", format_go_time_layout(&format, unix));
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "stun" => {
            // cmd_tools_stun.go output (stderr).
            let server =
                flag_value("--server", "-s").unwrap_or_else(|| "stun.voipgate.com:3478".into());
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            eprintln!("==== STUN TEST ====");
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                engine
                    .stun_test(
                        &server,
                        &outbound,
                        &mut |phase, external, latency| match phase {
                            0 => {
                                if external.is_empty() {
                                    eprint!("\rSending binding request...");
                                } else {
                                    eprint!("\rExternal Address: {external} ({latency} ms)");
                                }
                            }
                            1 => eprint!("\rDetecting NAT mapping behavior..."),
                            2 => eprint!("\rDetecting NAT filtering behavior..."),
                            _ => {}
                        },
                    )
                    .await
            });
            match result {
                Ok(result) => {
                    eprintln!();
                    eprintln!("External Address: {}", result.external_addr);
                    eprintln!("Latency:          {} ms", result.latency_ms);
                    if result.nat_type_supported {
                        eprintln!("NAT Mapping:      {}", nat_mapping_name(result.nat_mapping));
                        eprintln!(
                            "NAT Filtering:    {}",
                            nat_filtering_name(result.nat_filtering)
                        );
                    } else {
                        eprintln!("NAT Type Detection: not supported by server");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        "networkquality" => {
            // cmd_tools_networkquality.go output (stderr).
            let config_url = flag_value("--config-url", "").unwrap_or_default();
            let serial = sub_args.iter().any(|a| a == "--serial");
            let max_runtime: i32 = flag_value("--max-runtime", "")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let http3 = sub_args.iter().any(|a| a == "--http3");
            let engine = match tools_engine(global) {
                Ok(e) => e,
                Err(e) => return fatal(&e),
            };
            let runtime = match tools_runtime() {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            eprintln!("==== NETWORK QUALITY TEST ====");
            let result = runtime.block_on(async {
                engine.pre_start().await.map_err(|e| e.to_string())?;
                engine
                    .network_quality_test(
                        &config_url,
                        &outbound,
                        serial,
                        max_runtime,
                        http3,
                        &mut |phase, download, upload, download_rpm, upload_rpm, idle| {
                            if !serial && phase != 0 {
                                eprint!(
                                    "\rDownload: {}  RPM: {}  Upload: {}  RPM: {}",
                                    format_bitrate(download),
                                    download_rpm,
                                    format_bitrate(upload),
                                    upload_rpm
                                );
                                return;
                            }
                            match phase {
                                0 => {
                                    if idle > 0 {
                                        eprint!("\rIdle Latency: {idle} ms");
                                    } else {
                                        eprint!("\rMeasuring idle latency...");
                                    }
                                }
                                1 => eprint!(
                                    "\rDownload: {}  RPM: {}",
                                    format_bitrate(download),
                                    download_rpm
                                ),
                                2 => eprint!(
                                    "\rUpload: {}  RPM: {}",
                                    format_bitrate(upload),
                                    upload_rpm
                                ),
                                _ => {}
                            }
                        },
                    )
                    .await
            });
            match result {
                Ok(result) => {
                    eprintln!();
                    eprintln!("{}", "-".repeat(40));
                    eprintln!("Idle Latency:            {} ms", result.idle_latency_ms);
                    eprintln!(
                        "Download Capacity:       {:<20} Accuracy: {}",
                        format_bitrate(result.download_capacity),
                        accuracy_name(result.download_capacity_accuracy)
                    );
                    eprintln!(
                        "Upload Capacity:         {:<20} Accuracy: {}",
                        format_bitrate(result.upload_capacity),
                        accuracy_name(result.upload_capacity_accuracy)
                    );
                    eprintln!(
                        "Download Responsiveness: {:<20} Accuracy: {}",
                        format!("{} RPM", result.download_rpm),
                        accuracy_name(result.download_rpm_accuracy)
                    );
                    eprintln!(
                        "Upload Responsiveness:   {:<20} Accuracy: {}",
                        format!("{} RPM", result.upload_rpm),
                        accuracy_name(result.upload_rpm_accuracy)
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e),
            }
        }
        other => usage_err(&format!("tools: unknown subcommand {other}")),
    }
}

pub(super) fn nat_mapping_name(value: i32) -> &'static str {
    // common/stun NATMapping.String (2/3/4; 1 reserved).
    match value {
        2 => "Endpoint Independent",
        3 => "Address Dependent",
        4 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

pub(super) fn nat_filtering_name(value: i32) -> &'static str {
    match value {
        1 => "Endpoint Independent",
        2 => "Address Dependent",
        3 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

pub(super) fn accuracy_name(value: i32) -> &'static str {
    // common/networkquality Accuracy.String.
    match value {
        1 => "Low",
        2 => "Medium",
        3 => "High",
        _ => "Unknown",
    }
}

pub(super) fn format_bitrate(bits_per_second: i64) -> String {
    // common/networkquality FormatBitrate.
    let value = bits_per_second as f64;
    if value >= 1e9 {
        format!("{:.2} Gbps", value / 1e9)
    } else if value >= 1e6 {
        format!("{:.2} Mbps", value / 1e6)
    } else if value >= 1e3 {
        format!("{:.2} Kbps", value / 1e3)
    } else {
        format!("{bits_per_second} bps")
    }
}

async fn tools_fetch_one(
    engine: &std::sync::Arc<engine::Engine>,
    outbound: &str,
    url: &str,
) -> Result<(), String> {
    let mut current = url.to_string();
    for _ in 0..=10 {
        let (scheme, rest) = match current.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest.to_string()),
            None => ("http".to_string(), current.clone()),
        };
        if scheme == "http3" {
            return Err("tools fetch http3: HTTP/3 fetch not ported (use https)".into());
        }
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported scheme: {scheme}"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.clone(), "/".to_string()),
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = parse_host_port(&authority, default_port);
        let target = common::Target {
            host: host.clone(),
            port,
            network: "tcp".into(),
            inbound: "tools".into(),
            meta: Default::default(),
        };
        let mut stream = engine
            .dial_via(outbound, &target)
            .await
            .map_err(|e| e.to_string())?;
        if scheme == "https" {
            let tls = option::TlsOptions {
                enabled: true,
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            };
            stream = tls::tls::tls_wrap(stream, &tls, &host)
                .await
                .map_err(|e| e.to_string())?;
        }
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: curl/7.88.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| e.to_string())?;
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "fetch: malformed HTTP response".to_string())?;
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| "fetch: malformed HTTP status".to_string())?;
        let mut location = None;
        let mut chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "location" => location = Some(value.trim().to_string()),
                    "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                    "content-length" => content_length = value.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = location {
                current = if location.contains("://") {
                    location
                } else if let Some(path) = location.strip_prefix('/') {
                    format!("{scheme}://{authority}/{path}")
                } else {
                    format!("{scheme}://{authority}/{location}")
                };
                continue;
            }
        }
        let body = &raw[head_end + 4..];
        let decoded: Vec<u8> = if chunked {
            let mut out = Vec::new();
            let mut rest = body;
            loop {
                let line_end = rest
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .ok_or_else(|| "fetch: malformed chunk".to_string())?;
                let size =
                    usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16)
                        .map_err(|_| "fetch: malformed chunk size".to_string())?;
                rest = &rest[line_end + 2..];
                if size == 0 {
                    break;
                }
                if rest.len() < size {
                    return Err("fetch: truncated chunk".into());
                }
                out.extend_from_slice(&rest[..size]);
                rest = &rest[size..];
                if rest.starts_with(b"\r\n") {
                    rest = &rest[2..];
                }
            }
            out
        } else if let Some(length) = content_length {
            body[..length.min(body.len())].to_vec()
        } else {
            body.to_vec()
        };
        std::io::stdout()
            .write_all(&decoded)
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    Err("fetch: too many redirects".into())
}

#[cfg(unix)]
fn set_system_time(unix: i64, fraction: f64) -> Result<(), String> {
    // sing common/ntp SetSystemTime (clock_settime CLOCK_REALTIME).
    let ts = libc::timespec {
        tv_sec: unix as libc::time_t,
        tv_nsec: (fraction * 1e9) as libc::c_long,
    };
    // SAFETY: ts is a valid timespec.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_system_time(_unix: i64, _fraction: f64) -> Result<(), String> {
    Err("write time to system unimplemented on this platform".into())
}

/// Go time layout subset (constant.TimeLayout and common tokens),
/// rendered in local time via the system timezone offset.
fn format_go_time_layout(layout: &str, unix: i64) -> String {
    let offset = local_utc_offset_seconds(unix);
    let local = unix + offset;
    let days = local.div_euclid(86400);
    let secs = local.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let offset_sign = if offset < 0 { '-' } else { '+' };
    let offset_abs = offset.abs();
    let mut out = layout.to_string();
    // Longest tokens first.
    for (token, value) in [
        ("2006", format!("{year:04}")),
        ("01", format!("{month:02}")),
        ("02", format!("{day:02}")),
        ("15", format!("{hour:02}")),
        ("04", format!("{minute:02}")),
        ("05", format!("{second:02}")),
        (
            "-0700",
            format!(
                "{offset_sign}{:02}{:02}",
                offset_abs / 3600,
                (offset_abs % 3600) / 60
            ),
        ),
        (
            "-07:00",
            format!(
                "{offset_sign}{:02}:{:02}",
                offset_abs / 3600,
                (offset_abs % 3600) / 60
            ),
        ),
    ] {
        out = out.replace(token, &value);
    }
    out
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn local_utc_offset_seconds(unix: i64) -> i64 {
    #[cfg(unix)]
    {
        // SAFETY: localtime_r with a valid time_t and zeroed tm.
        unsafe {
            let time = unix as libc::time_t;
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&time, &mut tm).is_null() {
                return tm.tm_gmtoff as i64;
            }
        }
    }
    0
}
