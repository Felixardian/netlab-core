// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// Simplified network-quality measurement: the official
// implementation (1416 lines) runs parallel load generators
// with stability tracking; this runs the same config fetch,
// idle-latency probe, one download and one upload transfer
// through the resolved outbound and reports Low accuracy.
// Capacities are measured bytes/time, RPM is the
// 60000/idle-latency approximation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nq_progress_message(
    phase: i32,
    download_capacity: i64,
    upload_capacity: i64,
    download_rpm: i32,
    upload_rpm: i32,
    idle_latency_ms: i32,
    elapsed_ms: i64,
    is_final: bool,
    error: &str,
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::int32(&mut out, 1, phase);
    if download_capacity != 0 {
        pw::int64(&mut out, 2, download_capacity);
    }
    if upload_capacity != 0 {
        pw::int64(&mut out, 3, upload_capacity);
    }
    if download_rpm != 0 {
        pw::int32(&mut out, 4, download_rpm);
    }
    if upload_rpm != 0 {
        pw::int32(&mut out, 5, upload_rpm);
    }
    if idle_latency_ms != 0 {
        pw::int32(&mut out, 6, idle_latency_ms);
    }
    if elapsed_ms != 0 {
        pw::int64(&mut out, 7, elapsed_ms);
    }
    if is_final {
        pw::boolean(&mut out, 8, true);
    }
    if !error.is_empty() {
        pw::string(&mut out, 9, error);
    }
    // Accuracy fields stay 0 (Low).
    out
}

pub(crate) async fn nq_http_transfer(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
    upload_bytes: usize,
    byte_cap: usize,
    time_cap: Duration,
) -> Result<(usize, Duration), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let target = common::Target {
        host: host.clone(),
        port,
        network: "tcp".into(),
        inbound: "api".into(),
        meta: Default::default(),
    };
    let started = Instant::now();
    let stream = tokio::time::timeout(time_cap, engine.dial_leaf(outbound, &target, 0))
        .await
        .map_err(|_| "dial timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut stream: BoxStream = if scheme == "https" {
        let tls = option::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config =
            transport::tls::tls_client_config(&tls, &host, None).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "invalid server name".to_string())?;
        let stream = tokio::time::timeout(time_cap, connector.connect(server_name, stream))
            .await
            .map_err(|_| "tls timeout".to_string())?
            .map_err(|e| format!("tls: {e}"))?;
        Box::pin(stream)
    } else {
        stream
    };
    let method = if upload_bytes > 0 { "POST" } else { "GET" };
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: sing-box\r\nConnection: close\r\n"
    );
    if upload_bytes > 0 {
        head.push_str(&format!(
            "Content-Length: {upload_bytes}\r\nContent-Type: application/octet-stream\r\n"
        ));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if upload_bytes > 0 {
        let chunk = vec![0u8; 65536];
        let mut sent = 0;
        while sent < upload_bytes {
            let n = chunk.len().min(upload_bytes - sent);
            tokio::time::timeout(time_cap, stream.write_all(&chunk[..n]))
                .await
                .map_err(|_| "upload timeout".to_string())?
                .map_err(|e| e.to_string())?;
            sent += n;
        }
    }
    let _ = stream.flush().await;
    // Read response (headers + body) until cap/EOF/timeout;
    // for uploads the counted bytes are the sent body.
    let mut received = 0usize;
    let mut body = Vec::new();
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + time_cap;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(e)) => {
                if received == 0 && upload_bytes == 0 {
                    return Err(e.to_string());
                }
                break;
            }
            Ok(Ok(n)) => {
                received += n;
                if body.len() < 1024 * 1024 {
                    body.extend_from_slice(&buf[..n]);
                }
                if received >= byte_cap {
                    break;
                }
            }
        }
    }
    if upload_bytes > 0 {
        return Ok((upload_bytes, started.elapsed()));
    }
    // Strip headers for the config caller via a marker: the
    // caller re-fetches small bodies through nq_http_body.
    let _ = body;
    Ok((received, started.elapsed()))
}

pub(crate) async fn nq_http_body(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
) -> Result<(Vec<u8>, Duration), String> {
    // Reuse the transfer with a 1MiB cap and re-read is not
    // possible; do a dedicated small fetch here.
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    let target = common::Target {
        host: host.clone(),
        port,
        network: "tcp".into(),
        inbound: "api".into(),
        meta: Default::default(),
    };
    let started = Instant::now();
    let stream = engine
        .dial_leaf(outbound, &target, 0)
        .await
        .map_err(|e| e.to_string())?;
    let mut stream: BoxStream = if scheme == "https" {
        let tls = option::TlsOptions {
            enabled: true,
            server_name: Some(host.clone()),
            alpn: vec!["http/1.1".into()],
            ..Default::default()
        };
        let config =
            transport::tls::tls_client_config(&tls, &host, None).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "invalid server name".to_string())?;
        let stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        Box::pin(stream)
    } else {
        stream
    };
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: sing-box\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 4 * 1024 * 1024 {
                    break;
                }
            }
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let head_text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u32 = head_text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("unexpected status: {status}"));
    }
    let mut body = raw[split + 4..].to_vec();
    if head_text
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = decode_chunked_body(&body);
    }
    Ok((body, started.elapsed()))
}

pub(crate) fn decode_chunked_body(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let Ok(size) = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        if end + 2 > rest.len() {
            break;
        }
        rest = &rest[end + 2..];
    }
    out
}

/// Parallel-load phase (networkquality): 4 concurrent
/// transfers saturate the link while small-request probes
/// measure loaded latency; RPM derives from the loaded
/// latency median, not the idle latency. This narrows toward
/// the upstream parallel algorithm; it is not identical
/// (upstream ramps connection count and uses its own
/// responsiveness measurement).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn nq_parallel_phase(
    engine: &Arc<Engine>,
    outbound: &str,
    url: &str,
    probe_url: &str,
    upload_bytes: usize,
    byte_cap: usize,
    time_cap: Duration,
) -> Result<(usize, Duration, Option<i32>), String> {
    const STREAMS: usize = 4;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = {
        let engine = engine.clone();
        let outbound = outbound.to_string();
        let probe_url = probe_url.to_string();
        let stop = stop.clone();
        common::spawn_scoped(async move {
            let mut latencies: Vec<i32> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                match nq_http_transfer(
                    &engine,
                    &outbound,
                    &probe_url,
                    0,
                    1024 * 1024,
                    Duration::from_secs(5),
                )
                .await
                {
                    Ok((_, elapsed)) => latencies.push(elapsed.as_millis() as i32),
                    Err(_) => break,
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            latencies
        })
    };
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..STREAMS {
        let engine = engine.clone();
        let outbound = outbound.to_string();
        let url = url.to_string();
        tasks.push(common::spawn_scoped(async move {
            nq_http_transfer(&engine, &outbound, &url, upload_bytes, byte_cap, time_cap).await
        }));
    }
    let mut total = 0usize;
    let mut first_error: Option<String> = None;
    for task in tasks {
        match task.await {
            Ok(Ok((bytes, _))) => total += bytes,
            Ok(Err(e)) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
            }
        }
    }
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut latencies = probe.await.unwrap_or_default();
    if total == 0 {
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    latencies.sort_unstable();
    let loaded = if latencies.is_empty() {
        None
    } else {
        Some(latencies[latencies.len() / 2].max(1))
    };
    Ok((total, elapsed, loaded))
}

pub(crate) async fn api_network_quality_test(
    engine: &Arc<Engine>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let config_url_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let max_runtime_seconds = reader.varint_field(4).unwrap_or(0) as i64;
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    let config_url = if config_url_field.is_empty() {
        "https://mensura.cdn-apple.com/api/v1/gm/config".to_string()
    } else {
        config_url_field
    };
    let max_runtime = if max_runtime_seconds > 0 {
        Duration::from_secs(max_runtime_seconds as u64)
    } else {
        Duration::from_secs(20)
    };
    let started = Instant::now();
    macro_rules! fail {
        ($error:expr) => {{
            let _ = tx
                .send(nq_progress_message(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    started.elapsed().as_millis() as i64,
                    true,
                    &$error,
                ))
                .await;
            return (GRPC_OK, String::new());
        }};
    }
    let _ = tx
        .send(nq_progress_message(0, 0, 0, 0, 0, 0, 0, false, ""))
        .await;
    let (config_body, _) = match nq_http_body(engine, &outbound, &config_url).await {
        Ok(v) => v,
        Err(e) => fail!(format!("fetch config: {e}")),
    };
    let config: serde_json::Value = match serde_json::from_slice(&config_body) {
        Ok(v) => v,
        Err(e) => fail!(format!("decode config: {e}")),
    };
    let urls = &config["urls"];
    let pick = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(url) = urls[*key].as_str().filter(|u| !u.is_empty()) {
                return url.to_string();
            }
        }
        String::new()
    };
    let small_url = pick(&["small_https_download_url", "small_download_url"]);
    let large_url = pick(&["large_https_download_url", "large_download_url"]);
    let upload_url = pick(&["https_upload_url", "upload_url"]);
    if large_url.is_empty() || upload_url.is_empty() {
        fail!("config missing download/upload urls");
    }
    // Idle latency: small download (or config) round trip.
    let idle_url = if small_url.is_empty() {
        &config_url
    } else {
        &small_url
    };
    let idle_latency_ms = match nq_http_transfer(
        engine,
        &outbound,
        idle_url,
        0,
        1024 * 1024,
        Duration::from_secs(10),
    )
    .await
    {
        Ok((_, elapsed)) => elapsed.as_millis() as i32,
        Err(e) => fail!(format!("idle latency: {e}")),
    };
    let _ = tx
        .send(nq_progress_message(
            0,
            0,
            0,
            0,
            0,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let rpm_of = |latency_ms: i32| {
        if latency_ms > 0 {
            (60000 / latency_ms).max(1)
        } else {
            0
        }
    };
    let phase_budget = max_runtime / 2;
    let (download_bytes, download_elapsed, download_loaded) = match nq_parallel_phase(
        engine,
        &outbound,
        &large_url,
        idle_url,
        0,
        256 * 1024 * 1024,
        phase_budget,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => fail!(format!("download: {e}")),
    };
    let download_rpm = rpm_of(download_loaded.unwrap_or(idle_latency_ms));
    let download_capacity = if download_elapsed.as_secs_f64() > 0.0 {
        (download_bytes as f64 * 8.0 / download_elapsed.as_secs_f64()) as i64
    } else {
        0
    };
    let _ = tx
        .send(nq_progress_message(
            1,
            download_capacity,
            0,
            download_rpm,
            0,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let (upload_bytes, upload_elapsed, upload_loaded) = match nq_parallel_phase(
        engine,
        &outbound,
        &upload_url,
        idle_url,
        32 * 1024 * 1024,
        usize::MAX,
        phase_budget,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => fail!(format!("upload: {e}")),
    };
    let upload_rpm = rpm_of(upload_loaded.unwrap_or(idle_latency_ms));
    let upload_capacity = if upload_elapsed.as_secs_f64() > 0.0 {
        (upload_bytes as f64 * 8.0 / upload_elapsed.as_secs_f64()) as i64
    } else {
        0
    };
    let _ = tx
        .send(nq_progress_message(
            2,
            download_capacity,
            upload_capacity,
            download_rpm,
            upload_rpm,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            false,
            "",
        ))
        .await;
    let _ = tx
        .send(nq_progress_message(
            3,
            download_capacity,
            upload_capacity,
            download_rpm,
            upload_rpm,
            idle_latency_ms,
            started.elapsed().as_millis() as i64,
            true,
            "",
        ))
        .await;
    (GRPC_OK, String::new())
}
