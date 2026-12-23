// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ---- network quality (common/networkquality) ----
//
// Port of the official measurement algorithm
// (networkquality.go): config fetch/validation, 5 idle
// probes (median), download+upload directions in parallel
// (serial splits the runtime budget), each direction
// ramping load connections 1 -> 16 (one added per 1s
// stability interval), 250ms EWMA capacity sampling,
// throughput/responsiveness stability trackers (moving
// average window 4, stddev tolerance 5%, upper-trimmed
// mean trim 5%), foreign+self probe rounds measuring
// responsiveness under load, early finish when
// responsiveness is stable, final capacity/RPM from the
// stability windows, and Low/Medium/High accuracy.
//
// Deviations (explicit): the transport is HTTP/1.1+TLS
// instead of Go's ForceAttemptHTTP2 client, so the self
// probe cannot multiplex a stream over the busy load
// connection; it reuses a paired idle connection to the
// same host (no handshake, loaded path), and a round
// whose paired connection had to be redialed is
// discarded like official's reuse check. Byte counting
// wraps the raw stream under TLS like the official
// counter conn. http3=true errors explicitly instead of
// measuring over HTTP/3 (official without with_quic
// errors the same way).

pub(crate) const NQ_DEFAULT_CONFIG_URL: &str = "https://mensura.cdn-apple.com/api/v1/gm/config";
pub(crate) const NQ_DEFAULT_MAX_RUNTIME: Duration = Duration::from_secs(20);

pub(crate) struct NqSettings {
    pub(crate) idle_probe_count: usize,
    pub(crate) stability_interval: Duration,
    pub(crate) sample_interval: Duration,
    pub(crate) progress_interval: Duration,
    pub(crate) max_probes_per_second: u64,
    pub(crate) initial_connections: usize,
    pub(crate) max_connections: usize,
    pub(crate) moving_avg_distance: usize,
    pub(crate) trim_percent: usize,
    pub(crate) std_dev_tolerance_pct: f64,
    pub(crate) max_probe_capacity_pct: f64,
}

pub(crate) const NQ_SETTINGS: NqSettings = NqSettings {
    idle_probe_count: 5,
    stability_interval: Duration::from_secs(1),
    sample_interval: Duration::from_millis(250),
    progress_interval: Duration::from_millis(500),
    max_probes_per_second: 100,
    initial_connections: 1,
    max_connections: 16,
    moving_avg_distance: 4,
    trim_percent: 5,
    std_dev_tolerance_pct: 5.0,
    max_probe_capacity_pct: 0.05,
};

const NQ_MAX_CONSECUTIVE_ERRORS: usize = 3;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NqUrl {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) authority: String,
    pub(crate) path: String,
}

impl NqUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| format!("parse {raw}: missing scheme"))?;
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, "/".to_string()),
        };
        let authority = authority
            .rsplit_once('@')
            .map(|(_, host)| host)
            .unwrap_or(authority);
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| format!("parse {raw}: invalid host"))?;
            let port = tail
                .strip_prefix(':')
                .and_then(|port| port.parse().ok())
                .unwrap_or(if scheme == "https" { 443 } else { 80 });
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
                {
                    (
                        host.to_string(),
                        port.parse()
                            .map_err(|_| format!("parse {raw}: invalid port"))?,
                    )
                }
                _ => (
                    authority.to_string(),
                    if scheme == "https" { 443 } else { 80 },
                ),
            }
        };
        Ok(Self {
            scheme: scheme.to_string(),
            host,
            port,
            authority: authority.to_string(),
            path,
        })
    }

    pub(crate) fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn key(&self) -> String {
        format!("{}://{}", self.scheme, self.host_port())
    }

    /// Resolve a redirect Location against this URL
    /// (url.URL.ResolveReference approximation).
    pub(crate) fn resolve(&self, location: &str) -> Result<Self, String> {
        if location.contains("://") {
            return Self::parse(location);
        }
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme));
        }
        if location.starts_with('/') {
            let mut next = self.clone();
            next.path = location.to_string();
            return Ok(next);
        }
        let base = self
            .path
            .rsplit_once('/')
            .map(|(dir, _)| dir.to_string())
            .unwrap_or_default();
        let mut next = self.clone();
        next.path = format!("{base}/{location}");
        Ok(next)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NqResolvedConfig {
    pub(crate) small_url: NqUrl,
    pub(crate) large_url: NqUrl,
    pub(crate) upload_url: NqUrl,
    pub(crate) connect_endpoint: String,
}

/// resolveConfigURL: bare host and origin-only URLs get
/// the /.well-known/nq path.
pub(crate) fn nq_resolve_config_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return NQ_DEFAULT_CONFIG_URL.to_string();
    }
    if !raw.contains("://") && !raw.contains('/') {
        return format!("https://{raw}/.well-known/nq");
    }
    if let Ok(parsed) = NqUrl::parse(raw) {
        if !parsed.scheme.is_empty() && !parsed.host.is_empty() && parsed.path == "/" {
            // Distinguish "https://host" / "https://host/"
            // from a real path: both parse to path "/".
            return format!("{}://{}/.well-known/nq", parsed.scheme, parsed.authority);
        }
    }
    raw.to_string()
}

/// validateConfig: version 1, all three URLs present,
/// http/https, same host.
pub(crate) fn nq_validate_config(config: &serde_json::Value) -> Result<NqResolvedConfig, String> {
    let version = config["version"].as_i64().unwrap_or(0);
    if version != 1 {
        return Err(format!("unsupported config version: {version}"));
    }
    let urls = &config["urls"];
    let pick = |https_key: &str, plain_key: &str| -> String {
        urls[https_key]
            .as_str()
            .filter(|url| !url.is_empty())
            .or_else(|| urls[plain_key].as_str().filter(|url| !url.is_empty()))
            .unwrap_or_default()
            .to_string()
    };
    let parse = |name: &str, raw: String| -> Result<NqUrl, String> {
        if raw.is_empty() {
            return Err(format!("config missing required URL: {name}"));
        }
        let parsed = NqUrl::parse(&raw).map_err(|error| format!("parse {name}: {error}"))?;
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err(format!(
                "unsupported URL scheme in {name}: {}",
                parsed.scheme
            ));
        }
        if parsed.host.is_empty() {
            return Err(format!("config missing host in {name}"));
        }
        Ok(parsed)
    };
    let small_url = parse(
        "small_download_url",
        pick("small_https_download_url", "small_download_url"),
    )?;
    let large_url = parse(
        "large_download_url",
        pick("large_https_download_url", "large_download_url"),
    )?;
    let upload_url = parse("upload_url", pick("https_upload_url", "upload_url"))?;
    if small_url.host_port() != large_url.host_port()
        || small_url.host_port() != upload_url.host_port()
    {
        return Err("config URLs must use the same host".to_string());
    }
    Ok(NqResolvedConfig {
        small_url,
        large_url,
        upload_url,
        connect_endpoint: config["test_endpoint"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_string(),
    })
}

/// rewriteDialAddress: test_endpoint replaces the dial
/// host (and port when present); TLS still verifies the
/// URL host.
pub(crate) fn nq_rewrite_dial_address(url: &NqUrl, connect_endpoint: &str) -> (String, u16) {
    let endpoint = connect_endpoint.trim();
    if endpoint.is_empty() {
        return (url.host.clone(), url.port);
    }
    if let Ok(parsed) = NqUrl::parse(&format!("tcp://{endpoint}")) {
        if !parsed.host.is_empty() {
            // parse() defaults the port to 80 for tcp; only
            // an explicit port in the endpoint replaces it.
            let explicit_port = endpoint.rsplit_once(':').is_some_and(|(_, port)| {
                !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
            });
            return (
                parsed.host,
                if explicit_port { parsed.port } else { url.port },
            );
        }
    }
    (endpoint.to_string(), url.port)
}

pub(crate) fn nq_mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.iter().sum::<f64>() / values.len() as f64
}

pub(crate) fn nq_std_dev(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mean = nq_mean(values);
    (values
        .iter()
        .map(|value| (value - mean) * (value - mean))
        .sum::<f64>()
        / values.len() as f64)
        .sqrt()
}

pub(crate) fn nq_upper_trim(values: &[f64], trim_percent: usize) -> Vec<f64> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut trimmed = values.to_vec();
    trimmed.sort_by(|a, b| a.total_cmp(b));
    if trim_percent == 0 {
        return trimmed;
    }
    let trim_count = (trimmed.len() as f64 * trim_percent as f64 / 100.0).floor() as usize;
    if trim_count == 0 || trim_count >= trimmed.len() {
        return trimmed;
    }
    trimmed.truncate(trimmed.len() - trim_count);
    trimmed
}

pub(crate) fn nq_upper_trimmed_mean(values: &[f64], trim_percent: usize) -> f64 {
    let trimmed = nq_upper_trim(values, trim_percent);
    if trimmed.is_empty() {
        return 0.0;
    }
    nq_mean(&trimmed)
}

/// stabilityTracker: moving averages over the last
/// `window` instantaneous values; stable when the moving
/// averages' stddev is within tolerance of the current
/// average.
#[derive(Debug, Clone)]
pub(crate) struct NqStabilityTracker {
    pub(crate) window: usize,
    pub(crate) std_dev_tolerance_pct: f64,
    pub(crate) instantaneous: Vec<f64>,
    pub(crate) moving_averages: Vec<f64>,
}

impl NqStabilityTracker {
    pub(crate) fn new() -> Self {
        Self {
            window: NQ_SETTINGS.moving_avg_distance,
            std_dev_tolerance_pct: NQ_SETTINGS.std_dev_tolerance_pct,
            instantaneous: Vec::new(),
            moving_averages: Vec::new(),
        }
    }

    pub(crate) fn add(&mut self, value: f64) -> bool {
        if value <= 0.0 || value.is_nan() || value.is_infinite() {
            return false;
        }
        self.instantaneous.push(value);
        if self.instantaneous.len() > self.window {
            self.instantaneous
                .drain(..self.instantaneous.len() - self.window);
        }
        self.moving_averages.push(nq_mean(&self.instantaneous));
        if self.moving_averages.len() > self.window {
            self.moving_averages
                .drain(..self.moving_averages.len() - self.window);
        }
        self.stable()
    }

    pub(crate) fn ready(&self) -> bool {
        self.moving_averages.len() >= self.window
    }

    pub(crate) fn stable(&self) -> bool {
        if self.moving_averages.len() < self.window {
            return false;
        }
        let current = *self.moving_averages.last().unwrap();
        if current <= 0.0 {
            return false;
        }
        nq_std_dev(&self.moving_averages) <= current * (self.std_dev_tolerance_pct / 100.0)
    }

    /// Accuracy: High stable, Medium ready, else Low.
    pub(crate) fn accuracy(&self) -> i32 {
        if self.stable() {
            2
        } else if self.ready() {
            1
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NqProbeRound {
    pub(crate) interval: i64,
    pub(crate) tcp: Duration,
    pub(crate) tls: Duration,
    pub(crate) http_first: Duration,
    pub(crate) http_loaded: Duration,
}

impl NqProbeRound {
    /// responsivenessLatency: mean of the foreign
    /// components and the loaded HTTP time, averaged.
    pub(crate) fn responsiveness_latency(&self) -> f64 {
        let mut foreign = Vec::new();
        for component in [self.tcp, self.tls, self.http_first] {
            if !component.is_zero() {
                foreign.push(component.as_secs_f64() * 1000.0);
            }
        }
        if foreign.is_empty() || self.http_loaded.is_zero() {
            return 0.0;
        }
        (nq_mean(&foreign) + self.http_loaded.as_secs_f64() * 1000.0) / 2.0
    }
}

/// calculateRPM: upper-trimmed component means, foreign
/// and loaded RPM averaged.
pub(crate) fn nq_calculate_rpm(rounds: &[NqProbeRound]) -> i32 {
    if rounds.is_empty() {
        return 0;
    }
    let samples = |pick: fn(&NqProbeRound) -> Duration| -> Vec<f64> {
        rounds
            .iter()
            .map(pick)
            .filter(|value| !value.is_zero())
            .map(|value| value.as_secs_f64() * 1000.0)
            .collect()
    };
    let http_loaded = nq_upper_trimmed_mean(
        &samples(|round| round.http_loaded),
        NQ_SETTINGS.trim_percent,
    );
    if http_loaded <= 0.0 {
        return 0;
    }
    let mut foreign_components = Vec::new();
    for component in [
        samples(|round| round.tcp),
        samples(|round| round.tls),
        samples(|round| round.http_first),
    ] {
        let mean = nq_upper_trimmed_mean(&component, NQ_SETTINGS.trim_percent);
        if mean > 0.0 {
            foreign_components.push(mean);
        }
    }
    if foreign_components.is_empty() {
        return 0;
    }
    let foreign_rpm = 60000.0 / nq_mean(&foreign_components);
    let loaded_rpm = 60000.0 / http_loaded;
    ((foreign_rpm + loaded_rpm) / 2.0).round() as i32
}

pub(crate) fn nq_tls_round_trips(version: Option<rustls::ProtocolVersion>) -> u32 {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_2)
        | Some(rustls::ProtocolVersion::TLSv1_1)
        | Some(rustls::ProtocolVersion::TLSv1_0) => 2,
        _ => 1,
    }
}

/// probeInterval: at most maxProbesPerSecond, and probe
/// traffic at most maxProbeCapacityPct of capacity.
pub(crate) fn nq_probe_interval(capacity: i64, probe_bytes: i64) -> Duration {
    let mut interval = Duration::from_secs(1) / NQ_SETTINGS.max_probes_per_second as u32;
    if capacity <= 0 || probe_bytes <= 0 || NQ_SETTINGS.max_probe_capacity_pct <= 0.0 {
        return interval;
    }
    let bits_per_round = (probe_bytes * 2) as f64 * 8.0;
    let min_seconds = bits_per_round / (capacity as f64 * NQ_SETTINGS.max_probe_capacity_pct);
    if min_seconds <= 0.0 {
        return interval;
    }
    let capacity_interval = Duration::from_secs_f64(min_seconds);
    if capacity_interval > interval {
        interval = capacity_interval;
    }
    interval
}

pub(crate) fn nq_split_runtime_budget(total: Duration, directions: u32) -> (Duration, Duration) {
    if directions <= 1 {
        return (total, total);
    }
    let first = total / directions;
    (first, total - first)
}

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
    accuracies: [i32; 4],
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
    if accuracies[0] != 0 {
        pw::int32(&mut out, 10, accuracies[0]);
    }
    if accuracies[1] != 0 {
        pw::int32(&mut out, 11, accuracies[1]);
    }
    if accuracies[2] != 0 {
        pw::int32(&mut out, 12, accuracies[2]);
    }
    if accuracies[3] != 0 {
        pw::int32(&mut out, 13, accuracies[3]);
    }
    out
}

// ---- HTTP/1.1 measurement transport ----

/// Counter conn under TLS (sBufio.NewCounterConn): counts
/// raw bytes in the measured direction only.
pub(crate) struct NqCountingStream {
    inner: BoxStream,
    counter: Arc<AtomicI64>,
    count_read: bool,
    count_write: bool,
}

impl AsyncRead for NqCountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if self.count_read {
            if let Poll::Ready(Ok(())) = &result {
                let count = buf.filled().len() - before;
                if count > 0 {
                    self.counter
                        .fetch_add(count as i64, AtomicOrdering::Relaxed);
                }
            }
        }
        result
    }
}

impl AsyncWrite for NqCountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if self.count_write {
            if let Poll::Ready(Ok(count)) = &result {
                if *count > 0 {
                    self.counter
                        .fetch_add(*count as i64, AtomicOrdering::Relaxed);
                }
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub(crate) struct NqClient {
    engine: Arc<ServiceManager>,
    outbound: String,
    connect_endpoint: String,
    counter: Option<Arc<AtomicI64>>,
    count_read: bool,
    count_write: bool,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct NqTrace {
    tcp: Duration,
    tls: Duration,
    wrote_request: Option<Instant>,
    first_byte: Option<Instant>,
    reused: bool,
}

pub(crate) struct NqConn {
    stream: BoxStream,
    buffer: Vec<u8>,
    key: String,
}

/// validateResponse: 2xx and no content encoding
/// (requests ask for identity).
pub(crate) fn nq_validate_response(
    status: u16,
    headers: &[(String, String)],
) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!("unexpected status: {status}"));
    }
    if let Some((_, encoding)) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-encoding"))
    {
        if !encoding.is_empty() {
            return Err(format!("unexpected content encoding: {encoding}"));
        }
    }
    Ok(())
}

impl NqClient {
    async fn dial(&self, url: &NqUrl) -> Result<(NqConn, NqTrace), String> {
        let (dial_host, dial_port) = nq_rewrite_dial_address(url, &self.connect_endpoint);
        let target = common::Target {
            host: dial_host,
            port: dial_port,
            network: "tcp".into(),
            inbound: "api".into(),
            meta: Default::default(),
        };
        let mut trace = NqTrace::default();
        let connect_start = Instant::now();
        let stream = self
            .engine
            .host()
            .dial_leaf(&self.outbound, &target, 0)
            .await
            .map_err(|error| error.to_string())?;
        trace.tcp = connect_start.elapsed();
        let stream: BoxStream = match &self.counter {
            Some(counter) => Box::pin(NqCountingStream {
                inner: stream,
                counter: counter.clone(),
                count_read: self.count_read,
                count_write: self.count_write,
            }),
            None => stream,
        };
        let stream: BoxStream = if url.scheme == "https" {
            let tls = common::TlsOptions {
                enabled: true,
                server_name: Some(url.host.clone()),
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            };
            let config = tls::tls::tls_client_config(&tls, &url.host, None)
                .map_err(|error| error.to_string())?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|_| "invalid server name".to_string())?;
            let tls_start = Instant::now();
            let stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|error| format!("tls: {error}"))?;
            let round_trips = nq_tls_round_trips(stream.get_ref().1.protocol_version());
            trace.tls = tls_start.elapsed() / round_trips;
            Box::pin(stream)
        } else {
            stream
        };
        Ok((
            NqConn {
                stream,
                buffer: Vec::new(),
                key: url.key(),
            },
            trace,
        ))
    }

    /// GET with redirect following (Go http.Client default
    /// policy, 10 redirects), reusing `slot` when it
    /// targets the same origin.
    async fn get(
        &self,
        slot: &mut Option<NqConn>,
        url: &NqUrl,
        close: bool,
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<NqRawResponse, String> {
        let started = Instant::now();
        let mut current = url.clone();
        let mut trace = NqTrace::default();
        for redirect in 0..=10 {
            if slot.as_ref().is_some_and(|conn| conn.key != current.key()) {
                *slot = None;
            }
            if slot.is_none() {
                let (conn, dial_trace) = self.dial(&current).await?;
                if redirect == 0 {
                    trace.tcp = dial_trace.tcp;
                    trace.tls = dial_trace.tls;
                }
                *slot = Some(conn);
            } else if redirect == 0 {
                trace.reused = true;
            }
            let conn = slot.as_mut().unwrap();
            let response = conn.request_get(&current, close, collect, cancel).await;
            match response {
                Ok(mut response) => {
                    trace.wrote_request = response.trace.wrote_request;
                    trace.first_byte = response.trace.first_byte;
                    if response.dead {
                        *slot = None;
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(location) = response.header("location") {
                            if redirect == 10 {
                                return Err("stopped after 10 redirects".to_string());
                            }
                            current = current.resolve(location)?;
                            continue;
                        }
                    }
                    response.trace = trace;
                    response.total = started.elapsed();
                    return Ok(response);
                }
                Err(error) => {
                    *slot = None;
                    return Err(error);
                }
            }
        }
        Err("stopped after 10 redirects".to_string())
    }
}

impl NqClient {
    async fn get_download(
        &self,
        slot: &mut Option<NqConn>,
        url: &NqUrl,
        cancel: &NqCancel,
        conn: &Arc<NqLoadConnection>,
    ) -> Result<(), String> {
        let mut current = url.clone();
        for redirect in 0..=10 {
            if slot
                .as_ref()
                .is_some_and(|existing| existing.key != current.key())
            {
                *slot = None;
            }
            if slot.is_none() {
                let (dialed, _) = self.dial(&current).await?;
                *slot = Some(dialed);
            }
            let response = slot
                .as_mut()
                .unwrap()
                .request_download(&current, cancel, conn)
                .await;
            match response {
                Ok(response) => {
                    if response.dead {
                        *slot = None;
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(location) = response.header("location") {
                            if redirect == 10 {
                                return Err("stopped after 10 redirects".to_string());
                            }
                            current = current.resolve(location)?;
                            continue;
                        }
                    }
                    return Ok(());
                }
                Err(error) => {
                    *slot = None;
                    return Err(error);
                }
            }
        }
        Err("stopped after 10 redirects".to_string())
    }
}

pub(crate) struct NqRawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body_bytes: i64,
    body: Vec<u8>,
    trace: NqTrace,
    total: Duration,
    dead: bool,
}

impl NqRawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Cancellation shared by a direction's load/probe tasks
/// (phase context).
#[derive(Clone)]
pub(crate) struct NqCancel {
    flag: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl NqCancel {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn cancel(&self) {
        self.flag.store(true, AtomicOrdering::Relaxed);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(AtomicOrdering::Relaxed)
    }

    async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            self.notify.notified().await;
        }
    }
}

impl NqConn {
    async fn read_more(&mut self, cancel: &NqCancel) -> Result<usize, String> {
        let mut chunk = vec![0u8; 16384];
        tokio::select! {
            _ = cancel.cancelled() => Err("context canceled".to_string()),
            result = self.stream.read(&mut chunk) => {
                let count = result.map_err(|error| error.to_string())?;
                self.buffer.extend_from_slice(&chunk[..count]);
                Ok(count)
            }
        }
    }

    /// Read the response head; returns status, headers and
    /// whether the connection is dead after the body.
    async fn read_head(
        &mut self,
        cancel: &NqCancel,
        trace: &mut NqTrace,
    ) -> Result<(u16, Vec<(String, String)>), String> {
        loop {
            if let Some(position) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                if trace.first_byte.is_none() {
                    trace.first_byte = Some(Instant::now());
                }
                let head = String::from_utf8_lossy(&self.buffer[..position]).into_owned();
                self.buffer.drain(..position + 4);
                let mut lines = head.lines();
                let status_line = lines.next().unwrap_or_default();
                let status: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| format!("invalid http response: {status_line}"))?;
                if status == 100 {
                    continue;
                }
                let headers = lines
                    .filter_map(|line| {
                        line.split_once(':')
                            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
                    })
                    .collect();
                return Ok((status, headers));
            }
            if self.buffer.len() > 1024 * 1024 {
                return Err("http response headers too large".to_string());
            }
            if self.read_more(cancel).await? == 0 {
                return Err("unexpected EOF".to_string());
            }
            if trace.first_byte.is_none() {
                trace.first_byte = Some(Instant::now());
            }
        }
    }

    /// Drain the response body per its framing; returns
    /// (body bytes, collected body, connection dead).
    async fn read_body(
        &mut self,
        headers: &[(String, String)],
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<(i64, Vec<u8>, bool), String> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let connection_close =
            header("connection").is_some_and(|value| value.to_ascii_lowercase().contains("close"));
        let mut body = Vec::new();
        let mut total: i64 = 0;
        if header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            loop {
                // Chunk size line.
                let line = loop {
                    if let Some(position) =
                        self.buffer.windows(2).position(|window| window == b"\r\n")
                    {
                        let line = String::from_utf8_lossy(&self.buffer[..position]).into_owned();
                        self.buffer.drain(..position + 2);
                        break line;
                    }
                    if self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                };
                let size =
                    usize::from_str_radix(line.trim().split(';').next().unwrap_or_default(), 16)
                        .map_err(|_| "invalid chunk size".to_string())?;
                if size == 0 {
                    // Trailer part until the empty line.
                    loop {
                        if self.buffer.starts_with(b"\r\n") {
                            self.buffer.drain(..2);
                            break;
                        }
                        if let Some(position) = self
                            .buffer
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                        {
                            self.buffer.drain(..position + 4);
                            break;
                        }
                        if self.read_more(cancel).await? == 0 {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                while remaining > 0 {
                    if self.buffer.is_empty() && self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                    let take = remaining.min(self.buffer.len());
                    if collect {
                        body.extend_from_slice(&self.buffer[..take]);
                    }
                    self.buffer.drain(..take);
                    total += take as i64;
                    remaining -= take;
                }
                // Trailing CRLF after the chunk.
                while self.buffer.len() < 2 {
                    if self.read_more(cancel).await? == 0 {
                        return Err("unexpected EOF".to_string());
                    }
                }
                self.buffer.drain(..2);
            }
            return Ok((total, body, connection_close));
        }
        if let Some(length) = header("content-length").and_then(|value| value.parse::<i64>().ok()) {
            let mut remaining = length;
            while remaining > 0 {
                if self.buffer.is_empty() && self.read_more(cancel).await? == 0 {
                    return Err("unexpected EOF".to_string());
                }
                let take = (remaining as usize).min(self.buffer.len());
                if collect {
                    body.extend_from_slice(&self.buffer[..take]);
                }
                self.buffer.drain(..take);
                total += take as i64;
                remaining -= take as i64;
            }
            return Ok((total, body, connection_close));
        }
        // Close-framed body.
        loop {
            if !self.buffer.is_empty() {
                total += self.buffer.len() as i64;
                if collect {
                    body.append(&mut self.buffer);
                } else {
                    self.buffer.clear();
                }
            }
            if self.read_more(cancel).await? == 0 {
                break;
            }
        }
        Ok((total, body, true))
    }

    /// Download request: validate the response head, mark
    /// active, then drain the body (runDownloadRequest
    /// onActive placement).
    async fn request_download(
        &mut self,
        url: &NqUrl,
        cancel: &NqCancel,
        conn: &Arc<NqLoadConnection>,
    ) -> Result<NqRawResponse, String> {
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n\r\n",
            url.path, url.authority
        );
        let mut trace = NqTrace::default();
        tokio::select! {
            _ = cancel.cancelled() => return Err("context canceled".to_string()),
            result = self.stream.write_all(head.as_bytes()) => {
                result.map_err(|error| error.to_string())?;
            }
        }
        trace.wrote_request = Some(Instant::now());
        let (status, headers) = self.read_head(cancel, &mut trace).await?;
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            nq_validate_response(status, &headers)?;
            conn.ready.store(true, AtomicOrdering::Relaxed);
            conn.active.store(true, AtomicOrdering::Relaxed);
        }
        let (body_bytes, body, dead) = self.read_body(&headers, false, cancel).await?;
        Ok(NqRawResponse {
            status,
            headers,
            body_bytes,
            body,
            trace,
            total: Duration::ZERO,
            dead,
        })
    }

    async fn request_get(
        &mut self,
        url: &NqUrl,
        close: bool,
        collect: bool,
        cancel: &NqCancel,
    ) -> Result<NqRawResponse, String> {
        let mut head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n",
            url.path, url.authority
        );
        if close {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut trace = NqTrace::default();
        tokio::select! {
            _ = cancel.cancelled() => return Err("context canceled".to_string()),
            result = self.stream.write_all(head.as_bytes()) => {
                result.map_err(|error| error.to_string())?;
            }
        }
        trace.wrote_request = Some(Instant::now());
        let (status, headers) = self.read_head(cancel, &mut trace).await?;
        let (body_bytes, body, dead) = self.read_body(&headers, collect, cancel).await?;
        Ok(NqRawResponse {
            status,
            headers,
            body_bytes,
            body,
            trace,
            total: Duration::ZERO,
            dead: dead || close,
        })
    }
}

// ---- direction runner ----

pub(crate) struct NqLoadConnection {
    client: NqClient,
    data_url: NqUrl,
    is_upload: bool,
    active: AtomicBool,
    ready: AtomicBool,
    probe_slot: tokio::sync::Mutex<Option<NqConn>>,
}

pub(crate) struct NqDirectionState {
    total_bytes: Arc<AtomicI64>,
    current_capacity: AtomicI64,
    current_rpm: AtomicI32,
    current_interval: AtomicI64,
    connections: Mutex<Vec<Arc<NqLoadConnection>>>,
    probe: Mutex<NqProbeState>,
}

#[derive(Default)]
pub(crate) struct NqProbeState {
    rounds: Vec<NqProbeRound>,
    interval_values: Vec<f64>,
    responsiveness_window: Option<(i64, i64)>,
    throughputs: Vec<(i64, f64)>,
    throughput_window: Option<(i64, i64)>,
}

pub(crate) struct NqDirectionMeasurement {
    capacity: i64,
    rpm: i32,
    capacity_accuracy: i32,
    rpm_accuracy: i32,
}

struct NqDirectionPlan {
    data_url: NqUrl,
    probe_url: NqUrl,
    is_upload: bool,
}

impl NqDirectionState {
    fn connection_count(&self) -> usize {
        self.connections.lock().unwrap().len()
    }

    fn pick_ready_connection(&self) -> Option<Arc<NqLoadConnection>> {
        let connections = self.connections.lock().unwrap();
        let ready: Vec<Arc<NqLoadConnection>> = connections
            .iter()
            .filter(|conn| {
                conn.ready.load(AtomicOrdering::Relaxed)
                    && conn.active.load(AtomicOrdering::Relaxed)
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            return None;
        }
        let index =
            (Instant::now().elapsed().as_nanos() as usize ^ (ready.len() << 8)) % ready.len();
        Some(ready[index].clone())
    }

    fn record_probe_round(&self, round: NqProbeRound) {
        let mut probe = self.probe.lock().unwrap();
        probe.rounds.push(round);
        let latency = round.responsiveness_latency();
        if latency > 0.0 {
            probe.interval_values.push(latency);
        }
        let rpm = nq_calculate_rpm(&probe.rounds);
        self.current_rpm.store(rpm, AtomicOrdering::Relaxed);
    }

    fn final_rpm(&self) -> i32 {
        let probe = self.probe.lock().unwrap();
        let Some((lower, upper)) = probe.responsiveness_window else {
            return nq_calculate_rpm(&probe.rounds);
        };
        let rounds: Vec<NqProbeRound> = probe
            .rounds
            .iter()
            .filter(|round| round.interval >= lower && round.interval <= upper)
            .copied()
            .collect();
        if rounds.is_empty() {
            return nq_calculate_rpm(&probe.rounds);
        }
        nq_calculate_rpm(&rounds)
    }

    fn final_capacity(&self, total_duration: Duration) -> i64 {
        let probe = self.probe.lock().unwrap();
        let mut samples = Vec::new();
        if let Some((lower, upper)) = probe.throughput_window {
            samples = probe
                .throughputs
                .iter()
                .filter(|(interval, _)| *interval >= lower && *interval <= upper)
                .map(|(_, bps)| *bps)
                .collect();
        }
        if samples.is_empty() {
            samples = probe.throughputs.iter().map(|(_, bps)| *bps).collect();
        }
        if !samples.is_empty() {
            return nq_upper_trimmed_mean(&samples, NQ_SETTINGS.trim_percent).round() as i64;
        }
        if !total_duration.is_zero() {
            return (self.total_bytes.load(AtomicOrdering::Relaxed) as f64 * 8.0
                / total_duration.as_secs_f64()) as i64;
        }
        0
    }
}

/// runDownloadRequest: GET the large URL to EOF.
async fn nq_run_download(
    conn: &Arc<NqLoadConnection>,
    slot: &mut Option<NqConn>,
    cancel: &NqCancel,
) -> Result<(), String> {
    conn.client
        .get_download(slot, &conn.data_url, cancel, conn)
        .await
}

/// runUploadRequest: POST an infinite chunked body; the
/// response is drained concurrently and the request then
/// waits for cancellation, like official.
async fn nq_run_upload(
    conn: &Arc<NqLoadConnection>,
    slot: &mut Option<NqConn>,
    cancel: &NqCancel,
) -> Result<(), String> {
    if slot
        .as_ref()
        .is_some_and(|existing| existing.key != conn.data_url.key())
    {
        *slot = None;
    }
    if slot.is_none() {
        let (dialed, _) = conn.client.dial(&conn.data_url).await?;
        *slot = Some(dialed);
    }
    let mut taken = slot.take().unwrap();
    let result = nq_upload_on_conn(conn, &mut taken, cancel).await;
    if result.is_ok() && !cancel.is_cancelled() {
        *slot = Some(taken);
    }
    result
}

async fn nq_upload_on_conn(
    conn: &Arc<NqLoadConnection>,
    stream_conn: &mut NqConn,
    cancel: &NqCancel,
) -> Result<(), String> {
    let url = &conn.data_url;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        url.path, url.authority
    );
    stream_conn
        .stream
        .write_all(head.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let owned_stream = std::mem::replace(
        &mut stream_conn.stream,
        Box::pin(tokio::io::empty()) as BoxStream,
    );
    let (mut read_half, mut write_half) = tokio::io::split(owned_stream);
    let writer_cancel = cancel.clone();
    let writer_conn = conn.clone();
    let writer = runtime::spawn_scoped(async move {
        let chunk = vec![0u8; 65536];
        let frame_head = format!("{:x}\r\n", chunk.len());
        let mut first = true;
        let result = async {
            loop {
                if writer_cancel.is_cancelled() {
                    return Ok::<(), String>(());
                }
                let write = async {
                    write_half
                        .write_all(frame_head.as_bytes())
                        .await
                        .map_err(|error| error.to_string())?;
                    write_half
                        .write_all(&chunk)
                        .await
                        .map_err(|error| error.to_string())?;
                    write_half
                        .write_all(b"\r\n")
                        .await
                        .map_err(|error| error.to_string())
                };
                tokio::select! {
                    _ = writer_cancel.cancelled() => return Ok(()),
                    result = write => {
                        result?;
                        if first {
                            first = false;
                            writer_conn.ready.store(true, AtomicOrdering::Relaxed);
                            writer_conn.active.store(true, AtomicOrdering::Relaxed);
                        }
                    }
                }
            }
        }
        .await;
        (result, write_half)
    });
    let mut buffer = std::mem::take(&mut stream_conn.buffer);
    let response = async {
        let (status, headers) = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..position]).into_owned();
                buffer.drain(..position + 4);
                let mut lines = head.lines();
                let status: u16 = lines
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| "invalid http response".to_string())?;
                if status == 100 {
                    continue;
                }
                let headers = lines
                    .filter_map(|line| {
                        line.split_once(':')
                            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
                    })
                    .collect::<Vec<_>>();
                break (status, headers);
            }
            let mut chunk = vec![0u8; 16384];
            let count = tokio::select! {
                _ = cancel.cancelled() => return Err("context canceled".to_string()),
                result = read_half.read(&mut chunk) => {
                    result.map_err(|error| error.to_string())?
                }
            };
            if count == 0 {
                return Err("unexpected EOF".to_string());
            }
            buffer.extend_from_slice(&chunk[..count]);
        };
        nq_validate_response(status, &headers)?;
        // Drain the body (framing from headers; a
        // close-framed body ends at EOF or cancellation).
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        if let Some(length) = header("content-length").and_then(|value| value.parse::<i64>().ok()) {
            let mut remaining = length - buffer.len() as i64;
            buffer.clear();
            while remaining > 0 {
                let mut chunk = vec![0u8; 16384];
                let count = tokio::select! {
                    _ = cancel.cancelled() => return Err("context canceled".to_string()),
                    result = read_half.read(&mut chunk) => {
                        result.map_err(|error| error.to_string())?
                    }
                };
                if count == 0 {
                    break;
                }
                remaining -= count as i64;
            }
        } else if header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            // Chunked upload responses are drained by
            // scanning for the terminal chunk; bodies here
            // are tiny acknowledgements.
            loop {
                if buffer.windows(5).any(|window| window == b"0\r\n\r\n") {
                    break;
                }
                let mut chunk = vec![0u8; 16384];
                let count = tokio::select! {
                    _ = cancel.cancelled() => return Err("context canceled".to_string()),
                    result = read_half.read(&mut chunk) => {
                        result.map_err(|error| error.to_string())?
                    }
                };
                if count == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..count]);
            }
        }
        Ok::<(), String>(())
    }
    .await;
    match response {
        Ok(()) => {
            // Official waits for the phase context after
            // draining the response.
            cancel.cancelled().await;
            if let Ok((_, write_half)) = writer.await {
                stream_conn.stream = read_half.unsplit(write_half);
            }
            Ok(())
        }
        Err(error) => {
            if cancel.is_cancelled() {
                if let Ok((_, write_half)) = writer.await {
                    stream_conn.stream = read_half.unsplit(write_half);
                }
                return Ok(());
            }
            writer.abort();
            Err(error)
        }
    }
}

/// loadConnection.run: repeat the transfer, tolerating up
/// to maxConsecutiveErrors before reporting failure.
async fn nq_load_connection_run(
    conn: Arc<NqLoadConnection>,
    cancel: NqCancel,
    state: Arc<NqDirectionState>,
    fail: tokio::sync::mpsc::Sender<String>,
) {
    let mut slot: Option<NqConn> = None;
    let mut consecutive_errors = 0usize;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let result = if conn.is_upload {
            nq_run_upload(&conn, &mut slot, &cancel).await
        } else {
            // Mark active only after response validation
            // inside the download; the flag clears between
            // requests like official.
            nq_run_download(&conn, &mut slot, &cancel).await
        };
        conn.active.store(false, AtomicOrdering::Relaxed);
        match result {
            Ok(()) => consecutive_errors = 0,
            Err(error) => {
                if cancel.is_cancelled() {
                    return;
                }
                consecutive_errors += 1;
                if consecutive_errors > NQ_MAX_CONSECUTIVE_ERRORS {
                    let any_active = state
                        .connections
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|other| other.active.load(AtomicOrdering::Relaxed));
                    if !any_active {
                        let _ = fail.try_send(error);
                    }
                    return;
                }
                slot = None;
            }
        }
    }
}

/// One probe measurement (runProbe): foreign probes dial
/// fresh and close; self probes reuse the paired
/// connection.
struct NqProbeMeasurement {
    total: Duration,
    tcp: Duration,
    tls: Duration,
    http_first: Duration,
    http_loaded: Duration,
    bytes: i64,
    reused: bool,
}

fn nq_probe_measurement(response: &NqRawResponse) -> NqProbeMeasurement {
    let http_start = response.trace.wrote_request;
    let http_first = match (http_start, response.trace.first_byte) {
        (Some(start), Some(first)) if first > start => first - start,
        _ => Duration::ZERO,
    };
    let http_loaded = match http_start {
        Some(start) => Instant::now().saturating_duration_since(start),
        None => Duration::ZERO,
    };
    NqProbeMeasurement {
        total: response.total,
        tcp: response.trace.tcp,
        tls: response.trace.tls,
        http_first,
        http_loaded,
        bytes: response.body_bytes,
        reused: response.trace.reused,
    }
}

async fn nq_run_probe(
    client: &NqClient,
    slot: &mut Option<NqConn>,
    url: &NqUrl,
    expect_reuse: bool,
    cancel: &NqCancel,
) -> Result<NqProbeMeasurement, String> {
    let response = client.get(slot, url, !expect_reuse, false, cancel).await?;
    nq_validate_response(response.status, &response.headers)?;
    let measurement = nq_probe_measurement(&response);
    if expect_reuse && !measurement.reused {
        return Err("self probe did not reuse an existing connection".to_string());
    }
    Ok(measurement)
}

/// collectProbeRound: foreign and self probes in
/// parallel.
async fn nq_probe_round(
    state: &Arc<NqDirectionState>,
    plan: &NqDirectionPlan,
    base_client: &NqClient,
    cancel: &NqCancel,
) -> Option<NqProbeRound> {
    let conn = state.pick_ready_connection()?;
    let foreign_client = NqClient {
        counter: None,
        ..base_client.clone()
    };
    let self_client = NqClient {
        counter: None,
        ..base_client.clone()
    };
    let probe_url = plan.probe_url.clone();
    let foreign_cancel = cancel.clone();
    let foreign = async move {
        let mut slot = None;
        nq_run_probe(
            &foreign_client,
            &mut slot,
            &probe_url,
            false,
            &foreign_cancel,
        )
        .await
    };
    let self_url = plan.probe_url.clone();
    let self_cancel = cancel.clone();
    let self_probe = async move {
        let mut slot = conn.probe_slot.lock().await;
        nq_run_probe(&self_client, &mut slot, &self_url, true, &self_cancel).await
    };
    let (foreign, self_result) = tokio::join!(foreign, self_probe);
    let foreign = foreign.ok()?;
    let self_result = self_result.ok()?;
    Some(NqProbeRound {
        interval: state.current_interval.load(AtomicOrdering::Relaxed),
        tcp: foreign.tcp,
        tls: foreign.tls,
        http_first: foreign.http_first,
        http_loaded: self_result.http_loaded,
    })
}

/// measureDirection: ramp load connections, sample EWMA
/// capacity, track stability, finish on responsiveness
/// stability or the runtime budget.
async fn nq_measure_direction(
    base_client: &NqClient,
    plan: NqDirectionPlan,
    probe_bytes: i64,
    max_runtime: Duration,
    on_progress: Arc<dyn Fn(i64, i32) + Send + Sync>,
) -> Result<NqDirectionMeasurement, String> {
    let cancel = NqCancel::new();
    let state = Arc::new(NqDirectionState {
        total_bytes: Arc::new(AtomicI64::new(0)),
        current_capacity: AtomicI64::new(0),
        current_rpm: AtomicI32::new(0),
        current_interval: AtomicI64::new(0),
        connections: Mutex::new(Vec::new()),
        probe: Mutex::new(NqProbeState::default()),
    });
    let (fail_tx, mut fail_rx) = tokio::sync::mpsc::channel::<String>(1);
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let add_connection = |tasks: &mut Vec<tokio::task::JoinHandle<()>>| {
        let client = NqClient {
            counter: Some(state.total_bytes.clone()),
            count_read: !plan.is_upload,
            count_write: plan.is_upload,
            ..base_client.clone()
        };
        let conn = Arc::new(NqLoadConnection {
            client,
            data_url: plan.data_url.clone(),
            is_upload: plan.is_upload,
            active: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            probe_slot: tokio::sync::Mutex::new(None),
        });
        state.connections.lock().unwrap().push(conn.clone());
        tasks.push(runtime::spawn_scoped(nq_load_connection_run(
            conn,
            cancel.clone(),
            state.clone(),
            fail_tx.clone(),
        )));
    };
    for _ in 0..NQ_SETTINGS.initial_connections {
        add_connection(&mut tasks);
    }
    // Prober.
    {
        let state = state.clone();
        let cancel = cancel.clone();
        let base_client = base_client.clone();
        let plan = NqDirectionPlan {
            data_url: plan.data_url.clone(),
            probe_url: plan.probe_url.clone(),
            is_upload: plan.is_upload,
        };
        tasks.push(runtime::spawn_scoped(async move {
            loop {
                let interval = nq_probe_interval(
                    state.current_capacity.load(AtomicOrdering::Relaxed),
                    probe_bytes,
                );
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(interval) => {}
                }
                if let Some(round) = nq_probe_round(&state, &plan, &base_client, &cancel).await {
                    state.record_probe_round(round);
                }
            }
        }));
    }

    let mut throughput_tracker = NqStabilityTracker::new();
    let mut responsiveness_tracker = NqStabilityTracker::new();
    let start = Instant::now();
    let mut sample_ticker = tokio::time::interval(NQ_SETTINGS.sample_interval);
    sample_ticker.tick().await;
    let mut interval_ticker = tokio::time::interval(NQ_SETTINGS.stability_interval);
    interval_ticker.tick().await;
    let mut progress_ticker = tokio::time::interval(NQ_SETTINGS.progress_interval);
    progress_ticker.tick().await;
    let deadline = tokio::time::sleep(max_runtime);
    tokio::pin!(deadline);
    let mut prev_sample_bytes: i64 = 0;
    let mut prev_sample_time = start;
    let mut prev_interval_bytes: i64 = 0;
    let mut prev_interval_time = start;
    let mut ewma_capacity: f64 = 0.0;
    let mut goodput_saturated = false;
    let mut interval_index: i64 = 0;
    let result = loop {
        tokio::select! {
            error = fail_rx.recv() => {
                break Err(error.unwrap_or_else(|| "load connection failed".to_string()));
            }
            now = sample_ticker.tick() => {
                let now = now.into_std();
                let current_bytes = state.total_bytes.load(AtomicOrdering::Relaxed);
                let elapsed = now.duration_since(prev_sample_time).as_secs_f64();
                if elapsed > 0.0 {
                    let instantaneous =
                        (current_bytes - prev_sample_bytes) as f64 * 8.0 / elapsed;
                    if ewma_capacity == 0.0 {
                        ewma_capacity = instantaneous;
                    } else {
                        ewma_capacity = 0.3 * instantaneous + 0.7 * ewma_capacity;
                    }
                    state
                        .current_capacity
                        .store(ewma_capacity as i64, AtomicOrdering::Relaxed);
                }
                prev_sample_bytes = current_bytes;
                prev_sample_time = now;
            }
            _ = interval_ticker.tick() => {
                let now = Instant::now();
                let current_bytes = state.total_bytes.load(AtomicOrdering::Relaxed);
                let elapsed = now.duration_since(prev_interval_time).as_secs_f64();
                if elapsed > 0.0 {
                    let interval_bps =
                        (current_bytes - prev_interval_bytes) as f64 * 8.0 / elapsed;
                    {
                        let mut probe = state.probe.lock().unwrap();
                        probe.throughputs.push((interval_index, interval_bps));
                    }
                    let throughput_stable = throughput_tracker.add(interval_bps);
                    if throughput_stable
                        && state.probe.lock().unwrap().throughput_window.is_none()
                    {
                        let lower = (interval_index
                            - NQ_SETTINGS.moving_avg_distance as i64
                            + 1)
                            .max(0);
                        state.probe.lock().unwrap().throughput_window =
                            Some((lower, interval_index));
                    }
                    if !goodput_saturated
                        && (throughput_stable
                            || (state.connection_count() >= NQ_SETTINGS.max_connections
                                && throughput_tracker.ready()))
                    {
                        goodput_saturated = true;
                    }
                    if state.connection_count() < NQ_SETTINGS.max_connections {
                        add_connection(&mut tasks);
                    }
                }
                if goodput_saturated {
                    let values = {
                        let mut probe = state.probe.lock().unwrap();
                        std::mem::take(&mut probe.interval_values)
                    };
                    if !values.is_empty()
                        && responsiveness_tracker.add(nq_upper_trimmed_mean(
                            &values,
                            NQ_SETTINGS.trim_percent,
                        ))
                        && state
                            .probe
                            .lock()
                            .unwrap()
                            .responsiveness_window
                            .is_none()
                    {
                        let lower = (interval_index
                            - NQ_SETTINGS.moving_avg_distance as i64
                            + 1)
                            .max(0);
                        state.probe.lock().unwrap().responsiveness_window =
                            Some((lower, interval_index));
                        break Ok(());
                    }
                }
                prev_interval_bytes = current_bytes;
                prev_interval_time = now;
                interval_index += 1;
                state
                    .current_interval
                    .store(interval_index, AtomicOrdering::Relaxed);
            }
            _ = progress_ticker.tick() => {
                on_progress(
                    ewma_capacity as i64,
                    state.current_rpm.load(AtomicOrdering::Relaxed),
                );
            }
            _ = &mut deadline => {
                break Ok(());
            }
        }
    };
    cancel.cancel();
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    result?;
    Ok(NqDirectionMeasurement {
        capacity: state.final_capacity(start.elapsed()),
        rpm: state.final_rpm(),
        capacity_accuracy: throughput_tracker.accuracy(),
        rpm_accuracy: responsiveness_tracker.accuracy(),
    })
}

/// measureIdleLatency: idleProbeCount fresh probes,
/// median total, max probe body bytes.
async fn nq_measure_idle_latency(
    base_client: &NqClient,
    config: &NqResolvedConfig,
) -> Result<(i32, i64), String> {
    let cancel = NqCancel::new();
    let mut latencies = Vec::new();
    let mut max_probe_bytes: i64 = 0;
    for _ in 0..NQ_SETTINGS.idle_probe_count {
        let mut slot = None;
        let measurement =
            nq_run_probe(base_client, &mut slot, &config.small_url, false, &cancel).await?;
        latencies.push(measurement.total.as_millis() as i64);
        max_probe_bytes = max_probe_bytes.max(measurement.bytes);
    }
    latencies.sort_unstable();
    Ok((latencies[latencies.len() / 2] as i32, max_probe_bytes))
}

/// Boxed entry: the measurement future is large; keep it
/// off caller stacks (debug builds overflowed tokio
/// worker stacks when inlined).
#[doc(hidden)]
pub fn api_network_quality_test<'a>(
    engine: &'a Arc<ServiceManager>,
    request: &'a [u8],
    tx: &'a tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Pin<Box<dyn std::future::Future<Output = (i32, String)> + Send + 'a>> {
    Box::pin(api_network_quality_test_inner(engine, request, tx))
}

async fn api_network_quality_test_inner(
    engine: &Arc<ServiceManager>,
    request: &[u8],
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    let mut reader = proto_wire::Reader::new(request);
    let config_url_field = reader.string_field(1).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let outbound_tag = reader.string_field(2).unwrap_or_default();
    let mut reader = proto_wire::Reader::new(request);
    let serial = reader.varint_field(3).unwrap_or(0) != 0;
    let mut reader = proto_wire::Reader::new(request);
    let max_runtime_seconds = reader.varint_field(4).unwrap_or(0) as i32;
    let mut reader = proto_wire::Reader::new(request);
    let http3 = reader.varint_field(5).unwrap_or(0) != 0;
    let outbound = match api_resolve_outbound(engine, &outbound_tag) {
        Ok(tag) => tag,
        Err((code, message)) => return (code, message),
    };
    // daemon StartNetworkQualityTest: the http3 factory
    // is created before Run; without an HTTP/3 measurement
    // transport this errors explicitly.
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
                    0,
                    true,
                    ($error).as_ref(),
                    [0; 4],
                ))
                .await;
            return (GRPC_OK, String::new());
        }};
    }
    if http3 {
        fail!("http3 network quality measurement is not implemented");
    }
    // normalizeMaxRuntime.
    let max_runtime = if max_runtime_seconds == 0 {
        NQ_DEFAULT_MAX_RUNTIME
    } else if max_runtime_seconds < 0 {
        fail!("max runtime must be positive");
    } else {
        Duration::from_secs(max_runtime_seconds as u64)
    };
    let config_url = nq_resolve_config_url(&config_url_field);
    let base_client = NqClient {
        engine: engine.clone(),
        outbound: outbound.clone(),
        connect_endpoint: String::new(),
        counter: None,
        count_read: false,
        count_write: false,
    };
    // fetchConfig through the plain HTTP client (no
    // connect-endpoint rewrite yet).
    let config_body = {
        let cancel = NqCancel::new();
        let mut slot = None;
        let url = match NqUrl::parse(&config_url) {
            Ok(url) => url,
            Err(error) => fail!(format!("fetch config: {error}")),
        };
        match base_client.get(&mut slot, &url, false, true, &cancel).await {
            Ok(response) => {
                if let Err(error) = nq_validate_response(response.status, &response.headers) {
                    fail!(format!("fetch config: {error}"));
                }
                response.body
            }
            Err(error) => fail!(format!("fetch config: {error}")),
        }
    };
    let config_json: serde_json::Value = match serde_json::from_slice(&config_body) {
        Ok(value) => value,
        Err(error) => fail!(format!("fetch config: decode config: {error}")),
    };
    let config = match nq_validate_config(&config_json) {
        Ok(config) => config,
        Err(error) => fail!(format!("validate config: {error}")),
    };
    let base_client = NqClient {
        connect_endpoint: config.connect_endpoint.clone(),
        ..base_client
    };

    let started = Arc::new(Mutex::new(Instant::now()));
    let report = {
        let tx = tx.clone();
        let started = started.clone();
        move |phase: i32,
              download_capacity: i64,
              upload_capacity: i64,
              download_rpm: i32,
              upload_rpm: i32,
              idle_latency_ms: i32,
              accuracies: [i32; 4]| {
            let elapsed = started.lock().unwrap().elapsed().as_millis() as i64;
            let _ = tx.try_send(nq_progress_message(
                phase,
                download_capacity,
                upload_capacity,
                download_rpm,
                upload_rpm,
                idle_latency_ms,
                elapsed,
                false,
                "",
                accuracies,
            ));
        }
    };
    report(0, 0, 0, 0, 0, 0, [0; 4]);
    let (idle_latency_ms, probe_bytes) =
        match Box::pin(nq_measure_idle_latency(&base_client, &config)).await {
            Ok(value) => value,
            Err(error) => fail!(format!("measure idle latency: {error}")),
        };
    report(0, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
    *started.lock().unwrap() = Instant::now();

    let download_plan = NqDirectionPlan {
        data_url: config.large_url.clone(),
        probe_url: config.small_url.clone(),
        is_upload: false,
    };
    let upload_plan = NqDirectionPlan {
        data_url: config.upload_url.clone(),
        probe_url: config.small_url.clone(),
        is_upload: true,
    };
    let (download, upload) = if serial {
        let (download_runtime, upload_runtime) = nq_split_runtime_budget(max_runtime, 2);
        report(1, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        let progress = {
            let report = report.clone();
            Arc::new(move |capacity: i64, rpm: i32| {
                report(1, capacity, 0, rpm, 0, idle_latency_ms, [0; 4]);
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let download = match Box::pin(nq_measure_direction(
            &base_client,
            download_plan,
            probe_bytes,
            download_runtime,
            progress,
        ))
        .await
        {
            Ok(measurement) => measurement,
            Err(error) => fail!(format!("measure download: {error}")),
        };
        report(
            2,
            download.capacity,
            0,
            download.rpm,
            0,
            idle_latency_ms,
            [0; 4],
        );
        let progress = {
            let report = report.clone();
            let download_capacity = download.capacity;
            let download_rpm = download.rpm;
            Arc::new(move |capacity: i64, rpm: i32| {
                report(
                    2,
                    download_capacity,
                    capacity,
                    download_rpm,
                    rpm,
                    idle_latency_ms,
                    [0; 4],
                );
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let upload = match Box::pin(nq_measure_direction(
            &base_client,
            upload_plan,
            probe_bytes,
            upload_runtime,
            progress,
        ))
        .await
        {
            Ok(measurement) => measurement,
            Err(error) => fail!(format!("measure upload: {error}")),
        };
        (download, upload)
    } else {
        report(1, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        report(2, 0, 0, 0, 0, idle_latency_ms, [0; 4]);
        let progress_state = Arc::new(Mutex::new([0i64; 4]));
        let make_progress = |phase: i32| {
            let report = report.clone();
            let progress_state = progress_state.clone();
            Arc::new(move |capacity: i64, rpm: i32| {
                let snapshot = {
                    let mut state = progress_state.lock().unwrap();
                    if phase == 1 {
                        state[0] = capacity;
                        state[2] = rpm as i64;
                    } else {
                        state[1] = capacity;
                        state[3] = rpm as i64;
                    }
                    *state
                };
                report(
                    phase,
                    snapshot[0],
                    snapshot[1],
                    snapshot[2] as i32,
                    snapshot[3] as i32,
                    idle_latency_ms,
                    [0; 4],
                );
            }) as Arc<dyn Fn(i64, i32) + Send + Sync>
        };
        let download_task = runtime::spawn_scoped({
            let base_client = base_client.clone();
            let progress = make_progress(1);
            async move {
                nq_measure_direction(
                    &base_client,
                    download_plan,
                    probe_bytes,
                    max_runtime,
                    progress,
                )
                .await
            }
        });
        let upload_task = runtime::spawn_scoped({
            let base_client = base_client.clone();
            let progress = make_progress(2);
            async move {
                nq_measure_direction(
                    &base_client,
                    upload_plan,
                    probe_bytes,
                    max_runtime,
                    progress,
                )
                .await
            }
        });
        // measureParallel: one direction's error cancels
        // the other; the download error wins.
        let (download, upload) = loop {
            if download_task.is_finished() && upload_task.is_finished() {
                break (download_task.await, upload_task.await);
            }
            if download_task.is_finished() {
                let download = download_task.await;
                if matches!(download, Ok(Err(_))) {
                    upload_task.abort();
                    break (download, upload_task.await);
                }
                break (download, upload_task.await);
            }
            if upload_task.is_finished() {
                let upload = upload_task.await;
                if matches!(upload, Ok(Err(_))) {
                    download_task.abort();
                    break (download_task.await, upload);
                }
                break (download_task.await, upload);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let download = match download {
            Ok(Ok(measurement)) => measurement,
            Ok(Err(error)) => fail!(format!("measure download: {error}")),
            Err(error) => fail!(format!("measure download: {error}")),
        };
        let upload = match upload {
            Ok(Ok(measurement)) => measurement,
            Ok(Err(error)) => fail!(format!("measure upload: {error}")),
            Err(error) => fail!(format!("measure upload: {error}")),
        };
        (download, upload)
    };
    // NewNetworkQualityTestResult: phase done, final,
    // elapsed unset, accuracies carried.
    let _ = tx
        .send(nq_progress_message(
            3,
            download.capacity,
            upload.capacity,
            download.rpm,
            upload.rpm,
            idle_latency_ms,
            0,
            true,
            "",
            [
                download.capacity_accuracy,
                upload.capacity_accuracy,
                download.rpm_accuracy,
                upload.rpm_accuracy,
            ],
        ))
        .await;
    (GRPC_OK, String::new())
}
