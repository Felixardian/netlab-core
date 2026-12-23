// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
mod measure;
#[allow(unused_imports)]
pub use measure::*;
mod transport;
#[allow(unused_imports)]
pub use transport::*;
mod runner;
#[allow(unused_imports)]
pub use runner::*;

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
