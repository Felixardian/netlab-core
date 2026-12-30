//! Tor outbound, two backends selected by capability
//! pre-check (never silently ignore a field):
//!
//! - External tor process (official `protocol/tor/outbound.go`
//!   via cretz/bine `tor.StartConf{ExePath, ExtraArgs, DataDir}`,
//!   `option/tor.go` TorOutboundOptions): selected when
//!   `executable_path` or `extra_args` is set. The process is
//!   spawned lazily on first dial, once per outbound tag, and
//!   killed when the cached handle drops (engine lifetime).
//!   `executable_path` empty defaults to `tor` on PATH (bine
//!   ExePath default). `data_directory` is env-expanded
//!   (official `os.ExpandEnv`) and passed as `--DataDirectory`;
//!   empty creates a temporary data directory deleted on drop
//!   (bine TempDataDirBase behavior). Every `torrc` entry is
//!   passed through as `--<Key> <value>` and `extra_args` are
//!   appended verbatim after them, so extra_args win on
//!   single-value options. A managed loopback `--SocksPort`
//!   is added only when neither torrc nor extra_args set
//!   SocksPort; a user SocksPort must be a plain loopback
//!   `host:port`/`port` we can dial, anything else (unix
//!   socket, `auto`, non-loopback) is an explicit error.
//!   torrc `DataDirectory` is used when `data_directory` is
//!   empty; `data_directory` wins when both are set.
//!   Readiness = SOCKS port accepts and answers the greeting;
//!   bootstrap completion is not waited on (the SOCKS request
//!   itself blocks inside tor until a circuit is ready), and
//!   early process exit omits stderr when bridge options are present.
//! - Embedded Arti (user decision 2026-12-17): selected when
//!   neither external field is set. `data_directory`: Arti
//!   state+cache under it (`<dir>/arti-state`, `<dir>/arti-cache`);
//!   empty uses Arti defaults. `torrc`: `DataDirectory` (when
//!   `data_directory` is empty), Bridge and
//!   UseBridges map to Arti. ClientTransportPlugin supports an
//!   existing local SOCKS5 PT. Other plugin forms require external
//!   tor. The embedded backend never launches plugin executables.
//!
//! With a detour both backends use a private authenticated loopback SOCKS
//! bridge for relay connections. Application streams are always opened by
//! Tor. protocol/tor/outbound.go does not retry a failed stream or replay
//! application bytes. Backend bootstrap and circuit management remain native.

mod bridge;
use common::{msg, BoxStream, CoreError, LogLevel, Logger, Target};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct TorParams {
    pub executable_path: String,
    pub extra_args: Vec<String>,
    pub data_directory: String,
    pub torrc: Vec<(String, String)>,
    pub detour: Option<String>,
    pub domain_resolver: bool,
}

impl TorParams {
    pub fn from_kind(kind: &common::OutboundKind) -> Option<Self> {
        let common::OutboundKind::Tor {
            executable_path,
            extra_args,
            data_directory,
            torrc,
            detour,
            domain_resolver,
        } = kind
        else {
            return None;
        };
        Some(Self {
            executable_path: executable_path.clone(),
            extra_args: extra_args.clone(),
            data_directory: data_directory.clone(),
            torrc: torrc.clone(),
            detour: detour.clone(),
            domain_resolver: domain_resolver.is_some(),
        })
    }
}

/// tor-ptmgr 0.49 unmanaged PT. Keep bridge parameters on this host.
fn parse_plugin(
    value: &str,
) -> Result<(arti_client::config::PtTransportName, std::net::SocketAddr), &'static str> {
    let invalid = "torrc ClientTransportPlugin requires a transport name, socks5 and a loopback address with a nonzero port (use external tor for other forms)";
    let mut fields = value.split_whitespace();
    let name = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
    if fields.next() != Some("socks5") {
        return Err(invalid);
    }
    let addr: std::net::SocketAddr = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
    if fields.next().is_some() || !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(invalid);
    }
    Ok((name, addr))
}

/// Effective Arti configuration from the tor outbound fields.
#[derive(Debug, Clone, PartialEq)]
pub struct TorConfig {
    pub data_directory: String,
    /// Direct or pluggable bridge lines (torrc `Bridge` values).
    pub bridges: Vec<String>,
    pub use_bridges: Option<bool>,
    pub transports: Vec<(arti_client::config::PtTransportName, std::net::SocketAddr)>,
}

/// External tor process configuration: every field passes
/// through to the spawned process.
#[derive(Debug, Clone, PartialEq)]
pub struct ExternalTorConfig {
    pub executable_path: String,
    pub extra_args: Vec<String>,
    /// Env-expanded; empty = temporary data directory.
    pub data_directory: String,
    /// torrc entries passed as `--Key value` (DataDirectory
    /// already resolved into `data_directory`).
    pub torrc: Vec<(String, String)>,
    /// User-configured loopback SOCKS address from torrc /
    /// extra_args SocksPort; `None` = managed free port.
    pub socks_addr: Option<std::net::SocketAddr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TorBackend {
    Arti(TorConfig),
    External(ExternalTorConfig),
}

fn expand_env(path: &str) -> String {
    // os.ExpandEnv equivalent for $VAR / ${VAR}.
    let mut out = String::new();
    let mut rest = path;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        if let Some(stripped) = tail.strip_prefix('{') {
            if let Some(end) = stripped.find('}') {
                out.push_str(&std::env::var(&stripped[..end]).unwrap_or_default());
                rest = &stripped[end + 1..];
                continue;
            }
        }
        let name_len = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .map(char::len_utf8)
            .sum::<usize>();
        if name_len == 0 {
            out.push('$');
            rest = tail;
        } else {
            out.push_str(&std::env::var(&tail[..name_len]).unwrap_or_default());
            rest = &tail[name_len..];
        }
    }
    out.push_str(rest);
    out
}

/// Parse a user SocksPort value we can dial: `port`,
/// `127.0.0.1:port`, `[::1]:port`, optionally followed by
/// tor SocksPort flags (ignored for dialing, still passed
/// through to the process).
fn parse_socks_port(value: &str) -> Result<std::net::SocketAddr, String> {
    let first = value.split_whitespace().next().unwrap_or_default();
    if let Ok(port) = first.parse::<u16>() {
        if port == 0 {
            return Err("SocksPort 0/auto cannot be dialed".into());
        }
        return Ok(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    }
    match first.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.ip().is_loopback() && addr.port() != 0 => Ok(addr),
        _ => Err(format!(
            "SocksPort {value} is not a plain loopback host:port the outbound can dial"
        )),
    }
}

/// Validate fields and select the backend that can honor
/// every configured field. Pure, so config errors are
/// testable offline.
pub fn validate(params: &TorParams) -> Result<TorBackend, CoreError> {
    validate_with_dialer(params, &net::current_dialer_options())
}

pub fn validate_with_dialer(
    params: &TorParams,
    dialer: &common::DialerOptions,
) -> Result<TorBackend, CoreError> {
    let mut problems: Vec<String> = Vec::new();
    if params.detour.is_some()
        && params.extra_args.iter().any(|arg| {
            let arg = arg.to_ascii_lowercase();
            arg == "-f" || arg.starts_with("--defaults-torrc") || arg.contains("socks5proxy")
        })
    {
        problems
            .push("detour conflicts with upstream proxy or torrc override in extra_args".into());
    }
    if params.domain_resolver {
        problems.push("domain_resolver is not supported: names resolve inside Tor".to_string());
    }
    // Dialer socket options neither backend can honor.
    let mut socket_fields: Vec<&str> = Vec::new();
    if dialer.bind_interface.is_some() {
        socket_fields.push("bind_interface");
    }
    if dialer.inet4_bind_address.is_some() {
        socket_fields.push("inet4_bind_address");
    }
    if dialer.inet6_bind_address.is_some() {
        socket_fields.push("inet6_bind_address");
    }
    if dialer.protect_path.is_some() {
        socket_fields.push("protect_path");
    }
    if dialer.routing_mark != 0 {
        socket_fields.push("routing_mark");
    }
    if net::effective_netns_path(dialer).is_some() {
        socket_fields.push("netns");
    }
    if dialer.tcp_fast_open {
        socket_fields.push("tcp_fast_open");
    }
    if dialer.tcp_multi_path {
        socket_fields.push("tcp_multi_path");
    }
    if !dialer.network_type.is_empty() || !dialer.fallback_network_type.is_empty() {
        socket_fields.push("network_type");
    }
    if !socket_fields.is_empty() {
        problems.push(format!(
            "dialer fields not supported by the tor backends: {}",
            socket_fields.join(", ")
        ));
    }

    let external = !params.executable_path.is_empty() || !params.extra_args.is_empty();
    let backend = if external {
        let mut data_directory = expand_env(&params.data_directory);
        let mut torrc: Vec<(String, String)> = Vec::new();
        let mut socks_addr: Option<std::net::SocketAddr> = None;
        for (key, value) in &params.torrc {
            if params.detour.is_some() && key.to_ascii_lowercase().starts_with("socks5proxy") {
                continue;
            }
            if key.eq_ignore_ascii_case("DataDirectory") {
                if data_directory.is_empty() {
                    data_directory = expand_env(value);
                }
                continue;
            }
            if key.eq_ignore_ascii_case("SocksPort") {
                match parse_socks_port(value) {
                    Ok(addr) => socks_addr = Some(addr),
                    Err(e) => problems.push(e),
                }
            }
            torrc.push((key.clone(), value.clone()));
        }
        // extra_args SocksPort (either --SocksPort value or
        // --SocksPort=value) wins over torrc, matching the
        // argument order we spawn with.
        let mut args = params.extra_args.iter().peekable();
        while let Some(arg) = args.next() {
            let value = if arg.eq_ignore_ascii_case("--SocksPort") {
                args.next().cloned()
            } else if arg
                .get(..12)
                .is_some_and(|s| s.eq_ignore_ascii_case("--SocksPort="))
            {
                Some(arg[12..].to_string())
            } else {
                None
            };
            if let Some(value) = value {
                match parse_socks_port(&value) {
                    Ok(addr) => socks_addr = Some(addr),
                    Err(e) => problems.push(e),
                }
            }
        }
        let mut extra_args = params.extra_args.clone();
        // protocol/tor/outbound.go: an explicit data directory may
        // supply its own GeoIP databases alongside bridge settings.
        if !params.data_directory.is_empty() && !data_directory.is_empty() {
            let dir = std::path::Path::new(&data_directory);
            let rc = dir.join("torrc");
            match std::fs::metadata(&rc) {
                Ok(meta) if meta.is_dir() => problems.push(format!(
                    "Tor configuration path is a directory: {}",
                    rc.display()
                )),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    problems.push(format!("Tor configuration: {e}"))
                }
                _ => {}
            }
            for (file, flag) in [("geoip", "--GeoIPFile"), ("geoip6", "--GeoIPv6File")] {
                let path = dir.join(file);
                if !extra_args.iter().any(|arg| arg == flag) && path.is_file() {
                    let path =
                        std::path::absolute(&path).map_err(|e| msg(format!("Tor {flag}: {e}")))?;
                    extra_args.extend([flag.to_string(), path.to_string_lossy().into_owned()]);
                }
            }
        }
        TorBackend::External(ExternalTorConfig {
            executable_path: if params.executable_path.is_empty() {
                "tor".to_string()
            } else {
                expand_env(&params.executable_path)
            },
            extra_args,
            data_directory,
            torrc,
            socks_addr,
        })
    } else {
        let mut data_directory = expand_env(&params.data_directory);
        let mut bridges: Vec<String> = Vec::new();
        let mut use_bridges: Option<bool> = None;
        let mut transports = Vec::new();
        let mut required = std::collections::HashSet::new();
        let mut unsupported_torrc: Vec<String> = Vec::new();
        for (key, value) in &params.torrc {
            if params.detour.is_some() && key.to_ascii_lowercase().starts_with("socks5proxy") {
                continue;
            }
            if key.eq_ignore_ascii_case("DataDirectory") {
                if data_directory.is_empty() {
                    data_directory = expand_env(value);
                }
            } else if key.eq_ignore_ascii_case("Bridge") {
                match value.parse::<arti_client::config::BridgeConfigBuilder>() {
                    Ok(bridge) if bridge.build().is_ok() => {
                        if let Some(name) = bridge.get_transport().filter(|name| !name.is_empty()) {
                            required.insert(name.to_owned());
                        }
                        bridges.push(value.clone());
                    }
                    _ => problems.push("torrc Bridge line is invalid".to_owned()),
                }
            } else if key.eq_ignore_ascii_case("ClientTransportPlugin") {
                match parse_plugin(value) {
                    Ok((name, addr)) => {
                        if transports.iter().any(|(known, _)| known == &name) {
                            problems
                                .push("duplicate torrc ClientTransportPlugin protocol".to_owned());
                        } else {
                            transports.push((name, addr));
                        }
                    }
                    Err(error) => problems.push(error.to_string()),
                }
            } else if key.eq_ignore_ascii_case("UseBridges") {
                match value.trim() {
                    "1" | "true" => use_bridges = Some(true),
                    "0" | "false" => use_bridges = Some(false),
                    other => problems.push(format!(
                        "torrc UseBridges value {other} is not supported (0 or 1)"
                    )),
                }
            } else {
                unsupported_torrc.push(key.clone());
            }
        }
        // Arti accepts a mix with just one usable bridge. Require every
        // declared bridge to have a matching transport, independent of order.
        if required
            .iter()
            .any(|name| !transports.iter().any(|(pt, _)| pt.to_string() == *name))
        {
            problems.push(
                "torrc Bridge needs a matching ClientTransportPlugin (or external tor)".to_owned(),
            );
        }
        if use_bridges == Some(true) && bridges.is_empty() {
            problems.push("torrc UseBridges 1 with no Bridge lines".to_string());
        }
        if !unsupported_torrc.is_empty() {
            problems.push(format!(
                "torrc keys not supported by the Arti backend: {} (set executable_path/extra_args to pass them to a tor process)",
                unsupported_torrc.join(", ")
            ));
        }
        let config = TorConfig {
            data_directory,
            bridges,
            use_bridges,
            transports,
        };
        if problems.is_empty() {
            // Exercise the exact builder used at bootstrap, without I/O.
            arti_config(&config)?;
        }
        TorBackend::Arti(config)
    };
    if problems.is_empty() {
        Ok(backend)
    } else {
        let context = if params.detour.is_some() {
            " with detour"
        } else {
            ""
        };
        Err(msg(format!(
            "tor outbound{context}: {}",
            problems.join("; ")
        )))
    }
}

pub type ArtiClient = arti_client::TorClient<bridge::Runtime>;

/// Tor diagnostics sink (boundedness batch 4): every tor
/// diagnostic goes through the engine logger (tag
/// `outbound/tor[<tag>]`), inheriting its level filter,
/// warn limiter, 16KiB entry cap and ring bounds, instead
/// of bypassing all of them with `eprintln!`. A `None`
/// logger (unit tests) drops diagnostics.
#[derive(Clone, Default)]
pub struct TorLog {
    logger: Option<Arc<Logger>>,
    tag: String,
}

impl TorLog {
    pub fn new(logger: Option<Arc<Logger>>, tag: String) -> TorLog {
        TorLog { logger, tag }
    }

    fn emit(&self, level: LogLevel, message: String) {
        if let Some(logger) = &self.logger {
            logger.log_tagged(level, &self.tag, message);
        }
    }

    fn debug(&self, message: String) {
        self.emit(LogLevel::Debug, message);
    }

    fn info(&self, message: String) {
        self.emit(LogLevel::Info, message);
    }

    fn warn(&self, message: String) {
        self.emit(LogLevel::Warn, message);
    }

    fn error(&self, message: String) {
        self.emit(LogLevel::Error, message);
    }
}

/// A running tor backend for one outbound tag.
pub struct TorClient {
    backend: TorClientBackend,
    _bridge: Option<bridge::Bridge>,
    log: TorLog,
}

enum TorClientBackend {
    Arti(Arc<ArtiClient>),
    External(Arc<ExternalTor>),
}

/// Spawn/bootstrap the selected backend. Network/process
/// work happens here; the first dial pays it.
pub async fn start(backend: &TorBackend, log: TorLog) -> Result<Arc<TorClient>, CoreError> {
    start_with_detour(backend, log, None).await
}

pub async fn start_with_detour(
    backend: &TorBackend,
    log: TorLog,
    detour: Option<(String, std::sync::Weak<dyn adapter::DialContext>)>,
) -> Result<Arc<TorClient>, CoreError> {
    let bridge = match detour {
        Some((tag, ctx)) => Some(bridge::Bridge::start(tag, ctx).await?),
        None => None,
    };
    let backend = match backend {
        TorBackend::Arti(config) => {
            TorClientBackend::Arti(bootstrap_arti(config, &log, bridge.as_ref()).await?)
        }
        TorBackend::External(config) => {
            TorClientBackend::External(Arc::new(ExternalTor::spawn(config, bridge.as_ref()).await?))
        }
    };
    Ok(Arc::new(TorClient {
        backend,
        log,
        _bridge: bridge,
    }))
}

/// Diagnostic layer a tor dial failure belongs to, so a
/// failure log shows where it stuck: bootstrap (directory/
/// guard access), circuit (path building/collapse), stream
/// (stream launch/target), exit (exit relay/DNS at exit),
/// or config (local config/auth/state, never transient).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorLayer {
    Bootstrap,
    Circuit,
    Stream,
    Exit,
    Config,
}

impl TorLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            TorLayer::Bootstrap => "bootstrap",
            TorLayer::Circuit => "circuit",
            TorLayer::Stream => "stream",
            TorLayer::Exit => "exit",
            TorLayer::Config => "config",
        }
    }
}

/// Classify an Arti error by its typed `ErrorKind` into
/// (layer, retryable). `message` is consulted only for the
/// registered circuit-closed string fallback (see module
/// docs); every other decision is kind-based.
pub fn classify_arti_error(kind: arti_client::ErrorKind, message: &str) -> (TorLayer, bool) {
    use arti_client::ErrorKind as EK;
    use TorLayer as L;
    match kind {
        // Bootstrap / directory access: transient network
        // conditions; a fresh attempt may get through.
        EK::TorAccessFailed
        | EK::BootstrapRequired
        | EK::DirectoryExpired
        | EK::TorDirectoryError
        | EK::TorDirectoryUnusable
        | EK::LocalNetworkError => (L::Bootstrap, true),
        EK::ClockSkew | EK::TorDocumentRejected | EK::SoftwareDeprecated => (L::Bootstrap, false),
        // Circuit construction / collapse / timeout: the
        // classic transient tor failure (Circuit closed).
        EK::CircuitCollapse
        | EK::CircuitRefused
        | EK::NoPath
        | EK::NoExit
        | EK::RelayTooBusy
        | EK::TorNetworkTimeout
        | EK::TransientFailure => (L::Circuit, true),
        EK::TorProtocolViolation => {
            // Registered string fallback: tor-proto
            // CircProto("Circuit closed while waiting").
            let transient = message.contains("Circuit closed");
            (L::Circuit, transient)
        }
        EK::RelayIdMismatch | EK::LocalProtocolViolation => (L::Circuit, false),
        // Exit relay / remote DNS: timeouts and exit-side
        // network failure may succeed via another exit;
        // policy rejection and NXDOMAIN will not change
        // for this target.
        EK::RemoteNetworkTimeout
        | EK::ExitTimeout
        | EK::RemoteNetworkFailed
        | EK::RemoteHostResolutionFailed => (L::Exit, true),
        EK::ExitPolicyRejected | EK::RemoteHostNotFound => (L::Exit, false),
        // Stream launch: closed/reset/error streams and
        // onion reachability are transient; refusal,
        // invalid/forbidden target and auth are permanent.
        EK::RemoteStreamClosed
        | EK::RemoteStreamReset
        | EK::RemoteStreamError
        | EK::OnionServiceConnectionFailed
        | EK::OnionServiceNotRunning => (L::Stream, true),
        EK::RemoteConnectionRefused
        | EK::InvalidStreamTarget
        | EK::ForbiddenStreamTarget
        | EK::OnionServiceNotFound
        | EK::OnionServiceProtocolViolation
        | EK::OnionServiceMissingClientAuth
        | EK::OnionServiceWrongClientAuth
        | EK::OnionServiceAddressInvalid
        | EK::RemoteProtocolViolation => (L::Stream, false),
        // Everything else (config, state, filesystem,
        // keystore, shutdown, bugs, unknown): permanent.
        _ => (L::Config, false),
    }
}

/// Classify an external-tor SOCKS5 reply code (RFC 1928):
/// general failure / network unreachable / host
/// unreachable / TTL expired are transient circuit-side
/// failures; not-allowed and connection-refused are the
/// target/policy refusing, hence permanent.
pub fn classify_socks_reply(code: u8) -> (TorLayer, bool) {
    match code {
        1 | 3 | 4 | 6 => (TorLayer::Circuit, true),
        2 => (TorLayer::Exit, false),
        5 => (TorLayer::Stream, false),
        _ => (TorLayer::Stream, false),
    }
}

/// Retries after the first attempt for transient errors.
pub const TOR_DIAL_MAX_RETRIES: u32 = 3;

/// Backoff before retry `retry` (1-based): 500ms, 1s, 2s
/// plus caller-supplied jitter in [0, 250]ms.
pub fn tor_retry_backoff(retry: u32, jitter_ms: u64) -> std::time::Duration {
    let base_ms = 500u64 << retry.saturating_sub(1).min(2);
    std::time::Duration::from_millis(base_ms + jitter_ms.min(250))
}

/// One failed dial attempt with its classification.
#[derive(Debug)]
pub struct TorDialFailure {
    pub error: CoreError,
    pub layer: TorLayer,
    pub retryable: bool,
    /// Typed kind / reply code for diagnostics (no target).
    pub kind: String,
}

/// Run `attempt` until success, a permanent failure, or
/// the retry budget is spent. Only dial-phase work may be
/// passed in (no application data sent yet). `sleep` is
/// injected so tests observe the backoff schedule without
/// waiting. Returns the last failure unchanged.
pub async fn dial_with_retry<T, F, Fut, S, SFut>(
    mut attempt: F,
    mut sleep: S,
    jitter_ms: impl Fn() -> u64,
    log: &TorLog,
) -> Result<T, TorDialFailure>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T, TorDialFailure>>,
    S: FnMut(std::time::Duration) -> SFut,
    SFut: std::future::Future<Output = ()>,
{
    let mut attempt_no = 1u32;
    loop {
        match attempt(attempt_no).await {
            Ok(value) => return Ok(value),
            Err(failure) => {
                if !failure.retryable || attempt_no > TOR_DIAL_MAX_RETRIES {
                    return Err(failure);
                }
                let delay = tor_retry_backoff(attempt_no, jitter_ms());
                log.warn(format!(
                    "layer={} kind={} attempt={} transient failure, retrying in {}ms",
                    failure.layer.as_str(),
                    failure.kind,
                    attempt_no,
                    delay.as_millis()
                ));
                sleep(delay).await;
                attempt_no += 1;
            }
        }
    }
}

fn arti_config(config: &TorConfig) -> Result<arti_client::TorClientConfig, CoreError> {
    let mut builder = if config.data_directory.is_empty() {
        arti_client::TorClientConfig::builder()
    } else {
        let base = std::path::Path::new(&config.data_directory);
        arti_client::config::TorClientConfigBuilder::from_directories(
            base.join("arti-state"),
            base.join("arti-cache"),
        )
    };
    for bridge in &config.bridges {
        let parsed: arti_client::config::BridgeConfigBuilder = bridge
            .parse()
            .map_err(|_| msg("tor outbound: invalid torrc Bridge"))?;
        builder.bridges().bridges().push(parsed);
    }
    for (protocol, endpoint) in &config.transports {
        let mut transport = arti_client::config::pt::TransportConfigBuilder::default();
        transport
            .protocols(vec![protocol.clone()])
            .proxy_addr(*endpoint);
        builder.bridges().transports().push(transport);
    }
    if let Some(use_bridges) = config.use_bridges {
        builder
            .bridges()
            .enabled(arti_client::config::BoolOrAuto::Explicit(use_bridges));
    }
    builder
        .build()
        .map_err(|_| msg("tor outbound: invalid Arti configuration"))
}

async fn bootstrap_arti(
    config: &TorConfig,
    log: &TorLog,
    bridge: Option<&bridge::Bridge>,
) -> Result<Arc<ArtiClient>, CoreError> {
    let config = arti_config(config)?;
    log.info("layer=bootstrap arti bootstrap starting".to_string());
    let client = arti_client::TorClient::with_runtime(bridge::runtime(bridge)?)
        .config(config)
        .create_bootstrapped()
        .await
        .map_err(|error| {
            let (layer, retryable) =
                classify_arti_error(arti_client::HasKind::kind(&error), &error.to_string());
            log.error(format!(
                "layer={} kind={:?} retryable={} arti bootstrap failed",
                layer.as_str(),
                arti_client::HasKind::kind(&error),
                retryable
            ));
            msg(format!(
                "tor outbound: arti bootstrap failed: {:?}",
                arti_client::HasKind::kind(&error)
            ))
        })?;
    // create_bootstrapped can return before the client is
    // ready for traffic (local evidence: frac up to 1.00
    // with ready_for_traffic=false, first circuit then
    // collapsed in the data phase). Gate first use on
    // ready_for_traffic.
    wait_arti_ready(
        &client,
        std::time::Duration::from_secs(180),
        "bootstrap",
        log,
    )
    .await?;
    Ok(client)
}

/// Wait until Arti reports ready_for_traffic, logging
/// bootstrap layer progress (frac/ready/blocked kind, no
/// target/node data). Bounded; timeout is an explicit
/// bootstrap-layer error, never a silent release.
pub async fn wait_arti_ready(
    client: &ArtiClient,
    timeout: std::time::Duration,
    phase: &str,
    log: &TorLog,
) -> Result<(), CoreError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_log = tokio::time::Instant::now() - std::time::Duration::from_secs(10);
    loop {
        let status = client.bootstrap_status();
        if status.ready_for_traffic() {
            log.info(format!(
                "layer=bootstrap phase={} ready frac={:.2} ready_for_traffic=true blocked={}",
                phase,
                status.as_frac(),
                status
                    .blocked()
                    .map(|b| format!("{:?}", b.kind()))
                    .unwrap_or_else(|| "none".to_string())
            ));
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            log.error(format!(
                "layer=bootstrap phase={} ready timeout frac={:.2} ready_for_traffic=false blocked={}",
                phase,
                status.as_frac(),
                status
                    .blocked()
                    .map(|b| format!("{:?}", b.kind()))
                    .unwrap_or_else(|| "none".to_string())
            ));
            return Err(msg(format!(
                "tor outbound: arti not ready_for_traffic within {}s (frac={:.2})",
                timeout.as_secs(),
                status.as_frac()
            )));
        }
        if last_log.elapsed() >= std::time::Duration::from_secs(5) {
            last_log = tokio::time::Instant::now();
            log.debug(format!(
                "layer=bootstrap phase={} waiting frac={:.2} ready_for_traffic=false blocked={}",
                phase,
                status.as_frac(),
                status
                    .blocked()
                    .map(|b| format!("{:?}", b.kind()))
                    .unwrap_or_else(|| "none".to_string())
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

/// External tor process handle. Dropping kills the process
/// (kill_on_drop) and removes a temporary data directory.
pub struct ExternalTor {
    socks_addr: std::net::SocketAddr,
    _child: tokio::process::Child,
    temp_data_dir: Option<std::path::PathBuf>,
}

impl Drop for ExternalTor {
    fn drop(&mut self) {
        if let Some(dir) = &self.temp_data_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl ExternalTor {
    /// Argument vector for the tor process (pure; unit-tested).
    /// `socks_addr` is the managed address to add, or `None`
    /// when the user configured SocksPort themselves.
    fn build_args(
        config: &ExternalTorConfig,
        data_directory: &str,
        socks_addr: Option<std::net::SocketAddr>,
    ) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();
        if let Some(addr) = socks_addr {
            args.push("--SocksPort".into());
            args.push(addr.to_string());
        }
        args.push("--DataDirectory".into());
        args.push(data_directory.to_string());
        for (key, value) in &config.torrc {
            args.push(format!("--{key}"));
            args.push(value.clone());
        }
        args.extend(config.extra_args.iter().cloned());
        args
    }

    async fn spawn(
        config: &ExternalTorConfig,
        bridge: Option<&bridge::Bridge>,
    ) -> Result<ExternalTor, CoreError> {
        let (data_directory, temp_data_dir) = if config.data_directory.is_empty() {
            let dir = std::env::temp_dir().join(format!(
                "sing-box-tor-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or_default()
            ));
            (dir.to_string_lossy().into_owned(), Some(dir))
        } else {
            (config.data_directory.clone(), None)
        };
        std::fs::create_dir_all(&data_directory).map_err(|e| {
            msg(format!(
                "tor outbound: create data_directory {data_directory}: {e}"
            ))
        })?;
        let (socks_addr, managed) = match config.socks_addr {
            Some(addr) => (addr, None),
            None => {
                let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
                    .map_err(|e| msg(format!("tor outbound: reserve socks port: {e}")))?;
                let addr = listener
                    .local_addr()
                    .map_err(|e| msg(format!("tor outbound: reserve socks port: {e}")))?;
                drop(listener);
                (addr, Some(addr))
            }
        };
        let mut args = Self::build_args(config, &data_directory, managed);
        let upstream = bridge.map(bridge::Bridge::config);
        if upstream.is_some() {
            args.extend(["-f".to_string(), "-".to_string()]);
        }
        // External tor can echo the entire Bridge line on stderr.
        let sensitive = upstream.is_some()
            || config.torrc.iter().any(|(k, _)| {
                k.eq_ignore_ascii_case("Bridge") || k.eq_ignore_ascii_case("ClientTransportPlugin")
            })
            || config.extra_args.iter().any(|arg| {
                let lower = arg.to_ascii_lowercase();
                lower.contains("bridge") || lower.contains("clienttransportplugin")
            });
        let mut child = tokio::process::Command::new(&config.executable_path)
            .args(&args)
            .stdin(if upstream.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::null())
            .stderr(if sensitive {
                std::process::Stdio::null()
            } else {
                std::process::Stdio::piped()
            })
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                msg(format!(
                    "tor outbound: spawn tor process {}: {e}",
                    config.executable_path
                ))
            })?;
        if let Some(text) = upstream {
            let mut pipe = child
                .stdin
                .take()
                .ok_or_else(|| msg("tor: missing configuration pipe"))?;
            pipe.write_all(text.as_bytes()).await?;
            pipe.shutdown().await?;
        }
        // Collect the stderr tail for early-exit reporting.
        let stderr_tail = Arc::new(Mutex::new(String::new()));
        if let Some(mut stderr) = child.stderr.take() {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut tail = tail.lock().unwrap();
                            tail.push_str(&String::from_utf8_lossy(&buf[..n]));
                            if tail.len() > 8192 {
                                let cut = tail.ceil_char_boundary(tail.len() - 8192);
                                tail.drain(..cut);
                            }
                        }
                    }
                }
            });
        }
        // Readiness: SOCKS greeting answered, process alive.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                // Give the stderr collector a moment to drain.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let tail = stderr_tail.lock().unwrap().clone();
                return Err(msg(format!(
                    "tor outbound: tor process {} exited with {status} before opening SOCKS {socks_addr}: {}",
                    config.executable_path,
                    tail.trim()
                )));
            }
            if socks_greeting_ok(socks_addr).await {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                let tail = stderr_tail.lock().unwrap().clone();
                return Err(msg(format!(
                    "tor outbound: tor process {} did not open SOCKS {socks_addr} within 60s: {}",
                    config.executable_path,
                    tail.trim()
                )));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Ok(ExternalTor {
            socks_addr,
            _child: child,
            temp_data_dir,
        })
    }

    async fn dial_once(&self, target: &Target) -> Result<BoxStream, TorDialFailure> {
        let mut stream = tokio::net::TcpStream::connect(self.socks_addr)
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!(
                    "tor outbound: connect tor SOCKS {}: {e}",
                    self.socks_addr
                )),
                layer: TorLayer::Bootstrap,
                retryable: true,
                kind: "socks-connect".to_string(),
            })?;
        // SOCKS5 greeting (no auth) + CONNECT. The request
        // blocks inside tor until a circuit is ready.
        stream
            .write_all(&[5, 1, 0])
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!("tor outbound: socks greeting: {e}")),
                layer: TorLayer::Circuit,
                retryable: true,
                kind: "socks-io".to_string(),
            })?;
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!("tor outbound: socks greeting: {e}")),
                layer: TorLayer::Circuit,
                retryable: true,
                kind: "socks-io".to_string(),
            })?;
        if greeting != [5, 0] {
            return Err(TorDialFailure {
                error: msg(format!(
                    "tor outbound: tor SOCKS greeting rejected: {greeting:?}"
                )),
                layer: TorLayer::Config,
                retryable: false,
                kind: "socks-greeting".to_string(),
            });
        }
        let mut request = vec![5, 1, 0];
        match target.host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                let host = target.host.as_bytes();
                if host.len() > 255 {
                    return Err(TorDialFailure {
                        error: msg("tor outbound: target host too long for SOCKS5"),
                        layer: TorLayer::Stream,
                        retryable: false,
                        kind: "invalid-target".to_string(),
                    });
                }
                request.push(3);
                request.push(host.len() as u8);
                request.extend_from_slice(host);
            }
        }
        request.extend_from_slice(&target.port.to_be_bytes());
        stream
            .write_all(&request)
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!("tor outbound: socks connect request: {e}")),
                layer: TorLayer::Circuit,
                retryable: true,
                kind: "socks-io".to_string(),
            })?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!("tor outbound: socks connect reply: {e}")),
                layer: TorLayer::Circuit,
                retryable: true,
                kind: "socks-io".to_string(),
            })?;
        if head[0] != 5 || head[1] != 0 {
            let (layer, retryable) = if head[0] == 5 {
                classify_socks_reply(head[1])
            } else {
                (TorLayer::Config, false)
            };
            return Err(TorDialFailure {
                error: msg(format!(
                    "tor outbound: connect {}:{} via tor failed: SOCKS reply {}",
                    target.host, target.port, head[1]
                )),
                layer,
                retryable,
                kind: format!("socks-reply-{}", head[1]),
            });
        }
        let bound_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|e| TorDialFailure {
                        error: msg(format!("tor outbound: socks connect reply: {e}")),
                        layer: TorLayer::Circuit,
                        retryable: true,
                        kind: "socks-io".to_string(),
                    })?;
                len[0] as usize
            }
            other => {
                return Err(TorDialFailure {
                    error: msg(format!(
                        "tor outbound: tor SOCKS reply address type {other}"
                    )),
                    layer: TorLayer::Config,
                    retryable: false,
                    kind: "socks-reply-atyp".to_string(),
                })
            }
        };
        let mut bound = vec![0u8; bound_len + 2];
        stream
            .read_exact(&mut bound)
            .await
            .map_err(|e| TorDialFailure {
                error: msg(format!("tor outbound: socks connect reply: {e}")),
                layer: TorLayer::Circuit,
                retryable: true,
                kind: "socks-io".to_string(),
            })?;
        Ok(Box::pin(stream))
    }
}

async fn socks_greeting_ok(addr: std::net::SocketAddr) -> bool {
    let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await else {
        return false;
    };
    if stream.write_all(&[5, 1, 0]).await.is_err() {
        return false;
    }
    let mut greeting = [0u8; 2];
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut greeting),
        )
        .await,
        Ok(Ok(_)) if greeting == [5, 0]
    )
}

/// A single connection request. Circuit selection is internal to Arti.
async fn arti_connect_once(
    client: &ArtiClient,
    host: &str,
    port: u16,
) -> Result<BoxStream, TorDialFailure> {
    client
        .connect((host, port))
        .await
        .map(|stream| Box::pin(stream) as BoxStream)
        .map_err(|error| {
            let kind = arti_client::HasKind::kind(&error);
            let message = error.to_string();
            let (layer, retryable) = classify_arti_error(kind, &message);
            TorDialFailure {
                error: msg(format!(
                    "tor outbound: connect {host}:{port} via tor failed: {error}"
                )),
                layer,
                retryable,
                kind: format!("{kind:?}"),
            }
        })
}

// Historical opt-in helpers are kept for existing callers and their tests.
// Neither backend installs a redial/replay wrapper.
/// Data-phase Circuit-closed detection on an Arti stream.
/// tor-proto maps CircuitClosed to io ConnectionReset with
/// Display "Circuit closed"; the typed ErrorKind is not
/// available on io::Error, so this is a registered string
/// fallback (same wording as the dial classification).
pub fn is_circuit_closed_io(error: &std::io::Error) -> bool {
    error.to_string().contains("Circuit closed")
}

/// Replay cap for first-byte rebuild: writes beyond this
/// before any received byte disable rebuild (bounded).
pub const TOR_REPLAY_CAP: usize = 64 * 1024;

type RedialFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, TorDialFailure>> + Send>>;

/// Arti stream wrapper: if Circuit closed hits in the data
/// phase before the first received byte, rebuild the whole
/// connection (redial + replay buffered writes + flush),
/// up to TOR_DIAL_MAX_RETRIES rebuilds. After the first
/// byte (or replay cap exceeded, or write shutdown),
/// errors surface unchanged. Relay-phase diagnostics log
/// layer/kind/phase on rebuild and on final failure.
pub struct ArtiRetryStream<F>
where
    F: FnMut() -> RedialFuture + Send + Unpin,
{
    inner: BoxStream,
    redial: F,
    replay: Vec<u8>,
    replay_pos: usize,
    replaying: bool,
    received_any: bool,
    rebuilds_left: u32,
    rebuild_no: u32,
    pending: Option<RedialFuture>,
    log: TorLog,
}

impl<F> ArtiRetryStream<F>
where
    F: FnMut() -> RedialFuture + Send + Unpin,
{
    pub fn new(inner: BoxStream, redial: F, log: TorLog) -> Self {
        Self {
            inner,
            redial,
            log,
            replay: Vec::new(),
            replay_pos: 0,
            replaying: false,
            received_any: false,
            rebuilds_left: TOR_DIAL_MAX_RETRIES,
            rebuild_no: 0,
            pending: None,
        }
    }

    fn can_rebuild(&self) -> bool {
        !self.received_any && self.rebuilds_left > 0 && self.pending.is_none()
    }

    fn start_rebuild(&mut self, cx: &mut std::task::Context<'_>, phase: &str) {
        self.rebuilds_left -= 1;
        self.rebuild_no += 1;
        self.log.warn(format!(
            "layer=circuit kind=CircuitClosed phase={} received_any=false rebuild={} replay_bytes={} rebuilding connection",
            phase,
            self.rebuild_no,
            self.replay.len()
        ));
        self.pending = Some((self.redial)());
        cx.waker().wake_by_ref();
    }

    /// Poll a pending rebuild + replay. Ready(Ok) = inner
    /// is live and replay flushed; Pending = wait;
    /// Ready(Err) = rebuild failed, surface it.
    fn poll_reconnect(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if let Some(future) = &mut self.pending {
            match future.as_mut().poll(cx) {
                Poll::Ready(Ok(stream)) => {
                    self.inner = stream;
                    self.pending = None;
                    self.replaying = true;
                    self.replay_pos = 0;
                    self.log.info(format!(
                        "layer=stream kind=Rebuilt phase=data-first-byte rebuild={} replaying {} bytes",
                        self.rebuild_no,
                        self.replay.len()
                    ));
                }
                Poll::Ready(Err(failure)) => {
                    self.pending = None;
                    self.log.warn(format!(
                        "layer={} kind={} phase=data-first-byte rebuild={} redial failed",
                        failure.layer.as_str(),
                        failure.kind,
                        self.rebuild_no
                    ));
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        failure.error.to_string(),
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.replaying {
            while self.replay_pos < self.replay.len() {
                let buf = self.replay[self.replay_pos..].to_vec();
                match self.inner.as_mut().poll_write(cx, &buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write returned zero bytes",
                        )));
                    }
                    Poll::Ready(Ok(n)) => self.replay_pos += n,
                    Poll::Ready(Err(error)) => {
                        if is_circuit_closed_io(&error) && self.can_rebuild() {
                            self.start_rebuild(cx, "data-first-byte-replay");
                            return Poll::Pending;
                        }
                        return Poll::Ready(Err(error));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            match self.inner.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.replaying = false;
                    self.replay_pos = 0;
                }
                Poll::Ready(Err(error)) => {
                    if is_circuit_closed_io(&error) && self.can_rebuild() {
                        self.start_rebuild(cx, "data-first-byte-replay-flush");
                        return Poll::Pending;
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn note_write(&mut self, buf: &[u8]) {
        if self.received_any {
            return;
        }
        if self.replay.len() + buf.len() > TOR_REPLAY_CAP {
            // Bounded: too much unacknowledged data to
            // replay safely; disable rebuild.
            self.received_any = true;
            self.replay.clear();
            self.log.warn(
                "layer=stream kind=ReplayCap phase=data-first-byte rebuild disabled".to_string(),
            );
            return;
        }
        self.replay.extend_from_slice(buf);
    }
}

impl<F> tokio::io::AsyncRead for ArtiRetryStream<F>
where
    F: FnMut() -> RedialFuture + Send + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.poll_reconnect(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        let before = buf.filled().len();
        match self.inner.as_mut().poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before && !self.received_any {
                    self.received_any = true;
                    self.replay.clear();
                    self.log.debug(format!(
                        "layer=stream kind=FirstByte phase=data rebuilds_used={}",
                        self.rebuild_no
                    ));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                if is_circuit_closed_io(&error) && self.can_rebuild() {
                    self.start_rebuild(cx, "data-first-byte-read");
                    Poll::Pending
                } else {
                    self.log.warn(format!(
                        "layer=stream kind=IoError phase=data received_any={} error={}",
                        self.received_any, error
                    ));
                    Poll::Ready(Err(error))
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<F> tokio::io::AsyncWrite for ArtiRetryStream<F>
where
    F: FnMut() -> RedialFuture + Send + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        match self.poll_reconnect(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => {
                // Buffer the write for replay after rebuild
                // instead of blocking the relay direction.
                if !self.received_any && self.replay.len() + buf.len() <= TOR_REPLAY_CAP {
                    self.replay.extend_from_slice(buf);
                    return Poll::Ready(Ok(buf.len()));
                }
                return Poll::Pending;
            }
        }
        match self.inner.as_mut().poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.note_write(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => {
                if is_circuit_closed_io(&error) && self.can_rebuild() {
                    self.note_write(buf);
                    self.start_rebuild(cx, "data-first-byte-write");
                    Poll::Ready(Ok(buf.len()))
                } else {
                    self.log.warn(format!(
                        "layer=stream kind=IoError phase=data-write received_any={} error={}",
                        self.received_any, error
                    ));
                    Poll::Ready(Err(error))
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.poll_reconnect(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match self.inner.as_mut().poll_flush(cx) {
            Poll::Ready(Err(error)) if is_circuit_closed_io(&error) && self.can_rebuild() => {
                self.start_rebuild(cx, "data-first-byte-flush");
                Poll::Pending
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Write shutdown ends rebuild eligibility (Tor
        // streams are not half-open).
        self.received_any = true;
        self.replay.clear();
        self.inner.as_mut().poll_shutdown(cx)
    }
}

pub async fn dial(client: &TorClient, target: &Target) -> Result<BoxStream, CoreError> {
    let log = &client.log;
    let result = match &client.backend {
        TorClientBackend::Arti(client) => {
            // Gate on ready_for_traffic (bootstrap already
            // waited; status can regress if directory
            // expires). Bounded wait, explicit error.
            if !client.bootstrap_status().ready_for_traffic() {
                wait_arti_ready(client, std::time::Duration::from_secs(60), "dial", log).await?;
            }
            arti_connect_once(client, &target.host, target.port).await
        }
        TorClientBackend::External(tor) => tor.dial_once(target).await,
    };
    match result {
        Ok(stream) => Ok(stream),
        Err(failure) => {
            // Final failure: layer/kind diagnostics (target
            // stays only in the error itself, as before);
            // Arti bootstrap state shows if it stuck there.
            let bootstrap = match &client.backend {
                TorClientBackend::Arti(client) => {
                    let status = client.bootstrap_status();
                    format!(
                        " bootstrap_frac={:.2} ready_for_traffic={} blocked={}",
                        status.as_frac(),
                        status.ready_for_traffic(),
                        status
                            .blocked()
                            .map(|b| format!("{:?}", b.kind()))
                            .unwrap_or_else(|| "none".to_string())
                    )
                }
                TorClientBackend::External(_) => String::new(),
            };
            log.error(format!(
                "layer={} kind={} retryable={} dial failed{}",
                failure.layer.as_str(),
                failure.kind,
                failure.retryable,
                bootstrap
            ));
            Err(failure.error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> TorParams {
        TorParams {
            executable_path: String::new(),
            extra_args: Vec::new(),
            data_directory: String::new(),
            torrc: Vec::new(),
            detour: None,
            domain_resolver: false,
        }
    }

    #[test]
    fn batch112_tor_detour() {
        let mut p = params();
        p.detour = Some("relay".into());
        assert!(matches!(validate(&p), Ok(TorBackend::Arti(_))));
        p.executable_path = "synthetic-tor".into();
        assert!(matches!(validate(&p), Ok(TorBackend::External(_))));
    }

    #[tokio::test]
    async fn batch112_tor_single_attempt() {
        // Fail a loopback SOCKS greeting. Never start a Tor process.
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let client = TorClient {
            backend: TorClientBackend::External(Arc::new(ExternalTor {
                socks_addr: addr,
                _child: tokio::process::Command::new("true").spawn().unwrap(),
                temp_data_dir: None,
            })),
            _bridge: None,
            log: TorLog::new(None, "test".into()),
        };
        let target = Target {
            host: "test.invalid".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        let server = tokio::spawn(async move {
            let (mut conn, _) = socket.accept().await.unwrap();
            let mut greeting = [0; 3];
            conn.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            drop(conn);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(900), socket.accept())
                    .await
                    .is_err()
            );
        });
        let err = tokio::time::timeout(
            std::time::Duration::from_millis(400),
            dial(&client, &target),
        )
        .await
        .expect("Tor must not back off or redial")
        .err()
        .unwrap();
        assert!(err.to_string().contains("socks greeting"), "{err}");
        server.await.unwrap();
    }

    #[test]
    fn arti_field_mapping() {
        assert_eq!(
            validate(&params()).unwrap(),
            TorBackend::Arti(TorConfig {
                data_directory: String::new(),
                bridges: Vec::new(),
                transports: Vec::new(),
                use_bridges: None,
            })
        );
        let mut p = params();
        p.torrc = vec![("DataDirectory".into(), "/tmp/tor-data".into())];
        let TorBackend::Arti(config) = validate(&p).unwrap() else {
            panic!("arti expected");
        };
        assert_eq!(config.data_directory, "/tmp/tor-data");
        // data_directory wins over torrc DataDirectory.
        p.data_directory = "/tmp/other".into();
        let TorBackend::Arti(config) = validate(&p).unwrap() else {
            panic!("arti expected");
        };
        assert_eq!(config.data_directory, "/tmp/other");
        // Vanilla Bridge + UseBridges map to Arti bridges.
        let mut p = params();
        p.torrc = vec![
            (
                "Bridge".into(),
                "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into(),
            ),
            ("UseBridges".into(), "1".into()),
        ];
        let TorBackend::Arti(config) = validate(&p).unwrap() else {
            panic!("arti expected");
        };
        assert_eq!(config.bridges.len(), 1);
        assert_eq!(config.use_bridges, Some(true));
        // UseBridges without bridges is an explicit error.
        let mut p = params();
        p.torrc = vec![("UseBridges".into(), "1".into())];
        assert!(validate(&p).is_err());
        // Unsupported torrc keys / PT bridges error listing all.
        let mut p = params();
        p.detour = Some("proxy".into());
        p.domain_resolver = true;
        p.torrc = vec![
            ("SocksPort".into(), "9050".into()),
            ("Bridge".into(), "obfs4 1.2.3.4:443".into()),
        ];
        let error = validate(&p).unwrap_err().to_string();
        for want in ["detour", "domain_resolver", "SocksPort", "Bridge"] {
            assert!(error.contains(want), "{want} missing in {error}");
        }
    }

    #[test]
    fn external_passthrough_selection_and_args() {
        // executable_path selects the external backend; every
        // torrc key passes through, data_directory wins over
        // torrc DataDirectory, extra_args append verbatim.
        let mut p = params();
        p.executable_path = "/usr/bin/tor".into();
        p.extra_args = vec!["--Log".into(), "notice stdout".into()];
        p.data_directory = "/tmp/tor-ext".into();
        p.torrc = vec![
            ("DataDirectory".into(), "/tmp/ignored".into()),
            ("Bridge".into(), "obfs4 1.2.3.4:443".into()),
            ("UseBridges".into(), "1".into()),
            (
                "ClientTransportPlugin".into(),
                "obfs4 exec /usr/bin/obfs4proxy".into(),
            ),
        ];
        let TorBackend::External(config) = validate(&p).unwrap() else {
            panic!("external expected");
        };
        assert_eq!(config.executable_path, "/usr/bin/tor");
        assert_eq!(config.data_directory, "/tmp/tor-ext");
        assert_eq!(config.socks_addr, None);
        let args = ExternalTor::build_args(
            &config,
            &config.data_directory,
            Some("127.0.0.1:19050".parse().unwrap()),
        );
        assert_eq!(
            args,
            [
                "--SocksPort",
                "127.0.0.1:19050",
                "--DataDirectory",
                "/tmp/tor-ext",
                "--Bridge",
                "obfs4 1.2.3.4:443",
                "--UseBridges",
                "1",
                "--ClientTransportPlugin",
                "obfs4 exec /usr/bin/obfs4proxy",
                "--Log",
                "notice stdout",
            ]
        );
        // extra_args alone also selects external, executable
        // defaults to `tor` on PATH (bine ExePath default);
        // torrc DataDirectory is honored when the field is empty.
        let mut p = params();
        p.extra_args = vec!["--SocksPort".into(), "127.0.0.1:19051".into()];
        p.torrc = vec![("DataDirectory".into(), "/tmp/from-torrc".into())];
        let TorBackend::External(config) = validate(&p).unwrap() else {
            panic!("external expected");
        };
        assert_eq!(config.executable_path, "tor");
        assert_eq!(config.data_directory, "/tmp/from-torrc");
        assert_eq!(config.socks_addr, Some("127.0.0.1:19051".parse().unwrap()));
        // Managed SocksPort is not added over a user one.
        let args = ExternalTor::build_args(&config, &config.data_directory, None);
        assert!(!args.iter().any(|a| a == "127.0.0.1:19050"));
        // Non-loopback / auto SocksPort is an explicit error.
        let mut p = params();
        p.executable_path = "/usr/bin/tor".into();
        p.torrc = vec![("SocksPort".into(), "0.0.0.0:9050".into())];
        assert!(validate(&p).unwrap_err().to_string().contains("SocksPort"));
        let mut p = params();
        p.extra_args = vec!["--SocksPort=auto".into()];
        assert!(validate(&p).unwrap_err().to_string().contains("SocksPort"));
    }

    /// Fake tor: a python3 script that records argv, opens the
    /// managed SOCKS port and echoes through a SOCKS5 CONNECT
    /// to a fixed loopback echo target (the requested host is
    /// recorded). Proves spawn + arg passthrough + SOCKS dial
    /// without a real tor binary or network.
    #[tokio::test]
    async fn external_process_spawn_and_socks_dial() {
        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("tor-fake-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-tor.py");
        std::fs::write(
            &script,
            r#"
import socket, sys, threading
args = sys.argv[1:]
open(args[args.index('--DataDirectory')+1] + '/argv.txt', 'w').write('\n'.join(args))
port = int(args[args.index('--SocksPort')+1].rsplit(':', 1)[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', port)); srv.listen(8)
def handle(c):
    try:
        h = c.recv(3)
        if h[:1] != b'\x05': c.close(); return
        c.sendall(b'\x05\x00')
        req = c.recv(512)
        if len(req) < 4: c.close(); return
        atyp = req[3]
        if atyp == 3:
            host = req[5:5+req[4]].decode()
            open(args[args.index('--DataDirectory')+1] + '/target.txt', 'a').write(host + '\n')
        c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
        while True:
            data = c.recv(4096)
            if not data: break
            c.sendall(b'echo:' + data)
    except OSError:
        pass
    c.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#,
        )
        .unwrap();
        let data_dir = dir.join("data");
        let mut p = params();
        p.executable_path = "python3".into();
        p.extra_args = vec![
            script.to_string_lossy().into_owned(),
            "--Log".into(),
            "notice".into(),
        ];
        // extra_args go after torrc; the script path must be
        // argv[1] for python3, so put managed args after it is
        // impossible -- instead wrap: executable is a shell
        // script invoking python3 with the fake tor.
        let wrapper = dir.join("tor-wrapper.sh");
        std::fs::write(
            &wrapper,
            format!("#!/bin/sh\nexec python3 {} \"$@\"\n", script.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p.executable_path = wrapper.to_string_lossy().into_owned();
        p.extra_args = vec!["--Log".into(), "notice stdout".into()];
        p.data_directory = data_dir.to_string_lossy().into_owned();
        p.torrc = vec![("UseBridges".into(), "0".into())];
        let backend = validate(&p).unwrap();
        let client = start(&backend, TorLog::default()).await.unwrap();
        let target = Target {
            host: "example.onion".into(),
            port: 80,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let mut stream = dial(&client, &target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"echo:ping");
        drop(stream);
        drop(client);
        let argv = std::fs::read_to_string(data_dir.join("argv.txt")).unwrap();
        for want in [
            "--SocksPort",
            "--DataDirectory",
            "--UseBridges",
            "--Log",
            "notice stdout",
        ] {
            assert!(argv.contains(want), "{want} missing in argv:\n{argv}");
        }
        let targets = std::fs::read_to_string(data_dir.join("target.txt")).unwrap();
        assert!(targets.contains("example.onion"), "{targets}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn external_process_early_exit_reports_stderr() {
        let mut p = params();
        p.executable_path = "/nonexistent/tor-binary".into();
        let backend = validate(&p).unwrap();
        let error = match start(&backend, TorLog::default()).await {
            Ok(_) => panic!("spawn should fail"),
            Err(e) => e.to_string(),
        };
        assert!(error.contains("spawn tor process"), "{error}");
    }
    #[test]
    fn arti_error_classification_table() {
        use arti_client::ErrorKind as EK;
        // Transient circuit/timeout class: retry, with layer.
        for (kind, layer) in [
            (EK::CircuitCollapse, TorLayer::Circuit), // "Circuit closed"
            (EK::TorNetworkTimeout, TorLayer::Circuit),
            (EK::NoPath, TorLayer::Circuit),
            (EK::NoExit, TorLayer::Circuit),
            (EK::RelayTooBusy, TorLayer::Circuit),
            (EK::TransientFailure, TorLayer::Circuit),
            (EK::RemoteNetworkTimeout, TorLayer::Exit),
            (EK::ExitTimeout, TorLayer::Exit),
            (EK::RemoteHostResolutionFailed, TorLayer::Exit),
            (EK::RemoteStreamClosed, TorLayer::Stream),
            (EK::RemoteStreamReset, TorLayer::Stream),
            (EK::TorAccessFailed, TorLayer::Bootstrap),
            (EK::DirectoryExpired, TorLayer::Bootstrap),
            (EK::BootstrapRequired, TorLayer::Bootstrap),
        ] {
            assert_eq!(classify_arti_error(kind, ""), (layer, true), "{kind:?}");
        }
        // Permanent: config/auth/target refusal never retry.
        for (kind, layer) in [
            (EK::InvalidConfig, TorLayer::Config),
            (EK::OnionServiceMissingClientAuth, TorLayer::Stream),
            (EK::OnionServiceWrongClientAuth, TorLayer::Stream),
            (EK::RemoteConnectionRefused, TorLayer::Stream),
            (EK::ExitPolicyRejected, TorLayer::Exit),
            (EK::RemoteHostNotFound, TorLayer::Exit),
            (EK::InvalidStreamTarget, TorLayer::Stream),
            (EK::ForbiddenStreamTarget, TorLayer::Stream),
            (EK::FeatureDisabled, TorLayer::Config),
            (EK::Internal, TorLayer::Config),
            (EK::Other, TorLayer::Config),
        ] {
            assert_eq!(classify_arti_error(kind, ""), (layer, false), "{kind:?}");
        }
        // Registered string fallback only for circuit-closed
        // wording under TorProtocolViolation.
        assert_eq!(
            classify_arti_error(
                EK::TorProtocolViolation,
                "tor: Tor network protocol violation: Circuit closed while waiting"
            ),
            (TorLayer::Circuit, true)
        );
        assert_eq!(
            classify_arti_error(EK::TorProtocolViolation, "bad cell auth"),
            (TorLayer::Circuit, false)
        );
        // External SOCKS reply codes.
        assert_eq!(classify_socks_reply(1), (TorLayer::Circuit, true));
        assert_eq!(classify_socks_reply(4), (TorLayer::Circuit, true));
        assert_eq!(classify_socks_reply(5), (TorLayer::Stream, false));
        assert_eq!(classify_socks_reply(2), (TorLayer::Exit, false));
        // Backoff schedule + jitter cap.
        assert_eq!(tor_retry_backoff(1, 0).as_millis(), 500);
        assert_eq!(tor_retry_backoff(2, 100).as_millis(), 1100);
        assert_eq!(tor_retry_backoff(3, 999).as_millis(), 2250);
    }

    #[tokio::test]
    async fn dial_retry_transient_then_success_and_exhaustion() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // Transient twice, then success: 3 attempts, backoff
        // schedule observed via injected sleep.
        let attempts = Arc::new(AtomicU32::new(0));
        let delays = Arc::new(Mutex::new(Vec::new()));
        // Batch 4: retry diagnostics land in the logger
        // ring (tagged), not on stderr via eprintln.
        let logger = Arc::new(Logger::capture(LogLevel::Trace));
        let log = TorLog::new(Some(logger.clone()), "outbound/tor[tor]".to_string());
        let a = attempts.clone();
        let d = delays.clone();
        let ok: Result<u32, TorDialFailure> = dial_with_retry(
            |_n| {
                let a = a.clone();
                async move {
                    let n = a.fetch_add(1, Ordering::SeqCst) + 1;
                    if n < 3 {
                        Err(TorDialFailure {
                            error: msg("circuit closed"),
                            layer: TorLayer::Circuit,
                            retryable: true,
                            kind: "CircuitCollapse".into(),
                        })
                    } else {
                        Ok(n)
                    }
                }
            },
            |delay| {
                let d = d.clone();
                async move { d.lock().unwrap().push(delay.as_millis()) }
            },
            || 0,
            &log,
        )
        .await;
        assert_eq!(ok.unwrap(), 3);
        let entries = logger.entries();
        assert_eq!(entries.len(), 2, "one warn per retry: {entries:?}");
        assert!(entries
            .iter()
            .all(|e| e.level == LogLevel::Warn && e.tag == "outbound/tor[tor]"));
        assert!(entries[0].message.contains("layer=circuit"), "{entries:?}");
        assert_eq!(*delays.lock().unwrap(), vec![500, 1000]);

        // Transient forever: first attempt + 3 retries, then
        // the last error surfaces unchanged.
        let attempts = Arc::new(AtomicU32::new(0));
        let a = attempts.clone();
        let err: Result<u32, TorDialFailure> = dial_with_retry(
            |_n| {
                let a = a.clone();
                async move {
                    let n = a.fetch_add(1, Ordering::SeqCst) + 1;
                    Err(TorDialFailure {
                        error: msg(format!("circuit closed #{n}")),
                        layer: TorLayer::Circuit,
                        retryable: true,
                        kind: "CircuitCollapse".into(),
                    })
                }
            },
            |_delay| async {},
            || 0,
            &TorLog::default(),
        )
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1 + TOR_DIAL_MAX_RETRIES);
        assert_eq!(err.unwrap_err().error.to_string(), "circuit closed #4");

        // Permanent: exactly one attempt, no sleep.
        let attempts = Arc::new(AtomicU32::new(0));
        let a = attempts.clone();
        let err: Result<u32, TorDialFailure> = dial_with_retry(
            |_n| {
                let a = a.clone();
                async move {
                    a.fetch_add(1, Ordering::SeqCst);
                    Err(TorDialFailure {
                        error: msg("connection refused"),
                        layer: TorLayer::Stream,
                        retryable: false,
                        kind: "RemoteConnectionRefused".into(),
                    })
                }
            },
            |_delay| async { panic!("permanent error must not sleep/retry") },
            || 0,
            &TorLog::default(),
        )
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(err.unwrap_err().error.to_string(), "connection refused");
    }
    /// Data-phase rebuild: Circuit closed before first
    /// byte redials and replays the buffered request;
    /// after first byte the same error surfaces unchanged.
    #[tokio::test]
    async fn arti_retry_stream_rebuilds_before_first_byte_only() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // Failing stream: writes ok, reads Circuit closed.
        struct CircuitClosedStream;
        impl tokio::io::AsyncRead for CircuitClosedStream {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "Circuit closed",
                )))
            }
        }
        impl tokio::io::AsyncWrite for CircuitClosedStream {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let redials = Arc::new(AtomicU32::new(0));
        let counter = redials.clone();
        let (mut peer, rebuilt) = tokio::io::duplex(64 * 1024);
        let rebuilt = Arc::new(Mutex::new(Some(rebuilt)));
        let logger = Arc::new(Logger::capture(LogLevel::Trace));
        let log = TorLog::new(Some(logger.clone()), "outbound/tor[tor]".to_string());
        let mut stream = ArtiRetryStream::new(
            Box::pin(CircuitClosedStream) as BoxStream,
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                let rebuilt = rebuilt.clone();
                Box::pin(async move {
                    let stream = rebuilt.lock().unwrap().take().unwrap();
                    Ok(Box::pin(stream) as BoxStream)
                }) as RedialFuture
            },
            log,
        );
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
        // Read triggers rebuild; replayed request reaches
        // the new stream's peer, response flows back.
        let read_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            (stream, buf)
        });
        let mut request = [0u8; 18];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"GET / HTTP/1.0\r\n\r\n");
        peer.write_all(b"hello").await.unwrap();
        let (mut stream, buf) = read_task.await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(redials.load(Ordering::SeqCst), 1);
        // Rebuild diagnostics went to the logger ring.
        let entries = logger.entries();
        assert!(
            entries
                .iter()
                .any(|e| e.level == LogLevel::Warn && e.message.contains("rebuilding connection")),
            "{entries:?}"
        );

        // After first byte: peer drops, error/EOF surfaces
        // without another rebuild.
        drop(peer);
        let mut buf = [0u8; 1];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
        assert_eq!(redials.load(Ordering::SeqCst), 1);
        assert!(is_circuit_closed_io(&std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "Circuit closed"
        )));
        assert!(!is_circuit_closed_io(&std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused"
        )));
    }
}

#[cfg(test)]
mod batch116_tor {
    use super::*;
    #[test]
    fn external_bridge_directory() {
        let dir = std::env::temp_dir().join(format!("batch116-tor-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("torrc")).unwrap();
        let p = TorParams {
            executable_path: "tor".into(),
            data_directory: dir.display().to_string(),
            extra_args: vec!["--GeoIPFile".into(), "custom".into()],
            torrc: vec![
                ("Bridge".into(), "obfs4 127.0.0.1:9001".into()),
                ("ClientTransportPlugin".into(), "obfs4 exec mock".into()),
            ],
            detour: None,
            domain_resolver: false,
        };
        let error = validate(&p).err().map(|e| e.to_string());
        std::fs::remove_dir(dir.join("torrc")).unwrap();
        for file in ["geoip", "geoip6"] {
            std::fs::write(dir.join(file), []).unwrap();
        }
        let TorBackend::External(config) = validate(&p).unwrap() else {
            panic!()
        };
        let args = ExternalTor::build_args(&config, &config.data_directory, None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(error
            .as_deref()
            .is_some_and(|e| e.contains("Tor configuration path is a directory")));
        assert!(args
            .windows(2)
            .any(|w| w == ["--GeoIPv6File", &dir.join("geoip6").display().to_string()]));
        assert_eq!(args.iter().filter(|a| *a == "--GeoIPFile").count(), 1);
        assert!(args
            .windows(2)
            .any(|w| w == ["--ClientTransportPlugin", "obfs4 exec mock"]));
    }
}
