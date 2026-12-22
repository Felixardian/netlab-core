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
//!   early process exit reports the stderr tail.
//! - Embedded Arti (user decision 2026-12-17): selected when
//!   neither external field is set. `data_directory`: Arti
//!   state+cache under it (`<dir>/arti-state`, `<dir>/arti-cache`);
//!   empty uses Arti defaults. `torrc`: `DataDirectory` (when
//!   `data_directory` is empty), vanilla `Bridge` lines and
//!   `UseBridges` map to Arti bridge config; pluggable-transport
//!   bridges and every other key are explicit errors listing
//!   all unsupported keys (set executable_path/extra_args to
//!   pass them to a real tor process instead).
//!
//! Both backends: `detour` and `domain_resolver` are explicit
//! errors (relay connections cannot be routed through another
//! outbound; names resolve inside Tor), as are dialer socket
//! options neither backend can honor (bind_interface,
//! protect_path, routing_mark, netns, network_type, ...; in
//! particular the Android protect_socket callback does not
//! apply, same limitation as official libbox tor). UDP is
//! unsupported, matching official ListenPacket (os.ErrInvalid).
//! Clearnet and .onion targets both dial through Tor.

use common::{msg, BoxStream, CoreError, Target};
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

/// Effective Arti configuration from the tor outbound fields.
#[derive(Debug, Clone, PartialEq)]
pub struct TorConfig {
    pub data_directory: String,
    /// Vanilla bridge lines (torrc `Bridge` values).
    pub bridges: Vec<String>,
    pub use_bridges: Option<bool>,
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
    let mut problems: Vec<String> = Vec::new();
    if let Some(detour) = &params.detour {
        problems.push(format!(
            "detour ({detour}) is not supported: tor relay connections cannot be routed through another outbound"
        ));
    }
    if params.domain_resolver {
        problems.push("domain_resolver is not supported: names resolve inside Tor".to_string());
    }
    // Dialer socket options neither backend can honor.
    let dialer = platform::current_dialer_options();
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
    if dialer.effective_netns_path().is_some() {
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
            } else if arg.len() > 12 && arg[..12].eq_ignore_ascii_case("--SocksPort=") {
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
        TorBackend::External(ExternalTorConfig {
            executable_path: if params.executable_path.is_empty() {
                "tor".to_string()
            } else {
                expand_env(&params.executable_path)
            },
            extra_args: params.extra_args.clone(),
            data_directory,
            torrc,
            socks_addr,
        })
    } else {
        let mut data_directory = params.data_directory.clone();
        let mut bridges: Vec<String> = Vec::new();
        let mut use_bridges: Option<bool> = None;
        let mut unsupported_torrc: Vec<String> = Vec::new();
        for (key, value) in &params.torrc {
            if key.eq_ignore_ascii_case("DataDirectory") {
                if data_directory.is_empty() {
                    data_directory = value.clone();
                }
            } else if key.eq_ignore_ascii_case("Bridge") {
                // torrc Bridge value is the bridge line without
                // the leading keyword. A leading transport name
                // (obfs4, snowflake, ...) needs a pluggable
                // transport client Arti does not embed here.
                let first = value.split_whitespace().next().unwrap_or_default();
                let vanilla = first.contains(':') || first.starts_with('[');
                if !vanilla {
                    problems.push(format!(
                        "torrc Bridge with pluggable transport {first} is not supported by the Arti backend (vanilla bridges only; set executable_path for a tor process)"
                    ));
                } else if value
                    .parse::<arti_client::config::BridgeConfigBuilder>()
                    .is_err()
                {
                    problems.push(format!("torrc Bridge line is invalid: {value}"));
                } else {
                    bridges.push(value.clone());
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
        if use_bridges == Some(true) && bridges.is_empty() {
            problems.push("torrc UseBridges 1 with no Bridge lines".to_string());
        }
        if !unsupported_torrc.is_empty() {
            problems.push(format!(
                "torrc keys not supported by the Arti backend: {} (set executable_path/extra_args to pass them to a tor process)",
                unsupported_torrc.join(", ")
            ));
        }
        TorBackend::Arti(TorConfig {
            data_directory,
            bridges,
            use_bridges,
        })
    };
    if problems.is_empty() {
        Ok(backend)
    } else {
        Err(msg(format!("tor outbound: {}", problems.join("; "))))
    }
}

pub type ArtiClient = arti_client::TorClient<tor_rtcompat::PreferredRuntime>;

/// A running tor backend for one outbound tag.
pub enum TorClient {
    Arti(Arc<ArtiClient>),
    External(Arc<ExternalTor>),
}

/// Spawn/bootstrap the selected backend. Network/process
/// work happens here; the first dial pays it.
pub async fn start(backend: &TorBackend) -> Result<Arc<TorClient>, CoreError> {
    match backend {
        TorBackend::Arti(config) => Ok(Arc::new(TorClient::Arti(bootstrap_arti(config).await?))),
        TorBackend::External(config) => Ok(Arc::new(TorClient::External(Arc::new(
            ExternalTor::spawn(config).await?,
        )))),
    }
}

async fn bootstrap_arti(config: &TorConfig) -> Result<Arc<ArtiClient>, CoreError> {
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
            .map_err(|error| msg(format!("tor outbound: bridge line: {error}")))?;
        builder.bridges().bridges().push(parsed);
    }
    if let Some(use_bridges) = config.use_bridges {
        builder
            .bridges()
            .enabled(arti_client::config::BoolOrAuto::Explicit(use_bridges));
    }
    let config = builder
        .build()
        .map_err(|error| msg(format!("tor outbound: arti config: {error}")))?;
    arti_client::TorClient::create_bootstrapped(config)
        .await
        .map_err(|error| msg(format!("tor outbound: arti bootstrap failed: {error}")))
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

    async fn spawn(config: &ExternalTorConfig) -> Result<ExternalTor, CoreError> {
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
        let args = Self::build_args(config, &data_directory, managed);
        let mut child = tokio::process::Command::new(&config.executable_path)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                msg(format!(
                    "tor outbound: spawn tor process {}: {e}",
                    config.executable_path
                ))
            })?;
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
                                let cut = tail.len() - 8192;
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

    async fn dial(&self, target: &Target) -> Result<BoxStream, CoreError> {
        let mut stream = tokio::net::TcpStream::connect(self.socks_addr)
            .await
            .map_err(|e| {
                msg(format!(
                    "tor outbound: connect tor SOCKS {}: {e}",
                    self.socks_addr
                ))
            })?;
        // SOCKS5 greeting (no auth) + CONNECT. The request
        // blocks inside tor until a circuit is ready.
        stream
            .write_all(&[5, 1, 0])
            .await
            .map_err(|e| msg(format!("tor outbound: socks greeting: {e}")))?;
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| msg(format!("tor outbound: socks greeting: {e}")))?;
        if greeting != [5, 0] {
            return Err(msg(format!(
                "tor outbound: tor SOCKS greeting rejected: {greeting:?}"
            )));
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
                    return Err(msg("tor outbound: target host too long for SOCKS5"));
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
            .map_err(|e| msg(format!("tor outbound: socks connect request: {e}")))?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| msg(format!("tor outbound: socks connect reply: {e}")))?;
        if head[0] != 5 || head[1] != 0 {
            return Err(msg(format!(
                "tor outbound: connect {}:{} via tor failed: SOCKS reply {}",
                target.host, target.port, head[1]
            )));
        }
        let bound_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|e| msg(format!("tor outbound: socks connect reply: {e}")))?;
                len[0] as usize
            }
            other => {
                return Err(msg(format!(
                    "tor outbound: tor SOCKS reply address type {other}"
                )))
            }
        };
        let mut bound = vec![0u8; bound_len + 2];
        stream
            .read_exact(&mut bound)
            .await
            .map_err(|e| msg(format!("tor outbound: socks connect reply: {e}")))?;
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

pub async fn dial(client: &TorClient, target: &Target) -> Result<BoxStream, CoreError> {
    match client {
        TorClient::Arti(client) => {
            let stream = client
                .connect((target.host.as_str(), target.port))
                .await
                .map_err(|error| {
                    msg(format!(
                        "tor outbound: connect {}:{} via tor failed: {error}",
                        target.host, target.port
                    ))
                })?;
            Ok(Box::pin(stream))
        }
        TorClient::External(tor) => tor.dial(target).await,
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
    fn arti_field_mapping() {
        assert_eq!(
            validate(&params()).unwrap(),
            TorBackend::Arti(TorConfig {
                data_directory: String::new(),
                bridges: Vec::new(),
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
        let client = start(&backend).await.unwrap();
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
        let error = match start(&backend).await {
            Ok(_) => panic!("spawn should fail"),
            Err(e) => e.to_string(),
        };
        assert!(error.contains("spawn tor process"), "{error}");
    }
}
