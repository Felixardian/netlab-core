// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Removes a singleflight leader's inflight entry when the
/// leader future is dropped (probe/dial timeout cancelling the
/// exchange). Without this the entry leaked forever: the dead
/// broadcast sender stayed in the map, every later query for
/// that name/qtype subscribed to a closed channel and failed
/// instantly with "leader dropped" until restart — one timed
/// out speed-test probe permanently broke resolution of that
/// node server domain.
pub(crate) struct FlightGuard {
    pub(crate) engine: std::sync::Arc<crate::Engine>,
    pub(crate) key: FlightKey,
    pub(crate) sender: tokio::sync::broadcast::Sender<FlightResult>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut inflight = self.engine.dns.dns_state.inflight.lock().unwrap();
        if inflight
            .get(&self.key)
            .is_some_and(|current| current.same_channel(&self.sender))
        {
            inflight.remove(&self.key);
        }
    }
}

/// Removes an optimistic background-refresh dedup entry when
/// the refresh thread ends (dns/client.go backgroundRefresh
/// LoadOrStore/Delete), including on panic.
pub(crate) struct RefreshGuard {
    pub(crate) engine: std::sync::Arc<crate::Engine>,
    pub(crate) key: CacheKey,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.engine
            .dns
            .dns_state
            .refreshing
            .lock()
            .unwrap()
            .remove(&self.key);
    }
}

/// One resolved-service link (service/resolved
/// TransportLink): SetLinkDNS/DNSEx/Domains/DefaultRoute/
/// DNSOverTLS write here, the resolved DNS transport reads.
#[derive(Default, Clone)]
pub(crate) struct ResolvedLinkState {
    /// Interface name resolved from the ifindex at SetLink
    /// time (service/resolved TransportLink.iif.Name); the
    /// transport dials with it as bind_interface (S3).
    /// Empty when unknown (directly seeded state).
    pub interface_name: String,
    pub dns: Vec<(i32, Vec<u8>)>,
    pub dns_ex: Vec<(i32, Vec<u8>, u16, String)>,
    pub domains: Vec<(String, bool)>,
    pub default_route: bool,
    pub dns_over_tls: bool,
}

#[derive(Default)]
pub(crate) struct ResolvedLinksState {
    pub links: Mutex<HashMap<i32, ResolvedLinkState>>,
    pub default_route_sequence: Mutex<Vec<i32>>,
}

pub struct DnsState {
    pub(crate) cache: Mutex<LruCache<CacheKey, CachedEntry>>,
    /// Optimistic background refreshes in flight, deduped by
    /// cache key (dns/client.go backgroundRefresh).
    pub(crate) refreshing: Mutex<HashSet<CacheKey>>,
    /// In-flight remote exchanges: concurrent identical queries
    /// share one upstream exchange (singleflight).
    pub(crate) inflight: Mutex<HashMap<FlightKey, tokio::sync::broadcast::Sender<FlightResult>>>,
    pub(crate) fakeip: Mutex<FakeIpState>,
    /// Hosts files by expanded path (dns/transport/hosts
    /// File: 5s cache, mtime+size hot reload).
    pub(crate) hosts: Mutex<HashMap<String, HostsFileCache>>,
    /// resolv.conf snapshot for the local transport
    /// (systemconfig.Source: 5s recheck, mtime reload).
    pub(crate) resolv: Mutex<Option<ResolvCache>>,
    /// reverse_mapping table: LRU 1024 with per-record TTL
    /// expiry (dns/router.go dnsReverseMapping).
    pub(crate) reverse: Mutex<LruCache<IpAddr, ReverseEntry>>,
    /// DHCP-discovered servers per interface ("" = auto),
    /// dns/transport/dhcp transportState.
    pub(crate) dhcp: Mutex<HashMap<String, DhcpState>>,
    /// Query-only ECH config lists per query name with expiry
    /// (common/tls/ech.go echClientState).
    pub(crate) ech: Mutex<HashMap<String, (Instant, Vec<u8>)>>,
    /// Idle DoH connections per server identity, reused across
    /// queries (dns/transport/https.go uses an http.Transport
    /// with keep-alive pooling). Dialing a fresh TCP+TLS (often
    /// through a detour proxy node) for every query made each
    /// cold node-domain resolution in a speed test pay two
    /// extra handshakes (A and AAAA), serially before the node
    /// dial itself, and flooded the detour with 20 concurrent
    /// handshakes at probe concurrency 10.
    pub(crate) doh_pool: Mutex<HashMap<String, Vec<(Instant, DohConn)>>>,
    /// route/network_environment.go hash, recomputed at most
    /// once a second (official updates on interface events
    /// with a 1s debounce timer).
    pub(crate) network_env: Mutex<Option<(Instant, u64)>>,
    /// Frozen legacy DNS mode (dns/router.go
    /// legacyDNSMode/started): None until
    /// finalize_dns_legacy_mode after rule-sets start.
    pub(crate) legacy_mode: Mutex<Option<bool>>,
    /// systemd-resolved scope set for the local transport
    /// (local_resolved_linux.go DBusResolvedResolver),
    /// loaded lazily over the system bus.
    pub(crate) resolved_client: Mutex<ResolvedClientState>,
}

/// Error class for desensitized diagnostics: never log raw
/// errors here, they embed node names, domains and addresses.
pub(crate) fn error_class(error: &str) -> &'static str {
    let e = error.to_ascii_lowercase();
    if e.contains("cannot decrypt") {
        "tls-decrypt"
    } else if e.contains("timeout") || e.contains("timed out") {
        "timeout"
    } else if e.contains("connection refused") {
        "refused"
    } else if e.contains("no route") || e.contains("unreachable") {
        "unreachable"
    } else if e.contains("eof") {
        "eof"
    } else if e.contains("certificate") || e.contains("tls") {
        "tls"
    } else if e.contains("dns") || e.contains("resolve") || e.contains("no such host") {
        "dns"
    } else {
        "other"
    }
}

/// DoH stream after the shared transport TLS client (D5:
/// rustls/uTLS/REALITY/ECH paths all land on BoxStream).
pub(crate) type DohStream = crate::BoxStream;

/// Pooled DoH connection: HTTP/2 session (ALPN h2, the
/// https.go default) or HTTP/1.1 keep-alive stream.
pub(crate) enum DohConn {
    H1(Box<DohStream>),
    H2 {
        send: h2::client::SendRequest<bytes::Bytes>,
        task: tokio::task::AbortHandle,
    },
}

impl Drop for DohConn {
    fn drop(&mut self) {
        if let DohConn::H2 { task, .. } = self {
            task.abort();
        }
    }
}

#[derive(Clone)]
pub(crate) struct DhcpState {
    pub(crate) updated_at: Instant,
    pub(crate) servers: Vec<Ipv4Addr>,
    pub(crate) search: Vec<String>,
    pub(crate) error: Option<String>,
}

#[derive(Default)]
pub(crate) struct FakeIpState {
    /// Keyed by (domain, qtype): a domain's A and AAAA fake
    /// addresses coexist (a single slot made each family evict
    /// the other and churn allocations).
    pub(crate) by_domain: HashMap<(String, u16), IpAddr>,
    pub(crate) by_ip: HashMap<IpAddr, String>,
    pub(crate) next4: u32,
    pub(crate) next6: u128,
}

impl FakeIpState {
    pub(crate) fn evict(&mut self, key: &(String, u16)) {
        if let Some(ip) = self.by_domain.remove(key) {
            if self.by_ip.get(&ip).map(|d| d == &key.0).unwrap_or(false) {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// Allocate (or return the existing) fake address for
    /// `domain`/`qtype` inside `base`/`prefix` (`bits` =
    /// 32/128), dns/transport/fakeip store.go addressPool:
    /// the network address and base+1 are reserved and the
    /// broadcast/last address is never allocated, so the
    /// first allocation is network+2 and wrap returns to
    /// network+2 (usable offsets 2..=range_size-2; a range
    /// with < 2 host bits is rejected at parse and yields
    /// no usable offset here). Domain keys keep their
    /// case: dns/transport/fakeip FqdnToDomain only strips
    /// the trailing dot, so case variants allocate
    /// distinct addresses and the reverse table returns
    /// the original case, like upstream. Wrap reuse
    /// evicts the previous owner; the
    /// table has no size cap (fakeip/store.go keeps every
    /// mapping until Reset or address wrap). Allocation
    /// never leaves the
    /// configured range (the base is masked to the network
    /// address first).
    pub(crate) fn allocate(
        &mut self,
        domain: &str,
        qtype: u16,
        base: u128,
        prefix: u32,
        bits: u32,
    ) -> IpAddr {
        let key = (domain.trim_end_matches('.').to_string(), qtype);
        if let Some(ip) = self.by_domain.get(&key) {
            return *ip;
        }
        let host_bits = bits.saturating_sub(prefix);
        let range_size: u128 = if host_bits >= 128 {
            u128::MAX
        } else {
            1u128 << host_bits
        };
        let network = if host_bits >= 128 {
            0
        } else {
            base & !(range_size - 1)
        };
        // Largest usable offset: broadcast/last minus one.
        let max_offset = range_size.saturating_sub(2).max(2);
        let offset = if bits == 32 {
            self.next4 = self.next4.wrapping_add(1);
            if !(2..=max_offset).contains(&(self.next4 as u128)) {
                self.next4 = 2;
            }
            self.next4 as u128
        } else {
            self.next6 = self.next6.wrapping_add(1);
            if !(2..=max_offset).contains(&self.next6) {
                self.next6 = 2;
            }
            self.next6
        };
        let value = network + offset;
        let ip = if bits == 32 {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(value))
        };
        // Wrapped/reused address: evict its previous owner.
        if let Some(previous) = self.by_ip.get(&ip).cloned() {
            let previous_key = (previous, qtype);
            if previous_key != key {
                self.evict(&previous_key);
            }
        }
        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key.0.clone());
        ip
    }
}

/// Canonical hosts key: lowercase, no trailing dot
/// (miekg/dns CanonicalName, minus the root dot our
/// question names already lack).
pub(crate) fn canonical_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Default hosts file (dns/transport/hosts hosts_unix.go /
/// hosts_windows.go).
pub(crate) fn default_hosts_path() -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_string()
    }
}

/// os.ExpandEnv subset for hosts paths ($VAR / ${VAR}).
pub(crate) fn expand_env_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let name: String = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                name.push(c);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            name
        };
        if name.is_empty() {
            out.push('$');
        } else if let Ok(value) = std::env::var(&name) {
            out.push_str(&value);
        }
    }
    out
}

/// Parse hosts file content (dns/transport/hosts
/// hosts_file.go update): `#` comments, first field the
/// address, remaining fields names (aliases), unparsable
/// lines skipped.
pub(crate) fn parse_hosts_content(content: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut by_name: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next().and_then(|text| text.parse::<IpAddr>().ok()) else {
            continue;
        };
        for name in fields {
            by_name.entry(canonical_name(name)).or_default().push(addr);
        }
    }
    by_name
}

/// One hosts file cache (hosts_file.go File): 5s cache
/// window, then mtime+size decides a re-read.
pub(crate) struct HostsFileCache {
    pub(crate) by_name: HashMap<String, Vec<IpAddr>>,
    pub(crate) expire: Instant,
    pub(crate) mod_time: Option<SystemTime>,
    pub(crate) size: u64,
    pub(crate) loaded: bool,
}

impl Default for HostsFileCache {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            expire: Instant::now(),
            mod_time: None,
            size: 0,
            loaded: false,
        }
    }
}

/// resolv.conf snapshot (dns/transport/local/systemconfig
/// Config): servers capped at 3, timeout/attempts/rotate/
/// single-request/use-vc/trust-ad options, defaults 5s /
/// 2 attempts / loopback servers when the file or its
/// nameservers are missing, search domains kept as FQDNs
/// (trailing dot, mDNS.Fqdn) with the hostname-derived
/// defaultSearch fallback.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResolvConfig {
    pub(crate) servers: Vec<SocketAddr>,
    pub(crate) search: Vec<String>,
    pub(crate) timeout: Duration,
    pub(crate) attempts: usize,
    pub(crate) rotate: bool,
    pub(crate) single_request: bool,
    pub(crate) use_tcp: bool,
    pub(crate) trust_ad: bool,
    pub(crate) no_reload: bool,
    pub(crate) systemd_resolved: bool,
}

impl Default for ResolvConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                SocketAddr::from(([127, 0, 0, 1], 53)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 53)),
            ],
            search: Vec::new(),
            timeout: Duration::from_secs(5),
            attempts: 2,
            rotate: false,
            single_request: false,
            use_tcp: false,
            trust_ad: false,
            no_reload: false,
            systemd_resolved: false,
        }
    }
}

impl ResolvConfig {
    /// systemconfig Config.Equal: every field except the
    /// rotate offset and no-reload (source state, not
    /// config). Equal reloads keep the old snapshot so the
    /// rotate offset and server set identity survive.
    pub(crate) fn equal(&self, other: &ResolvConfig) -> bool {
        self.servers == other.servers
            && self.search == other.search
            && self.timeout == other.timeout
            && self.attempts == other.attempts
            && self.rotate == other.rotate
            && self.single_request == other.single_request
            && self.use_tcp == other.use_tcp
            && self.trust_ad == other.trust_ad
            && self.systemd_resolved == other.systemd_resolved
    }

    /// systemconfig Config.Signature: server addresses then
    /// search domains, nothing else.
    pub(crate) fn signature(&self) -> Vec<String> {
        self.servers
            .iter()
            .map(|server| server.to_string())
            .chain(self.search.iter().cloned())
            .collect()
    }
}

/// mDNS.Fqdn: append the root dot when missing.
pub(crate) fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// systemconfig defaultSearch: the hostname's domain part
/// as the sole search domain, unless it is under .local.
pub(crate) fn default_search_from_hostname(hostname: &str) -> Vec<String> {
    let Some((_, domain)) = hostname.split_once('.') else {
        return Vec::new();
    };
    if domain.is_empty() {
        return Vec::new();
    }
    let domain = fqdn(domain);
    // mDNS.IsSubDomain("local.", domain)
    let canonical = canonical_name(&domain);
    if canonical == "local" || canonical.ends_with(".local") {
        return Vec::new();
    }
    vec![domain]
}

pub(crate) fn default_search() -> Vec<String> {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    default_search_from_hostname(&hostname)
}

pub(crate) fn parse_resolv_conf(content: &str) -> ResolvConfig {
    let mut config = ResolvConfig {
        servers: Vec::new(),
        ..ResolvConfig::default()
    };
    for line in content.lines() {
        if line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.first().copied() {
            Some("nameserver") => {
                if config.servers.len() < 3 {
                    if let Some(addr) = fields.get(1).and_then(|text| text.parse::<IpAddr>().ok()) {
                        config.servers.push(SocketAddr::new(addr, 53));
                    }
                }
            }
            Some("domain") => {
                if let Some(domain) = fields.get(1) {
                    config.search = vec![fqdn(domain)];
                }
            }
            Some("search") => {
                config.search = fields[1..]
                    .iter()
                    .map(|domain| fqdn(domain))
                    .filter(|domain| domain != ".")
                    .collect();
            }
            Some("options") => {
                for option in &fields[1..] {
                    if let Some(value) = option.strip_prefix("timeout:") {
                        if let Ok(value) = value.parse::<i64>() {
                            config.timeout = Duration::from_secs(value.max(1) as u64);
                        }
                    } else if let Some(value) = option.strip_prefix("attempts:") {
                        if let Ok(value) = value.parse::<i64>() {
                            config.attempts = value.max(1) as usize;
                        }
                    } else if *option == "rotate" {
                        config.rotate = true;
                    } else if matches!(*option, "single-request" | "single-request-reopen") {
                        config.single_request = true;
                    } else if matches!(*option, "use-vc" | "usevc" | "tcp") {
                        config.use_tcp = true;
                    } else if *option == "trust-ad" {
                        config.trust_ad = true;
                    } else if *option == "no-reload" {
                        config.no_reload = true;
                    }
                }
            }
            _ => {}
        }
    }
    if config.servers.is_empty() {
        config.servers = ResolvConfig::default().servers;
    }
    if config.search.is_empty() {
        config.search = default_search();
    }
    config.systemd_resolved = config.servers.iter().any(|server| {
        matches!(server.ip(), IpAddr::V4(ip) if ip == Ipv4Addr::new(127, 0, 0, 53) || ip == Ipv4Addr::new(127, 0, 0, 54))
    });
    config
}

pub(crate) struct ResolvCache {
    pub(crate) config: Arc<ResolvConfig>,
    pub(crate) mod_time: Option<SystemTime>,
    pub(crate) checked: Instant,
    pub(crate) rotate_offset: usize,
}

pub(crate) const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
pub(crate) const RESOLVED_UPLINK_PATH: &str = "/run/systemd/resolve/resolv.conf";

/// systemconfig readResolvConfig: a missing/unreadable
/// file yields the loopback defaults plus defaultSearch;
/// SystemdResolved also holds when /etc/resolv.conf is
/// the same file as the resolved uplink config
/// (os.SameFile), not only for the stub listen addresses.
pub(crate) fn read_resolv_config() -> ResolvConfig {
    let Ok(content) = std::fs::read_to_string(RESOLV_CONF_PATH) else {
        return ResolvConfig {
            search: default_search(),
            ..ResolvConfig::default()
        };
    };
    let mut config = parse_resolv_conf(&content);
    if !config.systemd_resolved && same_file(RESOLV_CONF_PATH, RESOLVED_UPLINK_PATH) {
        config.systemd_resolved = true;
    }
    config
}

#[cfg(unix)]
pub(crate) fn same_file(left: &str, right: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
pub(crate) fn same_file(_left: &str, _right: &str) -> bool {
    false
}
