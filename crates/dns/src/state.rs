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
pub struct FlightGuard {
    pub router: std::sync::Arc<DnsRouter>,
    pub key: FlightKey,
    pub sender: tokio::sync::broadcast::Sender<FlightResult>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut inflight = self.router.dns_state.inflight.lock().unwrap();
        if inflight
            .get(&self.key)
            .is_some_and(|current| current.sender.same_channel(&self.sender))
        {
            inflight.remove(&self.key);
        }
    }
}

/// Removes an optimistic background-refresh dedup entry when
/// the refresh thread ends (dns/client.go backgroundRefresh
/// LoadOrStore/Delete), including on panic.
pub struct RefreshGuard {
    pub router: std::sync::Arc<DnsRouter>,
    pub key: CacheKey,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.router
            .dns_state
            .refreshing
            .lock()
            .unwrap()
            .remove(&self.key);
    }
}

/// One singleflight leader: the result broadcast plus
/// the current waiter count (bounded per leader, see
/// DNS_SINGLEFLIGHT_FOLLOWER_LIMIT).
pub struct FlightEntry {
    pub sender: tokio::sync::broadcast::Sender<FlightResult>,
    pub followers: usize,
}

/// One resolved-service link (service/resolved
/// TransportLink): SetLinkDNS/DNSEx/Domains/DefaultRoute/
/// DNSOverTLS write here, the resolved DNS transport reads.
#[derive(Default, Clone)]
pub struct ResolvedLinkState {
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
pub struct ResolvedLinksState {
    pub links: Mutex<HashMap<i32, ResolvedLinkState>>,
    pub default_route_sequence: Mutex<Vec<i32>>,
}

/// The two configuration-free entry points have separate namespaces.
/// Real TLS clients always supply their clone-stable configuration scope.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum EchOwner {
    Client(common::tls_options::EchQueryScope),
    Outbound(String),
    Direct,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct EchCacheKey {
    pub owner: EchOwner,
    pub name: String,
    pub inbound: String,
    pub server: Option<String>,
    pub strategy: Option<String>,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<Duration>,
    pub client_subnet: Option<String>,
}

#[derive(Default)]
pub(crate) struct EchCache {
    pub entries: HashMap<EchCacheKey, (Instant, Vec<u8>)>,
    pub generation: u64,
    pub next_sweep: Option<Instant>,
}

pub struct DnsState {
    /// Last completed transport attempt for local diagnostics. Zero = no sample.
    pub(super) last_exchange: std::sync::atomic::AtomicU64,
    pub cache: Mutex<LruCache<CacheKey, CachedEntry>>,
    /// Optimistic background refreshes in flight, deduped by
    /// cache key (dns/client.go backgroundRefresh).
    pub refreshing: Mutex<HashSet<CacheKey>>,
    /// In-flight remote exchanges: concurrent identical queries
    /// share one upstream exchange (singleflight).
    pub inflight: Mutex<HashMap<FlightKey, FlightEntry>>,
    /// Resource boundedness batch 2: exchange/refresh
    /// gates and overflow counters (bounded.rs).
    pub bounded: DnsBounded,
    pub fakeip: Mutex<FakeIpState>,
    /// Hosts files by expanded path (dns/transport/hosts
    /// File: 5s cache, mtime+size hot reload).
    pub hosts: Mutex<HashMap<String, HostsFileCache>>,
    /// resolv.conf snapshot for the local transport
    /// (systemconfig.Source: 5s recheck, mtime reload).
    pub resolv: Mutex<Option<ResolvCache>>,
    /// reverse_mapping table: LRU 1024 with per-record TTL
    /// expiry (dns/router.go dnsReverseMapping).
    pub reverse: Mutex<LruCache<IpAddr, ReverseEntry>>,
    /// DHCP-discovered servers per interface ("" = auto),
    /// dns/transport/dhcp transportState.
    pub dhcp: Mutex<HashMap<String, DhcpState>>,
    /// Per-client dynamic ECH entries (common/tls/ech.go echClientState).
    pub(crate) ech: Mutex<EchCache>,
    /// Idle DoH connections per server identity, reused across
    /// queries (dns/transport/https.go uses an http.Transport
    /// with keep-alive pooling). Dialing a fresh TCP+TLS (often
    /// through a detour proxy node) for every query made each
    /// cold node-domain resolution in a speed test pay two
    /// extra handshakes (A and AAAA), serially before the node
    /// dial itself, and flooded the detour with 20 concurrent
    /// handshakes at probe concurrency 10.
    pub doh_pool: Mutex<HashMap<String, DohH1Idle>>,
    /// Shared multiplexing connections for the udp/tcp/tls
    /// transports (dns/transport/multiplexer.go), keyed by
    /// server identity; see conn_pool.rs.
    pub(crate) dial_gate: common::dial_gate::DialGate,
    pub(crate) tls_gate: common::dial_gate::DialGate,
    pub conn_pools: DnsConnPools,
    /// Shared HTTP/2 DoH sessions per server identity: unlike
    /// HTTP/1.1 (exclusive checkout from `doh_pool`), an h2
    /// session multiplexes concurrent queries, so it stays in
    /// the pool while in use and each query clones the
    /// `SendRequest` (Go http.Transport does the same).
    pub doh_h2_pool: Mutex<HashMap<String, Arc<DohH2Session>>>,
    /// Per-key DoH establishment gates: concurrent cold
    /// queries single-flight the TCP+TLS(+h2) dial instead of
    /// stampeding parallel handshakes to the same server.
    pub doh_gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// route/network_environment.go hash, recomputed at most
    /// once a second (official updates on interface events
    /// with a 1s debounce timer).
    pub network_env: Mutex<Option<(Instant, u64)>>,
    /// Frozen legacy DNS mode (dns/router.go
    /// legacyDNSMode/started): None until
    /// finalize_dns_legacy_mode after rule-sets start.
    pub legacy_mode: Mutex<Option<bool>>,
    /// systemd-resolved scope set for the local transport
    /// (local_resolved_linux.go DBusResolvedResolver),
    /// loaded lazily over the system bus.
    pub resolved_client: Mutex<ResolvedClientState>,
}

/// Error class for desensitized diagnostics (moved to
/// common in Phase 3d; re-exported for the existing path).
pub use common::error_class;

/// DoH stream after the shared transport TLS client (D5:
/// rustls/uTLS/REALITY/ECH paths all land on BoxStream).
pub type DohStream = common::BoxStream;

/// Idle HTTP/1.1 DoH streams per server identity
/// (exclusive checkout; h2 sessions are shared instead).
pub type DohH1Idle = Vec<(Instant, Box<DohStream>)>;

/// One shared HTTP/2 DoH session. `in_flight` counts queries
/// currently riding it. Unpooling a stalled generation does
/// not interrupt its other live streams: each DohInFlight
/// holds the driver alive until the last user releases it.
pub struct DohH2Session {
    pub id: u64,
    pub send: h2::client::SendRequest<bytes::Bytes>,
    pub task: tokio::task::AbortHandle,
    pub last_used: Mutex<Instant>,
    pub in_flight: std::sync::atomic::AtomicUsize,
}

impl DohH2Session {
    pub fn new(
        send: h2::client::SendRequest<bytes::Bytes>,
        task: tokio::task::AbortHandle,
    ) -> Arc<Self> {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Arc::new(Self {
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            send,
            task,
            last_used: Mutex::new(Instant::now()),
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn idle_expired(&self) -> bool {
        self.in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0
            && self.last_used.lock().unwrap().elapsed() >= Duration::from_secs(60)
    }

    pub fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
}

impl Drop for DohH2Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// RAII in-flight counter for a shared DoH h2 session.
pub struct DohInFlight(pub Arc<DohH2Session>);

impl DohInFlight {
    pub fn new(session: Arc<DohH2Session>) -> Self {
        session
            .in_flight
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        session.touch();
        Self(session)
    }
}

impl Drop for DohInFlight {
    fn drop(&mut self) {
        self.0.touch();
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct DhcpState {
    pub updated_at: Instant,
    pub servers: Vec<Ipv4Addr>,
    pub search: Vec<String>,
    pub error: Option<String>,
}

/// Per-mapping durable-lease clock: when this process
/// last leased/renewed the mapping (a hit past the
/// half-TTL threshold re-leases; adopt renews the
/// persisted lease, so an actively resolved domain
/// never expires and is never recycled; None = renewal
/// due on next hit, a restored mapping whose persisted
/// age is unknown to this process), plus the cache
/// mapping epoch at insert (batch 4: a hit recorded
/// under an older epoch revalidates through the lease
/// path, because a recycle/clear/recovery repair may
/// have reassigned or dropped the address since).
#[derive(Clone, Copy)]
pub struct FakeIpLeaseClock {
    pub renewed: Option<Instant>,
    pub mapping_epoch: u64,
}

impl FakeIpLeaseClock {
    fn renewal_due(&self) -> bool {
        match self.renewed {
            None => true,
            Some(renewed) => {
                renewed.elapsed() >= Duration::from_millis(adapter::FAKEIP_LEASE_RENEW_AFTER_MS)
            }
        }
    }

    fn epoch_stale(&self, current: u64) -> bool {
        self.mapping_epoch < current
    }
}

#[derive(Default)]
pub struct FakeIpState {
    /// Keyed by (domain, qtype): a domain's A and AAAA fake
    /// addresses coexist (a single slot made each family evict
    /// the other and churn allocations).
    pub by_domain: HashMap<(String, u16), IpAddr>,
    pub by_ip: HashMap<IpAddr, String>,
    /// Durable-lease clock per mapping (batch 2
    /// ownership, batch 4 mapping epoch). Only durable
    /// (leased/restored) mappings are tracked.
    pub lease_renewed: HashMap<(String, u16), FakeIpLeaseClock>,
    pub next4: u32,
    pub next6: u128,
    /// Flush epoch (batch 3 clear race): bumped by
    /// flush_fakeip. A query that started before a
    /// flush captures the epoch and must not insert or
    /// answer its mapping after the flush, or the
    /// cleared mapping would resurrect in memory while
    /// the durable store no longer has it.
    pub epoch: u64,
}

impl FakeIpState {
    pub fn evict(&mut self, key: &(String, u16)) {
        self.lease_renewed.remove(key);
        if let Some(ip) = self.by_domain.remove(key) {
            if self.by_ip.get(&ip).map(|d| d == &key.0).unwrap_or(false) {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// Evict the previous owner of `ip` when a new owner
    /// inserts (wrap reuse / recycled lease). Batch 4:
    /// if the previous owner has already remapped to a
    /// different address (epoch-stale revalidation), its
    /// current mapping must survive; only the stale
    /// reverse entry for `ip` is dropped.
    fn evict_previous_owner(&mut self, ip: IpAddr, qtype: u16, new_key: &(String, u16)) {
        if let Some(previous) = self.by_ip.get(&ip).cloned() {
            let previous_key = (previous, qtype);
            if previous_key != *new_key {
                if self.by_domain.get(&previous_key) == Some(&ip) {
                    self.evict(&previous_key);
                } else {
                    self.by_ip.remove(&ip);
                }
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
    pub fn allocate(
        &mut self,
        domain: &str,
        qtype: u16,
        base: u128,
        prefix: u32,
        bits: u32,
    ) -> IpAddr {
        self.allocate_tracked(domain, qtype, base, prefix, bits).0
    }

    /// `allocate` plus whether this call created the mapping.
    /// Persistence (store_fakeip) keys off this: a hit must
    /// not write anything, only a new allocation is queued
    /// for the incremental batched store.
    pub fn allocate_tracked(
        &mut self,
        domain: &str,
        qtype: u16,
        base: u128,
        prefix: u32,
        bits: u32,
    ) -> (IpAddr, bool) {
        let key = (domain.trim_end_matches('.').to_string(), qtype);
        if let Some(ip) = self.by_domain.get(&key) {
            return (*ip, false);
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
        let max_offset = (if host_bits >= 128 {
            u128::MAX - 1
        } else {
            range_size.saturating_sub(2)
        })
        .max(2);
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
        self.evict_previous_owner(ip, qtype, &key);
        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key.0.clone());
        (ip, true)
    }

    /// Record a durable lease acked by the cache file
    /// (allocation was decided inside the commit
    /// transaction; this only mirrors it for hits and
    /// reverse lookup). A stale in-memory owner of the
    /// same address is evicted, like wrap reuse.
    pub fn insert_leased(
        &mut self,
        domain: &str,
        qtype: u16,
        ip: IpAddr,
        network: u128,
        mapping_epoch: u64,
    ) {
        let key = (domain.trim_end_matches('.').to_string(), qtype);
        self.evict_previous_owner(ip, qtype, &key);
        // Remapped domain (revalidation allocated a new
        // address): drop its stale reverse entry so the
        // old address no longer reverse-maps here.
        if let Some(old_ip) = self.by_domain.get(&key).copied() {
            if old_ip != ip
                && self
                    .by_ip
                    .get(&old_ip)
                    .map(|d| d == &key.0)
                    .unwrap_or(false)
            {
                self.by_ip.remove(&old_ip);
            }
        }
        let value = match ip {
            IpAddr::V4(v4) => u32::from(v4) as u128,
            IpAddr::V6(v6) => u128::from(v6),
        };
        let offset = value.saturating_sub(network);
        if ip.is_ipv4() {
            self.next4 = self.next4.max(offset.min(u32::MAX as u128) as u32);
        } else {
            self.next6 = self.next6.max(offset);
        }
        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key.0.clone());
        self.lease_renewed.insert(
            key,
            FakeIpLeaseClock {
                renewed: Some(Instant::now()),
                mapping_epoch,
            },
        );
    }

    /// insert_leased only if no flush happened since
    /// `epoch` was captured (batch 3): false means the
    /// caller must SERVFAIL instead of answering a
    /// mapping a clear just removed.
    pub fn insert_leased_if_epoch(
        &mut self,
        domain: &str,
        qtype: u16,
        ip: IpAddr,
        network: u128,
        epoch: u64,
        mapping_epoch: u64,
    ) -> bool {
        if self.epoch != epoch {
            return false;
        }
        self.insert_leased(domain, qtype, ip, network, mapping_epoch);
        true
    }

    /// Snapshot a normalized query key under the caller's FakeIP lock.
    /// A miss always takes the allocation path. On a hit, both checks
    /// must use the same clock: stale epochs fail closed even when due.
    pub(crate) fn lookup_for_query(
        &self,
        key: &(String, u16),
        mapping_epoch: Option<u64>,
    ) -> (Option<IpAddr>, bool, bool) {
        let Some(&ip) = self.by_domain.get(key) else {
            return (None, false, false);
        };
        let Some(clock) = self.lease_renewed.get(key) else {
            return (Some(ip), false, false);
        };
        (
            Some(ip),
            clock.renewal_due(),
            mapping_epoch.is_some_and(|current| clock.epoch_stale(current)),
        )
    }

    /// Whether this mapping was inserted under an older
    /// cache mapping epoch than `current` (batch 4): a
    /// recycle/clear/recovery repair since then may
    /// have reassigned or dropped its address, so a hit
    /// must revalidate through the lease path instead
    /// of answering the possibly-recycled address.
    /// Ephemeral (untracked) mappings never revalidate.
    pub fn lease_epoch_stale(&self, domain: &str, qtype: u16, current: u64) -> bool {
        self.lease_renewed
            .get(&(domain.trim_end_matches('.').to_string(), qtype))
            .is_some_and(|clock| clock.epoch_stale(current))
    }

    /// Whether a hit on this mapping should renew its
    /// durable lease (batch 2): tracked and past the
    /// half-TTL renewal threshold.
    pub fn lease_renewal_due(&self, domain: &str, qtype: u16) -> bool {
        self.lease_renewed
            .get(&(domain.trim_end_matches('.').to_string(), qtype))
            .is_some_and(FakeIpLeaseClock::renewal_due)
    }

    /// Restart the renewal clock without a lease round
    /// trip (renewal failed / no durable store): retry
    /// at the next threshold instead of every query.
    pub fn mark_lease_renewed(&mut self, domain: &str, qtype: u16) {
        // Keep the recorded mapping epoch: a failed
        // renewal must not mark a stale-epoch mapping
        // current (batch 4 revalidation still applies).
        let key = (domain.trim_end_matches('.').to_string(), qtype);
        let mapping_epoch = self
            .lease_renewed
            .get(&key)
            .map(|clock| clock.mapping_epoch)
            .unwrap_or(0);
        self.lease_renewed.insert(
            key,
            FakeIpLeaseClock {
                renewed: Some(Instant::now()),
                mapping_epoch,
            },
        );
    }
}

/// Canonical hosts key: lowercase, no trailing dot
/// (miekg/dns CanonicalName, minus the root dot our
/// question names already lack).
pub fn canonical_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Default hosts file (dns/transport/hosts hosts_unix.go /
/// hosts_windows.go).
pub fn default_hosts_path() -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_string()
    }
}

/// os.ExpandEnv subset for hosts paths ($VAR / ${VAR}).
pub fn expand_env_path(path: &str) -> String {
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
pub fn parse_hosts_content(content: &str) -> HashMap<String, Vec<IpAddr>> {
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
pub struct HostsFileCache {
    pub by_name: HashMap<String, Vec<IpAddr>>,
    pub expire: Instant,
    pub mod_time: Option<SystemTime>,
    pub size: u64,
    pub loaded: bool,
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
pub struct ResolvConfig {
    pub servers: Vec<SocketAddr>,
    pub search: Vec<String>,
    pub timeout: Duration,
    pub attempts: usize,
    pub rotate: bool,
    pub single_request: bool,
    pub use_tcp: bool,
    pub trust_ad: bool,
    pub no_reload: bool,
    pub systemd_resolved: bool,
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
    pub fn equal(&self, other: &ResolvConfig) -> bool {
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
    pub fn signature(&self) -> Vec<String> {
        self.servers
            .iter()
            .map(|server| server.to_string())
            .chain(self.search.iter().cloned())
            .collect()
    }
}

/// mDNS.Fqdn: append the root dot when missing.
pub fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// systemconfig defaultSearch: the hostname's domain part
/// as the sole search domain, unless it is under .local.
pub fn default_search_from_hostname(hostname: &str) -> Vec<String> {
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

pub fn default_search() -> Vec<String> {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    default_search_from_hostname(&hostname)
}

pub fn parse_resolv_conf(content: &str) -> ResolvConfig {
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

pub struct ResolvCache {
    pub config: Arc<ResolvConfig>,
    pub mod_time: Option<SystemTime>,
    pub checked: Instant,
    pub rotate_offset: usize,
}

pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
pub const RESOLVED_UPLINK_PATH: &str = "/run/systemd/resolve/resolv.conf";

/// systemconfig readResolvConfig: a missing/unreadable
/// file yields the loopback defaults plus defaultSearch;
/// SystemdResolved also holds when /etc/resolv.conf is
/// the same file as the resolved uplink config
/// (os.SameFile), not only for the stub listen addresses.
pub fn read_resolv_config() -> ResolvConfig {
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
pub fn same_file(left: &str, right: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
pub fn same_file(_left: &str, _right: &str) -> bool {
    false
}
