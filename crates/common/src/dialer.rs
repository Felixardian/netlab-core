//! Dialer value types (official: `option/outbound.go`
//! `AbstractDialerOptions` / `BindAddress`). Definition
//! ownership sank here from `platform` in Phase 2a so
//! `option`/`adapter` depend only on `common` for these
//! types; config parsing stays in `option`, socket
//! creation in `net`, host hooks in `platform`.

use std::net::IpAddr;
use std::time::Duration;

/// Last observed dial step, scoped to one URLTest attempt. No tag,
/// destination, request data or error string can enter this channel.
#[derive(Clone, Copy, Default)]
pub enum DialStage {
    #[default]
    Leaf,
    Resolve,
    Socket,
    Detour,
    ConnectWrite,
    ConnectResponse,
    ConnectOk,
    Transport,
    RealityWrite,
    RealityHello,
    RealityHeader,
    RealityBody,
    RealityFragment,
    RealityRetry,
    RealityHandshake,
    VlessRequest,
    Ready,
}

#[derive(Clone, Default)]
pub struct DialProgress(std::sync::Arc<std::sync::Mutex<DialState>>);

#[derive(Default)]
struct DialState {
    stage: DialStage,
    start: Option<std::time::Instant>,
    connect_ok: Option<u128>,
    hello_size: Option<&'static str>,
    flush: Option<u128>,
    first: Option<u128>,
    server_hello: Option<u128>,
    retry: bool,
}

tokio::task_local! {
    static DIAL_PROGRESS: DialProgress;
}

impl DialProgress {
    /// Unlike scope(), inheriting a continuation does not reset the timer.
    pub fn inherit<F: std::future::Future>(
        future: F,
    ) -> impl std::future::Future<Output = F::Output> {
        let progress = DIAL_PROGRESS.try_with(Clone::clone).ok();
        async move {
            match progress {
                Some(progress) => DIAL_PROGRESS.scope(progress, future).await,
                None => future.await,
            }
        }
    }

    pub async fn scope<F: std::future::Future>(&self, dial: F) -> F::Output {
        *self.0.lock().unwrap() = DialState {
            start: Some(std::time::Instant::now()),
            ..Default::default()
        };
        DIAL_PROGRESS.scope(self.clone(), dial).await
    }

    pub fn label(&self) -> &'static str {
        match self.0.lock().unwrap().stage {
            DialStage::Leaf => "leaf",
            DialStage::Resolve => "resolve",
            DialStage::Socket => "socket",
            DialStage::Detour => "detour",
            DialStage::ConnectWrite => "connect-write",
            DialStage::ConnectResponse => "connect-response",
            DialStage::Transport => "transport",
            DialStage::ConnectOk => "connect-ok",
            DialStage::RealityWrite => "reality-write",
            DialStage::RealityHello => "reality-server-hello",
            DialStage::RealityHeader => "reality-header",
            DialStage::RealityBody => "reality-body",
            DialStage::RealityFragment => "reality-fragment",
            DialStage::RealityRetry => "reality-retry",
            DialStage::RealityHandshake => "reality-handshake",
            DialStage::VlessRequest => "vless-request",
            DialStage::Ready => "ready",
        }
    }

    /// Relative to this probe's dial start. First byte is a TLS record
    /// byte, not evidence of a valid ServerHello or of authentication.
    pub fn reality_summary(&self) -> String {
        let s = self.0.lock().unwrap();
        let Some(size) = s.hello_size else {
            return String::new();
        };
        let ms = |v: Option<u128>| v.map_or_else(|| "-".into(), |v| v.to_string());
        format!(
            " connect_ok_ms={} hello_size={} hello_flush_ms={} peer_first_ms={} outer_hello_ms={} outer_hrr={}",
            ms(s.connect_ok),
            size,
            ms(s.flush),
            ms(s.first),
            ms(s.server_hello),
            s.retry
        )
    }

    /// Length of the initial TLS record before any fragmentation. No
    /// endpoint, handshake bytes, fingerprint name or exact length.
    pub fn reality_write(len: usize) {
        let _ = DIAL_PROGRESS.try_with(|progress| {
            let mut s = progress.0.lock().unwrap();
            s.stage = DialStage::RealityWrite;
            s.hello_size = Some(match len {
                ..=1024 => "small",
                1025..=1460 => "medium",
                _ => "large",
            });
            s.flush = None;
            s.first = None;
            s.server_hello = None;
            s.retry = false;
        });
    }
}

impl DialStage {
    pub fn mark(self) {
        let _ = DIAL_PROGRESS.try_with(|progress| {
            let mut s = progress.0.lock().unwrap();
            s.stage = self;
            let now = || s.start.map(|t| t.elapsed().as_millis());
            match self {
                Self::ConnectWrite => s.connect_ok = None,
                Self::ConnectOk => s.connect_ok = now(),
                Self::RealityHello => s.flush = now(),
                Self::RealityHeader if s.first.is_none() => s.first = now(),
                Self::RealityRetry => s.retry = true,
                Self::RealityHandshake => s.server_hello = now(),
                _ => {}
            }
        });
    }
}

/// option/outbound.go BindAddress (beta.4): an exact source
/// address, or a prefix meaning "pick a host source address
/// inside this prefix at dial time" (common/sourceaddr
/// Lookup via common/dialer/default.go localAddress).
/// A single-IP prefix (/32, /128) collapses to the exact
/// address; wider prefixes are stored masked, exactly like
/// BindAddress.UnmarshalText.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindAddress {
    Addr(IpAddr),
    Prefix { network: IpAddr, bits: u8 },
}

impl BindAddress {
    pub fn parse(text: &str) -> Option<BindAddress> {
        match text.split_once('/') {
            None => text.parse::<IpAddr>().ok().map(BindAddress::Addr),
            Some((addr, bits)) => {
                let addr: IpAddr = addr.parse().ok()?;
                if !crate::valid_prefix_bits(bits) {
                    return None;
                }
                let bits: u8 = bits.parse().ok()?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                if bits > max {
                    return None;
                }
                if bits == max {
                    return Some(BindAddress::Addr(addr));
                }
                let network = match addr {
                    IpAddr::V4(v4) => {
                        let mask = if bits == 0 {
                            0
                        } else {
                            u32::MAX << (32 - bits)
                        };
                        IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
                    }
                    IpAddr::V6(v6) => {
                        let mask = if bits == 0 {
                            0
                        } else {
                            u128::MAX << (128 - bits)
                        };
                        IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
                    }
                };
                Some(BindAddress::Prefix { network, bits })
            }
        }
    }

    /// The address part (netip Addr / Prefix.Addr()).
    pub fn addr(&self) -> IpAddr {
        match *self {
            BindAddress::Addr(addr) => addr,
            BindAddress::Prefix { network, .. } => network,
        }
    }

    pub fn is_ipv6(&self) -> bool {
        self.addr().is_ipv6()
    }
}

impl std::fmt::Display for BindAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindAddress::Addr(addr) => write!(f, "{addr}"),
            BindAddress::Prefix { network, bits } => write!(f, "{network}/{bits}"),
        }
    }
}

/// DialerOptions socket-level fields (option/outbound.go
/// AbstractDialerOptions), threaded to egress socket creation via
/// a task-local set by the engine per outbound leaf. Wire behavior
/// mirrors common/dialer/default.go: bind interface/address,
/// routing mark, reuse addr, protect_path, netns, connect timeout
/// (default 5s, constant/timeout.go), TCP keepalive (default idle
/// 5m / interval 75s), fast open, multipath, UDP fragment.
/// `udp_gso` gates the UDP_SEGMENT batch writer
/// (`net::send_udp_batch`, sing bufio UDPConn / common/udpio
/// datagramBatchOffload): unset/true batches with GSO where
/// the platform supports it, false (or the
/// `SING_BOX_DISABLE_GSO` environment prohibition) falls
/// back to plain sendmmsg / single datagrams — same
/// datagrams on the wire either way.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DialerOptions {
    pub bind_interface: Option<String>,
    pub inet4_bind_address: Option<BindAddress>,
    pub inet6_bind_address: Option<BindAddress>,
    pub bind_address_no_port: bool,
    pub protect_path: Option<String>,
    pub routing_mark: u32,
    pub reuse_addr: bool,
    /// `netns` reference (option/outbound.go DialerOptions /
    /// option/inbound.go ListenOptions): a declared
    /// network_namespaces tag, or an undeclared system namespace
    /// name/path passed through unchanged (common/netns
    /// Manager.ResolvePath). Resolved at socket creation, since
    /// an unshare namespace only has a path after it is created.
    pub netns: Option<String>,
    pub connect_timeout: Option<Duration>,
    /// A negative Go timeout is already expired, distinct from zero (default).
    pub connect_timeout_expired: bool,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    pub disable_tcp_keep_alive: bool,
    pub tcp_keep_alive: Option<Duration>,
    pub tcp_keep_alive_interval: Option<Duration>,
    pub tcp_keep_alive_count: Option<i32>,
    pub udp_gso: Option<bool>,
    pub udp_fragment: Option<bool>,
    /// option/outbound.go UDPFragmentDefault (json:"-"): direct
    /// in/outbound set it, so unset udp_fragment allows
    /// fragmentation there and disables it (DF) elsewhere
    /// (common/dialer/default.go, common/listener/listener_udp.go).
    pub udp_fragment_default: bool,
    /// Runtime only, analogous to InterfaceMonitor.MyInterfaces.
    pub own_interfaces: Vec<String>,
    pub network_strategy: Option<String>,
    pub network_type: Vec<String>,
    pub fallback_network_type: Vec<String>,
    pub fallback_delay: Option<Duration>,
    /// A negative delay fires immediately, while zero selects the default.
    pub fallback_immediate: bool,
}

impl DialerOptions {
    pub fn is_empty(&self) -> bool {
        // udp_fragment_default is an internal json:"-" flag
        // direct in/outbound set themselves (official IsEmpty
        // DeepEqual against only UDPFragmentDefault: true), so
        // it does not make the dialer non-empty.
        let mut this = self.clone();
        this.udp_fragment_default = false;
        this.own_interfaces.clear();
        this == DialerOptions::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_address_parse_official_forms() {
        assert_eq!(
            BindAddress::parse("192.168.1.10"),
            Some(BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        assert_eq!(
            BindAddress::parse("192.168.1.10/32"),
            Some(BindAddress::Addr("192.168.1.10".parse().unwrap()))
        );
        assert_eq!(
            BindAddress::parse("2001:db8::1/128"),
            Some(BindAddress::Addr("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            BindAddress::parse("192.168.1.10/24"),
            Some(BindAddress::Prefix {
                network: "192.168.1.0".parse().unwrap(),
                bits: 24
            })
        );
        assert_eq!(
            BindAddress::parse("2001:db8::1/32").unwrap().to_string(),
            "2001:db8::/32"
        );
        assert_eq!(BindAddress::parse("192.168.1.10/33"), None);
        assert_eq!(BindAddress::parse("2001:db8::1/129"), None);
        assert_eq!(BindAddress::parse("not-an-ip"), None);
        assert_eq!(BindAddress::parse("192.168.1.10/x"), None);
    }
}
