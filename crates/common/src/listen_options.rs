//! Listen options + inbound TLS wrapper
//! (option/inbound.go ListenOptions, option/tls.go
//! InboundTLSOptions). Sunk from option (Builder
//! convergence B6): endpoint/proto/engine consume the
//! stable types from common; option parses JSON into
//! them and re-exports the old paths
//! (option::InboundTlsOptions is an alias of
//! InboundTlsConfig; the stable TLS fields are
//! InboundTlsOptions in tls_options).

use crate::{
    parse_duration, CertificateProvider, CertificateProviderRef, DialerOptions, InboundTlsOptions,
};

/// `option/inbound.go` ListenOptions (runtime-supported subset;
/// the rest is validated and errors when set, see parse_listen).
#[derive(Debug, Clone, Default)]
pub struct ListenOptions {
    pub listen: Option<String>,
    pub listen_port: u16,
    /// UDPTimeoutCompat normalized to a Go duration string;
    /// None = 5m default (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// Inbound detour tag (route/route.go InboundDetour): the
    /// accepted connection is injected into that inbound.
    pub detour: Option<String>,
    pub dialer: DialerOptions,
    /// option/inbound.go tcp_keep_alive_count (IN-03), mirrored
    /// from dialer for explicitness.
    pub tcp_keep_alive_count: Option<i32>,
    /// option/inbound.go udp_gso (IN-03): single-datagram writes
    /// are wire-identical, so this is a documented no-op.
    pub udp_gso: Option<bool>,
    pub proxy_protocol: bool,
    pub proxy_protocol_accept_no_header: bool,
}

impl ListenOptions {
    pub fn udp_timeout_duration(&self) -> std::time::Duration {
        self.udp_timeout
            .as_deref()
            .and_then(parse_duration)
            .unwrap_or(std::time::Duration::from_secs(300))
    }
    /// TCP bind address; official listener_tcp.go defaults the
    /// listen IP to 127.0.0.1 when unset.
    pub fn tcp_bind(&self) -> (String, u16) {
        (
            self.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
            self.listen_port,
        )
    }
    /// UDP bind address; official listener_udp.go defaults the
    /// listen IP to 127.0.0.1 when unset (IN-13), same as TCP.
    pub fn udp_bind(&self) -> (String, u16) {
        (
            self.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
            self.listen_port,
        )
    }
    /// SocketAddr form (IN-14: IPv6 listen addresses need
    /// brackets in string form; never format host:port).
    pub fn tcp_socket_addr(&self) -> std::net::SocketAddr {
        let (host, port) = self.tcp_bind();
        socket_addr_of(&host, port)
    }
    pub fn udp_socket_addr(&self) -> std::net::SocketAddr {
        let (host, port) = self.udp_bind();
        socket_addr_of(&host, port)
    }
}

pub fn socket_addr_of(host: &str, port: u16) -> std::net::SocketAddr {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port),
        // parse_listen validates the listen IP; this fallback
        // only covers programmatically built options.
        Err(_) => std::net::SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

/// `option/tls.go` InboundTLSOptions (Phase 2b split): stable
/// TLS fields live in `common::InboundTlsOptions` (Deref);
/// certificate_provider/acme definitions stay here in option.
/// The engine resolves them to registry keys and injects the
/// keys into the common fields before inbounds start, so the
/// tls crate never sees option types.
#[derive(Debug, Clone, Default)]
pub struct InboundTlsConfig {
    pub inner: InboundTlsOptions,
    /// option/tls.go CertificateProvider (tag or inline).
    pub certificate_provider: Option<CertificateProviderRef>,
    /// Legacy option/tls.go ACME (option/tls_acme.go); None
    /// when absent or domain empty (std_server.go).
    pub acme: Option<Box<CertificateProvider>>,
}

impl std::ops::Deref for InboundTlsConfig {
    type Target = InboundTlsOptions;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for InboundTlsConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
