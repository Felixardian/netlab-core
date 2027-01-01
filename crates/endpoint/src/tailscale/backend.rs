//! Choose once at startup. Keep JSON portable across backends and retain
//! the concrete endpoint type expected by the engine and service registry.
use super::*;

pub const BACKEND_ENV: &str = "SING_BOX_TAILSCALE_BACKEND";

enum Backend {
    Go(Arc<node::GoEndpoint>),
    #[cfg(feature = "with_tailscale")]
    Rust(Box<native::Native>),
}

pub struct TailscaleEndpoint(Backend);

fn select_native(value: Option<&std::ffi::OsStr>) -> Result<bool, CoreError> {
    match value.map(|s| s.to_str()) {
        None | Some(Some("go")) => Ok(false),
        Some(Some("rust")) if cfg!(feature = "with_tailscale") => Ok(true),
        Some(Some("rust")) => Err(msg("native Tailscale requires with_tailscale")),
        _ => Err(msg(format!("{BACKEND_ENV} must be go or rust"))),
    }
}

pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TailscaleOptions,
    dialer: common::DialerOptions,
) -> Result<Arc<TailscaleEndpoint>, CoreError> {
    let native = select_native(std::env::var_os(BACKEND_ENV).as_deref())?;
    if native {
        #[cfg(feature = "with_tailscale")]
        return native::Native::start(engine, tag, options, dialer)
            .await
            .map(|n| Arc::new(TailscaleEndpoint(Backend::Rust(Box::new(n)))));
    }
    node::start_go(engine, tag, options, dialer)
        .await
        .map(|go| Arc::new(TailscaleEndpoint(Backend::Go(go))))
}

impl TailscaleEndpoint {
    pub fn tag(&self) -> &str {
        match &self.0 {
            Backend::Go(go) => go.tag(),
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => &n.tag,
        }
    }
    pub fn interface_updated(&self) -> Result<(), CoreError> {
        match &self.0 {
            Backend::Go(go) => go.interface_updated(),
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.rebind(),
        }
    }
    pub fn cached_status(&self) -> TailscaleStatus {
        match &self.0 {
            Backend::Go(go) => go.cached_status(),
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.status(),
        }
    }
    pub async fn status(&self) -> Result<TailscaleStatus, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.status().await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => Ok(n.status()),
        }
    }
    /// Only used by the encrypted netmap DNS transport.
    pub async fn dial_dns_resolver(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.dial_tcp_exit(dst, None).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.dial_resolver(dst).await,
        }
    }

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        self.dial_tcp_exit(dst, None).await
    }
    pub async fn dial_tcp_exit(
        &self,
        dst: SocketAddr,
        exit: Option<&str>,
    ) -> Result<BoxStream, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.dial_tcp_exit(dst, exit).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.dial(dst, exit).await,
        }
    }
    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        self.listen_packet_exit(None).await
    }
    pub async fn listen_packet_exit(&self, exit: Option<&str>) -> Result<PacketConn, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.listen_packet_exit(exit).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.packet(exit).await,
        }
    }
    pub async fn listen_udp(&self, address: &str) -> Result<i64, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.listen_udp(address).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.listen_udp(address).await,
        }
    }
    pub async fn close_listener(&self, id: i64) -> Result<(), CoreError> {
        match &self.0 {
            Backend::Go(go) => go.close_listener(id).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.close_listener(id).await,
        }
    }
    pub async fn dns_exchange(
        &self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.dns_exchange(query, timeout).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.magic(query),
        }
    }
    pub async fn cert_pair(&self, domain: &str) -> Result<(String, String), CoreError> {
        match &self.0 {
            Backend::Go(go) => go.cert_pair(domain).await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.cert_pair(domain).await,
        }
    }
    pub fn set_keep_idle_connections(&self, keep: bool) {
        match &self.0 {
            Backend::Go(go) => go.set_keep_idle_connections(keep),
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.on_demand.set_keep_idle_connections(keep),
        }
    }
    pub async fn peers(&self) -> Result<TailscalePeers, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.peers().await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.peers(),
        }
    }
    pub async fn node_keys(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.node_keys().await,
            #[cfg(feature = "with_tailscale")]
            Backend::Rust(n) => n.keys(),
        }
    }
    pub async fn ssh_session(&self, request: Value) -> Result<SidecarSession, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.ssh_session(request).await,
            #[cfg(all(feature = "with_tailscale", unix))]
            Backend::Rust(n) => n.ssh_session(request).await,
            #[cfg(all(feature = "with_tailscale", not(unix)))]
            Backend::Rust(_) => Err(msg("native Tailscale needs Unix socket protection")),
        }
    }
    pub async fn taildrop_send(&self, request: Value) -> Result<SidecarSession, CoreError> {
        match &self.0 {
            Backend::Go(go) => go.taildrop_send(request).await,
            #[cfg(all(feature = "with_tailscale", unix))]
            Backend::Rust(n) => n.taildrop_send(request).await,
            #[cfg(all(feature = "with_tailscale", not(unix)))]
            Backend::Rust(_) => Err(msg("native Tailscale needs Unix socket protection")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backend_choice_is_explicit_and_fail_closed() {
        assert!(!select_native(None).unwrap());
        assert!(!select_native(Some("go".as_ref())).unwrap());
        assert!(select_native(Some("auto".as_ref())).is_err());
        assert!(select_native(Some("".as_ref())).is_err());
        #[cfg(feature = "with_tailscale")]
        assert!(select_native(Some("rust".as_ref())).unwrap());
    }
}
