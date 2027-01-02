//! Daemon session framing and adapter endpoint impls shared by the
//! Rust node and the service layer.
use super::*;

#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
pub(super) const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Daemon JSON-lines session over bounded in-process pipes.
/// Reader drop cancels native work.
pub struct SidecarSession {
    reader: tokio::io::BufReader<adapter::TailscaleSessionReader>,
    writer: adapter::TailscaleSessionWriter,
}
#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
impl SidecarSession {
    pub(super) fn new(
        reader: impl tokio::io::AsyncRead + Send + 'static,
        writer: impl tokio::io::AsyncWrite + Send + 'static,
    ) -> Self {
        Self {
            reader: tokio::io::BufReader::new(Box::pin(reader)),
            writer: Box::pin(writer),
        }
    }
    pub async fn send_frame(&mut self, frame: &Value) -> Result<(), CoreError> {
        write_session_frame(&mut self.writer, frame).await
    }
    pub async fn recv_frame(&mut self) -> Result<Option<Value>, CoreError> {
        read_session_frame(&mut self.reader).await
    }
    pub fn split(
        self,
    ) -> (
        tokio::io::BufReader<adapter::TailscaleSessionReader>,
        adapter::TailscaleSessionWriter,
    ) {
        (self.reader, self.writer)
    }
}

pub async fn read_session_frame(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Result<Option<Value>, CoreError> {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let read = reader.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(line.trim_end())
        .map_err(|e| msg(format!("tailscale sidecar frame: {e}")))?;
    Ok(Some(value))
}

pub async fn write_session_frame(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    frame: &Value,
) -> Result<(), CoreError> {
    let mut line = frame.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

impl adapter::Endpoint for TailscaleEndpoint {
    fn preferred_domain(&self, domain: &str) -> bool {
        self.prefers_name(domain, !domain.contains('.'))
    }
    fn preferred_address(&self, _network: &str, address: IpAddr) -> bool {
        self.prefers_ip(address)
    }
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::dial_tcp(self, dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::listen_packet(self).await })
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.cached_status().ips
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        TailscaleEndpoint::set_keep_idle_connections(self, keep);
    }
}

/// Derived exit-node endpoint (beta.5+ Tag Options,
/// official protocol/tailscale/exit.go DeriveOutbound):
/// shares the base node; each selected socket is bound before traffic
/// starts.
pub struct ExitNodeEndpoint {
    base: Arc<TailscaleEndpoint>,
    exit_node: String,
}

impl ExitNodeEndpoint {
    pub fn new(base: Arc<TailscaleEndpoint>, exit_node: String) -> Self {
        Self { base, exit_node }
    }
}

impl adapter::Endpoint for ExitNodeEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { self.base.dial_tcp_exit(dst, Some(&self.exit_node)).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { self.base.listen_packet_exit(Some(&self.exit_node)).await })
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        adapter::Endpoint::local_addresses(&*self.base)
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.base.set_keep_idle_connections(keep);
    }
}

#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
pub(super) async fn dial_control(
    engine: &dyn DialContext,
    network: &str,
    detour: Option<&str>,
    resolver: Option<&common::DomainResolver>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let ipv6 = match network {
        "tcp" => return engine.dial_resolved_server(detour, resolver, target).await,
        "tcp4" => false,
        "tcp6" => true,
        _ => return Err(msg("tailscale control dial requires TCP")),
    };
    let ips = engine
        .resolve_server(&target.host, resolver, &target.inbound)
        .await?;
    let mut errors = Vec::new();
    for ip in ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| ip.is_ipv6() == ipv6)
    {
        let hop = Target {
            host: ip.to_string(),
            ..target.clone()
        };
        match engine.dial_detour(detour, &hop).await {
            Ok(stream) => return Ok(stream),
            Err(e) => errors.push(e),
        }
    }
    Err(common::error::dial_errors(errors))
}
