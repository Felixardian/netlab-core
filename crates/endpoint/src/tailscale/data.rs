//! Split from `tailscale.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Framed UDP (loopback side)
// ----------------------------------------------------------------

pub fn encode_frame(addr: &str, token: &str, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let header = json!({ "a": addr, "t": token }).to_string();
    if header.len() > u16::MAX as usize {
        return Err(msg("tailscale udp frame header too large"));
    }
    let mut frame = Vec::with_capacity(2 + header.len() + payload.len());
    frame.extend_from_slice(&(header.len() as u16).to_be_bytes());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn decode_frame(frame: &[u8]) -> Result<(String, String, Vec<u8>), CoreError> {
    if frame.len() < 2 {
        return Err(msg("tailscale udp frame too short"));
    }
    let header_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    if frame.len() < 2 + header_len {
        return Err(msg("tailscale udp frame header truncated"));
    }
    let header: Value = serde_json::from_slice(&frame[2..2 + header_len])
        .map_err(|e| msg(format!("tailscale udp frame header: {e}")))?;
    let addr = header
        .get("a")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let token = header
        .get("t")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok((addr, token, frame[2 + header_len..].to_vec()))
}

pub(super) struct FramedPacketConn {
    pub(super) socket: Arc<tokio::net::UdpSocket>,
    pub(super) token: String,
    pub(super) udp_timeout: Option<Duration>,
    pub(super) last_activity: Mutex<std::time::Instant>,
}

impl FramedPacketConn {
    pub(super) fn touch(&self) {
        *self.last_activity.lock().unwrap() = std::time::Instant::now();
    }
}

impl adapter::PacketConnection for FramedPacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let frame = encode_frame(&dst.to_string(), &self.token, payload)?;
            self.socket.send(&frame).await?;
            self.touch();
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let read = match self.udp_timeout {
                    Some(timeout) => {
                        let idle = self.last_activity.lock().unwrap().elapsed();
                        let remaining = timeout.checked_sub(idle).ok_or_else(|| {
                            msg("tailscale udp packet connection idle timeout (udp_timeout)")
                        })?;
                        tokio::time::timeout(remaining, self.socket.recv(&mut buf))
                            .await
                            .map_err(|_| {
                                msg("tailscale udp packet connection idle timeout (udp_timeout)")
                            })??
                    }
                    None => self.socket.recv(&mut buf).await?,
                };
                let (addr, token, payload) = decode_frame(&buf[..read])?;
                if token != self.token {
                    continue;
                }
                let source: SocketAddr = addr
                    .parse()
                    .map_err(|_| msg(format!("tailscale udp frame source: {addr}")))?;
                self.touch();
                return Ok((UdpAddr::from(source), payload));
            }
        })
    }
}

pub(super) struct LeaseStream {
    pub(super) inner: BoxStream,
    pub(super) _lease: OnDemandLease,
}

impl tokio::io::AsyncRead for LeaseStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for LeaseStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) struct LeasePacketConn {
    pub(super) inner: PacketConn,
    pub(super) _lease: OnDemandLease,
}

impl adapter::PacketConnection for LeasePacketConn {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_to(payload, dst)
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.recv_from()
    }
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_batch(packets)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }
}

pub(super) async fn connect_loopback(reply: &Value) -> Result<BoxStream, CoreError> {
    let loopback = reply
        .get("loopback")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale dial: missing loopback"))?;
    let token = reply
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale dial: missing token"))?;
    let mut stream = tokio::net::TcpStream::connect(loopback)
        .await
        .map_err(|e| msg(format!("tailscale loopback connect {loopback}: {e}")))?;
    stream
        .write_all(format!("{token}\n").as_bytes())
        .await
        .map_err(|e| msg(format!("tailscale loopback token: {e}")))?;
    Ok(Box::pin(stream))
}

pub(super) async fn framed_conn(
    reply: &Value,
    udp_timeout: Option<Duration>,
    token_override: Option<String>,
) -> Result<PacketConn, CoreError> {
    let loopback: SocketAddr = reply
        .get("loopback")
        .and_then(Value::as_str)
        .ok_or_else(|| msg("tailscale udp: missing loopback"))?
        .parse()
        .map_err(|_| msg("tailscale udp: invalid loopback"))?;
    let token = match token_override {
        Some(token) => token,
        None => reply
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale udp: missing token"))?
            .to_string(),
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(loopback).await?;
    Ok(Arc::new(FramedPacketConn {
        socket: Arc::new(socket),
        token,
        udp_timeout,
        last_activity: Mutex::new(std::time::Instant::now()),
    }))
}

/// Read one '\n'-terminated header line without buffering
/// past it (payload may be pipelined).
pub(super) async fn read_header_line(
    stream: &mut tokio::net::TcpStream,
) -> Result<Value, CoreError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if line.len() > 8192 {
            return Err(msg("tailscale callback header too long"));
        }
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(msg("tailscale callback closed before header"));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    serde_json::from_slice(&line).map_err(|e| msg(format!("tailscale callback header: {e}")))
}

pub(super) fn parse_host_port(address: &str) -> Option<(String, u16)> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = address.rsplit_once(':')?;
    Some((
        host.trim_matches(['[', ']']).to_string(),
        port.parse().ok()?,
    ))
}

pub(super) async fn proxy_stream(stream: tokio::net::TcpStream, upstream: BoxStream) {
    let (mut a_read, mut a_write) = tokio::io::split(stream);
    let (mut b_read, mut b_write) = tokio::io::split(upstream);
    let _ = tokio::join!(
        async {
            let _ = tokio::io::copy(&mut a_read, &mut b_write).await;
            let _ = b_write.shutdown().await;
        },
        async {
            let _ = tokio::io::copy(&mut b_read, &mut a_write).await;
            let _ = a_write.shutdown().await;
        },
    );
}
