use common::{msg, BoxStream, CoreError};
use std::net::SocketAddr;

/// HAProxy PROXY protocol v1/v2 header (option/inbound.go
/// proxy_protocol): returns the real source address, or None
/// when the stream does not start with a PROXY header (bytes
/// are consumed only on a valid header; a non-header stream is
/// an error unless accept_no_header, handled by caller via
/// PROXY protocol header (option ListenOptions proxy_protocol):
/// returns the stream (with any non-header prefix replayed when
/// proxy_protocol_accept_no_header) and the real source address.
pub(super) async fn read_proxy_protocol(
    mut stream: BoxStream,
    accept_no_header: bool,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    use tokio::io::AsyncReadExt;
    const V2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    let mut prefix: Vec<u8> = Vec::new();
    // Read byte-by-byte while the prefix can still match a v1
    // ("PROXY ") or v2 signature; first mismatch decides.
    loop {
        let mut byte = [0u8; 1];
        if stream.read_exact(&mut byte).await.is_err() {
            if accept_no_header && !prefix.is_empty() {
                return Ok((replay_stream(prefix, stream), None));
            }
            return Err(msg("proxy protocol header missing"));
        }
        prefix.push(byte[0]);
        let could_v1 = b"PROXY ".starts_with(&prefix);
        let could_v2 = V2_SIGNATURE.starts_with(&prefix);
        if prefix == b"PROXY " {
            let mut line = prefix.clone();
            let mut byte = [0u8; 1];
            while !line.ends_with(b"\r\n") && line.len() < 108 {
                stream.read_exact(&mut byte).await?;
                line.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            let parts: Vec<&str> = text.split_whitespace().collect();
            if parts.len() >= 6 {
                if let (Ok(ip), Ok(port)) = (
                    parts[2].parse::<std::net::IpAddr>(),
                    parts[4].parse::<u16>(),
                ) {
                    return Ok((stream, Some(SocketAddr::new(ip, port))));
                }
            }
            return Err(msg("invalid proxy protocol v1 header"));
        }
        if prefix == V2_SIGNATURE {
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).await?;
            let family = header[1];
            let length = u16::from_be_bytes([header[2], header[3]]) as usize;
            let mut rest = vec![0u8; length];
            stream.read_exact(&mut rest).await?;
            let source = match family >> 4 {
                1 if rest.len() >= 12 => Some(SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        rest[0], rest[1], rest[2], rest[3],
                    )),
                    u16::from_be_bytes([rest[8], rest[9]]),
                )),
                2 if rest.len() >= 36 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&rest[..16]);
                    Some(SocketAddr::new(
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                        u16::from_be_bytes([rest[32], rest[33]]),
                    ))
                }
                _ => None,
            };
            return Ok((stream, source));
        }
        if !could_v1 && !could_v2 {
            if accept_no_header {
                return Ok((replay_stream(prefix, stream), None));
            }
            return Err(msg("proxy protocol header missing"));
        }
    }
}

fn replay_stream(prefix: Vec<u8>, stream: BoxStream) -> BoxStream {
    Box::pin(PrefixedStream {
        prefix: std::io::Cursor::new(prefix),
        inner: stream,
    })
}

struct PrefixedStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let data = self.prefix.get_ref();
        if pos < data.len() {
            let count = buf.remaining().min(data.len() - pos);
            buf.put_slice(&data[pos..pos + count]);
            self.prefix.set_position((pos + count) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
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
