//! Prefixed/early-open stream wrappers for outbound handshakes
//! (split from `protocol.rs`, layout batch 3, pure move).

use common::BoxStream;
use common::CoreError;
/// Stream with bytes already read past the CONNECT response
/// headers prepended (transport/http/client.go CachedConn).
pub(crate) struct PrefixedStream {
    pub(crate) prefix: std::collections::VecDeque<u8>,
    pub(crate) inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let chunk: Vec<u8> = self.prefix.drain(..n).collect();
            buf.put_slice(&chunk);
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

// ---- udp_fast_open early stream (tunnel_client.go) ----

/// Stream returned before the CONNECT-UDP response arrives:
/// writes go out immediately; the first read waits for the
/// background handshake verification and surfaces its error
/// (rejection status / timeout) instead of tunnel data. After
/// a failed handshake writes fail too (official closes the
/// connection).
struct EarlyStream {
    write: tokio::io::WriteHalf<BoxStream>,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    read: EarlyRead,
}

type HandshakeResult = Result<(tokio::io::ReadHalf<BoxStream>, Vec<u8>), CoreError>;

enum EarlyRead {
    Pending(tokio::sync::oneshot::Receiver<HandshakeResult>),
    Ready(tokio::io::ReadHalf<BoxStream>, Vec<u8>),
    Failed,
}

/// Wrap `write` plus a background handshake future (resolving
/// to the read half and any bytes past the response head) as
/// one stream. The handshake future owns its timeout.
pub(crate) fn fast_open_stream<F>(write: tokio::io::WriteHalf<BoxStream>, handshake: F) -> BoxStream
where
    F: std::future::Future<Output = Result<(tokio::io::ReadHalf<BoxStream>, Vec<u8>), CoreError>>
        + Send
        + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failed_task = failed.clone();
    runtime::spawn_scoped(async move {
        let result = handshake.await;
        if result.is_err() {
            failed_task.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = tx.send(result);
    });
    Box::pin(EarlyStream {
        write,
        failed,
        read: EarlyRead::Pending(rx),
    })
}

impl tokio::io::AsyncRead for EarlyStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match &mut self.read {
                EarlyRead::Pending(rx) => {
                    match std::future::Future::poll(std::pin::Pin::new(rx), cx) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Ok(Ok((read_half, leftover)))) => {
                            self.read = EarlyRead::Ready(read_half, leftover);
                        }
                        std::task::Poll::Ready(Ok(Err(e))) => {
                            self.read = EarlyRead::Failed;
                            return std::task::Poll::Ready(Err(std::io::Error::other(
                                e.to_string(),
                            )));
                        }
                        std::task::Poll::Ready(Err(_)) => {
                            self.read = EarlyRead::Failed;
                            return std::task::Poll::Ready(Err(std::io::Error::other(
                                "connect-udp: handshake task closed",
                            )));
                        }
                    }
                }
                EarlyRead::Ready(read_half, leftover) => {
                    if !leftover.is_empty() {
                        let take = leftover.len().min(buf.remaining());
                        buf.put_slice(&leftover[..take]);
                        leftover.drain(..take);
                        return std::task::Poll::Ready(Ok(()));
                    }
                    return std::pin::Pin::new(read_half).poll_read(cx, buf);
                }
                EarlyRead::Failed => {
                    return std::task::Poll::Ready(Err(std::io::Error::other(
                        "connect-udp: handshake failed",
                    )));
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for EarlyStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.failed.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connect-udp: handshake failed",
            )));
        }
        std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
    }
}
