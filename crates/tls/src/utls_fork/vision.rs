//! Corresponds to transport/vless/vision.go. The same acknowledgement
//! barriers as tls13::app_bridge_with_secrets, without extracting TLS keys.
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use common::{BoxStream, VisionSplice};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::record_io::RecordIo;
use crate::tls13::MAX_PLAINTEXT;

type Outer = tokio_rustls::client::TlsStream<RecordIo<BoxStream>>;

struct Switch {
    tls: Outer,
    splice: Arc<VisionSplice>,
}

impl AsyncRead for Switch {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.splice.raw_read() {
            return self.tls.get_mut().0.poll_read_raw(cx, buf);
        }
        // TlsStream::poll_read may consume multiple records per call. Pull a
        // single decrypted chunk so the parser can signal Direct first.
        let mut tls = Pin::new(&mut self.tls);
        let data = ready!(tls.as_mut().poll_fill_buf(cx))?;
        let n = data.len().min(buf.remaining());
        buf.put_slice(&data[..n]);
        tls.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl Switch {
    fn writer(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        if self.splice.raw_write() {
            Pin::new(self.tls.get_mut().0)
        } else {
            Pin::new(&mut self.tls)
        }
    }
}

impl AsyncWrite for Switch {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_shutdown(cx)
    }
}

pub(super) fn bridge(tls: Outer, splice: Arc<VisionSplice>) -> BoxStream {
    let (app, io) = tokio::io::duplex(64 * 1024);
    let (mut input, mut output) = tokio::io::split(io);
    let (mut reader, mut writer) = tokio::io::split(Switch {
        tls,
        splice: splice.clone(),
    });
    splice.set_bridge_armed();
    let up = splice.clone();
    runtime::spawn_scoped(async move {
        let mut buf = [0; MAX_PLAINTEXT];
        while let Ok(n) = input.read(&mut buf).await {
            if n == 0 || writer.write_all(&buf[..n]).await.is_err() || writer.flush().await.is_err()
            {
                break;
            }
            if !up.raw_write() {
                up.ack_write(n as u64);
            }
        }
        let _ = writer.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        let mut buf = [0; MAX_PLAINTEXT];
        let mut handed = 0;
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 || output.write_all(&buf[..n]).await.is_err() {
                break;
            }
            handed += n as u64;
            splice.diag_handed(handed);
            splice.wait_acked(handed).await;
        }
        let _ = output.shutdown().await;
    });
    Box::pin(app)
}
