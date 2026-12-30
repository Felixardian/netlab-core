//! x/net/http2/server.go processHeaders: a refusal before the peer
//! acknowledges SETTINGS is a race (REFUSED_STREAM). After ACK the peer
//! knows the advertised cap (PROTOCOL_ERROR). h2 enforces the cap, but
//! exposes no hook for selecting the refusal code. Observe frame boundaries
//! only on explicitly capped listeners. Never inspect DATA or HPACK.
use common::BoxStream;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default, Clone)]
struct Frames {
    header: [u8; 9],
    used: usize,
    remaining: usize,
    refusal: bool,
}

impl Frames {
    // Return the position of the low byte of a complete RST_STREAM(7).
    // The cursor also handles fragmented headers, payloads and short writes.
    fn visit(&mut self, bytes: &[u8], mut ack: Option<&mut bool>) -> Option<usize> {
        let mut at = 0;
        while at < bytes.len() {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len() - at);
                if self.refusal {
                    for (i, &byte) in bytes[at..at + n].iter().enumerate() {
                        if self.remaining - i == 1 && byte == 7 && self.refusal {
                            self.remaining = 0;
                            self.refusal = false;
                            return Some(at + i);
                        }
                        self.refusal &= byte == 0;
                    }
                }
                at += n;
                self.remaining -= n;
                continue;
            }
            let n = (9 - self.used).min(bytes.len() - at);
            self.header[self.used..self.used + n].copy_from_slice(&bytes[at..at + n]);
            self.used += n;
            at += n;
            if self.used == 9 {
                self.used = 0;
                let [a, b, c, kind, flags, _, _, _, _] = self.header;
                self.remaining = u32::from_be_bytes([0, a, b, c]) as usize;
                if let Some(seen) = ack.as_deref_mut() {
                    if kind == 4
                        && flags & 1 != 0
                        && self.remaining == 0
                        && self.header[5..] == [0; 4]
                    {
                        *seen = true;
                    }
                }
                self.refusal = ack.is_none() && kind == 3 && self.remaining == 4;
            }
        }
        None
    }
}

struct Capped {
    inner: BoxStream,
    rx: Frames,
    tx: Frames,
    acknowledged: bool,
}
pub(super) fn configured_stream(inner: BoxStream) -> BoxStream {
    Box::pin(Capped {
        inner,
        rx: Frames {
            remaining: 24,
            ..Default::default()
        },
        tx: Frames::default(),
        acknowledged: false,
    })
}

impl AsyncRead for Capped {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let start = buf.filled().len();
        let result = this.inner.as_mut().poll_read(cx, buf);
        if !this.acknowledged {
            this.rx
                .visit(&buf.filled()[start..], Some(&mut this.acknowledged));
        }
        result
    }
}

impl AsyncWrite for Capped {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut next = this.tx.clone();
        let offset = next.visit(buf, None);
        let bytes = match offset {
            Some(0) if this.acknowledged => &[1u8][..],
            Some(i) if this.acknowledged => &buf[..i],
            Some(i) => &buf[..=i],
            None => buf,
        };
        let result = this.inner.as_mut().poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            if n == offset.map_or(buf.len(), |i| i + 1) {
                this.tx = next;
            } else {
                this.tx.visit(&buf[..n], None);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn only_reset_after_settings_ack() {
        let (a, mut b) = tokio::io::duplex(256);
        let mut a = configured_stream(Box::pin(a));
        let reset = [0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 7];
        let mut data = reset;
        data[3] = 0;
        a.write_all(&reset).await.unwrap();
        let mut out = [0; 13];
        b.read_exact(&mut out).await.unwrap();
        assert_eq!(out, reset);
        b.write_all(&[0; 24]).await.unwrap();
        b.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
        for _ in 0..33 {
            a.read_u8().await.unwrap();
        }
        for byte in data.into_iter().chain(reset) {
            a.write_u8(byte).await.unwrap();
        }
        b.read_exact(&mut out).await.unwrap();
        assert_eq!(out, data);
        b.read_exact(&mut out).await.unwrap();
        assert_eq!(&out[..12], &reset[..12]);
        assert_eq!(out[12], 1);
    }
}
