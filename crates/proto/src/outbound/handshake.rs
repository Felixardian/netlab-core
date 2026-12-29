//! A background decoder closes its duplex writer on failure. Preserve a
//! handshake error at that EOF without gating writes on a server response.
use common::BoxStream;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Default)]
pub(super) struct ReadFailure(Arc<OnceLock<(ErrorKind, &'static str)>>);

impl ReadFailure {
    pub(super) fn set(&self, kind: ErrorKind, stage: &'static str) {
        let _ = self.0.set((kind, stage));
    }

    pub(super) fn wrap<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        self,
        inner: T,
    ) -> BoxStream {
        Box::pin(CheckedRead {
            inner,
            failure: self,
        })
    }
}

struct CheckedRead<T> {
    inner: T,
    failure: ReadFailure,
}

impl<T: AsyncRead + Unpin> AsyncRead for CheckedRead<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            if let Some(&(kind, stage)) = self.failure.0.get() {
                return Poll::Ready(Err(io::Error::new(kind, stage)));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CheckedRead<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use crate::outbound::{
        protocol::*,
        vision,
        vmess::{vmess_dial, VmessParams},
    };
    use common::Target;
    use std::{io::ErrorKind, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    fn target() -> Target {
        Target {
            host: "demo.invalid".into(),
            port: 443,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        }
    }

    #[tokio::test]
    async fn batch101_vless_version_rejected_without_waiting_for_length() {
        for vision in [None, Some([0; 16])] {
            let (a, mut b) = tokio::io::duplex(64);
            let mut app = vision::wrap_vless_response(Box::pin(a), vision, 0);
            b.write_u8(1).await.unwrap();
            let error = timeout(Duration::from_secs(1), app.read_u8())
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn batch101_vless_fragmented_max_addons_keeps_payload() {
        let (a, mut b) = tokio::io::duplex(1);
        let mut app = vision::wrap_vless_response(Box::pin(a), None, 0);
        let send = async {
            b.write_all(&[0, 255]).await.unwrap();
            b.write_all(&[3; 255]).await.unwrap();
            b.write_all(b"ok").await.unwrap();
        };
        let read = async {
            let mut data = [0; 2];
            app.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ok");
        };
        timeout(Duration::from_secs(1), async {
            tokio::join!(send, read);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn batch101_trojan_and_ss_length_rejected_before_write() {
        let t = Target {
            host: "x".repeat(256),
            ..target()
        };
        for ss in [true, false] {
            let (a, mut peer) = tokio::io::duplex(1024);
            let result = if ss {
                shadowsocks_dial(Box::pin(a), "aes-128-gcm", "trial", &t).await
            } else {
                trojan_dial(Box::pin(a), "trial", &t).await
            };
            assert!(result.is_err());
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn batch101_vmess_mux_omits_outer_address() {
        use crate::outbound::vmess::{vmess_open, COMMAND_MUX};
        let (a, mut b) = tokio::io::duplex(1024);
        let p = VmessParams {
            uuid: "trial".into(),
            security: "aes-128-gcm".into(),
            alter_id: 0,
            global_padding: false,
            authenticated_length: false,
            tls_enabled: false,
        };
        let t = Target {
            host: "x".repeat(48) + ".invalid",
            ..target()
        };
        let _channels = vmess_open(Box::pin(a), &p, &t, COMMAND_MUX).await.unwrap();
        // 16 auth + 18 length + 8 nonce + 38 fixed + 0..15 padding + 4 checksum + 16 tag.
        let n = b.read(&mut [0; 512]).await.unwrap();
        assert!((100..=115).contains(&n));
    }

    #[tokio::test]
    async fn batch101_vmess_and_ss_bad_first_header_is_an_error() {
        for ss in [true, false] {
            let (a, mut peer) = tokio::io::duplex(1024);
            let mut app = if ss {
                shadowsocks_dial(Box::pin(a), "aes-128-gcm", "trial", &target())
                    .await
                    .unwrap()
            } else {
                let p = VmessParams {
                    uuid: "trial".into(),
                    security: "aes-128-gcm".into(),
                    alter_id: 0,
                    global_padding: false,
                    authenticated_length: false,
                    tls_enabled: false,
                };
                vmess_dial(Box::pin(a), &p, &target()).await.unwrap()
            };
            peer.write_all(&[0; 34]).await.unwrap();
            let error = timeout(Duration::from_secs(1), app.read_u8())
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }
}
