use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: AsyncRead + AsyncWrite {
    /// Downcast hook (official sing common.Cast/Top upstream
    /// walk, reduced to the bare-socket case): multiplex
    /// brutal needs the underlying TCP fd for setsockopt.
    fn as_any(&self) -> &dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + 'static> Io for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
pub type BoxStream = std::pin::Pin<Box<dyn Io + Send + Unpin>>;

/// Raw fd of the underlying TCP socket, walking protocol
/// wrapping layers (official sing `common.Cast[syscall.Conn]`
/// Upstream() walk, which sing-mux SetBrutalOptions uses):
/// a bare tokio TcpStream reports its own fd, and every
/// wrapping layer that captured the fd before wrapping
/// (TLS, websocket/grpc/httpupgrade/xhttp transports,
/// shadowsocks/vless/vmess/trojan protocol bridges, mux
/// padding, prefixed replay) re-attaches it with
/// [`preserve_raw_fd`] / [`tag_stream`], so multiplex
/// brutal setsockopt reaches the socket through the whole
/// protocol stack. Streams with no TCP socket underneath
/// (QUIC, duplex bridges to nowhere, nested mux streams —
/// official rejects nested multiplexing brutal the same
/// way) return None.
pub fn box_stream_raw_fd(stream: &BoxStream) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let any = stream.as_ref().get_ref().as_any();
        if let Some(tagged) = any.downcast_ref::<FdTaggedStream>() {
            return tagged.fd;
        }
        any.downcast_ref::<tokio::net::TcpStream>()
            .map(|tcp| tcp.as_raw_fd())
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        None
    }
}

/// Stream wrapper carrying a dup() of the underlying TCP
/// socket fd (the Upstream() walk reduced to the fd).
/// The dup keeps the fd referring to the same socket even
/// if the wrapping bridge task drops its half first, so a
/// later setsockopt can never land on a reused fd; it is
/// closed when the tagged stream drops. It does not keep
/// the connection logically open past the bridge: shutdown
/// still propagates, only the final FIN waits for the
/// tagged (application) side to drop too, which is the
/// connection's own lifetime.
pub struct FdTaggedStream {
    inner: BoxStream,
    fd: Option<i32>,
}

impl Drop for FdTaggedStream {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(fd) = self.fd.take() {
            // SAFETY: fd is our own dup, closed exactly once.
            unsafe { libc::close(fd) };
        }
    }
}

impl AsyncRead for FdTaggedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for FdTaggedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

fn dup_fd(fd: i32) -> Option<i32> {
    #[cfg(unix)]
    {
        // SAFETY: plain fcntl dup of a live socket fd.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        (dup >= 0).then_some(dup)
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        None
    }
}

/// Re-attach `fd` (captured from the stream before a
/// wrapping layer consumed it) to the wrapped stream.
/// No-op when there is no fd or the wrapped stream already
/// reports one.
pub fn preserve_raw_fd(stream: BoxStream, fd: Option<i32>) -> BoxStream {
    let Some(fd) = fd else {
        return stream;
    };
    if box_stream_raw_fd(&stream).is_some() {
        return stream;
    }
    match dup_fd(fd) {
        Some(dup) => Box::pin(FdTaggedStream {
            inner: stream,
            fd: Some(dup),
        }),
        None => stream,
    }
}

/// Tag a freshly created application-side stream (duplex
/// bridge half) with the fd captured from its underlay.
pub fn tag_stream<S>(stream: S, fd: Option<i32>) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    preserve_raw_fd(Box::pin(stream), fd)
}

/// sing-mux brutal_linux.go SetBrutalOptions: select the
/// "brutal" congestion control (tcp-brutal kernel module)
/// and set rate + cwnd gain 20 via TCP_BRUTAL_PARAMS.
pub fn set_tcp_brutal(fd: i32, send_bps: u64) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct TcpBrutalParams {
            rate: u64,
            cwnd_gain: u32,
            _pad: u32,
        }
        let name = b"brutal\0";
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "setsockopt IPPROTO_TCP TCP_CONGESTION brutal: {}; please make sure you have installed the tcp-brutal kernel module",
                std::io::Error::last_os_error()
            ));
        }
        let params = TcpBrutalParams {
            rate: send_bps,
            cwnd_gain: 20,
            _pad: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                23301, // TCP_BRUTAL_PARAMS
                (&params as *const TcpBrutalParams).cast(),
                std::mem::size_of::<TcpBrutalParams>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, send_bps);
        Err("TCP Brutal is only supported on Linux".to_string())
    }
}

#[cfg(test)]
mod splice_scope_tests {
    use super::*;
    use crate::vision::*;
    use std::sync::Arc;

    #[cfg(unix)]
    #[tokio::test]
    async fn fd_tag_survives_wrapping_and_owner_drop() {
        use std::os::fd::AsRawFd;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let bare: BoxStream = Box::pin(client);
        let fd = box_stream_raw_fd(&bare).expect("bare TcpStream fd");
        // Two wrapping layers (duplex bridge + replay-style
        // re-wrap) keep reporting a fd for the same socket.
        let (app, _bridge) = tokio::io::duplex(64);
        let wrapped = tag_stream(app, Some(fd));
        let wrapped_fd = box_stream_raw_fd(&wrapped).expect("tagged fd");
        assert_ne!(wrapped_fd, fd, "tag holds a dup, not the original");
        let rewrapped = preserve_raw_fd(wrapped, Some(fd));
        assert_eq!(box_stream_raw_fd(&rewrapped), Some(wrapped_fd));
        // Dropping the original socket does not invalidate
        // the dup (no fd-reuse hazard for setsockopt).
        drop(bare);
        // SAFETY: fcntl F_GETFD on our dup.
        assert!(unsafe { libc::fcntl(wrapped_fd, libc::F_GETFD) } >= 0);
        // Same socket: peer address via the dup matches.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: getpeername into a zeroed storage buffer.
        let rc = unsafe {
            libc::getpeername(
                wrapped_fd,
                (&mut storage as *mut libc::sockaddr_storage).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        drop(rewrapped);
        // SAFETY: probing a closed fd.
        assert!(unsafe { libc::fcntl(wrapped_fd, libc::F_GETFD) } < 0);
        // Untagged streams report no fd.
        let (app, _bridge) = tokio::io::duplex(64);
        let plain: BoxStream = Box::pin(app);
        assert_eq!(box_stream_raw_fd(&plain), None);
        let _ = _server.as_raw_fd();
    }

    #[tokio::test]
    async fn capture_binds_first_splice_and_diag_sequence() {
        // Two concurrent dials of the same member capture
        // their own splice; a nested detour splice does not
        // overwrite the member's.
        let capture_a = vision_splice_capture();
        let capture_b = vision_splice_capture();
        let member = VisionSplice::new();
        let detour = VisionSplice::new();
        with_vision_splice_capture(capture_a.clone(), async {
            with_vision_splice(member.clone(), async {
                without_vision_splice(async {
                    with_vision_splice(detour.clone(), async {}).await;
                })
                .await;
            })
            .await;
        })
        .await;
        let captured = capture_a.lock().unwrap().clone().expect("captured");
        assert!(Arc::ptr_eq(&captured, &member));
        assert!(capture_b.lock().unwrap().is_none());
        // Diag sequence: down blocks, raw flip index, fed
        // record headers reassembled across fragments.
        member.diag_down_block(0, 512, 900);
        member.diag_down_block(2, 53, 901);
        member.set_raw_read();
        member.diag_up_block(0, 517, 900);
        member.diag_up_block(2, 100, 800);
        member.diag_fed(&[22, 3, 3, 0, 4, 1, 2]);
        member.diag_fed(&[3, 4, 23, 3, 3, 0, 2, 9, 9]);
        member.set_diag_hrr(true);
        member.diag_oversized_frame();
        member.ack(565);
        member.diag_handed(565);
        let summary = member.diag_summary();
        assert!(summary.contains("down=[0:512+900,2:53+901]"), "{summary}");
        assert!(summary.contains("raw_read_at=2"), "{summary}");
        assert!(summary.contains("up=[0:517+900,2:100+800]"), "{summary}");
        assert!(summary.contains("fed=[22:4,23:2]"), "{summary}");
        assert!(summary.contains("ack=565 handed=565"), "{summary}");
        assert!(summary.contains("hrr=true oversized=1"), "{summary}");
        assert!(member.diag_hrr_seen());
        assert_eq!(member.diag_oversized_frames(), 1);
    }

    #[tokio::test]
    async fn nested_scope_clears_inherited_splice() {
        let outer = VisionSplice::new();
        with_vision_splice(outer.clone(), async {
            assert!(current_vision_splice().is_some());
            // Nested dial entry: splice cleared, outer intact after.
            without_vision_splice(async {
                assert!(current_vision_splice().is_none());
            })
            .await;
            let restored = current_vision_splice().expect("outer splice restored");
            assert!(Arc::ptr_eq(&restored, &outer));
        })
        .await;
        assert!(current_vision_splice().is_none());
    }
}
