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

/// Fd of a stream that *is* a bare tokio TcpStream (no
/// wrapping layer). Deliberately stricter than
/// [`box_stream_raw_fd`]: a wrapped stream reports a dup
/// of its underlay socket for setsockopt, but splicing
/// that fd would bypass the protocol layer that owns the
/// bytes (TLS, counting, prefixed replay, ...), so only
/// an exact TcpStream downcast qualifies for zero-copy.
fn box_stream_bare_tcp_fd(stream: &BoxStream) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        stream
            .as_ref()
            .get_ref()
            .as_any()
            .downcast_ref::<tokio::net::TcpStream>()
            .map(|tcp| tcp.as_raw_fd())
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        None
    }
}

/// Relay two streams until both directions EOF, with the
/// same half-close semantics as
/// `tokio::io::copy_bidirectional` (EOF shuts down the
/// peer's write side, the reverse direction keeps
/// flowing; an error aborts the relay). Returns
/// (a->b, b->a) byte counts.
///
/// Copy-chain reduction, in order:
/// - Linux/Android with a bare TCP socket on both ends
///   (direct outbound to a socks/http/tun-bridge client,
///   fallback relays): `splice(2)` through a pipe, no
///   userspace copy at all.
/// - Everything else (any protocol/counting/prefixed
///   wrapper on either end, other platforms):
///   `copy_bidirectional_with_sizes` at 64KiB per
///   direction instead of tokio's 8KiB default, so a
///   bulk flow does an eighth of the read/write syscalls
///   and wakeups.
pub async fn relay_bidirectional(
    a: &mut BoxStream,
    b: &mut BoxStream,
) -> std::io::Result<(u64, u64)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let (Some(fd_a), Some(fd_b)) = (box_stream_bare_tcp_fd(a), box_stream_bare_tcp_fd(b)) {
            if let Some(result) = splice_relay(fd_a, fd_b).await {
                return result;
            }
            // Splice setup failed before any byte moved
            // (pipe/dup exhaustion): fall through to copy.
        }
    }
    tokio::io::copy_bidirectional_with_sizes(a, b, 64 * 1024, 64 * 1024).await
}

/// Zero-copy relay between two bare socket fds. The fds
/// are dup()ed so each direction task owns its ends; the
/// original streams stay borrowed (and untouched) for the
/// whole relay. Returns None only when setup fails
/// before any byte moved, so the caller can fall back to
/// copying without losing data.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn splice_relay(fd_a: i32, fd_b: i32) -> Option<std::io::Result<(u64, u64)>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let dup = |fd: i32| -> Option<OwnedFd> {
        // SAFETY: fcntl dup of a live socket fd; the new
        // fd is owned exactly once by the returned OwnedFd.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        (dup >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dup) })
    };
    let (a_read, b_write, b_read, a_write) = (dup(fd_a)?, dup(fd_b)?, dup(fd_b)?, dup(fd_a)?);
    let mut a_to_b = tokio::spawn(splice_direction(a_read, b_write));
    let mut b_to_a = tokio::spawn(splice_direction(b_read, a_write));
    // First error aborts the relay (copy_bidirectional
    // semantics); both tasks are always joined/aborted so
    // no direction outlives the relay.
    let flatten = |joined: Result<std::io::Result<u64>, tokio::task::JoinError>| match joined {
        Ok(result) => result,
        Err(join_error) => Err(std::io::Error::other(join_error)),
    };
    let result: std::io::Result<(u64, u64)> = tokio::select! {
        joined = &mut a_to_b => match flatten(joined) {
            Ok(bytes) => flatten(b_to_a.await).map(|other| (bytes, other)),
            Err(error) => { b_to_a.abort(); let _ = b_to_a.await; Err(error) }
        },
        joined = &mut b_to_a => match flatten(joined) {
            Ok(bytes) => flatten(a_to_b.await).map(|other| (other, bytes)),
            Err(error) => { a_to_b.abort(); let _ = a_to_b.await; Err(error) }
        },
    };
    Some(result)
}

/// One splice direction: socket -> pipe -> socket. The
/// pipe is filled until it is full or the source would
/// block, then drained to the destination before refilling,
/// which keeps every EAGAIN unambiguous (source-empty vs
/// pipe-full) without extra readiness registrations.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn splice_direction(
    src: std::os::fd::OwnedFd,
    dst: std::os::fd::OwnedFd,
) -> std::io::Result<u64> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    let mut pipe_fds = [0i32; 2];
    // SAFETY: pipe2 into a stack array; both ends are
    // taken over by OwnedFd on success.
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: pipe2 just created these fds; owned once.
    let pipe_read = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    let pipe_write = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
    // Best effort: a larger pipe means fewer splice calls
    // per bulk transfer. F_GETPIPE_SZ reports the real
    // capacity either way.
    // SAFETY: fcntl on our own pipe fd.
    unsafe { libc::fcntl(pipe_write.as_raw_fd(), libc::F_SETPIPE_SZ, 256 * 1024) };
    // SAFETY: fcntl on our own pipe fd.
    let capacity = unsafe { libc::fcntl(pipe_write.as_raw_fd(), libc::F_GETPIPE_SZ) };
    let capacity = if capacity > 0 {
        capacity as usize
    } else {
        64 * 1024
    };

    // SAFETY: both are owned dup()s of live sockets,
    // moved into the AsyncFd which deregisters before
    // the OwnedFd closes them; nothing else closes or
    // reuses these fd numbers while registered.
    let src = unsafe { AsyncFd::register(src) }?;
    let dst = unsafe { AsyncFd::register(dst) }?;
    let pipe_read_fd = pipe_read.as_raw_fd();
    let pipe_write_fd = pipe_write.as_raw_fd();
    // Keep the pipe ends alive for the whole direction;
    // splice works on the raw fds, readiness comes from
    // the sockets (a non-empty pipe is always readable,
    // a non-full pipe always writable).
    let _pipe = (pipe_read, pipe_write);

    fn splice_once(from: i32, to: i32, len: usize) -> std::io::Result<usize> {
        loop {
            // SAFETY: both fds are live (owned by the
            // caller), offsets are null as required when
            // either end is a socket/pipe.
            let n = unsafe {
                libc::splice(
                    from,
                    std::ptr::null_mut(),
                    to,
                    std::ptr::null_mut(),
                    len,
                    libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    let mut total = 0u64;
    let mut in_pipe = 0usize;
    let mut src_eof = false;
    loop {
        // Fill the pipe.
        while !src_eof && in_pipe < capacity {
            let mut guard = src.readable().await?;
            match guard.try_io(|inner| {
                splice_once(
                    inner.get_ref().as_raw_fd(),
                    pipe_write_fd,
                    capacity - in_pipe,
                )
            }) {
                Ok(Ok(0)) => src_eof = true,
                Ok(Ok(n)) => in_pipe += n,
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => break,
            }
        }
        // Drain the pipe to the destination.
        while in_pipe > 0 {
            let mut guard = dst.writable().await?;
            match guard
                .try_io(|inner| splice_once(pipe_read_fd, inner.get_ref().as_raw_fd(), in_pipe))
            {
                Ok(Ok(0)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "splice to socket wrote zero bytes",
                    ));
                }
                Ok(Ok(n)) => {
                    in_pipe -= n;
                    total += n as u64;
                }
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => continue,
            }
        }
        if src_eof {
            // Half-close: peer sees EOF, reverse direction
            // is unaffected (its own dup of this socket).
            // SAFETY: shutdown on our dup of the socket.
            if unsafe { libc::shutdown(dst.get_ref().as_raw_fd(), libc::SHUT_WR) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::NotConnected {
                    return Err(error);
                }
            }
            return Ok(total);
        }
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
    async fn relay_bidirectional_moves_data_and_half_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Two socket pairs; the relay joins the accepted
        // ends (bare TcpStreams, so Linux takes the splice
        // path), the test drives the client ends.
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer_a = tokio::net::TcpStream::connect(listener_a.local_addr().unwrap())
            .await
            .unwrap();
        let mut peer_b = tokio::net::TcpStream::connect(listener_b.local_addr().unwrap())
            .await
            .unwrap();
        let (relay_a, _) = listener_a.accept().await.unwrap();
        let (relay_b, _) = listener_b.accept().await.unwrap();
        let mut relay_a: BoxStream = Box::pin(relay_a);
        let mut relay_b: BoxStream = Box::pin(relay_b);
        let relay =
            tokio::spawn(async move { relay_bidirectional(&mut relay_a, &mut relay_b).await });
        // Larger than the splice pipe and the copy buffer.
        let payload = vec![0x5au8; 300_000];
        peer_a.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        peer_b.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        peer_b.write_all(b"reply").await.unwrap();
        let mut reply = [0u8; 5];
        peer_a.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        // Half-close A: B sees EOF, B->A still open.
        peer_a.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(peer_b.read(&mut eof).await.unwrap(), 0);
        peer_b.write_all(b"tail").await.unwrap();
        let mut tail = [0u8; 4];
        peer_a.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"tail");
        peer_b.shutdown().await.unwrap();
        let (a_to_b, b_to_a) = relay.await.unwrap().unwrap();
        assert_eq!(a_to_b, payload.len() as u64);
        assert_eq!(b_to_a, 9);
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
