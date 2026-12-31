use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: AsyncRead + AsyncWrite {
    /// Downcast hook (official sing common.Cast/Top upstream
    /// walk, reduced to the bare-socket case): multiplex
    /// brutal needs the underlying TCP fd for setsockopt.
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + 'static> Io for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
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
            // Prefer the live inner walk; the dup is the
            // fallback when the inner layer hides the socket.
            return box_stream_raw_fd(&tagged.inner).or(tagged.fd);
        }
        if let Some(transparent) = any.downcast_ref::<TransparentStream>() {
            return box_stream_raw_fd(&transparent.inner);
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

/// Transparent wrapper (detail batch 4): prefix replay
/// (sniff peek / transport leftover), traffic counting and
/// force-close, in one layer the relay can *see through*.
/// Unlike a protocol bridge, every byte this wrapper
/// passes is byte-identical to the inner stream's, so when
/// the inner stream is a bare TCP socket the relay may
/// splice the socket directly and reproduce this layer's
/// effects itself: the prefix is written first in
/// userspace, spliced chunks are added to the same
/// counters, and force-close interrupts the splice.
/// Official comparison: Go `io.Copy` splice/sendfile only
/// fires for unwrapped *net.TCPConn pairs, and sing's
/// trafficcontrol/sniff wrappers therefore disable it;
/// reproducing the wrapper effects around splice is a
/// deliberate, behaviour-preserving widening (counting
/// stays per-chunk live, force-close stays an error).
pub struct TransparentStream {
    pending_handshake: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    inner: BoxStream,
    prefix: std::collections::VecDeque<u8>,
    /// Counters incremented per byte read (download).
    read_counters: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// Counters incremented per byte written (upload).
    write_counters: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    closed: Option<(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<tokio::sync::Notify>,
    )>,
    read_notified: Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    write_notified: Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl TransparentStream {
    fn new(inner: BoxStream) -> Self {
        TransparentStream {
            pending_handshake: None,
            inner,
            prefix: std::collections::VecDeque::new(),
            read_counters: Vec::new(),
            write_counters: Vec::new(),
            closed: None,
            read_notified: None,
            write_notified: None,
            on_drop: None,
        }
    }

    /// True when force-closed; registers the current task
    /// before re-checking the flag so a racing close either
    /// is seen or wakes this poll (B-T1 semantics, moved
    /// here from the former service CountingStream).
    fn poll_closed(
        closed: &Option<(
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
        notified: &mut Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
        cx: &mut std::task::Context<'_>,
    ) -> bool {
        use std::future::Future as _;
        use std::sync::atomic::Ordering;
        let Some((flag, notify)) = closed else {
            return false;
        };
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        let notified = notified.get_or_insert_with(|| Box::pin(notify.clone().notified_owned()));
        if notified.as_mut().poll(cx).is_ready() {
            return true;
        }
        flag.load(Ordering::SeqCst)
    }

    fn closed_error() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "connection closed via clash_api",
        )
    }

    fn count(counters: &[std::sync::Arc<std::sync::atomic::AtomicU64>], n: usize) {
        for counter in counters {
            counter.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// sing/common/network.CloseOnHandshakeFailure. The decoder may consume
/// the stream even on error, so arm the reset before transferring ownership.
/// Call the returned closure on handoff. Never set linger on a shared underlay.
#[must_use = "invoke the completion closure when the handshake is handed off"]
pub fn pending_handshake(inner: BoxStream) -> (BoxStream, impl FnOnce()) {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let pending = Arc::new(AtomicBool::new(true));
    let mut stream = TransparentStream::new(inner);
    stream.pending_handshake = Some(pending.clone());
    (Box::pin(stream), move || {
        pending.store(false, Ordering::Release)
    })
}

impl Drop for TransparentStream {
    fn drop(&mut self) {
        if self
            .pending_handshake
            .as_ref()
            .is_some_and(|p| p.load(std::sync::atomic::Ordering::Acquire))
        {
            reset_tcp_on_drop(&self.inner);
        }
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

impl AsyncRead for TransparentStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if Self::poll_closed(&this.closed, &mut this.read_notified, cx) {
            return std::task::Poll::Ready(Err(Self::closed_error()));
        }
        if !this.prefix.is_empty() {
            // Copy out of the deque's slices; no allocation.
            let mut n = 0;
            let (head, tail) = this.prefix.as_slices();
            for slice in [head, tail] {
                let take = slice.len().min(buf.remaining());
                buf.put_slice(&slice[..take]);
                n += take;
                if buf.remaining() == 0 {
                    break;
                }
            }
            this.prefix.drain(..n);
            Self::count(&this.read_counters, n);
            return std::task::Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = this.inner.as_mut().poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            Self::count(&this.read_counters, buf.filled().len() - before);
        }
        result
    }
}

impl AsyncWrite for TransparentStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if Self::poll_closed(&this.closed, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::closed_error()));
        }
        let result = this.inner.as_mut().poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            Self::count(&this.write_counters, *n);
        }
        result
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if Self::poll_closed(&this.closed, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::closed_error()));
        }
        let result = this.inner.as_mut().poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            Self::count(&this.write_counters, *n);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if Self::poll_closed(&this.closed, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::closed_error()));
        }
        this.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

/// Prefix-replay wrapper the relay can splice through
/// (sniff peek / transport leftover). Empty prefix is a
/// no-op returning the stream itself.
pub fn prefixed_stream(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    if prefix.is_empty() {
        return inner;
    }
    let mut stream = TransparentStream::new(inner);
    stream.prefix = prefix.into();
    Box::pin(stream)
}

/// Match sing common/network/handshake.go on a failed handshake without a
/// protocol failure reporter. Only reset the accepted TCP stream itself.
/// A transport or logical stream may share its underlying socket.
pub fn reset_tcp_on_drop(mut stream: &BoxStream) {
    loop {
        let inner = stream.as_ref().get_ref().as_any();
        if let Some(tcp) = inner.downcast_ref::<tokio::net::TcpStream>() {
            let _ = tcp.set_zero_linger();
            return;
        }
        let Some(wrapper) = inner.downcast_ref::<TransparentStream>() else {
            return;
        };
        stream = &wrapper.inner;
    }
}

/// Traffic-counting + force-close wrapper the relay can
/// splice through (official trafficcontrol tracker).
/// `upload` counters count bytes written to the stream,
/// `download` bytes read from it.
#[allow(clippy::too_many_arguments)]
pub fn counting_stream(
    inner: BoxStream,
    upload: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    download: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    close_notify: std::sync::Arc<tokio::sync::Notify>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
) -> BoxStream {
    let mut stream = TransparentStream::new(inner);
    stream.write_counters = upload;
    stream.read_counters = download;
    stream.closed = Some((closed, close_notify));
    stream.on_drop = on_drop;
    Box::pin(stream)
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

/// What the relay needs to splice one end of a connection
/// while reproducing every transparent layer around the
/// bare socket (detail batch 4). Built only when peeling
/// FdTagged/Transparent layers reaches a bare TcpStream;
/// any protocol layer (TLS, mux, duplex bridge, ...) makes
/// the plan None, because splicing its underlay fd would
/// bypass the layer that owns the bytes.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct SplicePlan {
    fd: i32,
    /// Bytes to write to the peer before splicing, in
    /// order (outer prefix before inner prefix).
    prefix: Vec<u8>,
    read_counters: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    write_counters: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    closes: Vec<(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<tokio::sync::Notify>,
    )>,
}

/// Keep the Linux/Android socket-to-socket relay aligned with
/// the beta.6 splice sizing principle: a one-MiB pipe target
/// and a one-MiB maximum request. The actual pipe capacity is
/// read back after the best-effort resize, so kernels that
/// enforce a smaller per-user limit still work correctly.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SPLICE_PIPE_SIZE: i32 = 1 << 20;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SPLICE_MAX_SIZE: usize = 1 << 20;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn splice_plan(stream: &BoxStream) -> Option<SplicePlan> {
    use std::os::fd::AsRawFd;
    let any = stream.as_ref().get_ref().as_any();
    if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
        return Some(SplicePlan {
            fd: tcp.as_raw_fd(),
            prefix: Vec::new(),
            read_counters: Vec::new(),
            write_counters: Vec::new(),
            closes: Vec::new(),
        });
    }
    if let Some(tagged) = any.downcast_ref::<FdTaggedStream>() {
        // The tag only carries a dup for setsockopt; the
        // inner stream must itself qualify.
        return splice_plan(&tagged.inner);
    }
    if let Some(transparent) = any.downcast_ref::<TransparentStream>() {
        let mut plan = splice_plan(&transparent.inner)?;
        let mut prefix: Vec<u8> = transparent.prefix.iter().copied().collect();
        prefix.extend_from_slice(&plan.prefix);
        plan.prefix = prefix;
        plan.read_counters
            .extend(transparent.read_counters.iter().cloned());
        plan.write_counters
            .extend(transparent.write_counters.iter().cloned());
        if let Some(closed) = &transparent.closed {
            plan.closes.push(closed.clone());
        }
        return Some(plan);
    }
    None
}

/// Drop replayed prefixes after the relay wrote them to
/// the peer, keeping the wrapper state consistent.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn clear_prefixes(stream: &mut BoxStream) {
    let any = stream.as_mut().get_mut().as_any_mut();
    if let Some(tagged) = any.downcast_mut::<FdTaggedStream>() {
        clear_prefixes(&mut tagged.inner);
    } else if let Some(transparent) = any.downcast_mut::<TransparentStream>() {
        transparent.prefix.clear();
        clear_prefixes(&mut transparent.inner);
    }
}

/// Relay two streams until both directions EOF, with the
/// same half-close semantics as
/// `tokio::io::copy_bidirectional` (EOF shuts down the
/// peer's write side, the reverse direction keeps
/// flowing; an error aborts the relay). Returns
/// (a->b, b->a) byte counts, prefixes included.
///
/// Copy-chain reduction, in order:
/// - Linux/Android with a bare TCP socket at the core of
///   both ends, optionally wrapped in transparent layers
///   (sniff prefix, traffic counting, force-close — the
///   normal socks/http -> direct path): `splice(2)`
///   through a pipe, no userspace copy; prefixes are
///   written first and spliced chunks feed the same
///   counters, so counting/force-close behaviour is
///   unchanged (detail batch 4 widening; previously only
///   completely bare pairs spliced, which real counted/
///   sniffed traffic never is).
/// - Everything else (any protocol wrapper on either
///   end, other platforms): a direction with no bytes yet
///   needs no retained slab. Grow full reads up to 64 KiB
///   independently of the byte limit for flushing. On macOS a sustained
///   TCP-to-TCP upload can grow to one flush batch after a full slab.
///   Batch ready chunks, but flush on stalls and before
///   half-close: buffered writers (e.g. Arti's partial
///   cells) must deliver small requests even if the
///   sender stays open waiting for a reply.
pub async fn relay_bidirectional(
    a: &mut BoxStream,
    b: &mut BoxStream,
) -> std::io::Result<(u64, u64)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let (Some(plan_a), Some(plan_b)) = (splice_plan(a), splice_plan(b)) {
            if let Some(result) = splice_relay(a, b, plan_a, plan_b).await {
                return result;
            }
            // Splice setup failed before any byte moved
            // (pipe/dup exhaustion): fall through to copy
            // with prefixes still in place.
        }
    }
    copy_relay(a, b).await
}

/// Pooled-buffer bidirectional copy (the non-splice
/// path). Manual poll loop over the borrowed streams —
/// same half-close/error semantics as
/// copy_bidirectional, streams stay usable afterwards,
/// oversized buffers are released rather than pooled.
async fn copy_relay(a: &mut BoxStream, b: &mut BoxStream) -> std::io::Result<(u64, u64)> {
    // As in sing/common/bufio/copy.go and common/network/direct.go,
    // keep the flush bound independent of the initial read size.

    // Only transparent TCP pairs can benefit from larger socket reads.
    // Keep every wrapper in the I/O path for prefixes, counters and close.
    #[cfg(target_os = "macos")]
    fn tcp_only(s: &BoxStream) -> bool {
        let mut layer = s;
        loop {
            let any = layer.as_ref().get_ref().as_any();
            if let Some(t) = any.downcast_ref::<TransparentStream>() {
                layer = &t.inner;
            } else if let Some(t) = any.downcast_ref::<FdTaggedStream>() {
                layer = &t.inner;
            } else {
                return any.is::<tokio::net::TcpStream>();
            }
        }
    }
    #[cfg(target_os = "macos")]
    let bulk_tcp = tcp_only(a) && tcp_only(b);
    #[cfg(not(target_os = "macos"))]
    let bulk_tcp = false;

    const INITIAL: usize = 4 * 1024;
    const MAX_READ: usize = 64 * 1024;
    const BATCH_CHUNKS: usize = 8;
    const BATCH_BYTES: usize = MAX_READ * BATCH_CHUNKS;

    struct Direction {
        bulk_tcp: bool,
        buf: Option<crate::buffer_pool::PooledBuffer>,
        pos: usize,
        len: usize,
        src_eof: bool,
        dst_shutdown: bool,
        needs_flush: bool,
        unflushed: usize,
        chunks: usize,
        read_error: Option<std::io::Error>,
        total: u64,
    }
    impl Direction {
        fn new(bulk_tcp: bool) -> Self {
            Direction {
                bulk_tcp,
                buf: None,
                pos: 0,
                len: 0,
                src_eof: false,
                dst_shutdown: false,
                needs_flush: false,
                unflushed: 0,
                chunks: 0,
                read_error: None,
                total: 0,
            }
        }
        fn done(&self) -> bool {
            self.src_eof && self.pos == self.len && !self.needs_flush && self.dst_shutdown
        }
        // Once a flush has started, don't read or write again in
        // this direction until the sink is ready.
        fn flush(
            &mut self,
            cx: &mut std::task::Context<'_>,
            dst: &mut BoxStream,
        ) -> std::io::Result<bool> {
            use std::task::Poll;
            match dst.as_mut().poll_flush(cx) {
                Poll::Pending => {
                    self.needs_flush = true;
                    Ok(false)
                }
                Poll::Ready(result) => {
                    result?;
                    self.needs_flush = false;
                    self.unflushed = 0;
                    self.chunks = 0;
                    if let Some(error) = self.read_error.take() {
                        return Err(error);
                    }
                    Ok(true)
                }
            }
        }
        // A Pending read must not borrow storage across polls. Probe a
        // cold direction on the stack, copying only the initialized prefix
        // once. Subsequent reads go straight into a pooled slab. This
        // helper is synchronous so the scratch never enters the future.
        fn read(
            &mut self,
            cx: &mut std::task::Context<'_>,
            src: &mut BoxStream,
        ) -> std::task::Poll<std::io::Result<usize>> {
            use std::task::{ready, Poll};
            use tokio::io::ReadBuf;
            if let Some(buf) = &mut self.buf {
                // Only called with the previous write fully drained.
                if buf.len() == INITIAL && self.len == INITIAL {
                    *buf = crate::buffer_pool::acquire_buffer(MAX_READ);
                    buf.resize(MAX_READ, 0);
                } else if self.bulk_tcp
                    && self.total >= BATCH_BYTES as u64
                    && self.len == MAX_READ
                    && buf.len() == MAX_READ
                {
                    // Promote only after a sustained transfer and a full, drained read.
                    // The oversized allocation is released on EOF, never pooled.
                    *buf = crate::buffer_pool::acquire_buffer(BATCH_BYTES);
                    buf.resize(BATCH_BYTES, 0);
                }
                let limit = buf.len().min(BATCH_BYTES - self.unflushed);
                let mut read = ReadBuf::new(&mut buf[..limit]);
                ready!(src.as_mut().poll_read(cx, &mut read))?;
                return Poll::Ready(Ok(read.filled().len()));
            }

            let mut scratch = [std::mem::MaybeUninit::uninit(); INITIAL];
            let mut read = ReadBuf::uninit(&mut scratch);
            ready!(src.as_mut().poll_read(cx, &mut read))?;
            let data = read.filled();
            if !data.is_empty() {
                let size = if data.len() == INITIAL {
                    MAX_READ
                } else {
                    INITIAL
                };
                let mut buf = crate::buffer_pool::acquire_buffer(size);
                buf.extend_from_slice(data);
                buf.resize(size, 0);
                self.buf = Some(buf);
            }
            Poll::Ready(Ok(data.len()))
        }

        /// One poll step src -> dst; Ok(true) = progress.
        fn step(
            &mut self,
            cx: &mut std::task::Context<'_>,
            src: &mut BoxStream,
            dst: &mut BoxStream,
        ) -> std::io::Result<bool> {
            use std::task::Poll;
            if self.needs_flush {
                return self.flush(cx, dst);
            }
            if self.pos == self.len && !self.src_eof {
                let result = self.read(cx, src);
                self.pos = 0;
                self.len = 0;
                match result {
                    Poll::Ready(Ok(n)) => {
                        self.len = n;
                        if n == 0 {
                            // The reverse half may stay open indefinitely.
                            self.buf = None;
                            self.src_eof = true;
                            self.needs_flush = self.unflushed != 0;
                        }
                        return Ok(true);
                    }
                    Poll::Ready(Err(error)) if self.unflushed != 0 => {
                        // Deliver previously accepted bytes before reporting
                        // the next read's failure, as with per-chunk flush.
                        self.read_error = Some(error);
                        self.needs_flush = true;
                        return Ok(true);
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => {
                        // The source registered our waker. A successful
                        // flush doesn't require another immediate read.
                        if self.unflushed != 0 {
                            self.flush(cx, dst)?;
                        }
                        return Ok(false);
                    }
                }
            }
            if self.pos < self.len {
                let buf = self.buf.as_ref().expect("undelivered bytes have a slab");
                match dst.as_mut().poll_write(cx, &buf[self.pos..self.len]) {
                    Poll::Ready(Ok(0)) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write returned zero bytes",
                        ));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.total += n as u64;
                        self.unflushed += n;
                        if self.pos == self.len {
                            self.chunks += 1;
                            self.needs_flush =
                                self.chunks == BATCH_CHUNKS || self.unflushed == BATCH_BYTES;
                        }
                        return Ok(true);
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => {
                        // Retain the unwritten suffix. A buffered sink may
                        // need a flush before it can accept another write.
                        return if self.unflushed != 0 {
                            self.flush(cx, dst)
                        } else {
                            Ok(false)
                        };
                    }
                }
            }
            if self.src_eof && !self.dst_shutdown {
                match dst.as_mut().poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.dst_shutdown = true;
                        return Ok(true);
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => return Ok(false),
                }
            }
            Ok(false)
        }
    }
    // Inbound relays pass the client first. Leave the download and
    // protocol streams on the existing pooled 64 KiB path.
    let mut a_to_b = Direction::new(bulk_tcp);
    let mut b_to_a = Direction::new(false);
    std::future::poll_fn(|cx| {
        // Pending registered this task's waker. Do not probe an idle
        // reader (or a backpressured writer) for every step of its peer.
        // Only park for *this* poll: a read and a write on the same
        // transport can wake each other, including during this loop.
        let mut run_ab = !a_to_b.done();
        let mut run_ba = !b_to_a.done();
        // Bound work even for in-memory streams with no Tokio budget.
        // Both ready directions still get a turn in each iteration.
        for _ in 0..64 {
            if run_ab {
                run_ab = a_to_b.step(cx, a, b)? && !a_to_b.done();
            }
            if run_ba {
                run_ba = b_to_a.step(cx, b, a)? && !b_to_a.done();
            }
            if !run_ab && !run_ba {
                return if a_to_b.done() && b_to_a.done() {
                    std::task::Poll::Ready(Ok((a_to_b.total, b_to_a.total)))
                } else {
                    std::task::Poll::Pending
                };
            }
        }
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await
}

/// Zero-copy relay between two planned socket ends. The
/// fds are dup()ed so each direction task owns its ends.
/// Returns None only when setup fails before any byte
/// moved, so the caller can fall back to copying without
/// losing data (prefixes untouched in that case).
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn splice_relay(
    a: &mut BoxStream,
    b: &mut BoxStream,
    plan_a: SplicePlan,
    plan_b: SplicePlan,
) -> Option<std::io::Result<(u64, u64)>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use tokio::io::AsyncWriteExt;
    let dup = |fd: i32| -> Option<OwnedFd> {
        // SAFETY: fcntl dup of a live socket fd; the new
        // fd is owned exactly once by the returned OwnedFd.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        (dup >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dup) })
    };
    let make_pipe = || -> Option<(OwnedFd, OwnedFd, usize)> {
        let mut pipe_fds = [0i32; 2];
        // SAFETY: pipe2 into a stack array; both ends are
        // taken over by OwnedFd on success.
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return None;
        }
        // SAFETY: pipe2 just created these fds; owned once.
        let pipe_read = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let pipe_write = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        // Best effort: a one-MiB pipe means a bulk transfer can
        // use the same request size as the official beta.6
        // splice path. The pipe is freed with the connection
        // and remains bounded by connection count, like the
        // socket buffers it complements.
        // SAFETY: fcntl on our own pipe fd.
        unsafe {
            libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(&pipe_write),
                libc::F_SETPIPE_SZ,
                SPLICE_PIPE_SIZE,
            )
        };
        // SAFETY: fcntl on our own pipe fd.
        let capacity = unsafe {
            libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(&pipe_write),
                libc::F_GETPIPE_SZ,
            )
        };
        let capacity = if capacity > 0 {
            capacity as usize
        } else {
            64 * 1024
        };
        Some((pipe_read, pipe_write, capacity))
    };
    let (a_read, b_write, b_read, a_write) = (
        dup(plan_a.fd)?,
        dup(plan_b.fd)?,
        dup(plan_b.fd)?,
        dup(plan_a.fd)?,
    );
    let pipe_a_to_b = make_pipe()?;
    let pipe_b_to_a = make_pipe()?;

    // Prefixes first, both directions concurrently (a
    // blocked prefix must not stall the reverse prefix).
    // Writing through the peer wrapper reproduces its
    // write counting / force-close; the source read
    // counters are credited here exactly as a prefix
    // replay read would have.
    let prefix_a = plan_a.prefix.len() as u64;
    let prefix_b = plan_b.prefix.len() as u64;
    let write_prefixes = async {
        let to_b = async {
            if !plan_a.prefix.is_empty() {
                b.write_all(&plan_a.prefix).await?;
                TransparentStream::count(&plan_a.read_counters, plan_a.prefix.len());
            }
            std::io::Result::Ok(())
        };
        let to_a = async {
            if !plan_b.prefix.is_empty() {
                a.write_all(&plan_b.prefix).await?;
                TransparentStream::count(&plan_b.read_counters, plan_b.prefix.len());
            }
            std::io::Result::Ok(())
        };
        tokio::try_join!(to_b, to_a).map(|_| ())
    };
    if let Err(error) = write_prefixes.await {
        return Some(Err(error));
    }
    clear_prefixes(a);
    clear_prefixes(b);

    // Merge force-close signals into one flag+notify the
    // direction tasks select on; watcher tasks forward any
    // layer's close and are aborted when the relay ends.
    let merged_close = if plan_a.closes.is_empty() && plan_b.closes.is_empty() {
        None
    } else {
        Some((
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            std::sync::Arc::new(tokio::sync::Notify::new()),
        ))
    };
    let mut watchers = Vec::new();
    if let Some((flag, notify)) = &merged_close {
        for (closed_flag, closed_notify) in plan_a.closes.iter().chain(plan_b.closes.iter()) {
            let (flag, notify) = (flag.clone(), notify.clone());
            let (closed_flag, closed_notify) = (closed_flag.clone(), closed_notify.clone());
            watchers.push(tokio::spawn(async move {
                let notified = closed_notify.notified_owned();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !closed_flag.load(std::sync::atomic::Ordering::SeqCst) {
                    notified.await;
                }
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                notify.notify_waiters();
            }));
        }
    }
    let counters_a_to_b: Vec<_> = plan_a
        .read_counters
        .iter()
        .chain(plan_b.write_counters.iter())
        .cloned()
        .collect();
    let counters_b_to_a: Vec<_> = plan_b
        .read_counters
        .iter()
        .chain(plan_a.write_counters.iter())
        .cloned()
        .collect();
    let mut a_to_b = tokio::spawn(splice_direction(
        a_read,
        b_write,
        pipe_a_to_b,
        counters_a_to_b,
        merged_close.clone(),
    ));
    let mut b_to_a = tokio::spawn(splice_direction(
        b_read,
        a_write,
        pipe_b_to_a,
        counters_b_to_a,
        merged_close,
    ));
    // First error aborts the relay (copy_bidirectional
    // semantics); both tasks are always joined/aborted so
    // no direction outlives the relay.
    let flatten = |joined: Result<std::io::Result<u64>, tokio::task::JoinError>| match joined {
        Ok(result) => result,
        Err(join_error) => Err(std::io::Error::other(join_error)),
    };
    let result: std::io::Result<(u64, u64)> = tokio::select! {
        joined = &mut a_to_b => match flatten(joined) {
            Ok(bytes) => flatten(b_to_a.await).map(|other| (bytes + prefix_a, other + prefix_b)),
            Err(error) => { b_to_a.abort(); let _ = b_to_a.await; Err(error) }
        },
        joined = &mut b_to_a => match flatten(joined) {
            Ok(bytes) => flatten(a_to_b.await).map(|other| (other + prefix_a, bytes + prefix_b)),
            Err(error) => { a_to_b.abort(); let _ = a_to_b.await; Err(error) }
        },
    };
    for watcher in watchers {
        watcher.abort();
    }
    Some(result)
}

/// One splice direction: socket -> pipe -> socket. Fill the
/// empty pipe once with up to one MiB, then drain it before
/// the next fill. Keeping fill and drain as separate phases
/// preserves the established relay timing while allowing the
/// beta.6-sized request and pipe.
/// Drained chunks are credited to `counters` (the
/// transparent layers' read/write counters) as they land,
/// so traffic totals stay live during the connection.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn splice_direction(
    src: std::os::fd::OwnedFd,
    dst: std::os::fd::OwnedFd,
    pipe: (std::os::fd::OwnedFd, std::os::fd::OwnedFd, usize),
    counters: Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    close: Option<(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<tokio::sync::Notify>,
    )>,
) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    use tokio::io::unix::AsyncFd;

    let (pipe_read, pipe_write, capacity) = pipe;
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

    // Force-close wait: resolves when the merged close
    // flag is set (registered before the flag re-check).
    async fn wait_closed(
        close: &Option<(
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
    ) {
        match close {
            None => std::future::pending().await,
            Some((flag, notify)) => {
                let notified = notify.clone().notified_owned();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    notified.await;
                }
            }
        }
    }
    fn is_closed(
        close: &Option<(
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
    ) -> bool {
        close
            .as_ref()
            .is_some_and(|(flag, _)| flag.load(std::sync::atomic::Ordering::SeqCst))
    }

    let mut total = 0u64;
    let mut in_pipe = 0usize;
    let mut src_eof = false;
    // Fill once, then drain. A single splice request is capped
    // at the beta.6-sized one MiB maximum, and the actual pipe
    // capacity is used when the kernel kept the pipe smaller.
    let chunk = capacity.min(SPLICE_MAX_SIZE);
    loop {
        if is_closed(&close) {
            return Err(TransparentStream::closed_error());
        }
        if !src_eof && in_pipe == 0 {
            let guard = tokio::select! {
                guard = src.readable() => guard?,
                _ = wait_closed(&close) => {
                    return Err(TransparentStream::closed_error());
                }
            };
            let mut guard = guard;
            match guard
                .try_io(|inner| splice_once(inner.get_ref().as_raw_fd(), pipe_write_fd, chunk))
            {
                Ok(Ok(0)) => src_eof = true,
                Ok(Ok(n)) => in_pipe += n,
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => continue,
            }
        }
        // Drain the pipe to the destination.
        while in_pipe > 0 {
            let guard = tokio::select! {
                guard = dst.writable() => guard?,
                _ = wait_closed(&close) => {
                    return Err(TransparentStream::closed_error());
                }
            };
            let mut guard = guard;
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
                    TransparentStream::count(&counters, n);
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

    /// Detail batch 4: sniff prefix + counting wrapper
    /// still splice (Linux/Android), counters are exact
    /// and live, half-close keeps the reverse direction.
    #[tokio::test]
    async fn relay_splices_through_prefix_and_counting() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        // Sniffed prefix already read from peer_a.
        let prefix = vec![0x41u8; 1000];
        let mut relay_a = prefixed_stream(prefix.clone(), Box::pin(relay_a));
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(tokio::sync::Notify::new());
        let mut relay_b = counting_stream(
            Box::pin(relay_b),
            vec![upload.clone()],
            vec![download.clone()],
            closed,
            close_notify,
            None,
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(splice_plan(&relay_a).is_some(), "prefix must splice");
            assert!(splice_plan(&relay_b).is_some(), "counting must splice");
        }
        let relay =
            tokio::spawn(async move { relay_bidirectional(&mut relay_a, &mut relay_b).await });
        let payload = vec![0x5au8; 300_000];
        peer_a.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; prefix.len() + payload.len()];
        peer_b.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..prefix.len()], &prefix[..]);
        assert_eq!(&received[prefix.len()..], &payload[..]);
        // Counting is live mid-connection and exact.
        assert_eq!(
            upload.load(Ordering::Relaxed),
            (prefix.len() + payload.len()) as u64
        );
        let reply = vec![0x6bu8; 50_000];
        peer_b.write_all(&reply).await.unwrap();
        let mut got_reply = vec![0u8; reply.len()];
        peer_a.read_exact(&mut got_reply).await.unwrap();
        assert_eq!(got_reply, reply);
        assert_eq!(download.load(Ordering::Relaxed), reply.len() as u64);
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
        assert_eq!(a_to_b, (prefix.len() + payload.len()) as u64);
        assert_eq!(b_to_a, (reply.len() + 4) as u64);
        assert_eq!(download.load(Ordering::Relaxed), b_to_a);
    }

    /// Force-close interrupts an idle spliced relay as an
    /// error (B-T1), not EOF.
    #[tokio::test]
    async fn relay_splice_force_close_wakes_idle() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _peer_a = tokio::net::TcpStream::connect(listener_a.local_addr().unwrap())
            .await
            .unwrap();
        let _peer_b = tokio::net::TcpStream::connect(listener_b.local_addr().unwrap())
            .await
            .unwrap();
        let (relay_a, _) = listener_a.accept().await.unwrap();
        let (relay_b, _) = listener_b.accept().await.unwrap();
        let mut relay_a: BoxStream = Box::pin(relay_a);
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(tokio::sync::Notify::new());
        let mut relay_b = counting_stream(
            Box::pin(relay_b),
            vec![Arc::new(AtomicU64::new(0))],
            vec![Arc::new(AtomicU64::new(0))],
            closed.clone(),
            close_notify.clone(),
            None,
        );
        let relay =
            tokio::spawn(async move { relay_bidirectional(&mut relay_a, &mut relay_b).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!relay.is_finished());
        closed.store(true, Ordering::SeqCst);
        close_notify.notify_waiters();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
            .await
            .expect("force-close woke the relay")
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// A protocol/duplex layer never splices, even when
    /// fd-tagged or transparent-wrapped (splicing would
    /// bypass the layer owning the bytes).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn splice_plan_rejects_non_bare_layers() {
        use std::sync::atomic::{AtomicBool, AtomicU64};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let bare: BoxStream = Box::pin(client);
        let fd = box_stream_raw_fd(&bare).unwrap();
        let (app, _bridge) = tokio::io::duplex(64);
        let tagged = tag_stream(app, Some(fd));
        assert!(splice_plan(&tagged).is_none());
        let (app, _bridge) = tokio::io::duplex(64);
        let counted = counting_stream(
            Box::pin(app),
            vec![Arc::new(AtomicU64::new(0))],
            vec![Arc::new(AtomicU64::new(0))],
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
            None,
        );
        assert!(splice_plan(&counted).is_none());
        // Nested transparent layers over a bare socket do.
        let nested = prefixed_stream(b"hi".to_vec(), bare);
        let plan = splice_plan(&nested).expect("nested transparent splices");
        assert_eq!(plan.prefix, b"hi");
    }

    #[tokio::test]
    async fn relay_copy_parks_idle_peer_and_yields_during_ready_burst() {
        use std::future::Future;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::{join, sink, AsyncRead, ReadBuf};

        struct Burst(usize);
        impl AsyncRead for Burst {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.0 != 0 {
                    self.0 -= 1;
                    buf.put_slice(&[7]);
                }
                Poll::Ready(Ok(()))
            }
        }
        struct Quiet(std::sync::Arc<AtomicUsize>);
        impl AsyncRead for Quiet {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.0.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    1 => buf.put_slice(b"reply"),
                    _ => {}
                }
                Poll::Ready(Ok(()))
            }
        }
        for reverse in [false, true] {
            let reads = std::sync::Arc::new(AtomicUsize::new(0));
            let mut a: BoxStream = Box::pin(join(Burst(512), sink()));
            let mut b: BoxStream = Box::pin(join(Quiet(reads.clone()), sink()));
            if reverse {
                std::mem::swap(&mut a, &mut b);
            }
            let mut relay = std::pin::pin!(copy_relay(&mut a, &mut b));
            std::future::poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                assert_eq!(reads.load(Ordering::Relaxed), 1);
                Poll::Ready(())
            })
            .await;
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result, if reverse { (5, 512) } else { (512, 5) });
        }
    }

    #[tokio::test]
    async fn relay_cold_read_grows_only_after_drain_and_bounds_bulk_reads() {
        use std::sync::Mutex;
        use std::task::{Context, Poll};
        use tokio::io::{join, sink, AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

        struct Source {
            reads: Arc<Mutex<Vec<usize>>>,
            sent: usize,
        }
        const TOTAL: usize = 2 * 1024 * 1024 + 11;
        impl AsyncRead for Source {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.reads.lock().unwrap().push(buf.remaining());
                let limit = if self.sent == 0 { 17 } else { buf.remaining() };
                let n = limit.min(TOTAL - self.sent);
                for (i, byte) in buf.initialize_unfilled_to(n).iter_mut().enumerate() {
                    *byte = (self.sent + i) as u8;
                }
                buf.advance(n);
                self.sent += n;
                Poll::Ready(Ok(()))
            }
        }
        let reads = Arc::new(Mutex::new(Vec::new()));
        let src = Source {
            reads: reads.clone(),
            sent: 0,
        };
        let mut a: BoxStream = Box::pin(join(src, sink()));
        // The sink repeatedly backpressures reads both before and after growth.
        let (dst, mut peer) = tokio::io::duplex(997);
        let mut b: BoxStream = Box::pin(dst);
        let job = tokio::spawn(async move { copy_relay(&mut a, &mut b).await.unwrap() });
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes.len(), TOTAL);
        assert!(bytes.iter().enumerate().all(|(i, &b)| b == i as u8));
        peer.write_all(b"late").await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(job.await.unwrap(), (TOTAL as u64, 4));
        let reads = reads.lock().unwrap();
        assert_eq!(&reads[..3], &[4096, 4096, 65536]);
        assert!(reads.iter().all(|&n| n > 0 && n <= 65536));
    }

    /// Non-splice path: pooled copy preserves data,
    /// counting and half-close over duplex streams.
    #[tokio::test]
    async fn relay_bulk_tcp_upload_preserves_prefix_counts_and_reverse_tail() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut a = prefixed_stream(vec![0x97], Box::pin(listener.accept().await.unwrap().0));
        let mut sink = tokio::net::TcpStream::connect(addr).await.unwrap();
        let written = Arc::new(AtomicU64::new(0));
        let mut b = counting_stream(
            Box::pin(listener.accept().await.unwrap().0),
            vec![written.clone()],
            vec![],
            Arc::default(),
            Arc::default(),
            None,
        );
        let size = 2 * 1024 * 1024 + 31;
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let upload = async {
            client.write_all(&data).await.unwrap();
            client.shutdown().await.unwrap();
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
        };
        let receive = async {
            let mut bytes = Vec::new();
            sink.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes[0], 0x97);
            assert_eq!(bytes[1..], data);
            sink.write_all(b"tail").await.unwrap();
            sink.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(copy_relay(&mut a, &mut b), upload, receive)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), (size as u64 + 1, 4));
        assert_eq!(written.load(Ordering::Relaxed), size as u64 + 1);
    }

    #[tokio::test]
    async fn relay_copy_fallback_counts_and_half_closes() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer_a, relay_a) = tokio::io::duplex(64 * 1024);
        let (mut peer_b, relay_b) = tokio::io::duplex(64 * 1024);
        let mut relay_a = prefixed_stream(b"pre".to_vec(), Box::pin(relay_a));
        let upload = Arc::new(AtomicU64::new(0));
        let mut relay_b = counting_stream(
            Box::pin(relay_b),
            vec![upload.clone()],
            vec![Arc::new(AtomicU64::new(0))],
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
            None,
        );
        let relay =
            tokio::spawn(async move { relay_bidirectional(&mut relay_a, &mut relay_b).await });
        peer_a.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 8];
        peer_b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"prehello");
        assert_eq!(upload.load(Ordering::Relaxed), 8);
        peer_a.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(peer_b.read(&mut eof).await.unwrap(), 0);
        peer_b.write_all(b"tail").await.unwrap();
        let mut tail = [0u8; 4];
        peer_a.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"tail");
        peer_b.shutdown().await.unwrap();
        let (a_to_b, b_to_a) = relay.await.unwrap().unwrap();
        assert_eq!((a_to_b, b_to_a), (8, 4));
    }

    /// Buffered-writer regression (tor-bootstrap): a
    /// destination that holds written bytes until
    /// poll_flush (Arti DataWriter partial-cell packing)
    /// must receive a small request while the source
    /// stays open and idle -- without the relay flush the
    /// request never leaves and the circuit times out.
    #[tokio::test]
    async fn relay_copy_flushes_buffered_destination() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

        struct FlushGate {
            inner: tokio::io::DuplexStream,
            held: Vec<u8>,
        }
        impl AsyncRead for FlushGate {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for FlushGate {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.held.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.held.is_empty() {
                    return Pin::new(&mut self.inner).poll_flush(cx);
                }
                let held = self.held.clone();
                match Pin::new(&mut self.inner).poll_write(cx, &held) {
                    Poll::Ready(Ok(n)) => {
                        self.held.drain(..n);
                        if self.held.is_empty() {
                            Poll::Ready(Ok(()))
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (mut peer_a, relay_a) = tokio::io::duplex(64 * 1024);
        let (mut peer_b, relay_b) = tokio::io::duplex(64 * 1024);
        let mut relay_a: BoxStream = Box::pin(relay_a);
        let mut relay_b: BoxStream = Box::pin(FlushGate {
            inner: relay_b,
            held: Vec::new(),
        });
        let relay =
            tokio::spawn(async move { relay_bidirectional(&mut relay_a, &mut relay_b).await });
        // Small request, source stays open (HTTP GET shape).
        peer_a.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut got = [0u8; 18];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer_b.read_exact(&mut got),
        )
        .await
        .expect("buffered destination flushed without source EOF")
        .unwrap();
        assert_eq!(&got, b"GET / HTTP/1.0\r\n\r\n");
        peer_a.shutdown().await.unwrap();
        peer_b.shutdown().await.unwrap();
        let (a_to_b, _) = relay.await.unwrap().unwrap();
        assert_eq!(a_to_b, 18);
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
