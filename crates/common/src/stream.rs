use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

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

/// XTLS Vision splice coordination between the TLS record
/// layer and the Vision padding layer (official sing-box
/// `transport/vless/vision.go` VisionConn Read/Write; the
/// record-at-a-time handover principle after clash-rs
/// `SplicableTlsStream`/`RecordReads`, implemented
/// independently): either side may switch its direction from
/// outer-TLS records to raw inner-TLS records after a Vision
/// `padding-direct` block. The TLS bridge therefore hands
/// plaintext to Vision record by record and waits until
/// Vision has consumed (acked) those bytes before reading the
/// next record; Vision sets `raw_read` when it parses a
/// direct block, and the bridge then copies socket bytes
/// through untouched. On the uplink Vision sends its own
/// direct block for the first inner application-data record
/// (vision.go Write: `commandPaddingDirect` + `directWrite`)
/// and then waits for the TLS bridge to ack that every byte
/// up to the end of that block has been encrypted and written
/// to the socket before setting `raw_write`; only then may
/// following bytes bypass the outer TLS, so a raw chunk can
/// never overtake or coalesce with the direct block inside
/// the bridge duplex. Keeping the uplink padded forever
/// instead left Xray/sing-box servers that had switched their
/// downlink to direct reading outer-TLS records on a socket
/// they had already spliced raw, which surfaced as inner-TLS
/// "cannot decrypt peer's message" on the first application
/// data after the handshake (urltest HEAD probes).
#[derive(Debug)]
pub struct VisionSplice {
    raw_read: AtomicBool,
    acked_bytes: AtomicU64,
    ack_notify: Notify,
    raw_write: AtomicBool,
    write_acked_bytes: AtomicU64,
    write_ack_notify: Notify,
    /// Desensitized diagnostics (no addresses/names): whether
    /// the inner ServerHello enabled XTLS, its cipher, and
    /// which padding command the last uplink block carried
    /// (0 continue, 1 end, 2 direct; 255 = no uplink block
    /// yet, printed as `none` — the old 0 default conflated
    /// "no block yet" with "continue", which made
    /// raw_read=true + uplink_cmd=0 look contradictory when
    /// the downlink had switched to direct while the uplink
    /// had only sent continue blocks, or none). Logged on
    /// urltest failure
    /// so a decrypt failure can be attributed to the splice
    /// state instead of guessed.
    diag_enable_xtls: AtomicBool,
    diag_cipher: std::sync::atomic::AtomicU16,
    diag_uplink_command: std::sync::atomic::AtomicU8,
    diag_server_hello_seen: AtomicBool,
    /// Inner HelloRetryRequest seen before the real
    /// ServerHello (diagnostic only; distinguishes an HRR
    /// round from a missing/failed ServerHello).
    diag_hrr_seen: AtomicBool,
    /// Inbound Vision padding frames rejected for exceeding
    /// the 8192-byte content/padding hard cap.
    diag_oversized_frames: AtomicU64,
    /// Per-connection block/record sequence for failure
    /// diagnosis (lengths and command/type bytes only, never
    /// payload): which padding blocks arrived downlink, when
    /// raw_read flipped relative to them, which inner-TLS
    /// record headers were fed to the application (inner
    /// rustls on a probe), and the bridge handed/ack counts.
    /// A tag-keyed "last splice" map mixed concurrent probes
    /// of the same member (manual + background + retry), so
    /// the sequence lives on the connection's own splice and
    /// the probe captures that exact Arc (see
    /// `with_vision_splice_capture`).
    diag_seq: std::sync::Mutex<VisionDiagSeq>,
    /// Set by the TLS record bridge (app_bridge) when it is
    /// actually performing record-at-a-time handover. Paths
    /// that bypass it (ECH via rustls) never arm it, and
    /// Vision must then end padding inside the outer TLS
    /// instead of sending direct blocks nobody splices.
    bridge_armed: AtomicBool,
}

impl Default for VisionSplice {
    fn default() -> Self {
        Self {
            raw_read: AtomicBool::new(false),
            acked_bytes: AtomicU64::new(0),
            ack_notify: Notify::new(),
            raw_write: AtomicBool::new(false),
            write_acked_bytes: AtomicU64::new(0),
            write_ack_notify: Notify::new(),
            diag_enable_xtls: AtomicBool::new(false),
            diag_cipher: std::sync::atomic::AtomicU16::new(0),
            diag_uplink_command: std::sync::atomic::AtomicU8::new(u8::MAX),
            diag_server_hello_seen: AtomicBool::new(false),
            diag_hrr_seen: AtomicBool::new(false),
            diag_oversized_frames: AtomicU64::new(0),
            diag_seq: std::sync::Mutex::new(VisionDiagSeq::default()),
            bridge_armed: AtomicBool::new(false),
        }
    }
}

/// Bounded per-connection diagnostic sequence (see
/// `VisionSplice::diag_seq`). Vectors keep the first
/// `DIAG_SEQ_CAP` entries; totals count everything, so a
/// truncated sequence is visible as such instead of looking
/// complete.
#[derive(Debug, Default)]
struct VisionDiagSeq {
    /// Downlink padding blocks: (command, content len, pad len).
    down_blocks: Vec<(u8, u16, u16)>,
    down_blocks_total: u64,
    /// Uplink padding blocks, same shape: distinguishes a
    /// direct block carrying HEAD from one carrying Finished
    /// (content length) on device logs.
    up_blocks: Vec<(u8, u16, u16)>,
    up_blocks_total: u64,
    /// Downlink block count at the moment raw_read flipped
    /// (i.e. the direct block was down block number N, 1-based
    /// in `down_blocks` order); None while still padded.
    raw_read_at_block: Option<u64>,
    /// Inner record headers fed to the application:
    /// (record type, fragment len), reassembled across the
    /// arbitrary content fragments the unpadding layer
    /// delivers.
    fed_records: Vec<(u8, u16)>,
    fed_records_total: u64,
    fed_header: [u8; 5],
    fed_header_len: usize,
    fed_remaining: usize,
    /// Plaintext bytes the TLS bridge handed to Vision
    /// (cumulative, reported by app_bridge; raw phase
    /// included). Compared against the ack count it shows
    /// whether Vision consumed everything handed over.
    handed_bytes: u64,
    /// Short write-direction event trace (lengths/types/
    /// booleans only): read chunk sizes, pending-prefix
    /// holds, command-choice conditions, direct-barrier ack
    /// wait. Distinguishes stuck-in-pending vs
    /// starts_app_data unrecognized vs ack starvation.
    write_events: Vec<String>,
    write_events_total: u64,
}

const DIAG_SEQ_CAP: usize = 32;

impl VisionSplice {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    /// Vision parsed a padding-direct block: subsequent socket
    /// bytes are raw inner records, not outer TLS.
    pub fn set_raw_read(&self) {
        {
            let mut seq = self.diag_seq.lock().unwrap();
            if seq.raw_read_at_block.is_none() {
                seq.raw_read_at_block = Some(seq.down_blocks_total);
            }
        }
        self.raw_read.store(true, Ordering::SeqCst);
        self.ack_notify.notify_waiters();
    }
    /// Record one downlink padding block header (lengths only).
    pub fn diag_down_block(&self, command: u8, content_len: u16, padding_len: u16) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.down_blocks_total += 1;
        if seq.down_blocks.len() < DIAG_SEQ_CAP {
            seq.down_blocks.push((command, content_len, padding_len));
        }
    }
    /// Record one uplink padding block header (lengths only).
    pub fn diag_up_block(&self, command: u8, content_len: usize, padding_len: usize) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.up_blocks_total += 1;
        if seq.up_blocks.len() < DIAG_SEQ_CAP {
            seq.up_blocks.push((
                command,
                content_len.min(u16::MAX as usize) as u16,
                padding_len.min(u16::MAX as usize) as u16,
            ));
        }
    }
    /// Record bytes delivered to the application (inner TLS),
    /// tracking record headers across fragment boundaries.
    /// Only type/length are kept, never payload.
    pub fn diag_fed(&self, bytes: &[u8]) {
        let mut seq = self.diag_seq.lock().unwrap();
        let mut rest = bytes;
        while !rest.is_empty() {
            if seq.fed_remaining > 0 {
                let take = seq.fed_remaining.min(rest.len());
                seq.fed_remaining -= take;
                rest = &rest[take..];
                continue;
            }
            let start = seq.fed_header_len;
            let take = (5 - start).min(rest.len());
            seq.fed_header[start..start + take].copy_from_slice(&rest[..take]);
            seq.fed_header_len += take;
            rest = &rest[take..];
            if seq.fed_header_len == 5 {
                let len = u16::from_be_bytes([seq.fed_header[3], seq.fed_header[4]]);
                seq.fed_records_total += 1;
                if seq.fed_records.len() < DIAG_SEQ_CAP {
                    let kind = seq.fed_header[0];
                    seq.fed_records.push((kind, len));
                }
                seq.fed_remaining = len as usize;
                seq.fed_header_len = 0;
            }
        }
    }
    /// Append one write-direction diagnostic event (bounded).
    pub fn diag_write_event(&self, event: String) {
        let mut seq = self.diag_seq.lock().unwrap();
        seq.write_events_total += 1;
        if seq.write_events.len() < DIAG_SEQ_CAP {
            seq.write_events.push(event);
        }
    }
    /// TLS bridge reports its cumulative handed-over plaintext
    /// byte count (record-at-a-time handover + raw phase).
    pub fn diag_handed(&self, total: u64) {
        self.diag_seq.lock().unwrap().handed_bytes = total;
    }
    pub fn set_bridge_armed(&self) {
        self.bridge_armed.store(true, Ordering::SeqCst);
    }
    pub fn bridge_armed(&self) -> bool {
        self.bridge_armed.load(Ordering::SeqCst)
    }
    pub fn set_diag(&self, enable_xtls: bool, cipher: u16, server_hello_seen: bool) {
        self.diag_enable_xtls.store(enable_xtls, Ordering::SeqCst);
        if cipher != 0 {
            self.diag_cipher.store(cipher, Ordering::SeqCst);
        }
        if server_hello_seen {
            self.diag_server_hello_seen.store(true, Ordering::SeqCst);
        }
    }
    pub fn set_diag_hrr(&self, seen: bool) {
        if seen {
            self.diag_hrr_seen.store(true, Ordering::SeqCst);
        }
    }
    pub fn diag_hrr_seen(&self) -> bool {
        self.diag_hrr_seen.load(Ordering::SeqCst)
    }
    /// Count one inbound padding frame rejected by the
    /// 8192-byte hard cap (see proto vision).
    pub fn diag_oversized_frame(&self) {
        self.diag_oversized_frames.fetch_add(1, Ordering::SeqCst);
    }
    pub fn diag_oversized_frames(&self) -> u64 {
        self.diag_oversized_frames.load(Ordering::SeqCst)
    }
    pub fn set_diag_uplink_command(&self, command: u8) {
        self.diag_uplink_command.store(command, Ordering::SeqCst);
    }
    /// One-line desensitized splice state for failure logs:
    /// flags plus this connection's downlink/uplink padding
    /// block sequence (cmd:content+pad), the block index at
    /// which raw_read flipped, the inner record headers fed
    /// to the application (type:len), and ack/handed counts.
    /// Reading it: a missing down block or a fed record that
    /// never appears = lost record; a fed type/len that is
    /// not a TLS record shape = garbage header (splice switch
    /// misaligned); raw_read_at=none with a direct expected =
    /// server never switched this direction to direct.
    pub fn diag_summary(&self) -> String {
        let seq = self.diag_seq.lock().unwrap();
        let blocks = |list: &[(u8, u16, u16)]| {
            list.iter()
                .map(|(cmd, content, pad)| format!("{cmd}:{content}+{pad}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let records = seq
            .fed_records
            .iter()
            .map(|(kind, len)| format!("{kind}:{len}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "vision xtls={} cipher={:#06x} server_hello={} hrr={} oversized={} uplink_cmd={} raw_read={} raw_write={} \
             down=[{}] down_total={} raw_read_at={} up=[{}] up_total={} \
             fed=[{}] fed_total={} ack={} handed={} wev=[{}] wev_total={}",
            self.diag_enable_xtls.load(Ordering::SeqCst),
            self.diag_cipher.load(Ordering::SeqCst),
            self.diag_server_hello_seen.load(Ordering::SeqCst),
            self.diag_hrr_seen(),
            self.diag_oversized_frames(),
            match self.diag_uplink_command.load(Ordering::SeqCst) {
                u8::MAX => "none".to_string(),
                command => command.to_string(),
            },
            self.raw_read(),
            self.raw_write(),
            blocks(&seq.down_blocks),
            seq.down_blocks_total,
            seq.raw_read_at_block
                .map(|n| n.to_string())
                .unwrap_or_else(|| "none".to_string()),
            blocks(&seq.up_blocks),
            seq.up_blocks_total,
            records,
            seq.fed_records_total,
            self.acked_bytes.load(Ordering::SeqCst),
            seq.handed_bytes,
            seq.write_events.join(";"),
            seq.write_events_total
        )
    }
    pub fn raw_read(&self) -> bool {
        self.raw_read.load(Ordering::SeqCst)
    }
    /// Vision consumed `n` more plaintext bytes from the TLS
    /// bridge (parsed, including any direct block among them).
    pub fn ack(&self, n: u64) {
        self.acked_bytes.fetch_add(n, Ordering::SeqCst);
        self.ack_notify.notify_waiters();
    }
    /// TLS bridge: wait until Vision acked at least `total`
    /// plaintext bytes (or switched to raw).
    pub async fn wait_acked(&self, total: u64) {
        loop {
            if self.raw_read() || self.acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            let notified = self.ack_notify.notified();
            tokio::pin!(notified);
            // Register before re-checking to avoid a lost wakeup.
            let _ = notified.as_mut().enable();
            if self.raw_read() || self.acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            notified.await;
        }
    }
    /// Vision sent its uplink padding-direct block and the TLS
    /// bridge has flushed it: subsequent uplink bytes are raw
    /// inner records, not outer TLS plaintext.
    pub fn set_raw_write(&self) {
        self.raw_write.store(true, Ordering::SeqCst);
        self.write_ack_notify.notify_waiters();
    }
    pub fn raw_write(&self) -> bool {
        self.raw_write.load(Ordering::SeqCst)
    }
    /// TLS bridge encrypted and wrote `n` more uplink plaintext
    /// bytes to the socket.
    pub fn ack_write(&self, n: u64) {
        self.write_acked_bytes.fetch_add(n, Ordering::SeqCst);
        self.write_ack_notify.notify_waiters();
    }
    /// Vision: wait until the TLS bridge has flushed at least
    /// `total` uplink plaintext bytes (the direct block) before
    /// switching the uplink to raw.
    pub async fn wait_write_acked(&self, total: u64) {
        loop {
            if self.write_acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            let notified = self.write_ack_notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if self.write_acked_bytes.load(Ordering::SeqCst) >= total {
                return;
            }
            notified.await;
        }
    }
}

tokio::task_local! {
    static CURRENT_VISION_SPLICE: Option<Arc<VisionSplice>>;
    static VISION_SPLICE_CAPTURE: Option<VisionSpliceCapture>;
}

/// Slot a caller (urltest probe) installs around a dial to
/// receive the exact `VisionSplice` that dial creates, so
/// failure diagnostics describe that connection instead of
/// whichever same-tag connection last overwrote a shared map.
pub type VisionSpliceCapture = Arc<std::sync::Mutex<Option<Arc<VisionSplice>>>>;

pub fn vision_splice_capture() -> VisionSpliceCapture {
    Arc::new(std::sync::Mutex::new(None))
}

/// Run `future` with `capture` receiving the first Vision
/// splice installed inside it (the dialed member's own; a
/// nested detour Vision leaf does not overwrite it).
pub async fn with_vision_splice_capture<F: std::future::Future>(
    capture: VisionSpliceCapture,
    future: F,
) -> F::Output {
    VISION_SPLICE_CAPTURE.scope(Some(capture), future).await
}

/// Run `future` with `splice` installed for the TLS/Vision
/// layers it dials (engine VLESS Vision TCP path).
pub async fn with_vision_splice<F: std::future::Future>(
    splice: Arc<VisionSplice>,
    future: F,
) -> F::Output {
    if let Ok(Some(capture)) = VISION_SPLICE_CAPTURE.try_with(|c| c.clone()) {
        let mut slot = capture.lock().unwrap();
        if slot.is_none() {
            *slot = Some(splice.clone());
        }
    }
    CURRENT_VISION_SPLICE.scope(Some(splice), future).await
}

pub fn current_vision_splice() -> Option<Arc<VisionSplice>> {
    CURRENT_VISION_SPLICE.try_with(|s| s.clone()).ok().flatten()
}

/// Run `future` with any inherited Vision splice cleared.
/// Nested dials (detour, DNS detour, ECH) execute inline in
/// the outer Vision dial's task; without clearing, a nested
/// non-Vision TLS leaf captures the outer splice in its
/// app_bridge and pollutes the ack counters, flipping the
/// uplink to raw before the direct block is flushed
/// (inner-TLS "cannot decrypt peer's message").
pub async fn without_vision_splice<F: std::future::Future>(future: F) -> F::Output {
    CURRENT_VISION_SPLICE.scope(None, future).await
}

#[cfg(test)]
mod splice_scope_tests {
    use super::*;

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
