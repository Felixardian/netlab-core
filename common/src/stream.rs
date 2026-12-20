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

/// Raw fd when the boxed stream is a bare tokio TcpStream
/// (direct dial / accepted socket not yet protocol-wrapped).
/// Protocol-wrapped streams return None, matching official
/// sing-mux SetBrutalOptions failing its syscall.Conn cast
/// for nested multiplexing.
pub fn box_stream_raw_fd(stream: &BoxStream) -> Option<i32> {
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
#[derive(Debug, Default)]
pub struct VisionSplice {
    raw_read: AtomicBool,
    acked_bytes: AtomicU64,
    ack_notify: Notify,
    raw_write: AtomicBool,
    write_acked_bytes: AtomicU64,
    write_ack_notify: Notify,
    /// Desensitized diagnostics (no addresses/names): whether
    /// the inner ServerHello enabled XTLS, its cipher, and
    /// which padding command the uplink ended with
    /// (0 none, 1 end, 2 direct). Logged on urltest failure
    /// so a decrypt failure can be attributed to the splice
    /// state instead of guessed.
    diag_enable_xtls: AtomicBool,
    diag_cipher: std::sync::atomic::AtomicU16,
    diag_uplink_command: std::sync::atomic::AtomicU8,
    diag_server_hello_seen: AtomicBool,
    /// Set by the TLS record bridge (app_bridge) when it is
    /// actually performing record-at-a-time handover. Paths
    /// that bypass it (ECH via rustls) never arm it, and
    /// Vision must then end padding inside the outer TLS
    /// instead of sending direct blocks nobody splices.
    bridge_armed: AtomicBool,
}

impl VisionSplice {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    /// Vision parsed a padding-direct block: subsequent socket
    /// bytes are raw inner records, not outer TLS.
    pub fn set_raw_read(&self) {
        self.raw_read.store(true, Ordering::SeqCst);
        self.ack_notify.notify_waiters();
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
    pub fn set_diag_uplink_command(&self, command: u8) {
        self.diag_uplink_command.store(command, Ordering::SeqCst);
    }
    /// One-line desensitized splice state for failure logs.
    pub fn diag_summary(&self) -> String {
        format!(
            "vision xtls={} cipher={:#06x} server_hello={} uplink_cmd={} raw_read={} raw_write={}",
            self.diag_enable_xtls.load(Ordering::SeqCst),
            self.diag_cipher.load(Ordering::SeqCst),
            self.diag_server_hello_seen.load(Ordering::SeqCst),
            self.diag_uplink_command.load(Ordering::SeqCst),
            self.raw_read(),
            self.raw_write()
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
}

/// Run `future` with `splice` installed for the TLS/Vision
/// layers it dials (engine VLESS Vision TCP path).
pub async fn with_vision_splice<F: std::future::Future>(
    splice: Arc<VisionSplice>,
    future: F,
) -> F::Output {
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
