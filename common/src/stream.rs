use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

pub trait Io: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Io for T {}
pub type BoxStream = std::pin::Pin<Box<dyn Io + Send + Unpin>>;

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
    static CURRENT_VISION_SPLICE: Arc<VisionSplice>;
}

/// Run `future` with `splice` installed for the TLS/Vision
/// layers it dials (engine VLESS Vision TCP path).
pub async fn with_vision_splice<F: std::future::Future>(
    splice: Arc<VisionSplice>,
    future: F,
) -> F::Output {
    CURRENT_VISION_SPLICE.scope(splice, future).await
}

pub fn current_vision_splice() -> Option<Arc<VisionSplice>> {
    CURRENT_VISION_SPLICE.try_with(|s| s.clone()).ok()
}
