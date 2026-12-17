use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

pub trait Io: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Io for T {}
pub type BoxStream = std::pin::Pin<Box<dyn Io + Send + Unpin>>;

/// XTLS Vision downlink splice coordination between the TLS
/// record layer and the Vision unpadding layer (principle after
/// clash-rs `SplicableTlsStream`/`RecordReads` and meow-rs
/// directional raw passthrough; implemented independently):
/// the server may switch its downlink from outer-TLS records to
/// raw inner-TLS records after a Vision `padding-direct` block.
/// The TLS bridge therefore hands plaintext to Vision record by
/// record and waits until Vision has consumed (acked) those
/// bytes before reading the next record; Vision sets `raw`
/// when it parses the direct block, and the bridge then copies
/// socket bytes through untouched. Uplink stays inside the
/// outer TLS, as in clash-rs.
#[derive(Debug, Default)]
pub struct VisionSplice {
    raw_read: AtomicBool,
    acked_bytes: AtomicU64,
    ack_notify: Notify,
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
