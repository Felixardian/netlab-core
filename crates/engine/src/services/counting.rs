// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Counting wrapper for /traffic and /connections totals
/// (official trafficcontrol tracker wrapping the dialed stream).
pub(crate) struct CountingStream {
    pub(crate) inner: BoxStream,
    pub(crate) upload: Arc<AtomicU64>,
    pub(crate) download: Arc<AtomicU64>,
    pub(crate) total_up: Arc<AtomicU64>,
    pub(crate) total_down: Arc<AtomicU64>,
    pub(crate) extra_up: Vec<Arc<AtomicU64>>,
    pub(crate) extra_down: Vec<Arc<AtomicU64>>,
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed via clash_api",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.upload.fetch_add(*n as u64, Ordering::Relaxed);
            self.total_up.fetch_add(*n as u64, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for CountingStream {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

/// Counting wrapper for UDP packet connections: upload =
/// payload sent to the outbound, download = payload received
/// (trafficcontrol tracker for packet connections).
pub(crate) struct CountingPacket {
    pub(crate) inner: adapter::PacketConn,
    pub(crate) upload: Arc<AtomicU64>,
    pub(crate) download: Arc<AtomicU64>,
    pub(crate) total_up: Arc<AtomicU64>,
    pub(crate) total_down: Arc<AtomicU64>,
    pub(crate) extra_up: Vec<Arc<AtomicU64>>,
    pub(crate) extra_down: Vec<Arc<AtomicU64>>,
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Drop for CountingPacket {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.lock().unwrap().take() {
            on_drop();
        }
    }
}

impl adapter::PacketConnection for CountingPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a common::UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            self.inner.send_to(payload, dst).await?;
            let n = payload.len() as u64;
            self.upload.fetch_add(n, Ordering::Relaxed);
            self.total_up.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok(())
        })
    }
    fn recv_from<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<(common::UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            let (source, payload) = self.inner.recv_from().await?;
            let n = payload.len() as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok((source, payload))
        })
    }
}

/// Flow tracker for packet-forwarded flows (sing-tun
/// FlowTracker + route/flow_tracker.go): counts full IP packet
/// lengths into the same trafficcontrol/v2ray/observability
/// counters as L4 connections, and tears the flow down on
/// group interrupt or clash API close.
pub struct EngineFlowTracker {
    pub(crate) engine: std::sync::Weak<Engine>,
    pub(crate) info: Arc<ConnectionInfo>,
    pub(crate) extra_up: Vec<Arc<AtomicU64>>,
    pub(crate) extra_down: Vec<Arc<AtomicU64>>,
    pub(crate) total_up: Arc<AtomicU64>,
    pub(crate) total_down: Arc<AtomicU64>,
    pub(crate) interrupt: Mutex<Option<Arc<adapter::InterruptHandle>>>,
    pub(crate) handle: Mutex<Option<Arc<dyn adapter::FlowHandle>>>,
    pub(crate) closed: Arc<AtomicBool>,
}

impl EngineFlowTracker {
    pub(crate) fn set_interrupt(&self, interrupt: Option<Arc<adapter::InterruptHandle>>) {
        *self.interrupt.lock().unwrap() = interrupt;
    }
}

impl adapter::FlowTracker for EngineFlowTracker {
    fn attach_flow(&self, handle: Arc<dyn adapter::FlowHandle>) {
        *self.handle.lock().unwrap() = Some(handle.clone());
        // Watch for group interrupt / clash API close and tear
        // the dispatcher flow down (common/interrupt +
        // trafficcontrol close).
        let interrupt = self.interrupt.lock().unwrap().clone();
        let closed_flag = self.info.closed.clone();
        let tracker_closed = self.closed.clone();
        runtime::spawn_scoped(async move {
            loop {
                if tracker_closed.load(Ordering::Relaxed) {
                    return;
                }
                let interrupted = interrupt.as_ref().is_some_and(|handle| handle.is_closed());
                if interrupted || closed_flag.load(Ordering::Relaxed) {
                    handle.close_flow();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }
    fn count_forward(&self, bytes: usize) {
        let n = bytes as u64;
        self.info.upload.fetch_add(n, Ordering::Relaxed);
        self.total_up.fetch_add(n, Ordering::Relaxed);
        for counter in &self.extra_up {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }
    fn count_reverse(&self, bytes: usize) {
        let n = bytes as u64;
        self.info.download.fetch_add(n, Ordering::Relaxed);
        self.total_down.fetch_add(n, Ordering::Relaxed);
        for counter in &self.extra_down {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }
    fn flow_established(&self) {}
    fn close_flow(&self, _reason: adapter::FlowCloseReason) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Some(engine) = self.engine.upgrade() {
            engine.unregister_connection(&self.info);
        }
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
