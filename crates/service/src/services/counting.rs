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
    /// Force-close wakeup (B-T1): registered by pending
    /// reads/writes so close_connection/close_all interrupt
    /// them immediately, like official trafficcontrol Close
    /// closing the underlying connection.
    pub(crate) close_notify: Arc<tokio::sync::Notify>,
    /// Kept across polls: dropping a Notified deregisters
    /// its waker, so each direction owns one registration.
    pub(crate) read_notified: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    pub(crate) write_notified: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    pub(crate) on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl CountingStream {
    /// True when force-closed. Registers the current task on
    /// `notified` before re-checking the flag, so a close
    /// racing this poll either is seen by the re-check or
    /// wakes the registered waker (request_close stores the
    /// flag before notify_waiters).
    fn poll_closed(
        closed: &AtomicBool,
        close_notify: &Arc<tokio::sync::Notify>,
        notified: &mut Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
        cx: &mut Context<'_>,
    ) -> bool {
        use std::future::Future as _;
        if closed.load(Ordering::SeqCst) {
            return true;
        }
        let notified =
            notified.get_or_insert_with(|| Box::pin(close_notify.clone().notified_owned()));
        if notified.as_mut().poll(cx).is_ready() {
            return true;
        }
        closed.load(Ordering::SeqCst)
    }

    fn closed_error() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "connection closed via clash_api")
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Force-close is an error, not EOF: copy_bidirectional
        // treats EOF as half-close and would keep relaying
        // (and keep the connection tracked) while the client
        // side stays idle-open.
        let this = self.as_mut().get_mut();
        if Self::poll_closed(
            &this.closed,
            &this.close_notify,
            &mut this.read_notified,
            cx,
        ) {
            return Poll::Ready(Err(Self::closed_error()));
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
        let this = self.as_mut().get_mut();
        if Self::poll_closed(
            &this.closed,
            &this.close_notify,
            &mut this.write_notified,
            cx,
        ) {
            return Poll::Ready(Err(Self::closed_error()));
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
        let this = self.as_mut().get_mut();
        if Self::poll_closed(
            &this.closed,
            &this.close_notify,
            &mut this.write_notified,
            cx,
        ) {
            return Poll::Ready(Err(Self::closed_error()));
        }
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
    pub(crate) close_notify: Arc<tokio::sync::Notify>,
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
            // Register before checking the flag so a racing
            // force-close cannot be lost (B-T1).
            let notified = self.close_notify.clone().notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return Err(msg("connection closed via clash_api"));
            }
            tokio::select! {
                biased;
                _ = &mut notified => {
                    return Err(msg("connection closed via clash_api"));
                }
                result = self.inner.send_to(payload, dst) => result?,
            }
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
            let notified = self.close_notify.clone().notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return Err(msg("connection closed via clash_api"));
            }
            let (source, payload) = tokio::select! {
                biased;
                _ = &mut notified => {
                    return Err(msg("connection closed via clash_api"));
                }
                result = self.inner.recv_from() => result?,
            };
            let n = payload.len() as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok((source, payload))
        })
    }
    // Batch forwarding with whole-batch accounting:
    // without these the trait defaults degrade to
    // per-datagram calls and the direct conn's
    // sendmmsg/recvmmsg never runs behind the tracker.
    // A failed batch counts nothing (a partial sendmmsg
    // does not report how much left, so per-datagram
    // accounting cannot be reconstructed exactly).
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(common::UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let notified = self.close_notify.clone().notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return Err(msg("connection closed via clash_api"));
            }
            tokio::select! {
                biased;
                _ = &mut notified => {
                    return Err(msg("connection closed via clash_api"));
                }
                result = self.inner.send_batch(packets) => result?,
            }
            let n: u64 = packets
                .iter()
                .map(|(_, payload)| payload.len() as u64)
                .sum();
            self.upload.fetch_add(n, Ordering::Relaxed);
            self.total_up.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok(())
        })
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(common::UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            let notified = self.close_notify.clone().notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return Err(msg("connection closed via clash_api"));
            }
            let batch = tokio::select! {
                biased;
                _ = &mut notified => {
                    return Err(msg("connection closed via clash_api"));
                }
                result = self.inner.recv_batch(max) => result?,
            };
            let n: u64 = batch.iter().map(|(_, payload)| payload.len() as u64).sum();
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok(batch)
        })
    }
}

/// Flow tracker for packet-forwarded flows (sing-tun
/// FlowTracker + route/flow_tracker.go): counts full IP packet
/// lengths into the same trafficcontrol/v2ray/observability
/// counters as L4 connections, and tears the flow down on
/// group interrupt or clash API close.
pub struct EngineFlowTracker {
    pub(crate) engine: std::sync::Weak<ServiceManager>,
    pub(crate) info: Arc<ConnectionInfo>,
    pub(crate) extra_up: Vec<Arc<AtomicU64>>,
    pub(crate) extra_down: Vec<Arc<AtomicU64>>,
    pub(crate) total_up: Arc<AtomicU64>,
    pub(crate) total_down: Arc<AtomicU64>,
    pub(crate) interrupt: Mutex<Option<Arc<dyn adapter::FlowHandle>>>,
    pub(crate) handle: Mutex<Option<Arc<dyn adapter::FlowHandle>>>,
    pub(crate) closed: Arc<AtomicBool>,
}

impl adapter::FlowTracker for EngineFlowTracker {
    fn set_interrupt(&self, interrupt: Option<Arc<dyn adapter::FlowHandle>>) {
        *self.interrupt.lock().unwrap() = interrupt;
    }
    fn attach_flow(&self, handle: Arc<dyn adapter::FlowHandle>) {
        *self.handle.lock().unwrap() = Some(handle.clone());
        // Watch for group interrupt / clash API close and tear
        // the dispatcher flow down (common/interrupt +
        // trafficcontrol close).
        let interrupt = self.interrupt.lock().unwrap().clone();
        let closed_flag = self.info.closed.clone();
        let close_notify = self.info.close_notify.clone();
        let tracker_closed = self.closed.clone();
        runtime::spawn_scoped(async move {
            loop {
                if tracker_closed.load(Ordering::Relaxed) {
                    return;
                }
                let interrupted = interrupt.as_ref().is_some_and(|handle| handle.is_closed());
                if interrupted || closed_flag.load(Ordering::SeqCst) {
                    handle.close_flow();
                    return;
                }
                // Wake immediately on force-close (B-T1); the
                // interval still polls the group-interrupt flag.
                let notified = close_notify.clone().notified_owned();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if closed_flag.load(Ordering::SeqCst) {
                    continue;
                }
                tokio::select! {
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Inner stream whose reads and writes never complete.
    struct PendingStream;

    impl AsyncRead for PendingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PendingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn counting_stream() -> (CountingStream, Arc<AtomicBool>, Arc<tokio::sync::Notify>) {
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(tokio::sync::Notify::new());
        let stream = CountingStream {
            inner: Box::pin(PendingStream),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            total_up: Arc::new(AtomicU64::new(0)),
            total_down: Arc::new(AtomicU64::new(0)),
            extra_up: Vec::new(),
            extra_down: Vec::new(),
            closed: closed.clone(),
            close_notify: close_notify.clone(),
            read_notified: None,
            write_notified: None,
            on_drop: None,
        };
        (stream, closed, close_notify)
    }

    /// B-T1: a pending read and a pending write both wake
    /// and fail when the connection is force-closed.
    #[tokio::test]
    async fn force_close_wakes_pending_read_and_write() {
        let (mut stream, closed, close_notify) = counting_stream();
        let read = tokio::spawn(async move {
            let mut byte = [0u8; 1];
            stream.read(&mut byte).await
        });
        let (mut stream, closed_write, close_notify_write) = counting_stream();
        let write = tokio::spawn(async move { stream.write_all(b"x").await });
        // Let both tasks park inside poll_read/poll_write.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!read.is_finished() && !write.is_finished());
        for (closed, notify) in [(closed, close_notify), (closed_write, close_notify_write)] {
            closed.store(true, Ordering::SeqCst);
            notify.notify_waiters();
        }
        let read = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .expect("pending read woke on force-close")
            .unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        let write = tokio::time::timeout(Duration::from_secs(2), write)
            .await
            .expect("pending write woke on force-close")
            .unwrap();
        assert_eq!(write.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
}
