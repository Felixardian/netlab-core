//! Split from `mux.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- h2mux session ----

pub(super) struct H2Session {
    pub(super) send_request: tokio::sync::Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    pub(super) active: AtomicUsize,
    /// Reserved-but-not-yet-open stream opens (pool waiters
    /// count toward load, as in FrameSession).
    pub(super) pending: AtomicUsize,
    pub(super) closed: AtomicBool,
    pub(super) last_active: Mutex<std::time::Instant>,
    pub(super) connection_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl H2Session {
    pub(super) async fn new(stream: BoxStream) -> Result<Arc<Self>, CoreError> {
        let (send_request, connection) = crate::h2_client_builder()
            .handshake(stream)
            .await
            .map_err(|e| msg(format!("h2mux handshake: {e}")))?;
        let session = Arc::new(Self {
            send_request: tokio::sync::Mutex::new(Some(send_request)),
            active: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            last_active: Mutex::new(std::time::Instant::now()),
            connection_task: Mutex::new(None),
        });
        let closed_flag = session.clone();
        let connection_task = runtime::spawn_scoped(async move {
            let _ = connection.await;
            closed_flag.closed.store(true, Ordering::Relaxed);
        });
        *session.connection_task.lock().unwrap() = Some(connection_task);
        Ok(session)
    }

    pub(super) async fn open(self: &Arc<Self>) -> Result<BoxStream, CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(msg("mux session closed"));
        }
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://localhost")
            .body(())
            .map_err(|e| msg(format!("h2mux: {e}")))?;
        *self.last_active.lock().unwrap() = std::time::Instant::now();
        let (response, send_stream) = {
            let mut guard = self.send_request.lock().await;
            guard
                .as_mut()
                .ok_or_else(|| msg("mux session closed"))?
                .send_request(request, false)
                .map_err(|e| msg(format!("h2mux: {e}")))?
        };
        self.active.fetch_add(1, Ordering::Relaxed);
        let session = self.clone();
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let mut send_stream = send_stream;
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // Wait for flow-control capacity:
                        // send_data alone queues unbounded
                        // inside the h2 crate.
                        if !crate::h2_send_data(
                            &mut send_stream,
                            bytes::Bytes::copy_from_slice(&buf[..n]),
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
            session.active.fetch_sub(1, Ordering::Relaxed);
        });
        runtime::spawn_scoped(async move {
            match response.await {
                Ok(response) if response.status() == http::StatusCode::OK => {
                    let mut recv = response.into_body();
                    while let Some(Ok(data)) = recv.data().await {
                        // Release flow-control capacity only
                        // after consumption, not on receipt
                        // (C-TR-8 early window update).
                        if app_wr.write_all(&data).await.is_err() {
                            break;
                        }
                        let _ = recv.flow_control().release_capacity(data.len());
                    }
                }
                _ => {}
            }
            let _ = app_wr.shutdown().await;
        });
        Ok(Box::pin(app))
    }
}

pub(super) enum Session {
    Frame(Arc<FrameSession>),
    H2(Arc<H2Session>),
}

impl H2Session {
    pub(super) fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed) + self.pending.load(Ordering::Relaxed)
    }

    /// Idle close: drop the SendRequest (h2 sends GOAWAY)
    /// and abort the connection driver so the underlay
    /// actually closes instead of lingering in the pool.
    pub(super) fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let session = self.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            runtime::spawn_scoped(async move {
                session.send_request.lock().await.take();
                if let Some(task) = session.connection_task.lock().unwrap().take() {
                    task.abort();
                }
            });
        }
    }
}

impl Session {
    /// Open streams plus reserved waiter opens.
    pub(super) fn load(&self) -> usize {
        match self {
            Session::Frame(s) => s.load(),
            Session::H2(s) => s.load(),
        }
    }
    pub(super) fn reserve(&self) {
        match self {
            Session::Frame(s) => {
                s.pending.fetch_add(1, Ordering::Relaxed);
            }
            Session::H2(s) => {
                s.pending.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pub(super) fn release_reservation(&self) {
        let pending = match self {
            Session::Frame(s) => &s.pending,
            Session::H2(s) => &s.pending,
        };
        let _ = pending.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_sub(1))
        });
    }
    pub(super) fn last_active(&self) -> std::time::Instant {
        match self {
            Session::Frame(s) => *s.last_active.lock().unwrap(),
            Session::H2(s) => *s.last_active.lock().unwrap(),
        }
    }
    pub(super) fn touch(&self) {
        match self {
            Session::Frame(s) => *s.last_active.lock().unwrap() = std::time::Instant::now(),
            Session::H2(s) => *s.last_active.lock().unwrap() = std::time::Instant::now(),
        }
    }
    pub(super) fn close(&self) {
        match self {
            Session::Frame(s) => s.close(),
            Session::H2(s) => s.close(),
        }
    }
    pub(super) fn closed(&self) -> bool {
        match self {
            Session::Frame(s) => s.closed.load(Ordering::Relaxed),
            Session::H2(s) => s.closed.load(Ordering::Relaxed),
        }
    }
    pub(super) async fn open(&self) -> Result<BoxStream, CoreError> {
        match self {
            Session::Frame(s) => s.open().await,
            Session::H2(s) => s.open().await,
        }
    }
}
