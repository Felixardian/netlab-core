//! Connection pool for the multiplexing v2ray transports
//! (official `transport/v2raygrpc`, `transport/v2rayhttp`,
//! `transport/v2rayquic`: one pooled connection per outbound,
//! streams multiplexed over it; grpc-go / http2.Transport /
//! quic-go dial lazily and single-flight the establishment).
//!
//! One `SessionPool` exists per pool key (engine-side map keyed
//! by server + detour leaf + tls/transport/dialer identity).
//! Establishment is single-flighted: the async lock is held
//! across the dial, so concurrent first dials wait for the
//! leader and then share its session instead of stampeding
//! parallel TCP+TLS+h2 (or QUIC) handshakes. A session whose
//! stream open fails is invalidated by id (only if it is still
//! the pooled one) and the caller retries once on a fresh dial,
//! mirroring Go transports discarding a dead pooled connection.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use common::CoreError;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// One pooled multiplexing session. Clone is cheap for both
/// variants (`SendRequest` and quinn handles are reference
/// counted); each dial clones the session and opens its own
/// stream over it.
#[derive(Clone)]
pub enum V2raySession {
    H2(h2::client::SendRequest<bytes::Bytes>),
    Quic {
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
    },
}

pub type V2rayPool = SessionPool<V2raySession>;

/// Single-flight session pool holding at most one live session
/// (official transports pool one connection per outbound; the
/// h2/QUIC session itself multiplexes unbounded streams, so a
/// second connection would only be opened by Go on stream-limit
/// exhaustion, which `ready()` backpressure covers here).
pub struct SessionPool<T> {
    inner: tokio::sync::Mutex<Option<(u64, T)>>,
}

impl<T> Default for SessionPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SessionPool<T> {
    pub fn new() -> Self {
        Self {
            inner: tokio::sync::Mutex::new(None),
        }
    }
}

impl<T: Clone> SessionPool<T> {
    /// Return the pooled session, dialing (single-flight) when
    /// the pool is empty. The returned id identifies this
    /// session generation for `invalidate`. `reused` is false
    /// only for the leader that just dialed.
    pub async fn get_or_dial<F, Fut>(&self, dial: F) -> Result<(u64, T, bool), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, CoreError>>,
    {
        // Held across the dial: followers park here and then
        // observe the leader's session (single-flight). If the
        // leader is cancelled or fails, the lock releases with
        // the pool still empty and a follower becomes leader.
        // The wait is bounded: a detour cycle re-entering the
        // same pool from inside the leader's dial would
        // otherwise deadlock with no dial timeout running.
        let mut inner = tokio::time::timeout(std::time::Duration::from_secs(60), self.inner.lock())
            .await
            .map_err(|_| common::msg("transport: pooled session establishment timeout"))?;
        if let Some((id, session)) = inner.as_ref() {
            return Ok((*id, session.clone(), true));
        }
        let session = dial().await?;
        let id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        *inner = Some((id, session.clone()));
        Ok((id, session, false))
    }

    /// Drop the pooled session if it is still generation `id`
    /// (a concurrent dial may already have replaced it).
    pub async fn invalidate(&self, id: u64) {
        let mut inner = self.inner.lock().await;
        if inner.as_ref().is_some_and(|(current, _)| *current == id) {
            *inner = None;
        }
    }
}

impl SessionPool<V2raySession> {
    /// InterfaceUpdated (network switch): drop the pooled
    /// session and close its connection — it rides the old
    /// network and would blackhole new streams. Sync and
    /// best-effort on the pool lock (held across an
    /// in-flight establishment dial); the engine also
    /// orphans this pool on reset (map drain), so a
    /// contended lock cannot make a later dial reuse it.
    /// Dropping the last h2 `SendRequest` closes that
    /// connection; QUIC needs the explicit close because
    /// stream handles may still hold the connection.
    pub fn reset_network(&self) {
        if let Ok(mut inner) = self.inner.try_lock() {
            // H2 sessions just drop with the taken value.
            if let Some((_, V2raySession::Quic { connection, .. })) = inner.take() {
                connection.close(0u32.into(), b"network switch");
            }
        }
    }
}

/// Stream-open failure classification: `conn_dead` means the
/// pooled session itself is unusable (h2/QUIC transport error
/// before a response) and the caller should invalidate it and
/// retry once on a fresh dial; a protocol-level rejection
/// (HTTP status) keeps the session.
pub struct OpenError {
    pub conn_dead: bool,
    pub error: CoreError,
}

impl OpenError {
    pub fn dead(error: CoreError) -> Self {
        Self {
            conn_dead: true,
            error,
        }
    }

    pub fn alive(error: CoreError) -> Self {
        Self {
            conn_dead: false,
            error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    #[tokio::test]
    async fn establishment_is_single_flighted() {
        let pool = Arc::new(SessionPool::<u32>::new());
        let dials = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let dials = dials.clone();
            handles.push(tokio::spawn(async move {
                pool.get_or_dial(|| async {
                    dials.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Ok(7u32)
                })
                .await
                .unwrap()
            }));
        }
        let mut leaders = 0;
        for handle in handles {
            let (_id, session, reused) = handle.await.unwrap();
            assert_eq!(session, 7);
            if !reused {
                leaders += 1;
            }
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1, "one dial for 8 callers");
        assert_eq!(leaders, 1);
    }

    #[tokio::test]
    async fn invalidate_only_drops_matching_generation() {
        let pool = SessionPool::<u32>::new();
        let (id, _, _) = pool.get_or_dial(|| async { Ok(1u32) }).await.unwrap();
        pool.invalidate(id + 999).await;
        let (same_id, session, reused) = pool.get_or_dial(|| async { Ok(2u32) }).await.unwrap();
        assert_eq!((same_id, session, reused), (id, 1, true));
        pool.invalidate(id).await;
        let (_new_id, session, reused) = pool.get_or_dial(|| async { Ok(2u32) }).await.unwrap();
        assert_eq!((session, reused), (2, false));
    }

    #[tokio::test]
    async fn pooled_grpc_streams_multiplex_over_one_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        // Echo handler: every Tun stream on the one h2
        // connection is served independently.
        let handler: super::super::H2StreamHandler = Arc::new(|mut stream, _source| {
            Box::pin(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        });
        let server = tokio::spawn(async move {
            let xff = common::XForwardedForOptions::default();
            super::super::grpc_serve(
                Box::pin(server_side),
                "127.0.0.1:12345".parse().unwrap(),
                &xff,
                "GunService",
                "",
                "",
                false,
                handler,
            )
            .await
        });
        let pool = V2rayPool::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let mut client_side = Some(client_side);
        let mut streams = Vec::new();
        for _ in 0..2 {
            let dials = dials.clone();
            let side = client_side.take();
            let (_id, session, _reused) = pool
                .get_or_dial(move || async move {
                    dials.fetch_add(1, Ordering::SeqCst);
                    let side = side.expect("only the leader dials");
                    let send = super::super::h2_client(Box::pin(side), "", "").await?;
                    Ok(V2raySession::H2(send))
                })
                .await
                .unwrap();
            let send = match session {
                V2raySession::H2(send) => send,
                V2raySession::Quic { .. } => unreachable!(),
            };
            streams.push(
                super::super::open_grpc_stream(send, "GunService", "example.com")
                    .await
                    .map_err(|e| e.error)
                    .unwrap(),
            );
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1, "one h2 connection");
        // Both streams echo independently over the shared conn.
        for (index, stream) in streams.iter_mut().enumerate() {
            let payload = format!("ping-{index}");
            stream.write_all(payload.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; payload.len()];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(buf, payload.as_bytes());
        }
        server.abort();
    }

    #[tokio::test]
    async fn failed_dial_leaves_pool_empty_for_retry() {
        let pool = SessionPool::<u32>::new();
        let err = pool
            .get_or_dial(|| async { Err::<u32, _>(common::msg("boom")) })
            .await;
        assert!(err.is_err());
        let (_id, session, reused) = pool.get_or_dial(|| async { Ok(3u32) }).await.unwrap();
        assert_eq!((session, reused), (3, false));
    }
}
