//! Exercise the public fallback with deterministic, non-socket streams.
use common::{counting_stream, relay_bidirectional, BoxStream};
use std::{
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{empty, join, sink, AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::timeout,
};

#[derive(Default)]
struct Trace {
    reads: Vec<usize>,
    paced: bool,
    waiting: Option<std::task::Waker>,
    data: Vec<u8>,
    flushed: Vec<usize>,
    flushing: bool,
    shutdown: bool,
}

struct Source {
    trace: Arc<Mutex<Trace>>,
    remaining: usize,
    chunk: usize,
    fail: bool,
}

impl AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.remaining.min(self.chunk).min(buf.remaining());
        let mut trace = self.trace.lock().unwrap();
        assert!(!trace.flushing, "read ahead during a pending flush");
        trace.reads.push(buf.remaining());
        if trace.paced && trace.flushed.last().copied().unwrap_or(0) < trace.data.len() {
            trace.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        drop(trace);
        if n == 0 && self.fail {
            return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        for (i, byte) in buf.initialize_unfilled_to(n).iter_mut().enumerate() {
            *byte = (self.remaining - i) as u8;
        }
        self.remaining -= n;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

enum Mode {
    Ready,
    Partial,
    Block(Arc<Notify>),
    Zero,
    WriteError,
    FlushError,
    ShutdownError,
}

struct Writer(Arc<Mutex<Trace>>, Mode);

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut t = self.0.lock().unwrap();
        assert!(!t.flushing, "wrote during a pending flush");
        let n = match self.1 {
            Mode::Zero => return Poll::Ready(Ok(0)),
            Mode::WriteError => return Poll::Ready(Err(ErrorKind::BrokenPipe.into())),
            Mode::Partial if t.flushed.last().copied().unwrap_or(0) != t.data.len() => {
                // No more space until the writer is flushed.
                return Poll::Pending;
            }
            Mode::Partial => data.len().min(3),
            _ => data.len(),
        };
        t.data.extend_from_slice(&data[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut t = self.0.lock().unwrap();
        match &self.1 {
            Mode::Block(started) => {
                started.notify_one();
                return Poll::Pending;
            }
            Mode::Partial if !t.flushing => {
                t.flushing = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Mode::FlushError => return Poll::Ready(Err(ErrorKind::InvalidData.into())),
            _ => {}
        }
        t.flushing = false;
        let n = t.data.len();
        t.flushed.push(n);
        if let Some(waker) = t.waiting.take() {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut t = self.0.lock().unwrap();
        assert!(!t.flushing);
        assert_eq!(
            t.flushed.last(),
            Some(&t.data.len()),
            "shutdown before flush"
        );
        assert!(!t.shutdown);
        t.shutdown = true;
        if matches!(self.1, Mode::ShutdownError) {
            return Poll::Ready(Err(ErrorKind::NotConnected.into()));
        }
        Poll::Ready(Ok(()))
    }
}

fn pair(
    remaining: usize,
    chunk: usize,
    fail: bool,
    mode: Mode,
) -> (BoxStream, BoxStream, Arc<Mutex<Trace>>) {
    let trace = Arc::new(Mutex::new(Trace::default()));
    let source = Source {
        trace: trace.clone(),
        remaining,
        chunk,
        fail,
    };
    let writer = Writer(trace.clone(), mode);
    (
        Box::pin(join(source, sink())),
        Box::pin(join(empty(), writer)),
        trace,
    )
}

#[tokio::test]
async fn ready_chunks_flush_in_eights_then_flush_tail_before_shutdown() {
    let (mut a, mut b, trace) = pair(19, 1, false, Mode::Ready);
    assert_eq!(relay_bidirectional(&mut a, &mut b).await.unwrap(), (19, 0));
    let t = trace.lock().unwrap();
    assert_eq!(t.flushed, [8, 16, 19]);
    assert!(t.shutdown);
}

#[tokio::test]
async fn busy_direction_grows_but_outstanding_bytes_stay_bounded() {
    const BATCH: usize = 512 * 1024;
    let total = 3 * BATCH + 17;
    let (mut a, mut b, trace) = pair(total, usize::MAX, false, Mode::Ready);
    assert_eq!(
        relay_bidirectional(&mut a, &mut b).await.unwrap(),
        (total as u64, 0)
    );
    let t = trace.lock().unwrap();
    // Batch 82: cold probe is 4 KiB, reads cap at 64 KiB (no 512 KiB slab);
    // the 512 KiB bound now applies only to the unflushed batch. First
    // flush is 4 KiB + 7 * 64 KiB, then full 8-chunk batches.
    assert_eq!(t.reads[0], 4 * 1024);
    assert!(t.reads[1..].iter().all(|&cap| cap == 64 * 1024));
    assert_eq!(t.reads.iter().max(), Some(&(64 * 1024)));
    assert_eq!(
        t.flushed,
        [
            BATCH - 60 * 1024,
            BATCH * 2 - 60 * 1024,
            BATCH * 3 - 60 * 1024,
            total
        ]
    );
    assert!(t
        .data
        .iter()
        .rev()
        .copied()
        .eq((1..=total).map(|n| n as u8)));
    assert!(t.shutdown);
}

#[tokio::test]
async fn stalled_source_flushes_each_request_without_growing() {
    const CHUNK: usize = 64 * 1024;
    let (mut a, mut b, trace) = pair(12 * CHUNK, CHUNK, false, Mode::Ready);
    trace.lock().unwrap().paced = true;
    let totals = timeout(Duration::from_secs(2), relay_bidirectional(&mut a, &mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(totals, ((12 * CHUNK) as u64, 0));
    let t = trace.lock().unwrap();
    // Batch 82: the cold 4 KiB probe flushes on its own when the source
    // stalls, then each paced 64 KiB chunk flushes before the next read;
    // read capacity never grows past 64 KiB.
    let mut expected = vec![4 * 1024];
    expected.extend((1..=11).map(|n| 4 * 1024 + n * CHUNK));
    expected.push(12 * CHUNK);
    assert_eq!(t.flushed, expected);
    assert_eq!(t.reads[0], 4 * 1024);
    assert!(t.reads[1..].iter().all(|&cap| cap == CHUNK));
    assert!(t.shutdown);
}

#[tokio::test]
async fn partial_write_and_pending_flush_preserve_suffix_and_counts() {
    let (mut a, b, trace) = pair(17, 17, false, Mode::Partial);
    let written = Arc::new(AtomicU64::new(0));
    let mut b = counting_stream(
        b,
        vec![written.clone()],
        vec![],
        Arc::default(),
        Arc::default(),
        None,
    );
    let totals = timeout(Duration::from_secs(2), relay_bidirectional(&mut a, &mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(totals, (17, 0));
    assert_eq!(written.load(Ordering::Relaxed), 17);
    let t = trace.lock().unwrap();
    assert_eq!(t.flushed, [3, 6, 9, 12, 15, 17]);
    assert_eq!(t.data, (1..=17).rev().collect::<Vec<u8>>());
    assert!(t.shutdown);
}

#[tokio::test]
async fn read_error_follows_the_last_accepted_bytes() {
    let (mut a, mut b, trace) = pair(5, 1, true, Mode::Ready);
    let error = relay_bidirectional(&mut a, &mut b).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    let t = trace.lock().unwrap();
    assert_eq!(t.flushed, [5]);
    assert!(!t.shutdown);
}

#[tokio::test]
async fn zero_write_and_writer_errors_propagate() {
    for (mode, kind) in [
        (Mode::Zero, ErrorKind::WriteZero),
        (Mode::WriteError, ErrorKind::BrokenPipe),
        (Mode::FlushError, ErrorKind::InvalidData),
        (Mode::ShutdownError, ErrorKind::NotConnected),
    ] {
        let (mut a, mut b, _) = pair(1, 1, false, mode);
        assert_eq!(
            relay_bidirectional(&mut a, &mut b)
                .await
                .unwrap_err()
                .kind(),
            kind
        );
    }
}

#[tokio::test]
async fn force_close_wakes_a_blocked_batch_without_read_ahead() {
    let started = Arc::new(Notify::new());
    let (mut a, b, trace) = pair(33, 1, false, Mode::Block(started.clone()));
    let closed = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let mut b = counting_stream(b, vec![], vec![], closed.clone(), notify.clone(), None);
    let relay = tokio::spawn(async move { relay_bidirectional(&mut a, &mut b).await });
    timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    closed.store(true, Ordering::SeqCst);
    notify.notify_waiters();
    let error = timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    let t = trace.lock().unwrap();
    assert_eq!(t.reads.len(), 8);
    assert_eq!(t.data.len(), 8);
    assert!(!t.shutdown);
}
