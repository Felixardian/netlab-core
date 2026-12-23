#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

/// One session's outgoing queue. The session's delivery
/// thread is the sole owner of the receiver and the only
/// thread that calls it; everyone else only enqueues here,
/// so no lock is ever held across a host callback and a
/// slow receiver blocks only its own queue.
pub(super) struct Outbox {
    state: Mutex<OutboxState>,
    ready: Condvar,
}

pub(super) struct OutboxState {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
}

impl Outbox {
    pub(super) fn new() -> Arc<Outbox> {
        Arc::new(Outbox {
            state: Mutex::new(OutboxState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                closed: false,
            }),
            ready: Condvar::new(),
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Enqueue a response/control message. `false` = the
    /// session is closed, or the queue is full and the
    /// session has been ended rather than dropping a
    /// response silently or blocking the sender.
    pub(super) fn enqueue(&self, message: Vec<u8>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return false;
        }
        if state.queue.len() >= MAX_OUTBOX_MESSAGES
            || state.queued_bytes + message.len() > MAX_OUTBOX_BYTES
        {
            state.closed = true;
            state.queue.clear();
            state.queued_bytes = 0;
            self.ready.notify_all();
            return false;
        }
        state.queued_bytes += message.len();
        state.queue.push_back(message);
        self.ready.notify_one();
        true
    }

    /// Enqueue an event notification. Events are lossy under
    /// backpressure: past the bound the event is dropped and
    /// the session stays alive. `false` only when closed.
    pub(super) fn enqueue_event(&self, message: Vec<u8>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return false;
        }
        if state.queue.len() < MAX_OUTBOX_MESSAGES
            && state.queued_bytes + message.len() <= MAX_OUTBOX_BYTES
        {
            state.queued_bytes += message.len();
            state.queue.push_back(message);
            self.ready.notify_one();
        }
        true
    }

    /// End the session: queued messages are discarded, the
    /// delivery thread exits after any delivery already in
    /// progress, and the receiver (with its release callback)
    /// is dropped on that thread.
    pub(super) fn shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.queue.clear();
        state.queued_bytes = 0;
        self.ready.notify_all();
    }

    /// Next message for the delivery thread, or `None` once
    /// the session is closed and the queue discarded.
    pub(super) fn next(&self) -> Option<Vec<u8>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.closed {
                return None;
            }
            if let Some(message) = state.queue.pop_front() {
                state.queued_bytes -= message.len();
                return Some(message);
            }
            state = self.ready.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

#[cfg(test)]
mod outbox_tests {
    use super::*;
    use std::sync::mpsc::channel;

    struct Blocked {
        entered: std::sync::mpsc::Sender<()>,
        unblock: Mutex<std::sync::mpsc::Receiver<()>>,
        dropped: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Receiver for Blocked {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.seen.lock().unwrap().push(message);
            let _ = self.entered.send(());
            let _ = self.unblock.lock().unwrap().recv();
            true
        }
    }

    impl Drop for Blocked {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !check() {
            assert!(std::time::Instant::now() < deadline, "timeout: {what}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn slow_receiver_events_drop_and_response_overflow_ends_session() {
        let (entered_tx, entered) = channel::<()>();
        let (unblock_tx, unblock_rx) = channel::<()>();
        let dropped = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let session = Session::start(
            u64::MAX - 1,
            Box::new(Blocked {
                entered: entered_tx,
                unblock: Mutex::new(unblock_rx),
                dropped: dropped.clone(),
                seen: seen.clone(),
            }),
        )
        .unwrap();
        // First message occupies the delivery thread.
        assert!(session.deliver(b"first".to_vec()));
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        // Fill the queue with events: enqueue never blocks,
        // events past the bound drop, session stays alive.
        for _ in 0..MAX_OUTBOX_MESSAGES + 100 {
            assert!(session.deliver_event(b"event".to_vec()));
        }
        assert!(!session.is_closed());
        // A response that cannot queue ends the session
        // explicitly instead of blocking or dropping silently.
        assert!(!session.deliver(b"response".to_vec()));
        assert!(session.is_closed());
        assert!(!session.deliver_event(b"event".to_vec()));
        // Release the blocked delivery: the queue was
        // discarded, the receiver is dropped (release runs).
        let _ = unblock_tx.send(());
        wait_until("receiver dropped", || dropped.load(Ordering::SeqCst));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    struct Gone(Arc<AtomicBool>);

    impl Receiver for Gone {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            false
        }
    }

    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct Panics(Arc<AtomicBool>);

    impl Receiver for Panics {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            panic!("receiver boom");
        }
    }

    impl Drop for Panics {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn receiver_false_or_panic_ends_session_and_drops_receiver() {
        let gone_dropped = Arc::new(AtomicBool::new(false));
        let panic_dropped = Arc::new(AtomicBool::new(false));
        let receivers: Vec<Box<dyn Receiver>> = vec![
            Box::new(Gone(gone_dropped.clone())),
            Box::new(Panics(panic_dropped.clone())),
        ];
        for (index, receiver) in receivers.into_iter().enumerate() {
            let session = Session::start(u64::MAX - 2 - index as u64, receiver).unwrap();
            assert!(session.deliver(b"hello".to_vec()));
            wait_until("session closed by receiver", || session.is_closed());
            assert!(!session.deliver(b"again".to_vec()));
        }
        wait_until("gone receiver dropped", || {
            gone_dropped.load(Ordering::SeqCst)
        });
        wait_until("panicking receiver dropped", || {
            panic_dropped.load(Ordering::SeqCst)
        });
    }

    struct Accept;

    impl Receiver for Accept {
        fn deliver(&mut self, _message: Vec<u8>) -> bool {
            true
        }
    }

    /// E8: sending on a session whose outbox already shut
    /// down (receiver gone / overflow) must return false so
    /// the host reopens, instead of accepting the message,
    /// running dispatch, and dropping the response — which
    /// left the host waiter hanging with no signal.
    #[test]
    fn send_to_closed_session_returns_false() {
        let hub = Hub {
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
        };
        let id = hub.open(Box::new(Accept));
        assert_ne!(id, 0);
        let session = hub.session(id).expect("session registered");
        session.shutdown();
        assert!(
            !hub.send(
                id,
                br#"{"jsonrpc":"2.0","id":1,"method":"core.version","params":{}}"#
            ),
            "send to closed session must refuse"
        );
        assert!(hub.session(id).is_none(), "closed session unregistered");
    }
}
