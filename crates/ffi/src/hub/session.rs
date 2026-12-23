#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

pub(crate) struct Session {
    pub(super) id: u64,
    outbox: Arc<Outbox>,
    topics: Mutex<HashSet<String>>,
    pub(super) inflight: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Dispatch threads currently running for this session
    /// (total, of which notifications). Reserved in
    /// `Hub::send` before spawning, so the thread count is
    /// bounded before the fact, not checked after spawn.
    dispatch: Mutex<(usize, usize)>,
    /// Status ticker generation: starting a ticker bumps
    /// it (replacing any previous ticker, E10), unwatched
    /// status bumps it again so the sleeping ticker exits
    /// without delivering.
    ticker_generation: AtomicU64,
    /// Optional service filter for event delivery (E11):
    /// when set, only events naming this service handle
    /// are delivered to the session. None = all services
    /// (the historical broadcast).
    service_filter: Mutex<Option<u64>>,
}

/// RAII dispatch slot: one per running dispatch thread.
pub(super) struct DispatchPermit {
    session: Arc<Session>,
    notification: bool,
}

impl Drop for DispatchPermit {
    fn drop(&mut self) {
        let mut dispatch = self
            .session
            .dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        dispatch.0 -= 1;
        if self.notification {
            dispatch.1 -= 1;
        }
        drop(dispatch);
        DISPATCH_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

static DISPATCH_THREADS: AtomicUsize = AtomicUsize::new(0);

use std::sync::atomic::AtomicUsize;

impl Session {
    /// Create a session and start its delivery thread, which
    /// takes sole ownership of `receiver`. `None` when the
    /// thread cannot be spawned (the receiver is dropped,
    /// running its release callback).
    pub(super) fn start(id: u64, mut receiver: Box<dyn Receiver>) -> Option<Arc<Session>> {
        let outbox = Outbox::new();
        let session = Arc::new(Session {
            id,
            outbox: outbox.clone(),
            topics: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            dispatch: Mutex::new((0, 0)),
            ticker_generation: AtomicU64::new(0),
            service_filter: Mutex::new(None),
        });
        let spawned = std::thread::Builder::new()
            .name(format!("sbffi-hub-deliver-{id}"))
            .spawn(move || loop {
                let Some(message) = outbox.next() else {
                    return;
                };
                // No lock is held here: the receiver may
                // reenter the hub, and however long it blocks,
                // only this session's queue waits. A panicking
                // receiver ends the session like a `false`
                // return instead of leaving a zombie queue.
                let delivered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    receiver.deliver(message)
                }));
                if !matches!(delivered, Ok(true)) {
                    outbox.shutdown();
                    hub().close(id);
                    return;
                }
            });
        match spawned {
            Ok(_) => Some(session),
            Err(_) => None,
        }
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.outbox.is_closed()
    }

    /// Queue one response/control message for delivery;
    /// never blocks on the receiver. `false` when the
    /// session is closed or its queue overflowed (which
    /// ends the session).
    pub(crate) fn deliver(&self, message: Vec<u8>) -> bool {
        self.outbox.enqueue(message)
    }

    /// Queue one event notification; dropped under
    /// backpressure instead of blocking or ending the
    /// session. `false` only when the session is closed.
    pub(crate) fn deliver_event(&self, message: Vec<u8>) -> bool {
        self.outbox.enqueue_event(message)
    }

    pub(super) fn shutdown(&self) {
        self.stop_ticker();
        self.outbox.shutdown();
    }

    /// Reserve one dispatch slot (per-session and global
    /// bounds). `None` = at a bound; the caller answers
    /// `unavailable` (request) or drops (notification)
    /// instead of spawning another thread.
    pub(super) fn try_acquire_dispatch(
        self: &Arc<Self>,
        notification: bool,
    ) -> Option<DispatchPermit> {
        {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            if dispatch.0 >= MAX_INFLIGHT
                || (notification && dispatch.1 >= MAX_NOTIFICATION_DISPATCH)
            {
                return None;
            }
            dispatch.0 += 1;
            if notification {
                dispatch.1 += 1;
            }
        }
        if DISPATCH_THREADS.fetch_add(1, Ordering::SeqCst) >= MAX_DISPATCH_THREADS {
            DISPATCH_THREADS.fetch_sub(1, Ordering::SeqCst);
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            dispatch.0 -= 1;
            if notification {
                dispatch.1 -= 1;
            }
            return None;
        }
        Some(DispatchPermit {
            session: self.clone(),
            notification,
        })
    }

    /// Claim the next status-ticker generation, retiring
    /// any ticker still running for this session.
    pub(crate) fn next_ticker_generation(&self) -> u64 {
        self.ticker_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn ticker_is_current(&self, generation: u64) -> bool {
        self.ticker_generation.load(Ordering::SeqCst) == generation
    }

    /// Retire the current status ticker, if any.
    pub(crate) fn stop_ticker(&self) {
        self.ticker_generation.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn topics(&self) -> Vec<String> {
        let mut topics: Vec<String> = self
            .topics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        topics.sort();
        topics
    }

    pub(crate) fn set_topics(&self, add: &[String], remove: &[String]) {
        let mut topics = self.topics.lock().unwrap_or_else(|e| e.into_inner());
        for topic in add {
            topics.insert(topic.clone());
        }
        for topic in remove {
            topics.remove(topic);
        }
    }

    pub(crate) fn wants(&self, topic: &str) -> bool {
        let topics = self.topics.lock().unwrap_or_else(|e| e.into_inner());
        topics.contains(topic) || topics.contains("*")
    }

    pub(crate) fn set_service_filter(&self, filter: Option<u64>) {
        *self
            .service_filter
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = filter;
    }

    pub(crate) fn service_filter(&self) -> Option<u64> {
        *self
            .service_filter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Topic subscription plus service filter (E11): a
    /// filtered session only receives events naming its
    /// service; events naming no service go only to
    /// unfiltered sessions.
    pub(crate) fn wants_event(&self, topic: &str, service: Option<u64>) -> bool {
        if !self.wants(topic) {
            return false;
        }
        match self.service_filter() {
            None => true,
            Some(filter) => service == Some(filter),
        }
    }
}
