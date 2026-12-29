#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

// ---------------------------------------------------------------------
// Handle registry: services and tasks are named by u64 ids on
// the hub; the C shim resolves its raw pointers through the
// same registry, so destroy can wait for in-flight calls to
// drain instead of freeing under them (the drain the JNI
// layer used to do per handle).
//
// Ownership and concurrency rules (binding):
// - Between `register_handle` and `retire_handle` the
//   registry is the sole owner of the pointer. The host
//   holds only the id (hub) or the raw pointer as a borrowed
//   token (shim); it never frees the pointee itself.
// - `acquire_handle` either takes an in-flight slot before
//   retire marks the entry retired — retire then waits for
//   that slot's guard to drop — or it fails. Checking
//   `retired` and incrementing `in_flight` happen under the
//   entry state lock, the same lock retire marks `retired`
//   under, so there is no window where retire can observe a
//   zero count while an acquisition is still landing.
// - Exactly one `retire_handle` call claims destruction
//   (removing the id from the registry); it marks the entry
//   retired, waits for the in-flight count to drain to
//   zero, and returns the pointer. Only that caller frees
//   the pointee, exactly once. Every later acquire/retire
//   on the id fails, so a second destroy cannot double-free.
// - Re-registering a pointer that is still registered (the
//   address was reused) supersedes the old entry: the old
//   id stops acquiring and can no longer retire/free, while
//   guards already held on it still drain normally.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HandleKind {
    Service,
    WarpTask,
    HttpTask,
    RuleSetUpdateTask,
}

struct HandleState {
    in_flight: usize,
    retired: bool,
}

struct HandleEntry {
    ptr: usize,
    kind: HandleKind,
    state: Mutex<HandleState>,
    drained: Condvar,
}

impl HandleEntry {
    fn mark_retired(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).retired = true;
    }
}

pub(crate) struct InFlightGuard(Arc<HandleEntry>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_flight -= 1;
        if state.in_flight == 0 {
            self.0.drained.notify_all();
        }
    }
}

struct Registry {
    by_id: HashMap<u64, Arc<HandleEntry>>,
    by_ptr: HashMap<usize, u64>,
    next: u64,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            by_id: HashMap::new(),
            by_ptr: HashMap::new(),
            next: 0,
        })
    })
}

/// Reserve the next handle id without registering it:
/// nothing can acquire or retire a reserved id. Creators
/// that must finish wiring the object (event sink, hub
/// handle) before anyone can reach it reserve first,
/// wire, then `register_handle_with_id` (E12) — the old
/// order registered first, so a guessed sequential id
/// could start the service before its sink was installed
/// and its logs were lost for that engine generation.
pub(crate) fn reserve_handle_id() -> u64 {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    registry.next += 1;
    registry.next
}

#[cfg(test)]
pub(crate) fn register_handle(ptr: usize, kind: HandleKind) -> u64 {
    let id = reserve_handle_id();
    register_handle_with_id(ptr, kind, id);
    id
}

pub(crate) fn register_handle_with_id(ptr: usize, kind: HandleKind, id: u64) {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old_id) = registry.by_ptr.get(&ptr).copied() {
        if let Some(old) = registry.by_id.remove(&old_id) {
            old.mark_retired();
        }
    }
    if let Some(old) = registry.by_id.remove(&id) {
        old.mark_retired();
    }
    registry.by_id.insert(
        id,
        Arc::new(HandleEntry {
            ptr,
            kind,
            state: Mutex::new(HandleState {
                in_flight: 0,
                retired: false,
            }),
            drained: Condvar::new(),
        }),
    );
    registry.by_ptr.insert(ptr, id);
}

fn handle_id_of_ptr(ptr: usize) -> Option<u64> {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_ptr
        .get(&ptr)
        .copied()
}

/// Acquire an in-flight slot on a handle id. `None` = unknown
/// id, wrong kind, or already retired for destroy. While the
/// guard lives, retire cannot return, so the pointer stays
/// valid for the whole call.
pub(crate) fn acquire_handle(id: u64, kind: HandleKind) -> Option<(usize, InFlightGuard)> {
    let entry = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_id
        .get(&id)
        .cloned()?;
    if entry.kind != kind {
        return None;
    }
    let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    if state.retired {
        return None;
    }
    state.in_flight += 1;
    drop(state);
    Some((entry.ptr, InFlightGuard(entry)))
}

/// Same, resolved from a raw pointer (C shim path). The
/// pointer is only a lookup token: unknown, retired, or
/// wrong-kind pointers acquire nothing.
pub(crate) fn acquire_handle_ptr(ptr: usize, kind: HandleKind) -> Option<InFlightGuard> {
    let id = handle_id_of_ptr(ptr)?;
    let (acquired, guard) = acquire_handle(id, kind)?;
    if acquired != ptr {
        return None;
    }
    Some(guard)
}

/// Same, resolved from a raw pointer (C shim destroy). An
/// unknown, already-destroyed, or wrong-kind pointer
/// retires nothing and must not be freed by the caller.
pub(crate) fn retire_handle_ptr(ptr: usize, kind: HandleKind) -> Option<usize> {
    let id = handle_id_of_ptr(ptr)?;
    let retired = retire_handle(id, kind)?;
    if retired != ptr {
        return None;
    }
    Some(retired)
}

/// Retire a handle for destroy: claim destruction, refuse
/// new acquisitions, then wait for in-flight calls to drain.
/// Returns the pointer the caller must free (exactly once),
/// or `None` for an unknown id / wrong kind / a handle
/// another destroy already claimed.
pub(crate) fn retire_handle(id: u64, kind: HandleKind) -> Option<usize> {
    let entry = {
        let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
        let entry = registry.by_id.get(&id)?.clone();
        if entry.kind != kind {
            return None;
        }
        registry.by_id.remove(&id);
        if registry.by_ptr.get(&entry.ptr) == Some(&id) {
            registry.by_ptr.remove(&entry.ptr);
        }
        entry
    };
    let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    state.retired = true;
    let start = std::time::Instant::now();
    let initial = state.in_flight;
    while state.in_flight > 0 {
        // A deadline can trigger diagnostics, never early reclamation.
        let (next, timeout) = entry
            .drained
            .wait_timeout(state, std::time::Duration::from_secs(30))
            .unwrap_or_else(|e| e.into_inner());
        state = next;
        if timeout.timed_out() && state.in_flight > 0 {
            let count = state.in_flight;
            drop(state);
            eprintln!(
                "sing-box ffi: retiring {kind:?} in_flight={count} wait_ms={}",
                start.elapsed().as_millis()
            );
            state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        }
    }
    drop(state);
    if kind == HandleKind::Service {
        eprintln!(
            "sing-box ffi: retired service initial_in_flight={initial} wait_ms={}",
            start.elapsed().as_millis()
        );
    }
    Some(entry.ptr)
}

// ---------------------------------------------------------------------

/// The raw pointer behind a handle id, for the C shim
/// returning `SbService*` / task pointers to legacy hosts.
pub(crate) fn handle_ptr(id: u64) -> Option<usize> {
    let entry = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_id
        .get(&id)
        .cloned()?;
    if entry
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retired
    {
        return None;
    }
    Some(entry.ptr)
}

#[cfg(test)]
mod handle_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;

    /// Ownership rule: once `retire_handle` returns, the
    /// caller may free the pointer, so no acquisition may
    /// succeed (or still be held) after that point. Hammer
    /// acquire from many threads while retiring: an
    /// acquisition that observes the retired flag while
    /// holding its guard proves retire returned under it.
    #[test]
    fn acquire_never_succeeds_after_retire_returns() {
        for round in 0..200u32 {
            let ptr = Box::into_raw(Box::new(round)) as usize;
            let id = register_handle(ptr, HandleKind::HttpTask);
            let retired = Arc::new(AtomicBool::new(false));
            let violation = Arc::new(AtomicBool::new(false));
            let barrier = Arc::new(Barrier::new(17));
            let mut threads = Vec::new();
            for _ in 0..16 {
                let retired = retired.clone();
                let violation = violation.clone();
                let barrier = barrier.clone();
                threads.push(std::thread::spawn(move || {
                    barrier.wait();
                    while let Some((acquired, _guard)) = acquire_handle(id, HandleKind::HttpTask) {
                        assert_eq!(acquired, ptr);
                        // Retire cannot return while this
                        // guard is held, so the flag must
                        // stay clear for the whole hold.
                        for _ in 0..2000 {
                            if retired.load(Ordering::SeqCst) {
                                violation.store(true, Ordering::SeqCst);
                                break;
                            }
                            std::hint::spin_loop();
                        }
                    }
                }));
            }
            barrier.wait();
            std::thread::sleep(std::time::Duration::from_micros(200));
            let freed = retire_handle(id, HandleKind::HttpTask);
            retired.store(true, Ordering::SeqCst);
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(freed, Some(ptr), "round {round}");
            // SAFETY: retired above and every guard dropped.
            drop(unsafe { Box::from_raw(ptr as *mut u32) });
            assert!(
                !violation.load(Ordering::SeqCst),
                "round {round}: acquisition held after retire returned (UAF window)"
            );
        }
    }

    #[test]
    fn retire_waits_for_guards_and_claims_destroy_once() {
        let ptr = Box::into_raw(Box::new(7u32)) as usize;
        let id = register_handle(ptr, HandleKind::Service);
        // Wrong kind neither acquires nor retires.
        assert!(acquire_handle(id, HandleKind::HttpTask).is_none());
        assert!(retire_handle(id, HandleKind::HttpTask).is_none());
        let (acquired, guard) = acquire_handle(id, HandleKind::Service).unwrap();
        assert_eq!(acquired, ptr);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let retirer = std::thread::spawn(move || {
            let freed = retire_handle(id, HandleKind::Service);
            done_tx.send(freed).unwrap();
        });
        // Retire must not return (and so the pointer must not
        // be freed) while the guard is held.
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "retire returned while a guard was held"
        );
        drop(guard);
        assert_eq!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            Some(ptr)
        );
        retirer.join().unwrap();
        // Destroy is claimed exactly once; later acquire and
        // retire both fail instead of touching freed memory.
        assert!(acquire_handle(id, HandleKind::Service).is_none());
        assert!(retire_handle(id, HandleKind::Service).is_none());
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }

    /// E12: a reserved id is unreachable until the creator
    /// finishes wiring and registers it.
    #[test]
    fn reserved_id_is_unreachable_until_registered() {
        let ptr = Box::into_raw(Box::new(11u32)) as usize;
        let id = reserve_handle_id();
        assert!(
            acquire_handle(id, HandleKind::Service).is_none(),
            "reserved id must not be acquirable"
        );
        assert!(
            retire_handle(id, HandleKind::Service).is_none(),
            "reserved id must not be retirable"
        );
        register_handle_with_id(ptr, HandleKind::Service, id);
        let (acquired, guard) = acquire_handle(id, HandleKind::Service).unwrap();
        assert_eq!(acquired, ptr);
        drop(guard);
        assert_eq!(retire_handle(id, HandleKind::Service), Some(ptr));
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }

    #[test]
    fn reregistering_a_pointer_supersedes_the_old_id() {
        let ptr = Box::into_raw(Box::new(9u32)) as usize;
        let old_id = register_handle(ptr, HandleKind::HttpTask);
        let new_id = register_handle(ptr, HandleKind::HttpTask);
        assert_ne!(old_id, new_id);
        assert!(acquire_handle(old_id, HandleKind::HttpTask).is_none());
        assert!(retire_handle(old_id, HandleKind::HttpTask).is_none());
        let (acquired, guard) = acquire_handle(new_id, HandleKind::HttpTask).unwrap();
        assert_eq!(acquired, ptr);
        drop(guard);
        assert_eq!(retire_handle(new_id, HandleKind::HttpTask), Some(ptr));
        // SAFETY: retired above and every guard dropped.
        drop(unsafe { Box::from_raw(ptr as *mut u32) });
    }
}
