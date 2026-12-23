#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

#[cfg(unix)]
static ADOPTED_FDS: OnceLock<Mutex<HashMap<u64, Arc<std::os::fd::OwnedFd>>>> = OnceLock::new();
#[cfg(unix)]
static NEXT_FD_HANDLE: AtomicU64 = AtomicU64::new(0);
/// Most adopted descriptors waiting for `tun.adoptFd`;
/// past the bound `adopt_fd` refuses (and closes) the
/// descriptor instead of leaking fds without limit (E17).
#[cfg(unix)]
pub(crate) const MAX_ADOPTED_FDS: usize = 64;

#[cfg(unix)]
fn adopted_fds() -> &'static Mutex<HashMap<u64, Arc<std::os::fd::OwnedFd>>> {
    ADOPTED_FDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take ownership of a TUN descriptor the host opened; the
/// returned handle is named by `tun.adoptFd`. Ownership
/// moves to the kernel: the descriptor is closed when the
/// service it was adopted into is destroyed, when released
/// with `tun.releaseFd`, or when refused here (0 return).
/// A descriptor number that is already adopted is refused
/// WITHOUT closing: the host passed the same fd twice and
/// closing would kill the first adoption (and possibly a
/// reused fd).
#[cfg(unix)]
pub fn adopt_fd(fd: std::os::fd::OwnedFd) -> u64 {
    use std::os::fd::AsRawFd;
    // Validate the number is a live descriptor (E22): an
    // already-closed fd adopted as-is would later close
    // whatever reused the number. Refused WITHOUT closing,
    // like the duplicate case. fcntl(F_GETFD) is the
    // cheapest liveness probe; libc is not a direct ffi
    // dependency, so declare it.
    unsafe extern "C" {
        #[link_name = "fcntl"]
        fn libc_fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    const F_GETFD: i32 = 1;
    // SAFETY: fcntl with F_GETFD takes no extra argument
    // and only queries descriptor flags.
    if unsafe { libc_fcntl(fd.as_raw_fd(), F_GETFD) } < 0 {
        std::mem::forget(fd);
        return 0;
    }
    let mut adopted = adopted_fds().lock().unwrap_or_else(|e| e.into_inner());
    if adopted
        .values()
        .any(|held| held.as_raw_fd() == fd.as_raw_fd())
    {
        std::mem::forget(fd);
        return 0;
    }
    if adopted.len() >= MAX_ADOPTED_FDS {
        drop(adopted);
        drop(fd);
        return 0;
    }
    let id = NEXT_FD_HANDLE.fetch_add(1, Ordering::Relaxed) + 1;
    adopted.insert(id, Arc::new(fd));
    id
}

#[cfg(unix)]
pub(crate) fn take_adopted_fd(id: u64) -> Option<Arc<std::os::fd::OwnedFd>> {
    adopted_fds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
}

/// Put a taken descriptor back (tun.adoptFd validation
/// failed): the host can retry with a correct tag or
/// release it, instead of the fd vanishing into a service
/// that will never use it.
#[cfg(unix)]
pub(crate) fn restore_adopted_fd(id: u64, fd: Arc<std::os::fd::OwnedFd>) {
    adopted_fds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, fd);
}

/// Release a pending adopted descriptor, closing it.
/// `false` = unknown handle.
#[cfg(unix)]
pub(crate) fn release_adopted_fd(id: u64) -> bool {
    take_adopted_fd(id).is_some()
}
