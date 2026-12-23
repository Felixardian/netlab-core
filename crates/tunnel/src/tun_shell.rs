//! TUN inbound thin shell: `start_tun*` lifecycle entry
//! points, the [`TunHandle`] wrapper, and the host fd
//! packet channel, delegating to the tunnel stack
//! (`crate::tun` + `tun_dispatch` + `tun_system`).
//! Moved from proto (Builder convergence B10) so proto
//! no longer depends on tunnel; box `singbox::tun`
//! re-exports this module unchanged.

use adapter::{DialContext, PacketChannel};
use common::TunOptions;
use common::{msg, CoreError};
use net::packet_io::{SlabPool, PACKET_BATCH_SIZE};
use std::sync::Arc;
use tokio::sync::mpsc;

pub use crate::tun::TunStats;
pub use common::dns_servfail;

pub use adapter::PacketChannel as TunPacketChannel;

/// Set `O_NONBLOCK` on `fd`; returns whether the fd is
/// nonblocking afterwards. File status flags are shared
/// across `dup`, so this also affects the host's original
/// handle — the host hands the fd over for the kernel's
/// exclusive packet IO (libbox-style: the Go runtime likewise
/// puts the TUN fd into nonblocking mode for its poller),
/// and the writer pump already handles `WouldBlock` by
/// waiting for `POLLOUT`. If the flag cannot be set the
/// reader falls back to one blocking read per poll.
fn set_nonblocking(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: fcntl on a valid fd; F_GETFL/F_SETFL take no
    // pointer arguments.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return false;
        }
        if flags & libc::O_NONBLOCK != 0 {
            return true;
        }
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
    }
}

/// Self-pipe used to wake the pump threads out of an
/// indefinite `poll` when the packet channel goes away, so
/// an idle TUN costs no periodic wakeups. The read end is
/// only ever polled, never drained (level-triggered: once
/// the guard writes, every poll returns immediately and the
/// pumps check channel closure and exit).
fn wake_pipe() -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), CoreError> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds is a valid two-element array for pipe().
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(msg(format!(
            "tun: wake pipe: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: pipe() returned two owned fds.
    let read = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    for fd in [&read, &write] {
        use std::os::fd::AsRawFd;
        set_nonblocking(fd.as_raw_fd());
        // SAFETY: fcntl F_SETFD with an integer flag.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok((read, write))
}

/// Channel close guard: dropping it (stack task end/abort,
/// or the host channel dropped before start) wakes both
/// pump threads so they exit immediately, closing the
/// kernel's dup of the TUN fd. The shared flag matters as
/// much as the wake pipe: spawned flow/UDP/DNS tasks can
/// hold clones of the egress sender long after the stack
/// task is aborted, so a writer waiting for every sender
/// to drop (blocking_recv) kept its dup — and with it the
/// Android VPN interface and status-bar icon — alive for
/// the whole speed test / session lifetime after stop.
struct WakeGuard {
    write: std::os::fd::OwnedFd,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for WakeGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        let byte = [1u8; 1];
        // SAFETY: write end is owned and nonblocking; a full
        // pipe (already woken) just errors, which is fine.
        unsafe {
            libc::write(
                self.write.as_raw_fd(),
                byte.as_ptr() as *const libc::c_void,
                1,
            )
        };
    }
}

/// Borrowed-fd contract: the host keeps ownership of `fd`
/// (Android VpnService ParcelFileDescriptor, closed by the
/// host on stop); the kernel dups it and owns only the dup.
/// Initialization failure is an error, never a disconnected
/// channel masquerading as success.
///
/// Data-plane scheduling: the fd is put in nonblocking mode
/// and the reader burst-drains up to `PACKET_BATCH_SIZE`
/// packets per poll into slab-pooled read buffers (one
/// exact-size allocation per packet handed to the stack,
/// the 64 KiB read buffer itself is reused); the writer
/// batch-drains the egress channel and reorders each batch
/// control-first (common::egress_schedule) so ACKs are not stuck
/// behind a bulk burst already queued in the channel. Both
/// pumps sleep indefinitely when idle (wake pipe on channel
/// close; the reader only arms a timer while its slab pool
/// holds buffers above the low-water mark to trim).
pub fn packet_channel_from_fd(fd: std::os::fd::RawFd) -> Result<PacketChannel, CoreError> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    let (mut host, kernel) = PacketChannel::pair();
    let PacketChannel {
        tx,
        mut rx,
        extra_queues: _,
        memory_pressure: _,
        close_guard: _,
    } = kernel;
    // Dup first: the host keeps its own handle (Android
    // VpnService ParcelFileDescriptor, closed by the host on
    // stop) while the kernel owns only this dup. Adopting the
    // caller's fd number meant both sides closed the same
    // number (double-close / fd-reuse hazard) and the VPN
    // interface lived until every dup closed anyway.
    // SAFETY: fd is a valid TUN fd for the call.
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(msg(format!(
            "tun: dup host fd {fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: dup_fd is owned by us.
    let read_half = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let mut write_half = read_half
        .try_clone()
        .map_err(|e| msg(format!("tun: clone host fd: {e}")))?;
    let nonblocking = set_nonblocking(read_half.as_raw_fd());
    let (wake_read, wake_write) = wake_pipe()?;
    // SAFETY: wake_read is a valid fd; dup gives the writer
    // its own handle to poll.
    let wake_read_writer = unsafe { libc::dup(wake_read.as_raw_fd()) };
    if wake_read_writer < 0 {
        return Err(msg(format!(
            "tun: dup wake pipe: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: wake_read_writer is owned by us.
    let wake_read_writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(wake_read_writer) };
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.close_guard = Some(Box::new(WakeGuard {
        write: wake_write,
        closed: closed.clone(),
    }));
    let reader_closed = closed.clone();
    std::thread::spawn(move || {
        let profile = netstack::tcp_engine::BufferProfile::platform_default().params();
        let mut slab = SlabPool::new(profile.slab_pool_low_water);
        let mut last_read = std::time::Instant::now();
        // After a wake with the channel not yet observed
        // closed (teardown race), fall back to a short poll
        // cadence instead of spinning on the level-triggered
        // wake pipe.
        let mut wake_fallback = false;
        'outer: loop {
            if reader_closed.load(std::sync::atomic::Ordering::SeqCst) || tx.is_closed() {
                break;
            }
            // Idle buffer release (profile readBufferIdle) is
            // the only reason to wake on a timer, and only
            // while the pool holds buffers worth trimming.
            let timeout_ms = if wake_fallback {
                200
            } else if slab.pooled() > slab.low_water() {
                let idle = std::time::Duration::from_millis(profile.read_buffer_idle_ms);
                idle.saturating_sub(last_read.elapsed())
                    .as_millis()
                    .min(i32::MAX as u128) as i32
            } else {
                -1
            };
            let mut pfds = [
                libc::pollfd {
                    fd: read_half.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: pfds are valid pollfds for owned fds.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                // Idle trim timer.
                if last_read.elapsed()
                    >= std::time::Duration::from_millis(profile.read_buffer_idle_ms)
                {
                    slab.trim_idle(false);
                }
                continue;
            }
            if pfds[1].revents & libc::POLLIN != 0 {
                if reader_closed.load(std::sync::atomic::Ordering::SeqCst) || tx.is_closed() {
                    break;
                }
                wake_fallback = true;
                if pfds[0].revents & libc::POLLIN == 0 {
                    continue;
                }
            }
            if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                && pfds[0].revents & libc::POLLIN == 0
            {
                break;
            }
            if pfds[0].revents & libc::POLLIN == 0 {
                continue;
            }
            // Burst: fd is nonblocking, drain until EAGAIN or
            // the batch cap. A fd that could not be made
            // nonblocking gets one read per poll (the read
            // itself may block until a packet arrives, as
            // before).
            let burst = if nonblocking { PACKET_BATCH_SIZE } else { 1 };
            for _ in 0..burst {
                let mut slot = slab.acquire(65535);
                let capacity = slot.capacity();
                // SAFETY: spare capacity is valid for
                // `capacity` bytes; the kernel writes at most
                // that many.
                let rc = unsafe {
                    libc::read(
                        read_half.as_raw_fd(),
                        slot.as_mut_ptr() as *mut libc::c_void,
                        capacity,
                    )
                };
                if rc < 0 {
                    let error = std::io::Error::last_os_error();
                    slab.release(slot, false);
                    match error.kind() {
                        std::io::ErrorKind::WouldBlock => break,
                        std::io::ErrorKind::Interrupted => continue,
                        _ => break 'outer,
                    }
                } else if rc == 0 {
                    slab.release(slot, false);
                    break 'outer;
                } else {
                    last_read = std::time::Instant::now();
                    // SAFETY: read filled rc bytes of the spare
                    // capacity.
                    unsafe { slot.set_len(rc as usize) };
                    // Exact-size packet for the stack; the
                    // 64 KiB read slot goes back to the pool.
                    let mut packet = slot.to_vec();
                    slab.release(slot, false);
                    // Backpressure without an unbounded block:
                    // a full channel retries briefly, but stop
                    // (guard dropped) must close read_half at
                    // once instead of waiting for the stack to
                    // drain a queue nobody will read.
                    loop {
                        match tx.try_send(packet) {
                            Ok(()) => break,
                            Err(mpsc::error::TrySendError::Closed(_)) => break 'outer,
                            Err(mpsc::error::TrySendError::Full(returned)) => {
                                if reader_closed.load(std::sync::atomic::Ordering::SeqCst) {
                                    break 'outer;
                                }
                                packet = returned;
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                        }
                    }
                }
            }
        }
        // Dropping read_half closes the kernel's dup of the VPN
        // fd; the host closes its original separately.
    });
    // Egress forwarder: blocking_recv on the tokio channel
    // returns None only when EVERY sender clone drops, and
    // spawned flow/UDP/DNS tasks hold clones past stack
    // abort. The forwarder holds no fd; the writer below
    // owns write_half and exits on the guard's closed flag
    // (recv_timeout wakes instantly on a packet, so egress
    // latency is unchanged; the timeout only bounds how
    // long stop waits for the dup to close).
    let (egress_tx, egress_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        while let Some(packet) = rx.blocking_recv() {
            if egress_tx.send(packet).is_err() {
                break;
            }
        }
    });
    let writer_closed = closed.clone();
    std::thread::spawn(move || {
        // Batch drain: one wakeup writes up to
        // PACKET_BATCH_SIZE queued packets, reordered
        // control-first (common::egress_schedule) so a pure ACK
        // queued behind bulk data in the channel is written
        // first. The host fd has no virtio header (Android
        // VpnService / desktop fd handed over by the host),
        // so each packet is still one write — writev would
        // merge them into a single packet. GSO/GRO applies to
        // the Linux-owned TUN in platform::linux_tun, as
        // upstream enables it only without a platform
        // interface.
        // A single oversized packet (EMSGSIZE) drops alone;
        // it must not kill the writer thread and with it the
        // whole egress path silently. Other errors (fd gone)
        // still end the pump.
        // WouldBlock/Interrupted is NOT success: the packet was
        // not written. Keep it and wait for writability
        // (poll POLLOUT, woken by the close pipe), retrying
        // until written, the fd dies, or the host channel
        // closes. Only EMSGSIZE drops the single oversized
        // packet.
        let write_packet = |write_half: &mut std::fs::File, packet: &[u8]| -> bool {
            loop {
                if writer_closed.load(std::sync::atomic::Ordering::SeqCst) {
                    return false;
                }
                match write_half.write_all(packet) {
                    Ok(()) => return true,
                    Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => return true,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        if writer_closed.load(std::sync::atomic::Ordering::SeqCst) {
                            return false;
                        }
                        let mut pfds = [
                            libc::pollfd {
                                fd: write_half.as_raw_fd(),
                                events: libc::POLLOUT,
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: wake_read_writer.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        ];
                        // SAFETY: pfds valid for owned fds.
                        // Indefinite wait: writability or
                        // channel close (wake pipe) ends it.
                        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                        if rc < 0
                            && std::io::Error::last_os_error().kind()
                                != std::io::ErrorKind::Interrupted
                        {
                            return false;
                        }
                        if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                            return false;
                        }
                        if pfds[1].revents & libc::POLLIN != 0
                            && writer_closed.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
        };
        'outer: loop {
            if writer_closed.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let first = match egress_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok(packet) => packet,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let mut batch = vec![first];
            while batch.len() < PACKET_BATCH_SIZE {
                match egress_rx.try_recv() {
                    Ok(packet) => batch.push(packet),
                    Err(_) => break,
                }
            }
            for packet in common::egress_schedule::reorder_batch(batch) {
                if !write_packet(&mut write_half, &packet) {
                    break 'outer;
                }
            }
        }
        // Dropping write_half closes the kernel's dup even
        // while sender clones live on in spawned tasks.
    });
    Ok(host)
}

/// Running TUN inbound handle (proto lifecycle shell over
/// the tunnel stack handle; stats/shutdown semantics are
/// the tunnel handle's, unchanged).
pub struct TunHandle {
    inner: crate::tun::TunHandle,
}

impl TunHandle {
    pub fn stats(&self) -> TunStats {
        self.inner.stats()
    }

    pub async fn shutdown(self) {
        self.inner.shutdown().await;
    }
}

impl From<crate::tun::TunHandle> for TunHandle {
    fn from(inner: crate::tun::TunHandle) -> Self {
        Self { inner }
    }
}

/// Start one tun inbound on a host-provided packet channel
/// (official: `protocol/tun/inbound.go` Start with platform
/// interface already opened by the host).
pub async fn start_tun(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
) -> Result<TunHandle, CoreError> {
    Ok(
        crate::tun::start_tun_stack(engine, tag, options, channel, false, &[])
            .await?
            .into(),
    )
}

/// Start one tun inbound whose host platform already applied the
/// host-owned fields (libbox `OpenTun` contract: the full
/// `TunOptions` were delivered to the host, which owns
/// auto_route/strict_route/package filters/http_proxy/native DNS).
/// Kernel-unimplemented fields still error explicitly.
pub async fn start_tun_host_applied(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
) -> Result<TunHandle, CoreError> {
    Ok(
        crate::tun::start_tun_stack(engine, tag, options, channel, true, &[])
            .await?
            .into(),
    )
}

/// Like [`start_tun_host_applied`], plus the platform declares
/// which kernel-unimplemented fields it applied itself inside
/// `open_tun` ([`adapter::TunPlatform::handled_fields`], e.g.
/// Linux netns/multi_queue/auto_redirect).
pub async fn start_tun_platform_applied(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
    handled_fields: &[&str],
) -> Result<TunHandle, CoreError> {
    Ok(
        crate::tun::start_tun_stack(engine, tag, options, channel, true, handled_fields)
            .await?
            .into(),
    )
}

#[cfg(test)]
mod fd_tests {
    #[test]
    fn fd_reader_exits_and_closes_fd_after_host_channel_drops() {
        use std::os::fd::AsRawFd;
        // Idle socketpair end as a stand-in TUN fd: no packet
        // ever arrives, so a blocking-read reader would leak.
        // Host keeps ownership of its fd (kernel dups it);
        // both sides close their own handle.
        let (peer, kernel_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let host = super::packet_channel_from_fd(kernel_end.as_raw_fd()).unwrap();
        drop(host);
        drop(kernel_end);
        // Dropping the host channel fires the wake guard;
        // the reader exits its indefinite poll and drops its
        // fd; the peer then observes EOF on write side
        // shutdown check via a read timeout returning 0/error
        // once both kernel halves are gone. Writer thread exits
        // when host tx drops, reader when host rx drops.
        peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut peer = peer;
        let mut buf = [0u8; 1];
        use std::io::Read;
        match peer.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("unexpected {n} bytes from idle fd channel"),
            Err(error) => panic!("fd not closed after host drop: {error}"),
        }
    }

    #[test]
    fn fd_reader_burst_drains_queued_packets_and_sets_nonblocking() {
        use std::os::fd::{AsRawFd, FromRawFd};
        // Datagram socketpair as a stand-in TUN fd (packet
        // boundaries preserved, unlike the stream pair).
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: socketpair fills the two-element array.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: both fds are owned by us.
        let peer = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fds[0]) };
        let kernel_end = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
        let mut host = super::packet_channel_from_fd(kernel_end.as_raw_fd()).unwrap();
        // The kernel puts the handed-over fd in nonblocking
        // mode for burst reads (shared file status flags).
        // SAFETY: fcntl F_GETFL on a valid fd.
        let flags = unsafe { libc::fcntl(kernel_end.as_raw_fd(), libc::F_GETFL) };
        assert!(flags & libc::O_NONBLOCK != 0, "fd is nonblocking");
        // Queue a full burst before the reader drains it;
        // every packet must arrive, in order, intact.
        for i in 0..32u8 {
            peer.send(&[i; 100]).unwrap();
        }
        for i in 0..32u8 {
            let packet = host.rx.blocking_recv().expect("burst packet delivered");
            assert_eq!(packet, vec![i; 100]);
        }
        // Dropping the host channel wakes the idle pumps via
        // the close guard; the kernel dup closes instead of
        // the reader polling forever. A datagram peer gets
        // no recv EOF on close, so observe it via send:
        // once the other end is gone, send is refused.
        drop(host);
        drop(kernel_end);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while peer.send(&[0u8; 1]).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "fd not closed after host drop (reader leaked)"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn fd_writer_closes_despite_live_sender_clone() {
        use std::os::fd::AsRawFd;
        // Spawned flow/UDP tasks hold egress sender clones
        // past stack abort; the writer must still close its
        // dup on guard drop or the VPN interface/icon
        // outlives stop (speed-test stop regression).
        let (peer, kernel_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let host = super::packet_channel_from_fd(kernel_end.as_raw_fd()).unwrap();
        let _sender_clone = host.tx.clone();
        drop(host);
        drop(kernel_end);
        peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut peer = peer;
        let mut buf = [0u8; 1];
        use std::io::Read;
        match peer.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("unexpected {n} bytes from idle fd channel"),
            Err(error) => panic!("writer dup not closed with live sender clone: {error}"),
        }
    }

    #[test]
    fn fd_channel_init_failure_is_error_not_disconnected_channel() {
        assert!(super::packet_channel_from_fd(-1).is_err());
    }
}
