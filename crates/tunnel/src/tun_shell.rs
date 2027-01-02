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

use std::sync::Arc;

pub use crate::tun::TunStats;
pub use common::dns_servfail;

pub use adapter::PacketChannel as TunPacketChannel;

/// Set `O_NONBLOCK` on `fd`; returns whether the fd is
/// nonblocking afterwards. File status flags are shared
/// across `dup`, so this also affects the host's original
/// handle — the host hands the fd over for the kernel's
/// exclusive packet IO (libbox-style: the Go runtime likewise
/// puts the TUN fd into nonblocking mode for its poller),
/// and the writer drops a frame on `WouldBlock`.
/// If the flag cannot be set the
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
    reader: std::thread::Thread,
    write: std::os::fd::OwnedFd,
    writer_wake: Option<tokio::sync::mpsc::OwnedPermit<Vec<u8>>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for WakeGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.reader.unpark();
        // A sender can reserve every free slot without sending a
        // frame. Our private slot always wakes the blocking receiver.
        if let Some(slot) = self.writer_wake.take() {
            slot.send(Vec::new());
        }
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
/// and the reader drains up to one profile burst per turn
/// into a reusable scratch buffer (one
/// exact-size allocation per packet handed to the stack,
/// the 64 KiB read buffer itself is reused); the writer
/// batch-drains the egress channel and reorders each batch
/// control-first (common::egress_schedule) so ACKs are not stuck
/// behind a bulk burst already queued in the channel. Both
/// pumps sleep indefinitely when idle (pipe and queue wake on
/// close). Full bursts continue without re-polling the fd.
pub fn packet_channel_from_fd(fd: std::os::fd::RawFd) -> Result<PacketChannel, CoreError> {
    packet_channel_from_fd_batched(fd, None)
}

/// Internal stack path. The caller still owns the fd, and device
/// framing is unchanged. Only the reader-to-engine handoff is batched.
pub fn packet_channel_from_fd_batched(
    fd: std::os::fd::RawFd,
    bursts: Option<common::inbound::BurstTx>,
) -> Result<PacketChannel, CoreError> {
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
    let tx = common::inbound::DeviceIngress::new(tx, bursts);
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
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_wake = host
        .tx
        .clone()
        .try_reserve_owned()
        .map_err(|_| msg("tun: cannot reserve writer shutdown slot"))?;
    let reader_closed = closed.clone();
    let limit = netstack::tcp_engine::BufferProfile::platform_default()
        .params()
        .read_batch;
    let reader = std::thread::Builder::new().name("sb-tun-read".into());
    let reader = reader.spawn(move || {
        // On Android the host may have only a single read batch in
        // flight. Publish up to half a batch before draining the rest
        // so the stack can process it concurrently with the fd reader.
        let burst = if !nonblocking {
            1
        } else if cfg!(target_os = "android") {
            limit.div_ceil(2)
        } else {
            limit
        };
        let mut slot = vec![0u8; 65575]; // 40 + 65535 max IPv6 packet
        let mut batch = Vec::with_capacity(burst);
        let mut ready = false;
        loop {
            if reader_closed.load(std::sync::atomic::Ordering::Acquire) || tx.is_closed() {
                break;
            }
            if !ready {
                let timeout_ms = -1;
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
                // The guard is the sole writer. Readability and hangup
                // both mean permanent shutdown, including a coalesced wake.
                if pfds[1].revents != 0 {
                    break;
                }
                if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                    && pfds[0].revents & libc::POLLIN == 0
                {
                    break;
                }
                if pfds[0].revents & libc::POLLIN == 0 {
                    continue;
                }
            }
            let mut end = false;
            let mut bytes = 0;
            // Nonblocking TUN fds retain packet boundaries. Accumulate
            // before publishing so syscall gaps cannot split every ACK turn.
            while batch.len() < burst && bytes < 1024 * 1024 {
                // SAFETY: one live descriptor and one writable slot.
                let rc = unsafe {
                    libc::read(read_half.as_raw_fd(), slot.as_mut_ptr().cast(), slot.len())
                };
                if rc > 0 {
                    bytes += rc as usize;
                    common::power::tun_packet(&slot[..rc as usize], true);
                    batch.push(slot[..rc as usize].to_vec());
                    continue;
                }
                if rc < 0 {
                    match std::io::Error::last_os_error().kind() {
                        std::io::ErrorKind::WouldBlock => break,
                        std::io::ErrorKind::Interrupted => continue,
                        _ => {}
                    }
                }
                end = true;
                break;
            }
            // After a productive read, publication itself can take
            // long enough for the next packet to arrive. Try once
            // before polling. An empty turn always goes back to poll.
            ready = nonblocking
                && (!batch.is_empty() && cfg!(target_os = "android")
                    || batch.len() == burst
                    || bytes >= 1024 * 1024);
            if !tx.publish(&mut batch, &reader_closed) || end {
                break;
            }
        }
        // Dropping read_half closes the kernel's dup of the VPN
        // fd; the host closes its original separately.
    });
    let reader = reader.map_err(|e| msg(format!("tun: spawn reader: {e}")))?;
    host.close_guard = Some(Box::new(WakeGuard {
        reader: reader.thread().clone(),
        write: wake_write,
        writer_wake: Some(writer_wake),
        closed: closed.clone(),
    }));
    // A single bounded queue carries frames to the writer. On stop
    // the guard wakes recv_many directly, even with live flow clones.
    // The closed flag is checked before processing any wake sentinel.
    let writer_closed = closed.clone();
    let writer = std::thread::Builder::new().name("sb-tun-write".into());
    let writer = writer.spawn(move || {
        // Batch drain: one wakeup writes up to
        // one profile burst of queued packets, reordered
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
        // Synchronous write, official sing-tun semantics:
        // one write per frame; WouldBlock (backlog full)
        // drops the frame and keeps the batch going
        // (errGoFrameDropped), never waits for POLLOUT.
        // EMSGSIZE drops the oversized packet; Interrupted
        // retries once; other errors end the pump.
        let write_packet = |write_half: &mut std::fs::File, packet: &[u8]| -> bool {
            if writer_closed.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            for _ in 0..2 {
                match write_half.write(packet) {
                    Ok(n) => {
                        if n == packet.len() {
                            common::power::tun_packet(packet, false);
                        } else {
                            common::power::TUN_WRITE_DROPPED.inc();
                        }
                        return true;
                    }
                    Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                        common::power::TUN_WRITE_DROPPED.inc();
                        return true;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        common::power::TUN_WRITE_DROPPED.inc();
                        return true;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
            true
        };
        let mut batch = Vec::with_capacity(limit);
        'outer: loop {
            if writer_closed.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            if rx.blocking_recv_many(&mut batch, limit) == 0
                || writer_closed.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            batch = common::egress_schedule::reorder_batch(batch);
            for packet in batch.drain(..) {
                if !write_packet(&mut write_half, &packet) {
                    break 'outer;
                }
            }
        }
        // Dropping write_half closes the kernel's dup even
        // while sender clones live on in spawned tasks.
    });
    writer.map_err(|e| msg(format!("tun: spawn writer: {e}")))?;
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
    #[tokio::test]
    async fn borrowed_fd_preserves_multiple_bursts_and_reverse_packets() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::Duration;
        let (peer, kernel) = UnixDatagram::pair().unwrap();
        let mut host = super::packet_channel_from_fd(kernel.as_raw_fd()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for block in 0..12u8 {
            for index in 0..12u8 {
                peer.send(&[0x45, block, index]).unwrap();
            }
            for index in 0..12u8 {
                let frame = tokio::time::timeout(Duration::from_secs(2), host.rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(frame, [0x45, block, index]);
                host.tx.try_send(frame).unwrap();
            }
            for index in 0..12u8 {
                let mut data = [0u8; 10];
                assert_eq!(peer.recv(&mut data).unwrap(), 3);
                assert_eq!(&data[..3], &[0x45, block, index]);
            }
        }
    }

    #[test]
    fn full_burst_reservation_cancels_without_a_free_slot() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        tx.try_send(vec![1]).unwrap();
        let closed = Arc::new(AtomicBool::new(false));
        let stop = closed.clone();
        let (done, wait) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || {
            let mut batch = vec![vec![2]; 4];
            let ok = common::inbound::publish_packet_burst(&tx, &mut batch, &stop);
            done.send((ok, batch.len())).unwrap();
        });
        closed.store(true, Ordering::Release);
        sender.thread().unpark();
        assert_eq!(
            wait.recv_timeout(std::time::Duration::from_secs(2))
                .unwrap(),
            (false, 4)
        );
        sender.join().unwrap();
        assert_eq!(rx.blocking_recv().unwrap(), vec![1]);
        assert!(rx.blocking_recv().is_none());
    }

    #[test]
    fn fd_reader_exits_and_closes_fd_after_host_channel_drops() {
        use std::os::fd::AsRawFd;
        // Idle socketpair end as a stand-in TUN fd: no packet
        // ever arrives, so a blocking-read reader would leak.
        // Host keeps ownership of its fd (kernel dups it);
        // both sides close their own handle.
        let (peer, kernel_end) = std::os::unix::net::UnixStream::pair().unwrap();
        // Set SO_RCVTIMEO while both ends are live. Darwin may
        // reject setsockopt once the reader and writer have exited.
        peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let host = super::packet_channel_from_fd(kernel_end.as_raw_fd()).unwrap();
        drop(host);
        drop(kernel_end);
        // Dropping the host channel fires the wake guard;
        // the reader exits its indefinite poll and drops its
        // fd; the peer then observes EOF on write side
        // shutdown check via a read timeout returning 0/error
        // once both kernel halves are gone. Writer thread exits
        // when host tx drops, reader when host rx drops.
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
        peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let host = super::packet_channel_from_fd(kernel_end.as_raw_fd()).unwrap();
        let sender_clone = host.tx.clone();
        // No queued messages, but no capacity for try_send either.
        // Keep the permits and the sender alive through the EOF check.
        let _held = sender_clone
            .try_reserve_many(sender_clone.capacity())
            .unwrap();
        assert_eq!(sender_clone.capacity(), 0);
        drop(host);
        drop(kernel_end);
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
    fn idle_writer_wakes_for_egress_and_stops_with_live_senders() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::Duration;
        let (peer, kernel) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let host = super::packet_channel_from_fd(kernel.as_raw_fd()).unwrap();
        let clone = host.tx.clone();
        for n in [7, 8] {
            host.tx.blocking_send(vec![n; 16]).unwrap();
            let mut data = [0; 32];
            assert_eq!(peer.recv(&mut data).unwrap(), 16);
            assert_eq!(&data[..16], &[n; 16]);
        }
        drop(host);
        // The host retains ownership of its original descriptor.
        drop(clone);
        kernel.send(b"owned").unwrap();
        let mut data = [0; 8];
        assert_eq!(peer.recv(&mut data).unwrap(), 5);
        assert_eq!(&data[..5], b"owned");
    }

    #[test]
    fn fd_channel_init_failure_is_error_not_disconnected_channel() {
        assert!(super::packet_channel_from_fd(-1).is_err());
    }

    #[test]
    fn blocking_send_exits_when_tun_receiver_closes() {
        // The fd reader uses the same bounded-channel state wait
        // as the Linux TUN pump. A full queue must wake with an
        // error when the stack drops its receiver, rather than
        // leaving a thread parked during shutdown.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(vec![1]).unwrap();
        let worker = std::thread::spawn(move || tx.blocking_send(vec![2]));
        drop(rx);
        assert!(worker.join().unwrap().is_err());
    }
}
