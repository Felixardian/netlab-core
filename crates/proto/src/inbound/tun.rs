//! TUN inbound thin shell (Phase 3f,
//! docs/architecture-phase3-audit.md §5.2): inbound
//! lifecycle/registration entry points stay in proto —
//! `start_tun*`, the [`TunHandle`] wrapper, and the host
//! fd packet channel — while judge/dispatch/NAT and the
//! userspace stack live in `crates/tunnel`
//! (`tunnel::tun` + `tunnel::tun_dispatch` +
//! `tunnel::tun_system`). The shell delegates start to
//! the tunnel stack and re-exports its stats/SERVFAIL
//! surface so existing `proto::inbound::tun::*` paths
//! (box `singbox::tun`, ffi) are unchanged.

use adapter::{DialContext, PacketChannel};
use common::{msg, CoreError};
use net::packet_io::PACKET_BATCH_SIZE;
use option::TunOptions;
use std::sync::Arc;
use tokio::sync::mpsc;

pub use tunnel::tun::{dns_servfail, TunStats};

pub use adapter::PacketChannel as TunPacketChannel;

/// Borrowed-fd contract: the host keeps ownership of `fd`
/// (Android VpnService ParcelFileDescriptor, closed by the
/// host on stop); the kernel dups it and owns only the dup.
/// Initialization failure is an error, never a disconnected
/// channel masquerading as success.
pub fn packet_channel_from_fd(fd: std::os::fd::RawFd) -> Result<PacketChannel, CoreError> {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    let (host, kernel) = PacketChannel::pair();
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
    let mut read_half = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let mut write_half = read_half
        .try_clone()
        .map_err(|e| msg(format!("tun: clone host fd: {e}")))?;
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        let mut buf = vec![0u8; 65535];
        // Poll with a timeout instead of one blocking read: on
        // stop the tun task is aborted and the host channel ends
        // drop, but a reader blocked in read() on an idle VPN fd
        // never noticed, leaking the thread and keeping the dup
        // fd (and thus the VPN interface) alive across every
        // reload/restart. tx.is_closed() is the stop signal.
        loop {
            if tx.is_closed() {
                break;
            }
            let mut pfd = libc::pollfd {
                fd: read_half.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a valid pollfd for the owned fd.
            let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                && pfd.revents & libc::POLLIN == 0
            {
                break;
            }
            match read_half.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        // Dropping read_half closes the kernel's dup of the VPN
        // fd; the host closes its original separately.
    });
    std::thread::spawn(move || {
        // Batch drain: one wakeup writes up to
        // PACKET_BATCH_SIZE queued packets. The host fd has
        // no virtio header (Android VpnService / desktop fd
        // handed over by the host), so each packet is still
        // one write — writev would merge them into a single
        // packet. GSO/GRO applies to the Linux-owned TUN in
        // platform::linux_tun, as upstream enables it only
        // without a platform interface.
        // A single oversized packet (EMSGSIZE) drops alone;
        // it must not kill the writer thread and with it the
        // whole egress path silently. Other errors (fd gone)
        // still end the pump.
        // WouldBlock/Interrupted is NOT success: the packet was
        // not written. Keep it and wait for writability
        // (poll POLLOUT), retrying until written, the fd dies,
        // or the host channel closes. Only EMSGSIZE drops the
        // single oversized packet.
        let write_packet =
            |write_half: &mut std::fs::File, packet: &[u8], rx: &mpsc::Receiver<Vec<u8>>| -> bool {
                use std::os::fd::AsRawFd;
                loop {
                    match write_half.write_all(packet) {
                        Ok(()) => return true,
                        Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => return true,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            if rx.is_closed() {
                                return false;
                            }
                            let mut pfd = libc::pollfd {
                                fd: write_half.as_raw_fd(),
                                events: libc::POLLOUT,
                                revents: 0,
                            };
                            // SAFETY: pfd valid for owned fd.
                            let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
                            if rc < 0
                                && std::io::Error::last_os_error().kind()
                                    != std::io::ErrorKind::Interrupted
                            {
                                return false;
                            }
                            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                                return false;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            };
        'outer: while let Some(packet) = rx.blocking_recv() {
            if !write_packet(&mut write_half, &packet, &rx) {
                break;
            }
            for _ in 1..PACKET_BATCH_SIZE {
                match rx.try_recv() {
                    Ok(packet) => {
                        if !write_packet(&mut write_half, &packet, &rx) {
                            break 'outer;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });
    Ok(host)
}

/// Running TUN inbound handle (proto lifecycle shell over
/// the tunnel stack handle; stats/shutdown semantics are
/// the tunnel handle's, unchanged).
pub struct TunHandle {
    inner: tunnel::tun::TunHandle,
}

impl TunHandle {
    pub fn stats(&self) -> TunStats {
        self.inner.stats()
    }

    pub async fn shutdown(self) {
        self.inner.shutdown().await;
    }
}

impl From<tunnel::tun::TunHandle> for TunHandle {
    fn from(inner: tunnel::tun::TunHandle) -> Self {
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
        tunnel::tun::start_tun_stack(engine, tag, options, channel, false, &[])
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
        tunnel::tun::start_tun_stack(engine, tag, options, channel, true, &[])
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
        tunnel::tun::start_tun_stack(engine, tag, options, channel, true, handled_fields)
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
        // Reader polls tx.is_closed() every 200ms, then drops
        // its fd; the peer then observes EOF on write side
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
    fn fd_channel_init_failure_is_error_not_disconnected_channel() {
        assert!(super::packet_channel_from_fd(-1).is_err());
    }
}
