//! Native macOS TUN only. Keep the bridge and host-fd wire formats separate.
//! Reference: sing-tun stack_go_io_darwin.go, internal/rawfile_darwin.
use super::*;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use tokio::sync::mpsc;

const LIMIT: usize = 64;
const HEAD: usize = 4;
const SMALL_FRAME: usize = 4096 - HEAD;
const IPV4: [u8; HEAD] = (libc::AF_INET as u32).to_be_bytes();
const IPV6: [u8; HEAD] = (libc::AF_INET6 as u32).to_be_bytes();

// Darwin's extended message ABI. Resolve once per pump, retaining a
// one-message path for systems or sockets without the extension.
#[repr(C)]
#[derive(Clone, Copy)]
struct Message {
    header: libc::msghdr,
    // sing-tun internal/rawfile_darwin.MsgHdrX reads the low 32 bits.
    // Keep the entire trailing word zero-initialized on 64-bit Darwin.
    bytes: libc::c_uint,
    #[cfg(target_pointer_width = "64")]
    reserved: libc::c_uint,
}

type BatchFn = unsafe extern "C" fn(RawFd, *mut Message, u32, i32) -> libc::ssize_t;

fn lookup(name: &std::ffi::CStr) -> Option<BatchFn> {
    // SAFETY: the only callers name the two Darwin batch functions with
    // this ABI. The system library is resident for the process lifetime.
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, BatchFn>(ptr) })
    }
}

fn unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::ENOTSUP | libc::EOPNOTSUPP)
    )
}

struct Device {
    file: File,
    wake: UnixStream,
    stopped: AtomicBool,
}

impl Device {
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn wait(&self, events: i16) -> bool {
        let mut fds = [
            libc::pollfd {
                fd: self.file.as_raw_fd(),
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        while !self.stopped() {
            // SAFETY: both descriptors stay owned during poll.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if n >= 0 {
                return fds[1].revents == 0 && fds[0].revents & events != 0;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        false
    }

    fn read_loop(&self, tx: common::inbound::DeviceIngress, mtu: usize) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        let mut multi = lookup(c"recvmsg_x");
        // One byte beyond the accepted frame makes oversize input
        // detectable even when recvmsg_x omits MSG_TRUNC.
        let width = mtu.clamp(1500, 65535) + HEAD + 1;
        let cap = LIMIT.min((1 << 20) / width);
        let mut slots = vec![0u8; width * cap];
        // SAFETY: null pointers and zero lengths describe empty headers.
        let mut headers = [unsafe { std::mem::zeroed::<Message>() }; LIMIT];
        let mut iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: width,
        }; LIMIT];
        for (entry, slot) in iov.iter_mut().zip(slots.chunks_exact_mut(width)) {
            entry.iov_base = slot.as_mut_ptr().cast();
        }
        let mut batch = Vec::with_capacity(cap);
        let mut want = 8;
        while !self.stopped() && !tx.is_closed() {
            let mut drained = false;
            while batch.len() < cap && !self.stopped() {
                let count = if multi.is_some() {
                    want.min(cap - batch.len())
                } else {
                    1
                };
                for i in 0..count {
                    // SAFETY: reset all fields, including output flags and
                    // control/name lengths, before every kernel call.
                    headers[i] = unsafe { std::mem::zeroed() };
                    headers[i].header.msg_iov = &mut iov[i];
                    headers[i].header.msg_iovlen = 1;
                }
                // SAFETY: distinct fixed-size slots, iovecs and headers live
                // through this call. No pointers escape to the stack queue.
                let rc = unsafe {
                    if let Some(recv) = multi {
                        recv(fd, headers.as_mut_ptr(), count as u32, libc::MSG_DONTWAIT)
                    } else {
                        let n = libc::recvmsg(fd, &mut headers[0].header, libc::MSG_DONTWAIT);
                        if n > 0 {
                            headers[0].bytes = n as libc::c_uint;
                            1
                        } else {
                            n
                        }
                    }
                };
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    match e.kind() {
                        io::ErrorKind::Interrupted => continue,
                        io::ErrorKind::WouldBlock => {
                            drained = true;
                            break;
                        }
                        _ if multi.is_some() && unsupported(&e) => {
                            multi = None;
                            continue;
                        }
                        _ => return Err(e),
                    }
                }
                if rc == 0 {
                    return Ok(());
                }
                let received = rc as usize;
                if received == count && count == want {
                    want = (want * 2).min(cap);
                } else if received * 2 < count {
                    want = (want / 2).max(8);
                }
                for (item, slot) in headers[..received].iter().zip(slots.chunks_exact(width)) {
                    let n = item.bytes as usize;
                    if item.header.msg_flags & libc::MSG_TRUNC == 0
                        && (HEAD + 1..width).contains(&n)
                        && matches!(slot[HEAD] >> 4, 4 | 6)
                    {
                        batch.push(slot[HEAD..n].to_vec());
                    }
                }
                // A short recvmsg_x is a snapshot, not EAGAIN. Like
                // processBurst, drain data already available before
                // waking the stack. Publish by half a full burst so the
                // first ACK need not wait for the whole receive window.
                if batch.is_empty() || batch.len() >= cap.div_ceil(2) {
                    break;
                }
            }
            if !tx.publish(&mut batch, &self.stopped) {
                break;
            }
            if drained && !self.wait(libc::POLLIN) {
                break;
            }
        }
        Ok(())
    }

    fn write_loop(&self, mut rx: mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        let mut multi = lookup(c"sendmsg_x");
        let mut batch = Vec::with_capacity(LIMIT);
        // SAFETY: zero is an empty msghdr and zero byte count.
        let mut headers = [unsafe { std::mem::zeroed::<Message>() }; LIMIT];
        let mut iov = [[libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 2]; LIMIT];
        while !self.stopped() && rx.blocking_recv_many(&mut batch, LIMIT) > 0 {
            let mut offset = 0;
            let mut limit = LIMIT;
            while offset < batch.len() && !self.stopped() {
                let pending = &batch[offset..];
                // Big frames consume scarce large clusters. Keep these out
                // of multi-message submissions, without reordering them.
                let count = if multi.is_some() {
                    pending
                        .iter()
                        .take(limit)
                        .take_while(|p| p.len() <= SMALL_FRAME)
                        .count()
                        .max(1)
                } else {
                    1
                };
                for (i, frame) in pending[..count].iter().enumerate() {
                    let af = if frame.first().is_some_and(|b| b >> 4 == 6) {
                        &IPV6
                    } else {
                        &IPV4
                    };
                    iov[i][0] = libc::iovec {
                        iov_base: af.as_ptr().cast_mut().cast(),
                        iov_len: HEAD,
                    };
                    iov[i][1] = libc::iovec {
                        iov_base: frame.as_ptr().cast_mut().cast(),
                        iov_len: frame.len(),
                    };
                    // SAFETY: clear kernel output before reusing a slot.
                    headers[i] = unsafe { std::mem::zeroed() };
                    headers[i].header.msg_iov = iov[i].as_mut_ptr();
                    headers[i].header.msg_iovlen = 2;
                }
                // SAFETY: send only reads these slices. Each message is
                // exactly one AF prefix and one complete IP packet.
                let rc = unsafe {
                    if count > 1 {
                        multi.unwrap()(fd, headers.as_mut_ptr(), count as u32, libc::MSG_DONTWAIT)
                    } else {
                        let n = libc::sendmsg(fd, &headers[0].header, libc::MSG_DONTWAIT);
                        if n >= 0 && n as usize != HEAD + pending[0].len() {
                            return Err(io::Error::from(io::ErrorKind::WriteZero));
                        }
                        if n > 0 {
                            1
                        } else {
                            n
                        }
                    }
                };
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if count > 1 && unsupported(&e) {
                        multi = None;
                        continue;
                    }
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::ENOBUFS)
                    {
                        limit = count.div_ceil(2);
                        if count == 1 {
                            // Buffer allocation pressure can persist even
                            // when the control socket reports writable.
                            thread::park_timeout(std::time::Duration::from_millis(1));
                        }
                        continue;
                    }
                    // No confirmed prefix on other errors. Do not replay a
                    // possibly partially delivered batch.
                    return Err(e);
                }
                let sent = rc as usize;
                if sent == 0 || sent > count {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                offset += sent;
            }
            batch.clear();
        }
        Ok(())
    }
}

struct Guard {
    device: Arc<Device>,
    wake: UnixStream,
    slot: Option<mpsc::OwnedPermit<Vec<u8>>>,
    pumps: Vec<JoinHandle<()>>,
    plan: PlatformPlan,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.device.stopped.store(true, Ordering::Release);
        let _ = self.wake.shutdown(std::net::Shutdown::Both);
        if let Some(slot) = self.slot.take() {
            slot.send(Vec::new());
        }
        for pump in self.pumps.drain(..) {
            pump.thread().unpark();
            let _ = pump.join();
        }
        // Still own the interface during route/address teardown.
        self.plan.teardown_best_effort();
    }
}

pub(super) fn start(
    file: File,
    mut plan: PlatformPlan,
    mtu: usize,
    tag: &str,
    bursts: Option<common::inbound::BurstTx>,
) -> Result<PacketChannel, CoreError> {
    // Also set the descriptor flag: a shutdown must never depend on
    // a particular kernel honoring the per-call nonblocking flag.
    let fd = file.as_raw_fd();
    // SAFETY: the device is owned here and neither pump is live yet.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(msg(format!(
            "tun inbound {tag}: nonblocking: {}",
            io::Error::last_os_error()
        )));
    }
    let (wake, stop) =
        UnixStream::pair().map_err(|e| msg(format!("tun inbound {tag}: wake pair: {e}")))?;
    let device = Arc::new(Device {
        file,
        wake,
        stopped: AtomicBool::new(false),
    });
    let (ingress, rx) = mpsc::channel(1024);
    let ingress = common::inbound::DeviceIngress::new(ingress, bursts);
    let (tx, egress) = mpsc::channel(1025);
    let slot = tx
        .clone()
        .try_reserve_owned()
        .map_err(|_| msg("tun: cannot reserve shutdown slot"))?;
    plan.apply_tun(&format!("tun inbound {tag}"))?;
    let mut guard = Guard {
        device: device.clone(),
        wake: stop,
        slot: Some(slot),
        pumps: Vec::new(),
        plan,
    };
    let reader = device.clone();
    guard.pumps.push(
        thread::Builder::new()
            .name("utun-rx".into())
            .spawn(move || {
                if let Err(e) = reader.read_loop(ingress, mtu) {
                    eprintln!("utun read failed: {e}");
                }
            })
            .map_err(|e| msg(format!("tun inbound {tag}: start reader: {e}")))?,
    );
    guard.pumps.push(
        thread::Builder::new()
            .name("utun-tx".into())
            .spawn(move || {
                if let Err(e) = device.write_loop(egress) {
                    eprintln!("utun write failed: {e}");
                }
            })
            .map_err(|e| msg(format!("tun inbound {tag}: start writer: {e}")))?,
    );
    Ok(PacketChannel {
        tx,
        rx,
        extra_queues: Vec::new(),
        memory_pressure: None,
        close_guard: Some(Box::new(guard)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    fn pair() -> (UnixDatagram, PacketChannel) {
        let (peer, tun) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let file = File::from(OwnedFd::from(tun));
        (
            peer,
            start(file, PlatformPlan::default(), 1500, "fixture", None).unwrap(),
        )
    }

    #[tokio::test]
    async fn burst_preserves_families_and_discards_truncated_input() {
        let (peer, mut channel) = pair();
        peer.send(&IPV4).unwrap();
        peer.send(&vec![0; 1505]).unwrap();
        // A valid-looking IP prefix must not mask truncation.
        let mut oversized = vec![0; 1506];
        oversized[..HEAD].copy_from_slice(&IPV4);
        oversized[HEAD] = 0x45;
        peer.send(&oversized).unwrap();
        for i in 0..8u8 {
            let (prefix, version) = if i % 2 == 0 {
                (IPV4, 0x45)
            } else {
                (IPV6, 0x60)
            };
            peer.send(&[prefix.as_slice(), &[version, i]].concat())
                .unwrap();
        }
        for i in 0..8u8 {
            let version = if i % 2 == 0 { 0x45 } else { 0x60 };
            let frame = tokio::time::timeout(Duration::from_secs(2), channel.rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame, [version, i]);
            channel.tx.try_send(frame).unwrap();
        }
        for i in 0..8u8 {
            let (prefix, version) = if i % 2 == 0 {
                (IPV4, 0x45)
            } else {
                (IPV6, 0x60)
            };
            let mut data = [0u8; 16];
            assert_eq!(peer.recv(&mut data).unwrap(), 6);
            assert_eq!(&data[..4], &prefix);
            assert_eq!(&data[4..6], &[version, i]);
        }
    }

    #[test]
    fn batched_reader_accepts_exact_mtu_and_rejects_one_extra_byte() {
        let (peer, tun) = UnixDatagram::pair().unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let file = File::from(OwnedFd::from(tun));
        let _host = start(file, PlatformPlan::default(), 1500, "fixture", Some(tx)).unwrap();
        let mut data = vec![0x45; 1505];
        data[..HEAD].copy_from_slice(&IPV4);
        peer.send(&data).unwrap();
        data.pop();
        peer.send(&data).unwrap();
        let (done, wait) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = done.send(rx.blocking_recv());
        });
        assert_eq!(
            wait.recv_timeout(Duration::from_secs(2)).unwrap().unwrap(),
            vec![data[HEAD..].to_vec()]
        );
    }

    #[test]
    fn stop_wakes_idle_reader_and_reserved_writer() {
        let (_peer, mut channel) = pair();
        let tx = channel.tx.clone();
        let _permits = tx.try_reserve_many(tx.capacity()).unwrap();
        let guard = channel.close_guard.take().unwrap();
        let (done, wait) = std::sync::mpsc::channel();
        thread::spawn(move || {
            drop(guard);
            done.send(()).unwrap();
        });
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(tx.is_closed());
        assert!(channel.rx.is_closed());
    }
}
