//! UDP batch receive + offload capability latches.
//!
//! Receive side counterpart of the sendmmsg/UDP_SEGMENT
//! batch writer in [`crate::socket`]: on Linux/Android one
//! `recvmmsg` drains up to [`UDP_BATCH_MAX`] queued
//! datagrams per syscall, with `UDP_GRO` coalescing enabled
//! per socket and aggregates split back into the original
//! datagrams before delivery, so callers observe exactly
//! the datagram stream a per-packet `recv_from` loop would
//! produce (same order, sources and boundaries). Other
//! platforms — and Linux/Android kernels that reject
//! `recvmmsg` — fall back to a non-blocking single-datagram
//! drain with identical semantics.
//!
//! Capability probing is latched: a `UDP_GRO` setsockopt or
//! a `recvmmsg`/`UDP_SEGMENT` rejection is remembered
//! (per receive state / process-wide for GSO) and never
//! re-probed per batch. Transient errors (EMSGSIZE,
//! ENOBUFS, ENOMEM, EIO, EPERM) fall back for that batch
//! only and do not latch, since they describe the path or
//! momentary pressure, not kernel capability.
//!
//! Buffers are reused: receive slots are allocated once
//! (capacity only, never zero-initialised per packet) and
//! payloads are copied out exact-size, so queued datagrams
//! no longer pin a 64 KiB-capacity `Vec` each.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

/// Datagrams per `recvmmsg`/`sendmmsg` syscall.
pub const UDP_BATCH_MAX: usize = 32;

/// Receive slot capacity: the largest UDP datagram
/// (65507 payload) and a full GRO aggregate (64 KiB) both
/// fit, so batching never truncates what a 65535-byte
/// single receive would have delivered.
const SLOT_CAPACITY: usize = 65536;

const LATCH_UNKNOWN: u8 = 0;
const LATCH_ON: u8 = 1;
const LATCH_OFF: u8 = 2;

/// One-shot capability latch: unknown until first probed
/// or first rejected, then on/off forever. Concurrent
/// probes are benign (the underlying setsockopt/syscall
/// attempt is idempotent); the point is that a rejection
/// is never retried batch after batch.
#[derive(Debug)]
pub struct CapabilityLatch {
    state: AtomicU8,
}

impl CapabilityLatch {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_UNKNOWN),
        }
    }

    pub fn is_on(&self) -> bool {
        self.state.load(Ordering::Relaxed) == LATCH_ON
    }

    pub fn is_off(&self) -> bool {
        self.state.load(Ordering::Relaxed) == LATCH_OFF
    }

    pub fn mark_on(&self) {
        self.state.store(LATCH_ON, Ordering::Relaxed);
    }

    pub fn mark_off(&self) {
        self.state.store(LATCH_OFF, Ordering::Relaxed);
    }

    /// Run `probe` only while the capability is unknown;
    /// afterwards return the latched result without
    /// re-probing.
    pub fn probe(&self, probe: impl FnOnce() -> bool) -> bool {
        match self.state.load(Ordering::Relaxed) {
            LATCH_ON => true,
            LATCH_OFF => false,
            _ => {
                let supported = probe();
                if supported {
                    self.mark_on();
                } else {
                    self.mark_off();
                }
                supported
            }
        }
    }
}

impl Default for CapabilityLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Errnos that mean "this kernel/socket does not support
/// the offload" (as opposed to transient path/pressure
/// errors). EINVAL is included: our grouping/segment
/// parameters are already clamped to kernel limits, so an
/// EINVAL on UDP_SEGMENT/UDP_GRO/recvmmsg is a capability
/// rejection (notably older Android kernels).
pub fn is_capability_rejection(errno: Option<i32>) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        matches!(
            errno,
            Some(libc::ENOPROTOOPT)
                | Some(libc::EOPNOTSUPP)
                | Some(libc::ENOSYS)
                | Some(libc::EINVAL)
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = errno;
        false
    }
}

/// Process-wide UDP_SEGMENT (GSO) latch, shared by the
/// sendmmsg batch writer and the QUIC segmented sender:
/// GSO support is a kernel property, so one capability
/// rejection disables probing everywhere. Plain
/// sendmmsg/single sends deliver identical datagrams.
static GSO_LATCH: CapabilityLatch = CapabilityLatch::new();

pub fn udp_gso_latched_off() -> bool {
    GSO_LATCH.is_off()
}

/// Record the outcome of a GSO attempt: success latches
/// on, a capability rejection latches off, anything else
/// (transient) leaves the latch untouched.
pub fn record_udp_gso_result(result: &io::Result<()>) {
    match result {
        Ok(()) => GSO_LATCH.mark_on(),
        Err(error) if is_capability_rejection(error.raw_os_error()) => GSO_LATCH.mark_off(),
        Err(_) => {}
    }
}

/// Split a GRO aggregate of `len` bytes with segment size
/// `segment` into the original datagram ranges. A zero or
/// oversize segment means the datagram was not coalesced.
pub fn gro_segment_ranges(len: usize, segment: usize) -> Vec<(usize, usize)> {
    if segment == 0 || segment >= len {
        return vec![(0, len)];
    }
    let mut ranges = Vec::with_capacity(len.div_ceil(segment));
    let mut start = 0;
    while start < len {
        let end = (start + segment).min(len);
        ranges.push((start, end));
        start = end;
    }
    ranges
}

/// Reusable batch-receive state for one UDP socket.
/// Slots grow lazily to the largest batch actually seen
/// (bounded by [`UDP_BATCH_MAX`]) and are then reused for
/// the life of the state; the GRO and recvmmsg latches
/// are per state, i.e. per socket in every caller.
#[derive(Debug)]
pub struct UdpRecvBatch {
    slots: Vec<Vec<u8>>,
    batch_latch: CapabilityLatch,
    gro_latch: CapabilityLatch,
    /// fd the GRO latch was probed on; a different fd
    /// resets the latch so a state never carries one
    /// socket's GRO result onto another.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    gro_fd: i32,
}

impl Default for UdpRecvBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpRecvBatch {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            batch_latch: CapabilityLatch::new(),
            gro_latch: CapabilityLatch::new(),
            gro_fd: -1,
        }
    }

    /// Force the single-datagram fallback (tests, and any
    /// caller that must not use recvmmsg on this socket).
    pub fn disable_batch(&mut self) {
        self.batch_latch.mark_off();
    }

    fn ensure_slots(&mut self, count: usize) {
        while self.slots.len() < count.min(UDP_BATCH_MAX) {
            // Capacity only: no zero-initialisation; the
            // kernel writes exactly the bytes we read back.
            self.slots.push(Vec::with_capacity(SLOT_CAPACITY));
        }
    }

    /// Wait for at least one datagram, then append up to
    /// `max` queued datagrams to `out` (GRO expansion may
    /// exceed `max`: coalesced segments are never dropped
    /// to fit the target). Returns how many were appended.
    /// Cancellation-safe: no datagram is consumed before
    /// the non-blocking batch syscall, so dropping the
    /// future while it waits loses nothing.
    pub async fn recv_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
        out: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        loop {
            match self.try_recv_batch(socket, max, out) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    socket.readable().await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Non-blocking batch drain: appends up to `max`
    /// already-queued datagrams, `WouldBlock` when none.
    pub fn try_recv_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
        out: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        let max = max.max(1);
        let mut appended = 0;
        while appended < max {
            let want = (max - appended).min(UDP_BATCH_MAX);
            match self.try_once(socket, want, out) {
                Ok(count) => {
                    appended += count;
                    // A short read means the queue is drained
                    // (GRO expansion aside, count >= want
                    // only when the batch came back full).
                    if count < want {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if appended == 0 {
                        return Err(error);
                    }
                    break;
                }
                Err(error) => {
                    if appended == 0 {
                        return Err(error);
                    }
                    // Datagrams already appended are valid;
                    // surface the error on the next call
                    // rather than discarding this batch.
                    break;
                }
            }
        }
        Ok(appended)
    }

    fn try_once(
        &mut self,
        socket: &tokio::net::UdpSocket,
        want: usize,
        out: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if !self.batch_latch.is_off() {
                match self.try_once_recvmmsg(socket, want, out) {
                    Ok(count) => {
                        self.batch_latch.mark_on();
                        return Ok(count);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return Err(error);
                    }
                    Err(error) if is_capability_rejection(error.raw_os_error()) => {
                        // Latch off and drain this batch with
                        // single receives instead of failing
                        // it. GRO must go off too: without
                        // recvmmsg control messages a
                        // coalesced aggregate would surface
                        // as one merged datagram.
                        self.batch_latch.mark_off();
                        self.disable_gro(socket);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        self.try_once_single(socket, want, out)
    }

    /// Fallback drain: one non-blocking `recv_from` per
    /// datagram into the reused slots. Identical
    /// datagram stream to the recvmmsg path.
    fn try_once_single(
        &mut self,
        socket: &tokio::net::UdpSocket,
        want: usize,
        out: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        self.ensure_slots(want);
        let mut appended = 0;
        for slot in self.slots.iter_mut().take(want) {
            // SAFETY: the slice spans the slot's spare
            // capacity; the kernel writes `n` bytes and we
            // copy out exactly those `n` before any reuse.
            let buf = unsafe {
                std::slice::from_raw_parts_mut(
                    slot.spare_capacity_mut().as_mut_ptr() as *mut u8,
                    slot.capacity(),
                )
            };
            match socket.try_recv_from(buf) {
                Ok((n, source)) => {
                    out.push((source, buf[..n].to_vec()));
                    appended += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if appended == 0 {
                        return Err(error);
                    }
                    break;
                }
                Err(error) => {
                    if appended == 0 {
                        return Err(error);
                    }
                    break;
                }
            }
        }
        Ok(appended)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn ensure_gro(&mut self, socket: &tokio::net::UdpSocket) -> bool {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        if fd != self.gro_fd {
            self.gro_fd = fd;
            self.gro_latch = CapabilityLatch::new();
        }
        self.gro_latch.probe(|| set_udp_gro(fd, true).is_ok())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn disable_gro(&mut self, socket: &tokio::net::UdpSocket) {
        use std::os::fd::AsRawFd;
        if self.gro_latch.is_on() {
            let _ = set_udp_gro(socket.as_raw_fd(), false);
        }
        self.gro_latch.mark_off();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_once_recvmmsg(
        &mut self,
        socket: &tokio::net::UdpSocket,
        want: usize,
        out: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let gro = self.ensure_gro(socket);
        self.ensure_slots(want);

        #[repr(align(8))]
        struct Control([u8; 32]);

        let mut names: Vec<libc::sockaddr_storage> = Vec::with_capacity(want);
        let mut controls: Vec<Control> = Vec::with_capacity(want);
        let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(want);
        let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(want);
        for slot in self.slots.iter_mut().take(want) {
            names.push(unsafe { std::mem::zeroed() });
            controls.push(Control([0; 32]));
            iovecs.push(libc::iovec {
                iov_base: slot.spare_capacity_mut().as_mut_ptr() as *mut libc::c_void,
                iov_len: slot.capacity(),
            });
            let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
            message.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            message.msg_hdr.msg_iovlen = 1;
            if gro {
                message.msg_hdr.msg_controllen = 32;
            }
            messages.push(message);
        }
        for (index, message) in messages.iter_mut().enumerate() {
            message.msg_hdr.msg_name =
                &mut names[index] as *mut libc::sockaddr_storage as *mut libc::c_void;
            message.msg_hdr.msg_iov = &mut iovecs[index];
            if gro {
                message.msg_hdr.msg_control = controls[index].0.as_mut_ptr() as *mut libc::c_void;
            }
        }
        let fd = socket.as_raw_fd();
        // try_io clears tokio readiness on WouldBlock so
        // the async waiter does not spin.
        let received = socket.try_io(tokio::io::Interest::READABLE, || {
            // SAFETY: headers point into names/controls/
            // iovecs and the slot spare capacities, all
            // alive and exclusively borrowed for the call.
            let rc = unsafe {
                libc::recvmmsg(
                    fd,
                    messages.as_mut_ptr(),
                    messages.len() as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        })?;

        let mut appended = 0;
        for index in 0..received {
            let len = messages[index].msg_len as usize;
            let Some(source) = crate::socket::sockaddr_from_storage(&names[index]) else {
                continue;
            };
            let segment = if gro {
                gro_segment_size(&messages[index])
            } else {
                0
            };
            // SAFETY: the kernel wrote `len` bytes into the
            // slot's spare capacity; copy out before reuse.
            let data = unsafe {
                std::slice::from_raw_parts(
                    self.slots[index].spare_capacity_mut().as_mut_ptr() as *const u8,
                    len.min(self.slots[index].capacity()),
                )
            };
            for (start, end) in gro_segment_ranges(data.len(), segment) {
                out.push((source, data[start..end].to_vec()));
                appended += 1;
            }
        }
        Ok(appended)
    }
    /// TProxy variant: like [`Self::recv_batch`] but each
    /// datagram also carries its original destination
    /// from the IP_RECVORIGDSTADDR control message
    /// (recvmmsg with a 256-byte control buffer per slot,
    /// GRO aggregates split as usual). A datagram without
    /// an original destination is dropped; if a whole
    /// batch lacks one, InvalidData surfaces like the
    /// former single-recv path. Linux/Android only, like
    /// the tproxy listener itself.
    pub async fn recv_batch_tproxy(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
        out: &mut Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            loop {
                match self.try_recv_batch_tproxy(socket, max, out) {
                    Ok(count) => return Ok(count),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        socket.readable().await?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (socket, max, out);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
            ))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_recv_batch_tproxy(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
        out: &mut Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        let max = max.max(1);
        let mut appended = 0;
        while appended < max {
            let want = (max - appended).min(UDP_BATCH_MAX);
            match self.try_once_tproxy(socket, want, out) {
                Ok(count) => {
                    appended += count;
                    if count < want {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if appended == 0 {
                        return Err(error);
                    }
                    break;
                }
                Err(error) => {
                    if appended == 0 {
                        return Err(error);
                    }
                    break;
                }
            }
        }
        Ok(appended)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn try_once_tproxy(
        &mut self,
        socket: &tokio::net::UdpSocket,
        want: usize,
        out: &mut Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    ) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        // Latched recvmmsg rejection: single recvmsg per
        // datagram through the same control parsing.
        let want = if self.batch_latch.is_off() { 1 } else { want };
        let gro = self.ensure_gro(socket);
        self.ensure_slots(want);

        #[repr(align(8))]
        struct Control([u8; 256]);

        let mut names: Vec<libc::sockaddr_storage> = Vec::with_capacity(want);
        let mut controls: Vec<Control> = Vec::with_capacity(want);
        let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(want);
        let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(want);
        for slot in self.slots.iter_mut().take(want) {
            names.push(unsafe { std::mem::zeroed() });
            controls.push(Control([0; 256]));
            iovecs.push(libc::iovec {
                iov_base: slot.spare_capacity_mut().as_mut_ptr() as *mut libc::c_void,
                iov_len: slot.capacity(),
            });
            let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
            message.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            message.msg_hdr.msg_iovlen = 1;
            message.msg_hdr.msg_controllen = 256;
            messages.push(message);
        }
        for (index, message) in messages.iter_mut().enumerate() {
            message.msg_hdr.msg_name =
                &mut names[index] as *mut libc::sockaddr_storage as *mut libc::c_void;
            message.msg_hdr.msg_iov = &mut iovecs[index];
            message.msg_hdr.msg_control = controls[index].0.as_mut_ptr() as *mut libc::c_void;
        }
        let fd = socket.as_raw_fd();
        let received = socket.try_io(tokio::io::Interest::READABLE, || {
            // SAFETY: headers point into names/controls/
            // iovecs and the slot spare capacities, all
            // alive and exclusively borrowed for the call.
            let rc = unsafe {
                libc::recvmmsg(
                    fd,
                    messages.as_mut_ptr(),
                    messages.len() as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        });
        let received = match received {
            Ok(received) => {
                if want > 1 {
                    self.batch_latch.mark_on();
                }
                received
            }
            Err(error) if want > 1 && is_capability_rejection(error.raw_os_error()) => {
                self.batch_latch.mark_off();
                self.disable_gro(socket);
                return self.try_once_tproxy(socket, 1, out);
            }
            Err(error) => return Err(error),
        };

        let mut appended = 0;
        for index in 0..received {
            let len = messages[index].msg_len as usize;
            let Some(source) = crate::socket::sockaddr_from_storage(&names[index]) else {
                continue;
            };
            let (original, segment) = tproxy_control(&messages[index]);
            let Some(original) = original else {
                continue;
            };
            // SAFETY: kernel wrote `len` bytes into the
            // slot spare capacity; copy out before reuse.
            let data = unsafe {
                std::slice::from_raw_parts(
                    self.slots[index].spare_capacity_mut().as_mut_ptr() as *const u8,
                    len.min(self.slots[index].capacity()),
                )
            };
            let segment = if gro { segment } else { 0 };
            for (start, end) in gro_segment_ranges(data.len(), segment) {
                out.push((source, original, data[start..end].to_vec()));
                appended += 1;
            }
        }
        if appended == 0 && received > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tproxy udp: original destination not found in OOB",
            ));
        }
        Ok(appended)
    }
}

/// Original destination + GRO segment size from a tproxy
/// message's control data.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tproxy_control(message: &libc::mmsghdr) -> (Option<SocketAddr>, usize) {
    let mut original = None;
    let mut segment = 0;
    // SAFETY: msg_control/msg_controllen were filled by
    // recvmmsg; walk the cmsg chain within those bounds.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&message.msg_hdr);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            let data = libc::CMSG_DATA(cmsg);
            if level == libc::SOL_IP && ty == libc::IP_RECVORIGDSTADDR {
                let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                let ip =
                    std::net::Ipv4Addr::new(*data.add(4), *data.add(5), *data.add(6), *data.add(7));
                original = Some(SocketAddr::new(ip.into(), port));
            } else if level == libc::SOL_IPV6 && ty == libc::IPV6_RECVORIGDSTADDR {
                let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                let mut octets = [0u8; 16];
                std::ptr::copy_nonoverlapping(data.add(8), octets.as_mut_ptr(), 16);
                let ip = std::net::Ipv6Addr::from(octets);
                original = Some(SocketAddr::new(ip.into(), port));
            } else if level == libc::IPPROTO_UDP && ty == libc::UDP_GRO {
                let mut value = 0i32;
                std::ptr::copy_nonoverlapping(
                    data,
                    &mut value as *mut i32 as *mut u8,
                    std::mem::size_of::<i32>(),
                );
                segment = value.max(0) as usize;
            }
            cmsg = libc::CMSG_NXTHDR(&message.msg_hdr, cmsg);
        }
    }
    (original, segment)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_udp_gro(fd: i32, enabled: bool) -> io::Result<()> {
    let value: i32 = i32::from(enabled);
    // SAFETY: fd is a live socket owned by the caller.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_UDP,
            libc::UDP_GRO,
            &value as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// UDP_GRO segment size from a received message's control
/// data; 0 when absent (not coalesced).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn gro_segment_size(message: &libc::mmsghdr) -> usize {
    // SAFETY: msg_control/msg_controllen were filled by
    // recvmmsg; walk the cmsg chain within those bounds.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message.msg_hdr);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_UDP && (*header).cmsg_type == libc::UDP_GRO {
                let data = libc::CMSG_DATA(header);
                let mut value = 0i32;
                std::ptr::copy_nonoverlapping(
                    data,
                    &mut value as *mut i32 as *mut u8,
                    std::mem::size_of::<i32>(),
                );
                return value.max(0) as usize;
            }
            header = libc::CMSG_NXTHDR(&message.msg_hdr, header);
        }
    }
    0
}

/// Poll-style batch receive into caller buffers (QUIC
/// socket contract): fills `bufs`/`out` with up to
/// `bufs.len()` datagrams (capped at [`UDP_BATCH_MAX`]),
/// one `recvmmsg` on Linux/Android, single receive
/// elsewhere or once `latch` has recorded a recvmmsg
/// rejection. No GRO here: each buffer holds exactly one
/// datagram, so transforming wrappers above the socket
/// (obfs, port hopping, demux) keep per-datagram
/// semantics. `out[i]` is (source, length) for `bufs[i]`.
pub fn poll_recv_udp_batch(
    socket: &tokio::net::UdpSocket,
    latch: &CapabilityLatch,
    cx: &mut Context<'_>,
    bufs: &mut [io::IoSliceMut<'_>],
    out: &mut [(SocketAddr, usize)],
) -> Poll<io::Result<usize>> {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = latch;
    let want = bufs.len().min(out.len()).min(UDP_BATCH_MAX);
    if want == 0 {
        return Poll::Ready(Ok(0));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if !latch.is_off() && want > 1 {
            match socket.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            match try_recvmmsg_into(socket, &mut bufs[..want], &mut out[..want]) {
                Ok(count) => {
                    latch.mark_on();
                    return Poll::Ready(Ok(count));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // try_io cleared readiness; re-register
                    // the waker before reporting Pending.
                    match socket.poll_recv_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(error) if is_capability_rejection(error.raw_os_error()) => {
                    latch.mark_off();
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
    let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
    match socket.poll_recv_from(cx, &mut read_buf) {
        Poll::Ready(Ok(source)) => {
            out[0] = (source, read_buf.filled().len());
            Poll::Ready(Ok(1))
        }
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn try_recvmmsg_into(
    socket: &tokio::net::UdpSocket,
    bufs: &mut [io::IoSliceMut<'_>],
    out: &mut [(SocketAddr, usize)],
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let want = bufs.len();
    let mut names: Vec<libc::sockaddr_storage> = Vec::with_capacity(want);
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(want);
    let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(want);
    for buf in bufs.iter_mut() {
        names.push(unsafe { std::mem::zeroed() });
        iovecs.push(libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        });
        let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        message.msg_hdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        message.msg_hdr.msg_iovlen = 1;
        messages.push(message);
    }
    for (index, message) in messages.iter_mut().enumerate() {
        message.msg_hdr.msg_name =
            &mut names[index] as *mut libc::sockaddr_storage as *mut libc::c_void;
        message.msg_hdr.msg_iov = &mut iovecs[index];
    }
    let fd = socket.as_raw_fd();
    let received = socket.try_io(tokio::io::Interest::READABLE, || {
        // SAFETY: headers point into names/iovecs and the
        // caller's buffers, alive for the call.
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                messages.as_mut_ptr(),
                messages.len() as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })?;
    let mut count = 0;
    for index in 0..received {
        let Some(source) = crate::socket::sockaddr_from_storage(&names[index]) else {
            continue;
        };
        // Compact past any unparseable source so out[..count]
        // stays dense; the payload would need moving too,
        // but a UDP socket only yields IP sources, so this
        // is unreachable in practice and dropping is safe.
        if count != index {
            let len = messages[index].msg_len as usize;
            let (head, tail) = bufs.split_at_mut(index);
            head[count][..len].copy_from_slice(&tail[0][..len]);
        }
        out[count] = (source, messages[index].msg_len as usize);
        count += 1;
    }
    Ok(count)
}

/// Non-blocking segmented send (QUIC transmit contract):
/// one `sendmsg` with UDP_SEGMENT when `segment_size`
/// coalesces several datagrams, latched off process-wide
/// after a capability rejection. Fallback sends the
/// segments individually; a WouldBlock part-way through
/// the fallback reports WouldBlock and the caller may
/// retry the whole transmit (duplicate segments are
/// deduplicated by the QUIC packet number space, the
/// same trade-off upstream GSO fallbacks make).
pub fn try_send_udp_segmented(
    socket: &tokio::net::UdpSocket,
    destination: SocketAddr,
    contents: &[u8],
    segment_size: Option<usize>,
) -> io::Result<()> {
    try_send_udp_segmented_to(socket, Some(destination), contents, segment_size)
}

/// A missing address selects the socket's connected peer for both the
/// UDP_SEGMENT sendmsg and any individual datagrams sent on fallback.
pub fn try_send_udp_segmented_to(
    socket: &tokio::net::UdpSocket,
    destination: Option<SocketAddr>,
    contents: &[u8],
    segment_size: Option<usize>,
) -> io::Result<()> {
    let send = |bytes: &[u8]| match destination {
        Some(addr) => socket.try_send_to(bytes, addr),
        None => socket.try_send(bytes),
    };
    let segment = segment_size.filter(|segment| *segment > 0 && contents.len() > *segment);
    let Some(segment) = segment else {
        send(contents)?;
        return Ok(());
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if !udp_gso_latched_off() {
            let result = socket.try_io(tokio::io::Interest::WRITABLE, || {
                sendmsg_segmented(socket, destination, contents, segment)
            });
            match result {
                Ok(()) => {
                    record_udp_gso_result(&Ok(()));
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(error);
                }
                Err(error) => {
                    record_udp_gso_result(&Err(io::Error::from_raw_os_error(
                        error.raw_os_error().unwrap_or(libc::EIO),
                    )));
                    // Capability rejection (latched above)
                    // or transient path error: send the
                    // segments individually this time.
                }
            }
        }
    }
    for chunk in contents.chunks(segment) {
        send(chunk)?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sendmsg_segmented(
    socket: &tokio::net::UdpSocket,
    destination: Option<SocketAddr>,
    contents: &[u8],
    segment: usize,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut address = destination.map(crate::socket::sockaddr_storage);
    let mut iovec = libc::iovec {
        iov_base: contents.as_ptr() as *mut libc::c_void,
        iov_len: contents.len(),
    };
    #[repr(align(8))]
    struct Control([u8; 32]);
    let mut control = Control([0; 32]);
    // SAFETY: control is 8-aligned and large enough for a
    // u16 UDP_SEGMENT cmsg (CMSG_SPACE(2) <= 32).
    unsafe {
        let header = control.0.as_mut_ptr() as *mut libc::cmsghdr;
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = libc::UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        let data = libc::CMSG_DATA(header);
        std::ptr::copy_nonoverlapping(&(segment as u16).to_ne_bytes() as *const u8, data, 2);
    }
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    // Leave msg_name null and msg_namelen zero for a connected send.
    if let Some((storage, name_len)) = &mut address {
        message.msg_name = std::ptr::from_mut(storage).cast();
        message.msg_namelen = *name_len;
    }
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    message.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
    // SAFETY: message points into storage/iovec/control
    // and the caller's contents, alive for the call.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn latch_probes_once_and_remembers_rejection() {
        let latch = CapabilityLatch::new();
        let probes = AtomicUsize::new(0);
        for _ in 0..4 {
            assert!(!latch.probe(|| {
                probes.fetch_add(1, Ordering::SeqCst);
                false
            }));
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1, "rejection re-probed");
        assert!(latch.is_off());

        let latch = CapabilityLatch::new();
        let probes = AtomicUsize::new(0);
        for _ in 0..4 {
            assert!(latch.probe(|| {
                probes.fetch_add(1, Ordering::SeqCst);
                true
            }));
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1, "success re-probed");
        assert!(latch.is_on());
    }

    #[test]
    fn capability_rejection_classification() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(is_capability_rejection(Some(libc::ENOPROTOOPT)));
            assert!(is_capability_rejection(Some(libc::EOPNOTSUPP)));
            assert!(is_capability_rejection(Some(libc::EINVAL)));
            // Transient path/pressure errors must not latch.
            assert!(!is_capability_rejection(Some(libc::EMSGSIZE)));
            assert!(!is_capability_rejection(Some(libc::ENOBUFS)));
            assert!(!is_capability_rejection(Some(libc::ENOMEM)));
            assert!(!is_capability_rejection(Some(libc::EIO)));
            assert!(!is_capability_rejection(Some(libc::EPERM)));
        }
        assert!(!is_capability_rejection(None));
    }

    #[test]
    fn gro_ranges_split_aggregate() {
        assert_eq!(gro_segment_ranges(10, 0), vec![(0, 10)]);
        assert_eq!(gro_segment_ranges(10, 10), vec![(0, 10)]);
        assert_eq!(gro_segment_ranges(10, 16), vec![(0, 10)]);
        assert_eq!(
            gro_segment_ranges(3000, 1400),
            vec![(0, 1400), (1400, 2800), (2800, 3000)]
        );
        assert_eq!(gro_segment_ranges(0, 1400), vec![(0, 0)]);
    }

    /// Sandboxed dev hosts may prohibit UDP sends
    /// outright (EPERM); CI exercises the real path.
    /// Returns false when the test should skip.
    async fn send_or_skip(
        sender: &tokio::net::UdpSocket,
        payload: &[u8],
        target: SocketAddr,
    ) -> bool {
        match sender.send_to(payload, target).await {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => false,
            Err(error) => panic!("send_to: {error}"),
        }
    }

    async fn loopback_pair() -> (tokio::net::UdpSocket, tokio::net::UdpSocket) {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (sender, receiver)
    }

    #[tokio::test]
    async fn batch_recv_delivers_queued_datagrams_in_order() {
        let (sender, receiver) = loopback_pair().await;
        let target = receiver.local_addr().unwrap();
        for index in 0..8u8 {
            if !send_or_skip(&sender, &[index; 100], target).await {
                return;
            }
        }
        // Let loopback delivery queue every datagram so one
        // batch syscall can drain them together.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut batch = UdpRecvBatch::new();
        let mut out = Vec::new();
        let count = batch.recv_batch(&receiver, 64, &mut out).await.unwrap();
        assert_eq!(count, 8, "one batch drain: {out:?}");
        for (index, (source, payload)) in out.iter().enumerate() {
            assert_eq!(*source, sender.local_addr().unwrap());
            assert_eq!(payload, &vec![index as u8; 100]);
            // Exact-size copy-out: no 64 KiB capacity pinned.
            assert!(payload.capacity() < SLOT_CAPACITY);
        }
        // Slots were allocated once and stay bounded.
        assert!(batch.slots.len() <= UDP_BATCH_MAX);
        assert!(batch
            .slots
            .iter()
            .all(|slot| slot.capacity() >= SLOT_CAPACITY));
        // Empty queue: try path reports WouldBlock, and a
        // second batch reuses the same slots.
        let capacities: Vec<usize> = batch.slots.iter().map(|s| s.capacity()).collect();
        assert_eq!(
            batch
                .try_recv_batch(&receiver, 64, &mut Vec::new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(send_or_skip(&sender, b"again", target).await);
        let mut out = Vec::new();
        assert_eq!(batch.recv_batch(&receiver, 64, &mut out).await.unwrap(), 1);
        assert_eq!(out[0].1, b"again");
        assert_eq!(
            batch.slots.iter().map(|s| s.capacity()).collect::<Vec<_>>(),
            capacities,
            "slots reallocating between batches"
        );
    }

    #[tokio::test]
    async fn batch_recv_fallback_single_path_same_stream() {
        let (sender, receiver) = loopback_pair().await;
        let target = receiver.local_addr().unwrap();
        // Varied sizes incl. empty and near-MTU datagrams.
        let payloads: Vec<Vec<u8>> =
            vec![Vec::new(), b"a".to_vec(), vec![7u8; 1400], vec![9u8; 60000]];
        for payload in &payloads {
            if !send_or_skip(&sender, payload, target).await {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut batch = UdpRecvBatch::new();
        batch.disable_batch();
        let mut out = Vec::new();
        let mut total = 0;
        while total < payloads.len() {
            total += batch.recv_batch(&receiver, 64, &mut out).await.unwrap();
        }
        let received: Vec<Vec<u8>> = out.into_iter().map(|(_, payload)| payload).collect();
        assert_eq!(received, payloads);
    }

    #[tokio::test]
    async fn batch_recv_respects_max() {
        let (sender, receiver) = loopback_pair().await;
        let target = receiver.local_addr().unwrap();
        for index in 0..6u8 {
            if !send_or_skip(&sender, &[index], target).await {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut batch = UdpRecvBatch::new();
        let mut out = Vec::new();
        assert_eq!(batch.recv_batch(&receiver, 2, &mut out).await.unwrap(), 2);
        assert_eq!(batch.recv_batch(&receiver, 2, &mut out).await.unwrap(), 2);
        assert_eq!(batch.recv_batch(&receiver, 64, &mut out).await.unwrap(), 2);
        let bytes: Vec<u8> = out.iter().map(|(_, payload)| payload[0]).collect();
        assert_eq!(bytes, vec![0, 1, 2, 3, 4, 5]);
    }

    #[tokio::test]
    async fn segmented_send_arrives_as_datagrams() {
        let (sender, receiver) = loopback_pair().await;
        let target = receiver.local_addr().unwrap();
        let contents: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        // Writable readiness first, like the QUIC poller.
        sender.writable().await.unwrap();
        match try_send_udp_segmented(&sender, target, &contents, Some(1400)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("try_send_udp_segmented: {error}"),
        }
        let mut received = Vec::new();
        let mut buf = vec![0u8; 65536];
        while received.len() < contents.len() {
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                receiver.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n <= 1400, "segment not split: {n}");
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, contents);
    }
}
