//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// common/udpgso Disabled: a process-wide
/// `SING_BOX_DISABLE_GSO` prohibition takes precedence over
/// the per-dialer/listener `udp_gso` option; unset means
/// GSO batching is on.
pub fn udp_gso_disabled(enabled: Option<bool>) -> bool {
    fn env_disabled() -> bool {
        static DISABLED: OnceLock<bool> = OnceLock::new();
        *DISABLED.get_or_init(|| {
            std::env::var("SING_BOX_DISABLE_GSO")
                .ok()
                .is_some_and(|value| {
                    matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True")
                })
        })
    }
    env_disabled() || enabled == Some(false)
}

/// UDP_SEGMENT grouping (common/udpio batch_offload_linux.go
/// datagramBatchOffload, following sing's writer): a run of
/// consecutive same-destination datagrams whose first is the
/// segment size, later ones no larger (a shorter one ends
/// the run), at most 64 segments and 65507 bytes total,
/// coalesces into one GSO message. Returns
/// (start, end, segment_size) runs covering `packets`;
/// singleton runs send unsegmented.
pub fn udp_gso_groups(packets: &[(SocketAddr, &[u8])]) -> Vec<(usize, usize, usize)> {
    let mut groups = Vec::new();
    let mut start = 0;
    while start < packets.len() {
        let (destination, first) = packets[start];
        let mut end = start + 1;
        if !first.is_empty() {
            let segment = first.len();
            let mut length = segment;
            while end < packets.len() && end - start < 64 {
                let (next_destination, next) = packets[end];
                if next_destination != destination
                    || next.is_empty()
                    || next.len() > segment
                    || length + next.len() > 65507
                {
                    break;
                }
                length += next.len();
                end += 1;
                if next.len() < segment {
                    break;
                }
            }
        }
        groups.push((start, end, first.len()));
        start = end;
    }
    groups
}

/// Batch-send datagrams (sing bufio UDPConn
/// WritePacketBatch): one sendmmsg for the whole batch on
/// Linux/Android, with same-destination runs coalesced
/// under UDP_SEGMENT unless `disable_gso` (the
/// `udp_gso: false` / `SING_BOX_DISABLE_GSO` switch). A GSO
/// rejection (EINVAL/EIO/ENOPROTOOPT/EOPNOTSUPP) or an
/// oversize/busy group retries the unsent datagrams as
/// plain sendmmsg, mirroring datagramBatchOffload. Other
/// platforms send datagram by datagram.
pub async fn send_udp_batch(
    socket: &tokio::net::UdpSocket,
    packets: &[(SocketAddr, &[u8])],
    disable_gso: bool,
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut sent = 0;
        // Latched capability rejection: never re-probe
        // UDP_SEGMENT batch after batch.
        let mut gso = !disable_gso && !crate::udp_batch::udp_gso_latched_off();
        while sent < packets.len() {
            socket.writable().await?;
            match socket.try_io(tokio::io::Interest::WRITABLE, || {
                sendmmsg_batch(socket, &packets[sent..], gso)
            }) {
                Ok(count) => {
                    if count == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "sendmmsg sent no datagrams",
                        ));
                    }
                    sent += count;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    // GSO group rejected before anything was
                    // sent: retry plain, like upstream.
                    if gso {
                        crate::udp_batch::record_udp_gso_result(&Err(
                            io::Error::from_raw_os_error(error.raw_os_error().unwrap_or(0)),
                        ));
                    }
                    if gso
                        && matches!(
                            error.raw_os_error(),
                            Some(libc::EINVAL)
                                | Some(libc::EPERM)
                                | Some(libc::EIO)
                                | Some(libc::ENOPROTOOPT)
                                | Some(libc::EOPNOTSUPP)
                                | Some(libc::EMSGSIZE)
                                | Some(libc::ENOBUFS)
                                | Some(libc::ENOMEM)
                        )
                    {
                        gso = false;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = disable_gso;
        for (destination, payload) in packets {
            socket.send_to(payload, destination).await?;
        }
        Ok(())
    }
}

/// One sendmmsg over `packets`; returns how many datagrams
/// were sent (a GSO group counts as its segment count).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn sendmmsg_batch(
    socket: &tokio::net::UdpSocket,
    packets: &[(SocketAddr, &[u8])],
    gso: bool,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let groups = if gso && packets.len() > 1 {
        udp_gso_groups(packets)
    } else {
        (0..packets.len()).map(|i| (i, i + 1, 0)).collect()
    };
    // Backing storage kept alive across the syscall.
    let mut names: Vec<libc::sockaddr_storage> = Vec::with_capacity(groups.len());
    let mut iovecs: Vec<Vec<libc::iovec>> = Vec::with_capacity(groups.len());
    let mut controls: Vec<[u8; 24]> = Vec::with_capacity(groups.len());
    let mut messages: Vec<libc::mmsghdr> = Vec::with_capacity(groups.len());
    for (start, end, segment) in &groups {
        let (destination, _) = packets[*start];
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let name_len = match destination {
            SocketAddr::V4(addr) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: addr.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(addr.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(addr) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: addr.port().to_be(),
                    sin6_flowinfo: addr.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: addr.ip().octets(),
                    },
                    sin6_scope_id: addr.scope_id(),
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin6 as *const libc::sockaddr_in6 as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        };
        names.push(storage);
        iovecs.push(
            packets[*start..*end]
                .iter()
                .map(|(_, payload)| libc::iovec {
                    iov_base: payload.as_ptr() as *mut libc::c_void,
                    iov_len: payload.len(),
                })
                .collect(),
        );
        let mut control = [0u8; 24];
        let segmented = end - start > 1;
        if segmented {
            // UDP_SEGMENT cmsg carrying the segment size
            // (u16, native endian).
            unsafe {
                let header = control.as_mut_ptr() as *mut libc::cmsghdr;
                (*header).cmsg_level = libc::IPPROTO_UDP;
                (*header).cmsg_type = libc::UDP_SEGMENT;
                (*header).cmsg_len = libc::CMSG_LEN(2) as _;
                let data = libc::CMSG_DATA(header);
                std::ptr::copy_nonoverlapping(
                    &(*segment as u16).to_ne_bytes() as *const u8,
                    data,
                    2,
                );
            }
        }
        controls.push(control);
        let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        message.msg_hdr.msg_namelen = name_len;
        message.msg_hdr.msg_iovlen = (end - start) as _;
        if segmented {
            message.msg_hdr.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
        }
        messages.push(message);
    }
    // Point headers at the backing storage now that the
    // vectors no longer reallocate.
    for (index, message) in messages.iter_mut().enumerate() {
        message.msg_hdr.msg_name =
            &mut names[index] as *mut libc::sockaddr_storage as *mut libc::c_void;
        message.msg_hdr.msg_iov = iovecs[index].as_mut_ptr();
        if message.msg_hdr.msg_controllen > 0 {
            message.msg_hdr.msg_control = controls[index].as_mut_ptr() as *mut libc::c_void;
        }
    }
    // SAFETY: every header points into names/iovecs/controls
    // and the caller's payloads, all alive for the call.
    let sent = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            messages.len() as libc::c_uint,
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(groups[..sent as usize]
        .iter()
        .map(|(start, end, _)| end - start)
        .sum())
}
