//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

// ---- redirect / tproxy (official protocol/redirect,
// common/redir/tproxy_linux.go; Linux/Android only) ----

/// SO_ORIGINAL_DST (iptables REDIRECT): original destination
/// of an accepted TCP connection.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn original_destination(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let local = stream.local_addr()?;
    // SAFETY: fd is a live socket; storage zeroed then filled
    // by getsockopt with the sockaddr for the family.
    unsafe {
        if local.is_ipv6() {
            let mut storage: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                80, // IP6T_SO_ORIGINAL_DST
                &mut storage as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = std::net::Ipv6Addr::from(storage.sin6_addr.s6_addr);
            Ok(SocketAddr::new(ip.into(), u16::from_be(storage.sin6_port)))
        } else {
            let mut storage: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::SOL_IP,
                80, // SO_ORIGINAL_DST
                &mut storage as *mut _ as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = std::net::Ipv4Addr::from(u32::from_be(storage.sin_addr.s_addr));
            Ok(SocketAddr::new(ip.into(), u16::from_be(storage.sin_port)))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn original_destination(_stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "redirect inbound (SO_ORIGINAL_DST) is only supported on Linux/Android",
    ))
}

/// redir.TProxy sockopts on a listener socket before bind.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn set_tproxy_options(fd: i32, is_ipv6: bool, is_udp: bool) -> io::Result<()> {
    setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    setsockopt_i32(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    if is_ipv6 {
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
        // Dual-stack wildcard would collide with the IPv4
        // listener on the same port (auto_redirect binds
        // both families).
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    if is_udp {
        setsockopt_i32(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        if is_ipv6 {
            setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_tcp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    with_netns(options, move || bind_tproxy_tcp_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn bind_tproxy_tcp_in(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    set_tproxy_options(fd, addr.is_ipv6(), false)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is the bound stream socket just created.
    if unsafe { libc::listen(fd, 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_tcp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_udp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    with_netns(options, move || bind_tproxy_udp_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn bind_tproxy_udp_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    apply_udp_socket_buffer(fd);
    set_tproxy_options(fd, addr.is_ipv6(), true)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_udp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

/// UDP write-back socket for tproxy replies: transparent,
/// bound to the original destination so replies appear to
/// come from it (redir.TProxyWriteBack).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_tproxy_writeback(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    with_netns(options, move || bind_tproxy_writeback_in(addr))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn bind_tproxy_writeback_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: plain socket creation, owned below.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd just created.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    apply_udp_socket_buffer(fd);
    setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if addr.is_ipv6() {
        setsockopt_i32(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
    } else {
        setsockopt_i32(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    }
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr.
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind_tproxy_writeback(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}

/// recvmsg with IP_RECVORIGDSTADDR: payload, source, original
/// destination (redir.GetOriginalDestinationFromOOB).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn recv_tproxy_udp(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::os::fd::AsRawFd;
    loop {
        socket.readable().await?;
        let fd = socket.as_raw_fd();
        let mut control = [0u8; 256];
        // SAFETY: msghdr/iovec point at live buffers for the
        // duration of the call; lengths are the buffer sizes.
        let result = unsafe {
            let mut storage: libc::sockaddr_storage = std::mem::zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = &mut storage as *mut _ as *mut libc::c_void;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = control.len() as _;
            let n = libc::recvmsg(fd, &mut msg, 0);
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                let source = sockaddr_from_storage(&storage);
                let mut original = None;
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    let level = (*cmsg).cmsg_level;
                    let ty = (*cmsg).cmsg_type;
                    let data = libc::CMSG_DATA(cmsg);
                    if level == libc::SOL_IP && ty == libc::IP_RECVORIGDSTADDR {
                        let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                        let ip = std::net::Ipv4Addr::new(
                            *data.add(4),
                            *data.add(5),
                            *data.add(6),
                            *data.add(7),
                        );
                        original = Some(SocketAddr::new(ip.into(), port));
                    } else if level == libc::SOL_IPV6 && ty == libc::IPV6_RECVORIGDSTADDR {
                        let port = u16::from_be_bytes([*data.add(2), *data.add(3)]);
                        let mut octets = [0u8; 16];
                        std::ptr::copy_nonoverlapping(data.add(8), octets.as_mut_ptr(), 16);
                        let ip = std::net::Ipv6Addr::from(octets);
                        original = Some(SocketAddr::new(ip.into(), port));
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
                match (source, original) {
                    (Some(source), Some(original)) => Ok((n as usize, source, original)),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tproxy udp: original destination not found in OOB",
                    )),
                }
            }
        };
        match result {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn recv_tproxy_udp(
    _socket: &tokio::net::UdpSocket,
    _buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tproxy inbound (IP_TRANSPARENT) is only supported on Linux/Android",
    ))
}
