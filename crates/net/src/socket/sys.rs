//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// Host network interface for network_type selection
/// (libbox UpdateDefaultInterface / getInterfaces).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn setsockopt_i32(fd: i32, level: i32, name: i32, value: i32) -> io::Result<()> {
    if fd < 0 {
        return Ok(());
    }
    // SAFETY: fd is a live socket owned by the caller.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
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

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn setsockopt_i32(_fd: i32, _level: i32, _name: i32, _value: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialer socket option is only supported on Linux/Android",
    ))
}

/// Apply dialer socket options to an egress fd before connect.
pub(crate) fn apply_dialer_options(fd: i32, options: &DialerOptions, tcp: bool) -> io::Result<()> {
    if options.routing_mark != 0 {
        set_socket_mark(fd, options.routing_mark)?;
    }
    if let Some(name) = &options.bind_interface {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "`bind_interface` is only supported on Linux/Android",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        bind_to_interface(fd, name)?;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if options.reuse_addr {
            setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        if options.bind_address_no_port {
            setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1)?;
        }
        if tcp {
            if options.disable_tcp_keep_alive {
                setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0)?;
            } else {
                setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
                let idle = options
                    .tcp_keep_alive
                    .unwrap_or(Duration::from_secs(300))
                    .as_secs()
                    .max(1) as i32;
                let interval = options
                    .tcp_keep_alive_interval
                    .unwrap_or(Duration::from_secs(75))
                    .as_secs()
                    .max(1) as i32;
                setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle)?;
                setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval)?;
                // Go net.KeepAliveConfig Count 0 = system
                // default; only a positive count is applied.
                if let Some(count) = options.tcp_keep_alive_count.filter(|c| *c > 0) {
                    setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, count)?;
                }
            }
            if options.tcp_fast_open {
                // TCP_FASTOPEN_CONNECT: connect() sends SYN+data
                // when data is available; harmless before connect.
                setsockopt_i32(fd, libc::IPPROTO_TCP, 30, 1)?;
            }
        } else {
            // EnableUDPFragment / DisableUDPFragment (control):
            // unset resolves through udp_fragment_default, and
            // the disabled case still sets DF explicitly.
            // IP_MTU_DISCOVER DONT allows fragmentation, DO sets DF.
            let fragment = options.udp_fragment.unwrap_or(options.udp_fragment_default);
            // IP_PMTUDISC_DONT (0) fragments, IP_PMTUDISC_DO (2) sets DF.
            let value = if fragment { 0 } else { 2 };
            let _ = setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, value);
            let _ = setsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, value);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        if options.bind_address_no_port {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "`bind_address_no_port` is only supported on Linux",
            ));
        }
        if options.tcp_fast_open || options.tcp_multi_path {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_fast_open/tcp_multi_path are only supported on Linux/Android",
            ));
        }
        let _ = tcp;
    }
    if let Some(path) = &options.protect_path {
        protect_path_send(fd, path)?;
    }
    Ok(())
}

/// protect_path: send the socket fd over a unix stream socket to
/// the host protect server (SCM_RIGHTS), wait for its ack byte.
#[cfg(unix)]
pub(crate) fn protect_path_send(fd: i32, path: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut iov = libc::iovec {
        iov_base: [0u8; 1].as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as _;
    // SAFETY: cmsg buffer sized by CMSG_SPACE for one fd.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
        std::ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(header) as *mut i32, 1);
        if libc::sendmsg(stream.as_raw_fd(), &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut ack = [0u8; 1];
    use std::io::Read;
    let mut stream = stream;
    stream.read_exact(&mut ack)?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn protect_path_send(_fd: i32, _path: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`protect_path` is only supported on Unix",
    ))
}

/// Create a socket inside the referenced network namespace
/// (common/listener ListenNetworkNamespace): resolve the
/// reference through the declared namespaces, then setns on a
/// dedicated thread that exits afterwards — the socket keeps
/// the namespace it was created in, and no pooled (tokio
/// worker) thread is ever left in a foreign namespace, matching
/// upstream's LockOSThread goroutine that never unlocks.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn in_netns<T: Send>(
    name_or_path: &str,
    create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    use std::os::fd::AsRawFd;
    let resolved = resolve_netns(name_or_path);
    let path = resolve_netns_path(name_or_path);
    let target = std::fs::File::open(&path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("get netns {resolved}: {}", format_os_error(&e)),
        )
    })?;
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> io::Result<T> {
                // SAFETY: target fd is a namespace handle.
                if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    let e = io::Error::last_os_error();
                    return Err(io::Error::new(
                        e.kind(),
                        format!("set netns to {resolved}: {}", format_os_error(&e)),
                    ));
                }
                create()
            })
            .join()
            .map_err(|_| io::Error::other("netns socket creation thread panicked"))?
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn in_netns<T: Send>(
    _name_or_path: &str,
    _create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`netns` is only supported on Linux",
    ))
}

/// Run `create` inside the namespace referenced by `options`,
/// or directly when no `netns` is set.
pub(crate) fn with_netns<T: Send>(
    options: &DialerOptions,
    create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    match &options.netns {
        Some(name_or_path) => in_netns(name_or_path, create),
        None => create(),
    }
}

#[cfg(unix)]
pub(crate) fn raw_fd<T: std::os::fd::AsRawFd>(socket: &T) -> i32 {
    socket.as_raw_fd()
}

#[cfg(not(unix))]
pub(crate) fn raw_fd<T>(_socket: &T) -> i32 {
    // Windows hosts have no VpnService-style protect; the callback
    // receives -1 and is expected to no-op (deviation: libbox
    // desktop uses interface binding instead, not ported).
    -1
}

/// common/dialer/default.go localAddress: exact bind
/// address as-is; a bind prefix resolves through the
/// source-address table (host interface addresses,
/// restricted to bind_interface when set) and errors
/// when nothing matches. A link-local IPv6 pick carries
/// the interface scope id (upstream WithZone).
/// Deviation: enumeration is not netns-scoped (upstream
/// bypasses the manager table under netns but still
/// enumerates host interfaces in that case).
pub(crate) fn bind_address(
    options: &DialerOptions,
    addr: SocketAddr,
) -> io::Result<Option<SocketAddr>> {
    let bind = if addr.is_ipv6() {
        options.inet6_bind_address
    } else {
        options.inet4_bind_address
    };
    let Some(bind) = bind else {
        return Ok(None);
    };
    match bind {
        BindAddress::Addr(ip) => Ok(Some(SocketAddr::new(ip, 0))),
        BindAddress::Prefix { network, bits } => {
            let addresses = platform::interface_addresses();
            let picked = platform::select_source_address(
                &addresses,
                network,
                bits,
                options.bind_interface.as_deref(),
            )
            .ok_or_else(|| {
                let message = match &options.bind_interface {
                    Some(interface) => {
                        format!("no source address matching {bind} on {interface}")
                    }
                    None => format!("no source address matching {bind}"),
                };
                io::Error::new(io::ErrorKind::AddrNotAvailable, message)
            })?;
            let socket = match picked.addr {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                    let scope = interface_index(&picked.interface_name);
                    SocketAddr::V6(std::net::SocketAddrV6::new(v6, 0, 0, scope))
                }
                ip => SocketAddr::new(ip, 0),
            };
            Ok(Some(socket))
        }
    }
}

/// Resolved namespace path for the `netns` reference, if set
/// (common/netns ResolvePath + listener GetFromName: a
/// relative name lives under /run/netns). Moved from a
/// `DialerOptions` method in Phase 2a: the type definition
/// sank to `common`, namespace resolution is platform/net.
pub fn effective_netns_path(options: &DialerOptions) -> Option<String> {
    options.netns.as_deref().map(resolve_netns_path)
}
