//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// UDP bind with fd protection before any send/connect, honoring
/// the current dialer options (bind address/interface/mark/netns).
pub async fn bind_udp(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(bind_udp_std(addr)?)
}

/// UDP bind at exactly `addr` (no dialer bind-address override)
/// with fd protection before any send, left non-blocking.
/// For caller-chosen binds (QUIC server/realm/endpoint sockets,
/// gateway probes) that still egress and therefore must be
/// protected, but must not be moved by dialer options.
pub fn bind_udp_exact_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr)?;
    protect_fd(raw_fd(&socket))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Async variant of [`bind_udp_exact_std`].
pub async fn bind_udp_exact(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(bind_udp_exact_std(addr)?)
}

/// Synchronous variant returning the std socket (QUIC endpoint
/// construction): same dialer options + pre-send fd protection
/// as [`bind_udp`]. The socket is left non-blocking, as quinn
/// requires.
pub fn bind_udp_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let options = current_dialer_options();
    let bind_addr = bind_address(&options, addr)?.unwrap_or(addr);
    let make = || std::net::UdpSocket::bind(bind_addr);
    let socket = with_netns(&options, make)?;
    socket.set_nonblocking(true)?;
    let mut effective = options.clone();
    if effective.bind_interface.is_none() {
        if let Some(interface) = options
            .network_type
            .iter()
            .chain(options.fallback_network_type.iter())
            .find_map(|t| interface_for_type(t))
        {
            effective.bind_interface = Some(interface);
        } else if !options.network_type.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no host interface of network_type {:?} (host must push interfaces)",
                    options.network_type
                ),
            ));
        }
    }
    apply_dialer_options(raw_fd(&socket), &effective, false)?;
    protect_fd_for(raw_fd(&socket), Some(addr.ip()))?;
    Ok(socket)
}

/// Synchronous variant for std sockets (QUIC endpoint construction).
pub fn protect_std_udp(socket: &std::net::UdpSocket) -> io::Result<()> {
    protect_fd(raw_fd(socket))
}

/// Bind a TCP listener honoring listen options (bind_interface,
/// routing_mark, reuse_addr, netns, keepalive, fast open,
/// multipath) — option/inbound.go ListenOptions.
pub async fn bind_tcp_listener(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    let make = || -> io::Result<std::net::TcpListener> {
        if options.tcp_multi_path {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let domain = if addr.is_ipv6() {
                    libc::AF_INET6
                } else {
                    libc::AF_INET
                };
                // SAFETY: plain socket creation.
                let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 262) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                use std::os::fd::FromRawFd;
                // SAFETY: fd just created and owned here.
                let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
                apply_dialer_options(raw_fd(&listener), options, true)?;
                let (storage, len) = sockaddr_storage(addr);
                // SAFETY: storage holds a valid sockaddr.
                let rc = unsafe {
                    libc::bind(
                        raw_fd(&listener),
                        &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                        len,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: bound listening socket fd.
                if unsafe { libc::listen(raw_fd(&listener), 1024) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                return Ok(listener);
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "`tcp_multi_path` is only supported on Linux/Android",
                ));
            }
        }
        let listener = std::net::TcpListener::bind(addr)?;
        Ok(listener)
    };
    // Socket options that must precede bind (reuse/mark/interface)
    // need a raw socket; use TcpSocket when options are set.
    if options.is_empty() {
        return tokio::net::TcpListener::bind(addr).await;
    }
    if options.tcp_multi_path {
        let listener = with_netns(options, make)?;
        listener.set_nonblocking(true)?;
        return tokio::net::TcpListener::from_std(listener);
    }
    let make_socket = || {
        if addr.is_ipv6() {
            tokio::net::TcpSocket::new_v6()
        } else {
            tokio::net::TcpSocket::new_v4()
        }
    };
    let socket = with_netns(options, make_socket)?;
    apply_dialer_options(raw_fd(&socket), options, true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// TCP listener from a config listen string ("127.0.0.1:9090",
/// ":9090", "localhost:9090") through the factory: resolve,
/// then [`bind_tcp_listener`] per address. Service listeners
/// (clash_api/v2ray_api/derp/...) use this instead of raw
/// `TcpListener::bind`.
pub async fn bind_tcp_listener_str(listen: &str) -> io::Result<tokio::net::TcpListener> {
    bind_tcp_listener_str_with_options(listen, &DialerOptions::default()).await
}

/// Like [`bind_tcp_listener_str`], honoring listen dialer
/// options (netns / bind_interface / routing mark ...):
/// service listen options carry them in `ListenOptions.dialer`
/// (common/netns: the listener lives in the named namespace).
pub async fn bind_tcp_listener_str_with_options(
    listen: &str,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpListener> {
    let (host, port) = common::addr::split_host_port(listen, 0);
    let host = if host.is_empty() { "0.0.0.0" } else { &host };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return bind_tcp_listener(SocketAddr::new(ip, port), options).await;
    }
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "listen host did not resolve");
    for addr in tokio::net::lookup_host((host, port)).await? {
        match bind_tcp_listener(addr, options).await {
            Ok(listener) => return Ok(listener),
            Err(error) => last_err = error,
        }
    }
    Err(last_err)
}

/// UDP listener from a config host/port through the factory
/// (resolved service, derp STUN, ...). Listener-facing: no
/// protect, like [`bind_udp_listener`].
pub async fn bind_udp_listener_host(host: &str, port: u16) -> io::Result<tokio::net::UdpSocket> {
    bind_udp_listener_host_with_options(host, port, &DialerOptions::default()).await
}

/// Like [`bind_udp_listener_host`], honoring listen dialer
/// options (netns / bind_interface / routing mark ...).
pub async fn bind_udp_listener_host_with_options(
    host: &str,
    port: u16,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    let host = if host.is_empty() { "0.0.0.0" } else { host };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return bind_udp_listener(SocketAddr::new(ip, port), options).await;
    }
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "listen host did not resolve");
    for addr in tokio::net::lookup_host((host, port)).await? {
        match bind_udp_listener(addr, options).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_err = error,
        }
    }
    Err(last_err)
}

/// Bind a UDP listener honoring listen options.
pub async fn bind_udp_listener(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    if options.is_empty() {
        return tokio::net::UdpSocket::bind(addr).await;
    }
    let make = || std::net::UdpSocket::bind(addr);
    let std_socket = with_netns(options, make)?;
    apply_dialer_options(raw_fd(&std_socket), options, false)?;
    std_socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_socket)
}
