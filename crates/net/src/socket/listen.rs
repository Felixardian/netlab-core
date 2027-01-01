//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// Requested UDP socket buffer per direction (official
/// `constant/network.go` `UDPSocketBufferSize = 8 << 20`,
/// applied by `common/control/socket_buffer.go`
/// `UDPSocketBuffer` on every dialer/listener UDP socket).
pub const UDP_SOCKET_BUFFER_SIZE: usize = 8 << 20;

/// Effective UDP socket buffers read back after
/// [`apply_udp_socket_buffer`]: what the kernel actually
/// granted (Linux reports twice the accounting value and
/// clamps unprivileged requests to `rmem_max`/`wmem_max`;
/// `None` where the platform/readback is unsupported).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpSocketBuffers {
    pub requested: usize,
    pub recv: Option<i32>,
    pub send: Option<i32>,
}

/// Per-platform request size. BSD/darwin follow official
/// `common/listener/socket_buffer_bsd.go`: xnu `sbreserve()`
/// rejects oversized requests with ENOBUFS instead of
/// clamping, so request `kern.ipc.maxsockbuf * 2048 / 2304`.
#[cfg(any(
    target_os = "macos",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn udp_socket_buffer_target() -> i32 {
    use std::sync::OnceLock;
    static TARGET: OnceLock<i32> = OnceLock::new();
    *TARGET.get_or_init(|| {
        let mut max_sock_buf: u32 = 0;
        let mut len = std::mem::size_of::<u32>();
        // SAFETY: sysctlbyname writes at most `len` bytes into
        // the live u32; name is a static NUL-terminated string.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.ipc.maxsockbuf".as_ptr(),
                &mut max_sock_buf as *mut u32 as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || max_sock_buf == 0 {
            return UDP_SOCKET_BUFFER_SIZE as i32;
        }
        (u64::from(max_sock_buf) * 2048 / (256 + 2048)).min(i32::MAX as u64) as i32
    })
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
fn udp_socket_buffer_target() -> i32 {
    UDP_SOCKET_BUFFER_SIZE as i32
}

/// Best-effort 8 MiB `SO_RCVBUF`/`SO_SNDBUF` on a UDP fd,
/// official `sing/common/control/socket_buffer_*.go`
/// semantics: errors are ignored (never fail the bind/dial),
/// Linux/Android try `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`
/// first (succeeds only with CAP_NET_ADMIN) and fall back
/// to the plain options, which the kernel clamps to
/// `net.core.rmem_max`/`wmem_max`. The granted values are
/// read back so clamping is observable instead of silent.
/// The size is a queue cap, not an allocation: kernel
/// memory is only consumed by datagrams actually queued.
#[cfg(unix)]
pub fn apply_udp_socket_buffer(fd: i32) -> UdpSocketBuffers {
    let requested = udp_socket_buffer_target();
    let mut buffers = UdpSocketBuffers {
        requested: requested as usize,
        recv: None,
        send: None,
    };
    if fd < 0 {
        return buffers;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, requested).is_err() {
            let _ = setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, requested);
        }
        if setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, requested).is_err() {
            let _ = setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, requested);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, requested);
        let _ = setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, requested);
    }
    buffers.recv = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_RCVBUF);
    buffers.send = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_SNDBUF);
    buffers
}

/// Non-unix (Windows): official sets the same options via
/// winsock; this crate has no winsock fd path (`raw_fd` is
/// -1 there), so the request is a registered no-op.
#[cfg(not(unix))]
pub fn apply_udp_socket_buffer(_fd: i32) -> UdpSocketBuffers {
    UdpSocketBuffers {
        requested: UDP_SOCKET_BUFFER_SIZE,
        recv: None,
        send: None,
    }
}

/// Read back the active family's DF setting. The dialer applies these
/// options best-effort, so the requested value alone is not evidence.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn udp_df_enabled(socket: &tokio::net::UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(peer) = socket.peer_addr() else {
        return false;
    };
    let (level, name) = if peer.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    };
    // IP_PMTUDISC_DO, as set by apply_dialer_options. In particular,
    // DONT and the kernel default WANT do not guarantee DF.
    getsockopt_i32(socket.as_raw_fd(), level, name) == Some(2)
}

#[cfg(unix)]
fn getsockopt_i32(fd: i32, level: i32, name: i32) -> Option<i32> {
    let mut value: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    // SAFETY: fd is a live socket owned by the caller; the
    // kernel writes at most `len` bytes into the live i32.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut value as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(value)
}

/// Apply [`apply_udp_socket_buffer`] to an already-created
/// tokio UDP socket (data-plane sockets that bypass the
/// bind factory, e.g. openconnect Juniper ESP).
pub fn apply_udp_socket_buffer_to(socket: &tokio::net::UdpSocket) -> UdpSocketBuffers {
    apply_udp_socket_buffer(raw_fd(socket))
}

/// Read back the effective buffers of a UDP socket without
/// changing them (observability/tests).
pub fn udp_socket_buffers(socket: &tokio::net::UdpSocket) -> UdpSocketBuffers {
    #[cfg(unix)]
    {
        let fd = raw_fd(socket);
        UdpSocketBuffers {
            requested: udp_socket_buffer_target() as usize,
            recv: getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_RCVBUF),
            send: getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_SNDBUF),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        UdpSocketBuffers {
            requested: UDP_SOCKET_BUFFER_SIZE,
            recv: None,
            send: None,
        }
    }
}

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
    apply_udp_socket_buffer(raw_fd(&socket));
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
    bind_udp_options(addr, current_dialer_options(), false)
}

/// A dual-stack peer listener binds each family separately and retains the
/// requested port even when the dialer selects a specific source address.
pub fn bind_peer_udp(
    addr: SocketAddr,
    options: DialerOptions,
) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(bind_udp_options(addr, options, true)?)
}

fn bind_udp_options(
    addr: SocketAddr,
    options: DialerOptions,
    peer: bool,
) -> io::Result<std::net::UdpSocket> {
    let mut bind_addr = bind_address(&options, addr)?.unwrap_or(addr);
    if peer {
        bind_addr.set_port(addr.port());
    }
    let make = || {
        if peer && bind_addr.is_ipv6() {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            socket.set_only_v6(true)?;
            socket.bind(&bind_addr.into())?;
            Ok(socket.into())
        } else {
            std::net::UdpSocket::bind(bind_addr)
        }
    };
    let socket = with_netns(&options, make)?;
    socket.set_nonblocking(true)?;
    if interfaces::enabled(&options) {
        interfaces::bind_serial(raw_fd(&socket), &options)?;
    }
    apply_dialer_options(raw_fd(&socket), &options, false)?;
    apply_udp_socket_buffer(raw_fd(&socket));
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
        let std_socket = std::net::UdpSocket::bind(addr)?;
        apply_udp_socket_buffer(raw_fd(&std_socket));
        std_socket.set_nonblocking(true)?;
        return tokio::net::UdpSocket::from_std(std_socket);
    }
    let make = || std::net::UdpSocket::bind(addr);
    let std_socket = with_netns(options, make)?;
    apply_dialer_options(raw_fd(&std_socket), options, false)?;
    apply_udp_socket_buffer(raw_fd(&std_socket));
    std_socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_socket)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod df_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn only_connected_df_socket_supports_discovery() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let set = |n| {
            setsockopt_i32(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, n).unwrap()
        };
        set(2);
        assert!(!udp_df_enabled(&sock));
        sock.connect("127.0.0.1:443").await.unwrap();
        assert!(udp_df_enabled(&sock));
        for mode in [0, 1] {
            set(mode);
            assert!(!udp_df_enabled(&sock));
        }
    }
}
