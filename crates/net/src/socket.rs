//! Socket construction and UDP batch primitives (Phase 2a
//! extraction from `platform::platform`, pure move).
//! Egress sockets are created here so the host protector
//! (`platform::protect_fd_for`) runs before connect/send;
//! inbound listeners face clients and skip protect.

use common::{BindAddress, DialerOptions};
use platform::{
    bind_to_interface, format_os_error, interface_for_type, interface_index, protect_fd,
    protect_fd_for, resolve_netns, resolve_netns_path, set_socket_mark,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

tokio::task_local! {
    static CURRENT_DIALER: DialerOptions;
}

/// Run `future` with `options` as the egress dialer options.
/// The scope is unconditional: an empty `options` must clear any
/// outer task-local (e.g. a DNS remote server or detour leaf with
/// no dialer fields of its own must not inherit the dialing
/// node's bind_interface/network_type/routing_mark).
pub async fn with_dialer_options<F: std::future::Future>(
    options: DialerOptions,
    future: F,
) -> F::Output {
    CURRENT_DIALER.scope(options, future).await
}

pub fn current_dialer_options() -> DialerOptions {
    CURRENT_DIALER.try_with(|o| o.clone()).unwrap_or_default()
}

/// Route-action dialer override (adapter.InboundContext
/// NetworkStrategy/FallbackDelay from route/route-options/
/// bypass actions): wins over the outbound's own dialer fields
/// and route.default_* for this connection only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RouteDialerOverride {
    pub network_strategy: Option<String>,
    pub fallback_delay: Option<Duration>,
}

tokio::task_local! {
    static ROUTE_DIALER_OVERRIDE: RouteDialerOverride;
}

pub async fn with_route_dialer_override<F: std::future::Future>(
    route_override: RouteDialerOverride,
    future: F,
) -> F::Output {
    ROUTE_DIALER_OVERRIDE.scope(route_override, future).await
}

pub fn current_route_dialer_override() -> RouteDialerOverride {
    ROUTE_DIALER_OVERRIDE
        .try_with(|o| o.clone())
        .unwrap_or_default()
}

tokio::task_local! {
    static UDP_CONNECT: bool;
}

/// Route-options `udp_connect` (adapter.InboundContext
/// UDPConnect, route/conn.go NewPacketConnection): the
/// packet connection is dialed connected to the destination
/// instead of listened unconnected. Scoped by the engine
/// around the outbound leaf creation so the direct leaf can
/// connect its socket; the engine also pins the returned
/// packet conn to the destination for protocol outbounds.
pub async fn with_udp_connect<F: std::future::Future>(enabled: bool, future: F) -> F::Output {
    UDP_CONNECT.scope(enabled, future).await
}

pub fn current_udp_connect() -> bool {
    UDP_CONNECT.try_with(|enabled| *enabled).unwrap_or(false)
}

tokio::task_local! {
    static ROUTE_DESTINATION_IPS: Vec<std::net::IpAddr>;
}

/// 141: route `resolve` action result for a UDP packet
/// connection, scoped around leaf creation so the direct
/// leaf uses the explicitly resolved addresses instead of
/// re-resolving through its own/default resolver.
pub async fn with_route_destination_ips<F: std::future::Future>(
    ips: Vec<std::net::IpAddr>,
    future: F,
) -> F::Output {
    ROUTE_DESTINATION_IPS.scope(ips, future).await
}

pub fn current_route_destination_ips() -> Vec<std::net::IpAddr> {
    ROUTE_DESTINATION_IPS
        .try_with(|ips| ips.clone())
        .unwrap_or_default()
}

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
fn sendmmsg_batch(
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

/// Host network interface for network_type selection
/// (libbox UpdateDefaultInterface / getInterfaces).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn setsockopt_i32(fd: i32, level: i32, name: i32, value: i32) -> io::Result<()> {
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
fn setsockopt_i32(_fd: i32, _level: i32, _name: i32, _value: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialer socket option is only supported on Linux/Android",
    ))
}

/// Apply dialer socket options to an egress fd before connect.
fn apply_dialer_options(fd: i32, options: &DialerOptions, tcp: bool) -> io::Result<()> {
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
fn protect_path_send(fd: i32, path: &str) -> io::Result<()> {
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
fn protect_path_send(_fd: i32, _path: &str) -> io::Result<()> {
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
fn in_netns<T: Send>(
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
fn in_netns<T: Send>(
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
fn with_netns<T: Send>(
    options: &DialerOptions,
    create: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    match &options.netns {
        Some(name_or_path) => in_netns(name_or_path, create),
        None => create(),
    }
}

#[cfg(unix)]
fn raw_fd<T: std::os::fd::AsRawFd>(socket: &T) -> i32 {
    socket.as_raw_fd()
}

#[cfg(not(unix))]
fn raw_fd<T>(_socket: &T) -> i32 {
    // Windows hosts have no VpnService-style protect; the callback
    // receives -1 and is expected to no-op (deviation: libbox
    // desktop uses interface binding instead, not ported).
    -1
}

/// TCP connect with pre-connect fd protection and the current
/// dialer options (bind/mark/keepalive/timeout/network type).
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let options = current_dialer_options();
    if !options.network_type.is_empty() || !options.fallback_network_type.is_empty() {
        return connect_tcp_network_types(addr, &options).await;
    }
    connect_tcp_with(addr, &options).await
}

/// Stagger between starting successive address attempts in
/// [`connect_tcp_any`] (RFC 8305 Happy Eyeballs recommended
/// connection-attempt delay). Address *order* is not changed:
/// the resolver/`domain_strategy` ordering decides which
/// address is attempted first, this only bounds how long a
/// slow/blackholed attempt can block the next one.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Connect to the first reachable address, racing later
/// addresses Happy-Eyeballs style: the first address starts
/// immediately, each next address starts
/// [`HAPPY_EYEBALLS_DELAY`] after the previous start — or
/// immediately when an in-flight attempt fails — the first
/// success wins and the remaining attempts are cancelled and
/// awaited before returning. Trying addresses strictly
/// serially meant each blackholed IP burned the full 5s
/// connect timeout before the next was attempted: a node
/// domain resolving to several addresses (some blocked/dead)
/// exhausted a urltest probe's whole budget before reaching a
/// working address, so reachable nodes tested as dead. Every
/// attempt still goes through [`connect_tcp`], so each socket
/// is protected before its SYN and the dialer constraints
/// (bind address/interface, mark, netns, network-type
/// strategy, connect timeout) apply per attempt exactly as
/// for a single-address dial. The current dialer options are
/// captured and re-applied inside each spawned attempt (the
/// task-local does not cross `spawn`).
pub async fn connect_tcp_any(addrs: &[SocketAddr]) -> io::Result<tokio::net::TcpStream> {
    match addrs {
        [] => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses to connect to",
        )),
        [only] => connect_tcp(*only).await,
        _ => {
            let options = current_dialer_options();
            race_connect(addrs.to_vec(), HAPPY_EYEBALLS_DELAY, move |addr| {
                let options = options.clone();
                async move { with_dialer_options(options, connect_tcp(addr)).await }
            })
            .await
        }
    }
}

/// Generic staggered address race behind [`connect_tcp_any`],
/// split out so the timing/cancellation semantics are testable
/// without real sockets. Duplicate addresses are attempted
/// once, first occurrence wins (input order is preserved).
/// On success the losing attempts are aborted *and awaited*,
/// so no socket/future outlives the call; dropping this
/// future likewise aborts every in-flight attempt (JoinSet
/// drop). If every attempt fails, the error names each
/// address and its failure in input order (a single failure
/// is returned unchanged, preserving its kind/OS error).
async fn race_connect<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    delay: Duration,
    mut attempt: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    let mut unique: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        if !unique.contains(addr) {
            unique.push(*addr);
        }
    }
    if unique.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses to connect to",
        ));
    }
    let mut set: tokio::task::JoinSet<(usize, SocketAddr, io::Result<T>)> =
        tokio::task::JoinSet::new();
    let mut next = 0usize;
    macro_rules! spawn_next {
        () => {{
            let addr = unique[next];
            let index = next;
            next += 1;
            let fut = attempt(addr);
            set.spawn(async move { (index, addr, fut.await) });
        }};
    }
    spawn_next!();
    let mut deadline = tokio::time::Instant::now() + delay;
    let mut failures: Vec<(usize, SocketAddr, io::Error)> = Vec::new();
    let mut panicked = 0usize;
    loop {
        if set.is_empty() {
            // Every started attempt failed and none are left
            // to start (a failure with addresses remaining
            // spawns the next one below, so this is terminal).
            break;
        }
        let joined = if next < unique.len() {
            tokio::select! {
                joined = set.join_next() => joined,
                _ = tokio::time::sleep_until(deadline) => {
                    spawn_next!();
                    deadline = tokio::time::Instant::now() + delay;
                    continue;
                }
            }
        } else {
            set.join_next().await
        };
        match joined {
            Some(Ok((_, _, Ok(value)))) => {
                // First success wins; cancel the rest and wait
                // for their futures (and sockets) to drop so
                // nothing races on in the background.
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Ok(value);
            }
            Some(Ok((index, addr, Err(error)))) => {
                failures.push((index, addr, error));
                // A failed attempt frees its slot at once: do
                // not make the next address wait out the
                // stagger behind an already-dead attempt.
                if next < unique.len() {
                    spawn_next!();
                    deadline = tokio::time::Instant::now() + delay;
                }
            }
            // A panicked/aborted attempt task counts as a
            // failure of that address only via the aggregate
            // below if nothing else succeeds; it must not
            // wedge the race.
            Some(Err(_)) => {
                panicked += 1;
                if next < unique.len() {
                    spawn_next!();
                    deadline = tokio::time::Instant::now() + delay;
                }
            }
            None => break,
        }
    }
    failures.sort_by_key(|(index, _, _)| *index);
    match failures.len() {
        0 if panicked > 0 => Err(io::Error::other(
            "connect attempt task failed before completing",
        )),
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses to connect to",
        )),
        1 => Err(failures.pop().unwrap().2),
        _ => {
            let kind = failures[0].2.kind();
            let detail = failures
                .iter()
                .map(|(_, addr, error)| format!("{addr}: {error}"))
                .collect::<Vec<_>>()
                .join("; ");
            Err(io::Error::new(
                kind,
                format!(
                    "connect to all {} addresses failed: {detail}",
                    failures.len()
                ),
            ))
        }
    }
}

/// Blocking TCP connect for synchronous callers (script
/// $httpClient, UI direct probe): same pre-connect egress
/// protection as [`connect_tcp`]. `TcpStream::connect_timeout`
/// alone would send the SYN through the tun interface before
/// any protect could run.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn connect_tcp_std(addr: SocketAddr, timeout: Duration) -> io::Result<std::net::TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let options = current_dialer_options();
    let stream = with_netns(&options, move || {
        // SAFETY: plain socket creation; fd owned by the stream.
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd just created and owned here.
        Ok(unsafe { std::net::TcpStream::from_raw_fd(fd) })
    })?;
    let fd = stream.as_raw_fd();
    if let Some(bind) = bind_address(&options, addr)? {
        // Best-effort parity with connect_tcp_with's bind.
        let (storage, len) = sockaddr_storage(bind);
        // SAFETY: storage holds a valid sockaddr of length len.
        if unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    apply_dialer_options(stream.as_raw_fd(), &options, true)?;
    stream.set_nodelay(true)?;
    protect_fd_for(stream.as_raw_fd(), Some(addr.ip()))?;
    stream.set_nonblocking(true)?;
    let (storage, len) = sockaddr_storage(addr);
    // SAFETY: storage holds a valid sockaddr of length len.
    let rc = unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: poll on the owned fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, millis) };
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {addr} timeout"),
            ));
        }
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut err: i32 = 0;
        let mut err_len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: getsockopt SO_ERROR into local.
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut i32 as *mut libc::c_void,
                &mut err_len,
            );
        }
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn connect_tcp_std(addr: SocketAddr, timeout: Duration) -> io::Result<std::net::TcpStream> {
    // No pre-connect fd control ported here; the protector
    // callback is the Android/Linux mechanism above.
    let options = current_dialer_options();
    with_netns(&options, move || {
        std::net::TcpStream::connect_timeout(&addr, timeout)
    })
}

async fn connect_tcp_network_types(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    let strategy = options.network_strategy.as_deref().unwrap_or("default");
    let primary: Vec<String> = options
        .network_type
        .iter()
        .filter_map(|t| interface_for_type(t))
        .collect();
    let fallback: Vec<String> = options
        .fallback_network_type
        .iter()
        .filter_map(|t| interface_for_type(t))
        .collect();
    if primary.is_empty() && fallback.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no host interface of network_type {:?} / fallback {:?} (host must push interfaces)",
                options.network_type, options.fallback_network_type
            ),
        ));
    }
    let attempt = |interface: String| {
        let mut opts = options.clone();
        opts.bind_interface = Some(interface);
        opts.network_type.clear();
        opts.fallback_network_type.clear();
        async move { connect_tcp_with(addr, &opts).await }
    };
    match strategy {
        "hybrid" if !primary.is_empty() && !fallback.is_empty() => {
            tokio::select! {
                result = attempt(primary[0].clone()) => result,
                result = attempt(fallback[0].clone()) => result,
            }
        }
        "fallback" if !primary.is_empty() && !fallback.is_empty() => {
            let delay = options.fallback_delay.unwrap_or(Duration::from_secs(1));
            tokio::select! {
                result = attempt(primary[0].clone()) => {
                    match result {
                        Ok(stream) => Ok(stream),
                        Err(_) => attempt(fallback[0].clone()).await,
                    }
                }
                _ = tokio::time::sleep(delay) => {
                    tokio::select! {
                        result = attempt(primary[0].clone()) => result,
                        result = attempt(fallback[0].clone()) => result,
                    }
                }
            }
        }
        _ => {
            let mut last_err = None;
            for interface in primary.iter().chain(fallback.iter()) {
                match attempt(interface.clone()).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no network interface available")
            }))
        }
    }
}

async fn connect_tcp_with(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    let timeout = options.connect_timeout.unwrap_or(Duration::from_secs(5));
    let connect = async {
        if options.tcp_multi_path {
            return connect_mptcp(addr, options).await;
        }
        let make_socket = || {
            if addr.is_ipv6() {
                tokio::net::TcpSocket::new_v6()
            } else {
                tokio::net::TcpSocket::new_v4()
            }
        };
        let socket = with_netns(options, make_socket)?;
        if let Some(bind) = bind_address(options, addr)? {
            socket.bind(bind)?;
        }
        apply_dialer_options(raw_fd(&socket), options, true)?;
        // Go net.Dialer defaults TCP_NODELAY on; without it the
        // small handshake writes (TLS ClientHello, vless header,
        // inner ClientHello, HEAD) stall on Nagle + delayed ACK
        // at every stage, adding 40-200ms per round trip to
        // dials and urltest probes.
        socket.set_nodelay(true)?;
        protect_fd_for(raw_fd(&socket), Some(addr.ip()))?;
        socket.connect(addr).await
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect {addr} timeout"),
        )),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn sockaddr_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sin as *const libc::sockaddr_in as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let mut sin: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin.sin6_port = v6.port().to_be();
            sin.sin6_addr.s6_addr = v6.ip().octets();
            sin.sin6_scope_id = v6.scope_id();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sin as *const libc::sockaddr_in6 as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn sockaddr_from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: storage was filled by recvmsg for its family.
    unsafe {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let sin = &*(storage as *const _ as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::new(ip.into(), u16::from_be(sin.sin_port)))
            }
            libc::AF_INET6 => {
                let sin = &*(storage as *const _ as *const libc::sockaddr_in6);
                let ip = std::net::Ipv6Addr::from(sin.sin6_addr.s6_addr);
                Some(SocketAddr::new(ip.into(), u16::from_be(sin.sin6_port)))
            }
            _ => None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_mptcp(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    // IPPROTO_MPTCP (262): create the socket manually, connect
    // non-blocking, hand to tokio.
    let make = || -> io::Result<std::net::TcpStream> {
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
        Ok(unsafe { std::net::TcpStream::from_raw_fd(fd) })
    };
    let stream = with_netns(options, make)?;
    use std::os::fd::AsRawFd;
    apply_dialer_options(stream.as_raw_fd(), options, true)?;
    stream.set_nodelay(true)?;
    protect_fd_for(stream.as_raw_fd(), Some(addr.ip()))?;
    stream.set_nonblocking(true)?;
    let connect_result = {
        let (storage, len) = match addr {
            SocketAddr::V4(v4) => {
                let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let mut sin: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin.sin6_port = v6.port().to_be();
                sin.sin6_addr.s6_addr = v6.ip().octets();
                sin.sin6_scope_id = v6.scope_id();
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in6 as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        };
        // SAFETY: storage holds a valid sockaddr of length len.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    match connect_result {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            // Own a dup in the blocking task: capturing the raw
            // fd would dangle (and possibly alias a reused fd)
            // if this future is cancelled and `stream` dropped
            // while poll is still running.
            let poll_stream = stream.try_clone()?;
            tokio::task::spawn_blocking(move || {
                let fd = poll_stream.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: poll on the dup owned by this task.
                let rc = unsafe { libc::poll(&mut pfd, 1, 5000) };
                if rc <= 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "mptcp connect timeout",
                    ));
                }
                let mut err: i32 = 0;
                let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
                // SAFETY: getsockopt SO_ERROR into local.
                unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        &mut err as *mut i32 as *mut libc::c_void,
                        &mut len,
                    );
                }
                if err == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(err))
                }
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        }
        Err(e) => return Err(e),
    }
    tokio::net::TcpStream::from_std(stream)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn connect_mptcp(
    _addr: SocketAddr,
    _options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "`tcp_multi_path` is only supported on Linux/Android",
    ))
}

/// TCP connect to a host name through the same factory as
/// [`connect_tcp`]: resolve first (system resolver; callers with
/// an engine DNS layer resolve there and call [`connect_tcp_any`]
/// directly), then protect-before-connect per address. Side
/// connections (shadowtls handshake server, UPnP gateway, ...)
/// must use this instead of `TcpStream::connect((host, port))`,
/// which resolves AND connects with no fd protection, looping
/// into the TUN on Android.
pub async fn connect_tcp_resolved(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect_tcp(SocketAddr::new(ip, port)).await;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    connect_tcp_any(&addrs).await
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
fn set_tproxy_options(fd: i32, is_ipv6: bool, is_udp: bool) -> io::Result<()> {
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
fn bind_tproxy_tcp_in(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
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
fn bind_tproxy_udp_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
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
fn bind_tproxy_writeback_in(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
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

/// common/dialer/default.go localAddress: exact bind
/// address as-is; a bind prefix resolves through the
/// source-address table (host interface addresses,
/// restricted to bind_interface when set) and errors
/// when nothing matches. A link-local IPv6 pick carries
/// the interface scope id (upstream WithZone).
/// Deviation: enumeration is not netns-scoped (upstream
/// bypasses the manager table under netns but still
/// enumerates host interfaces in that case).
fn bind_address(options: &DialerOptions, addr: SocketAddr) -> io::Result<Option<SocketAddr>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_address_prefix_without_source_errors() {
        // TEST-NET-3 prefix no host interface owns: dial-time
        // error, not a silent unbound socket.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("203.0.113.0/24"),
            ..Default::default()
        };
        let error = bind_address(&options, "198.51.100.1:443".parse().unwrap()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no source address matching 203.0.113.0/24"),
            "{error}"
        );
        // Exact bind and unset bind keep the old behavior.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("192.0.2.5"),
            ..Default::default()
        };
        assert_eq!(
            bind_address(&options, "198.51.100.1:443".parse().unwrap()).unwrap(),
            Some("192.0.2.5:0".parse().unwrap())
        );
        assert_eq!(
            bind_address(
                &DialerOptions::default(),
                "198.51.100.1:443".parse().unwrap()
            )
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn connect_tcp_any_races_past_blackholed_first_address() {
        // Regression: serial per-IP connects burned the full 5s
        // connect timeout on a blackholed first address, so a
        // urltest probe died before reaching a working address.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let blackhole: SocketAddr = "10.255.255.1:65000".parse().unwrap();
        let started = std::time::Instant::now();
        let stream = connect_tcp_any(&[blackhole, good]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        assert!(connect_tcp_any(&[]).await.is_err());
    }

    /// Drop-counting guard proving losing/cancelled attempts
    /// are actually torn down, not left running.
    struct DropGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn race_slow_first_address_is_overtaken_and_cancelled() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let drops = Arc::new(AtomicUsize::new(0));
        let slow: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let fast: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let started = std::time::Instant::now();
        let winner = race_connect(vec![slow, fast], Duration::from_millis(50), {
            let drops = drops.clone();
            move |addr| {
                let guard = DropGuard(drops.clone());
                async move {
                    let _guard = guard;
                    if addr == slow {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, fast);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        // Both attempt futures dropped before the race
        // returned: the loser was cancelled and awaited.
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn race_fast_failure_starts_next_address_immediately() {
        let dead: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let good: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let started = std::time::Instant::now();
        // A 30s stagger must not delay the second address
        // once the first has already failed.
        let winner = race_connect(
            vec![dead, good],
            Duration::from_secs(30),
            move |addr| async move {
                if addr == dead {
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, good);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn race_stagger_holds_next_address_until_delay() {
        use std::sync::{Arc, Mutex};
        let first: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let second: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let starts = Arc::new(Mutex::new(Vec::new()));
        let t0 = std::time::Instant::now();
        let winner = race_connect(vec![first, second], Duration::from_millis(120), {
            let starts = starts.clone();
            move |addr| {
                let starts = starts.clone();
                async move {
                    starts.lock().unwrap().push((addr, t0.elapsed()));
                    if addr == first {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, second);
        let starts = starts.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[0].0, first, "input order must be preserved");
        assert!(
            starts[1].1 >= Duration::from_millis(100),
            "second attempt started after {:?}, before the stagger",
            starts[1].1
        );
    }

    #[tokio::test]
    async fn race_all_failures_aggregate_in_input_order() {
        let a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let b: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        // b fails first (a is slow), but the aggregate must
        // still list a before b, naming both addresses.
        let error = race_connect(
            vec![a, b, a],
            Duration::from_millis(30),
            move |addr| async move {
                if addr == a {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Err::<SocketAddr, _>(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "connection refused",
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("all 2 addresses failed"), "{message}");
        let a_pos = message.find("192.0.2.1:443").expect(&message);
        let b_pos = message.find("[2001:db8::1]:443").expect(&message);
        assert!(a_pos < b_pos, "{message}");
        assert!(message.contains("connect timeout"), "{message}");
        assert!(message.contains("connection refused"), "{message}");
    }

    #[tokio::test]
    async fn race_outer_cancellation_tears_down_attempts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let drops = Arc::new(AtomicUsize::new(0));
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ];
        let task = tokio::spawn(race_connect(addrs, Duration::from_millis(30), {
            let drops = drops.clone();
            move |addr| {
                let guard = DropGuard(drops.clone());
                async move {
                    let _guard = guard;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(addr)
                }
            }
        }));
        // Let both attempts start, then cancel the whole race.
        tokio::time::sleep(Duration::from_millis(150)).await;
        task.abort();
        let _ = task.await;
        for _ in 0..100 {
            if drops.load(Ordering::SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn empty_dialer_options_clear_outer_scope() {
        // A leaf/remote with no dialer fields must not inherit
        // the outer node's bind_interface/network_type.
        let outer = DialerOptions {
            bind_interface: Some("wlan0".into()),
            network_type: vec!["wifi".into()],
            ..Default::default()
        };
        let seen = with_dialer_options(outer, async {
            let inner =
                with_dialer_options(DialerOptions::default(), async { current_dialer_options() })
                    .await;
            (inner, current_dialer_options())
        })
        .await;
        assert!(seen.0.is_empty(), "inner scope leaked: {:?}", seen.0);
        assert_eq!(seen.1.bind_interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn udp_gso_grouping_and_disable_switch() {
        // OUT-22: unset/true keep GSO, false disables
        // (common/udpgso Disabled; env prohibition wins and
        // is not set in the test environment).
        assert!(!udp_gso_disabled(None));
        assert!(!udp_gso_disabled(Some(true)));
        assert!(udp_gso_disabled(Some(false)));
        let a: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:54".parse().unwrap();
        let p4 = [0u8; 4];
        let p2 = [0u8; 2];
        let p8 = [0u8; 8];
        // Equal-size run + shorter tail coalesce; a larger
        // next datagram or a different destination breaks.
        let packets = [(a, &p4[..]), (a, &p4[..]), (a, &p2[..]), (a, &p4[..])];
        assert_eq!(udp_gso_groups(&packets), vec![(0, 3, 4), (3, 4, 4)]);
        let packets = [(a, &p4[..]), (a, &p8[..]), (b, &p8[..]), (b, &p8[..])];
        assert_eq!(
            udp_gso_groups(&packets),
            vec![(0, 1, 4), (1, 2, 8), (2, 4, 8)]
        );
        // 64-segment cap.
        let many: Vec<(SocketAddr, &[u8])> = (0..70).map(|_| (a, &p4[..])).collect();
        assert_eq!(udp_gso_groups(&many), vec![(0, 64, 4), (64, 70, 4)]);
    }

    #[tokio::test]
    async fn send_udp_batch_delivers_datagrams() {
        // OUT-22: batch send (GSO on and off) delivers each
        // datagram intact over loopback.
        for disable_gso in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = receiver.local_addr().unwrap();
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let payloads: Vec<Vec<u8>> = (0..5)
                .map(|i| vec![i as u8; if i == 4 { 3 } else { 64 }])
                .collect();
            let packets: Vec<(SocketAddr, &[u8])> = payloads
                .iter()
                .map(|payload| (destination, payload.as_slice()))
                .collect();
            match send_udp_batch(&sender, &packets, disable_gso).await {
                Ok(()) => {}
                // Sandboxed dev hosts may prohibit UDP sends
                // outright; CI exercises the real path.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
                Err(error) => panic!("send_udp_batch: {error}"),
            }
            let mut received = Vec::new();
            let mut buf = [0u8; 128];
            for _ in 0..payloads.len() {
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                received.push(buf[..n].to_vec());
            }
            assert_eq!(received, payloads, "disable_gso={disable_gso}");
        }
    }
}
