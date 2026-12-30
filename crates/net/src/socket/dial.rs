//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

/// TCP connect with pre-connect fd protection and the current
/// dialer options (bind/mark/keepalive/timeout/network type).
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let options = current_dialer_options();
    if interfaces::enabled(&options) {
        return connect_tcp_network_types(&[addr], &options).await;
    }
    connect_tcp_with(addr, &options).await
}

/// sing/common/network/multi.go (v1.15.0-beta.6 dependency).
pub(crate) const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(300);

fn fallback_delay(options: &DialerOptions) -> Duration {
    if options.fallback_immediate {
        return Duration::ZERO;
    }
    options
        .fallback_delay
        .filter(|d| !d.is_zero())
        .unwrap_or(HAPPY_EYEBALLS_DELAY)
}

fn connect_budget(options: &DialerOptions) -> Duration {
    options
        .connect_timeout
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(5))
}

/// Alternate address families, preserving the order within each family.
/// sing uses the first address for preference and groups mapped IPv4 with IPv4.
fn interleave(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (primary, secondary): (Vec<_>, Vec<_>) = addrs
        .iter()
        .copied()
        .partition(|a| a.ip().to_canonical().is_ipv6() == prefer_v6);
    let mut ordered = Vec::with_capacity(addrs.len());
    for i in 0..primary.len().max(secondary.len()) {
        ordered.extend(primary.get(i).copied());
        ordered.extend(secondary.get(i).copied());
    }
    ordered
}

/// Connect to the first reachable address, racing later
/// addresses Happy-Eyeballs style: the first address starts
/// immediately, each next address starts
/// after the configured fallback delay (default 300 ms), or
/// immediately when an in-flight attempt fails — the first
/// success wins and the remaining attempts are cancelled and
/// awaited before returning. Trying addresses strictly
/// serially meant each blackholed IP burned the full 5s
/// connect timeout before the next was attempted: a node
/// domain resolving to several addresses (some blocked/dead)
/// exhausted a urltest probe's whole budget before reaching a
/// working address, so reachable nodes tested as dead. Every
/// attempt still goes through [`connect_tcp_with`], so each socket
/// is protected before its SYN and the dialer constraints
/// (bind address/interface, mark, netns, network-type
/// strategy, connect timeout) apply per attempt exactly as
/// for a single-address dial. Options are passed into each attempt.
pub async fn connect_tcp_any(addrs: &[SocketAddr]) -> io::Result<tokio::net::TcpStream> {
    match addrs {
        [] => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "network: no destination addresses",
        )),
        [only] => connect_tcp(*only).await,
        _ => {
            let options = current_dialer_options();
            if interfaces::enabled(&options) {
                return connect_tcp_network_types(addrs, &options).await;
            }
            connect_addresses(addrs, options, None).await
        }
    }
}

async fn connect_addresses(
    addrs: &[SocketAddr],
    options: DialerOptions,
    denied: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> io::Result<tokio::net::TcpStream> {
    let delay = fallback_delay(&options);
    let serial = options.tcp_fast_open;
    let attempt = move |addr| {
        let opts = options.clone();
        let denied = denied.clone();
        async move {
            let attempt = connect_tcp_with(addr, &opts);
            match denied {
                Some(flag) => interfaces::observe_bind(flag, attempt).await,
                None => attempt.await,
            }
        }
    };
    if let [only] = addrs {
        return attempt(*only).await;
    }
    if serial {
        serial_connect(addrs.to_vec(), attempt).await
    } else {
        race_connect(interleave(addrs), delay, attempt).await
    }
}

/// TFO follows the resolver's serial order. Failure starts the next address.
async fn serial_connect<T, F, Fut>(addrs: Vec<SocketAddr>, mut attempt: F) -> io::Result<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let mut errors = Vec::new();
    for addr in addrs {
        match attempt(addr).await {
            Ok(value) => return Ok(value),
            Err(error) => errors.push(error),
        }
    }
    address_errors(errors)
}

/// Generic staggered address race behind [`connect_tcp_any`],
/// split out so the timing/cancellation semantics are testable
/// without real sockets. As in sing/common/network/multi.go, start one
/// attempt per candidate, even when the resolver repeats an address.
/// Independent callers must never share a TCP connection.
/// On success the losing attempts are aborted *and awaited*,
/// so no socket/future outlives the call; dropping this
/// future likewise aborts every in-flight attempt. Errors retain completion
/// order, as received on the Go results channel.
pub(crate) async fn race_connect<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    delay: Duration,
    mut attempt: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "network: no destination addresses",
        ));
    }
    let mut set: tokio::task::JoinSet<io::Result<T>> = tokio::task::JoinSet::new();
    let mut next = 0usize;
    macro_rules! spawn_next {
        () => {{
            let addr = addrs[next];
            next += 1;
            set.spawn(attempt(addr));
        }};
    }
    spawn_next!();
    let mut deadline = tokio::time::Instant::now() + delay;
    let mut failures = Vec::new();
    loop {
        if set.is_empty() {
            // Every started attempt failed and none are left
            // to start (a failure with addresses remaining
            // spawns the next one below, so this is terminal).
            break;
        }
        let joined = if next < addrs.len() {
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
            Some(Ok(Ok(value))) => {
                // First success wins; cancel the rest and wait
                // for their futures (and sockets) to drop so
                // nothing races on in the background.
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Ok(value);
            }
            Some(Ok(Err(error))) => {
                failures.push(error);
                // A failed attempt frees its slot at once: do
                // not make the next address wait out the
                // stagger behind an already-dead attempt.
                if next < addrs.len() {
                    spawn_next!();
                    deadline = tokio::time::Instant::now() + delay;
                }
            }
            // A panicked/aborted attempt task counts as a
            // failure of that address only via the aggregate
            // below if nothing else succeeds; it must not
            // wedge the race.
            Some(Err(e)) => {
                failures.push(io::Error::other(e));
                if next < addrs.len() {
                    spawn_next!();
                    deadline = tokio::time::Instant::now() + delay;
                }
            }
            None => break,
        }
    }
    address_errors(failures)
}

/// sing/common/exceptions/multi.go Errors: first occurrence of each
/// message wins. A single error keeps its original OS code and kind.
pub(super) fn address_errors<T>(mut errors: Vec<io::Error>) -> io::Result<T> {
    let mut seen = std::collections::HashSet::new();
    errors.retain(|e| seen.insert(e.to_string()));
    match errors.len() {
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "network: no destination addresses",
        )),
        1 => Err(errors.remove(0)),
        _ => Err(io::Error::new(
            errors[0].kind(),
            format!(
                "({})",
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" | ")
            ),
        )),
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

// Race interfaces outside the address race: each selected interface gets
// its own stagger and preserves the resolver's full address list.
async fn connect_tcp_network_types(
    addrs: &[SocketAddr],
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    let plan = interfaces::current(options)?;
    let delay = fallback_delay(options);
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let state = interfaces::history();
    let fast = state.fast();
    let mut primary = plan.primary;
    let mut fallback = plan.fallback;
    let initial = primary.clone();
    if fast {
        primary.append(&mut fallback);
    }
    let denied = Arc::new(AtomicBool::new(false));
    let result = race_interfaces(primary, fallback, delay, |name| {
        let mut opts = options.clone();
        opts.bind_interface = (name != plan.default).then(|| name.clone());
        let mut addrs = addrs.to_vec();
        let index = interface_index(&name);
        for addr in &mut addrs {
            if let SocketAddr::V6(v6) = addr {
                if v6.scope_id() == 0 && v6.ip().is_unicast_link_local() {
                    v6.set_scope_id(index);
                }
            }
        }
        let first = initial.contains(&name);
        let denied = denied.clone();
        async move {
            connect_addresses(&addrs, opts, Some(denied))
                .await
                .map(|s| (s, first))
                .map_err(|e| io::Error::new(e.kind(), format!("dial {name} ({index}): {e}")))
        }
    })
    .await;
    match result {
        Ok((stream, first)) => {
            state.won(first, fast);
            Ok(stream)
        }
        Err(_) if state.retry_unbound(options, denied.load(Ordering::Acquire)) => {
            connect_addresses(addrs, options.clone(), None).await
        }
        Err(e) => Err(e),
    }
}

/// Each interface owns exactly one in-flight connect. A timer or a primary
/// failure releases the fallback group without restarting the primary.
/// Wait for success or exhaustion, including when a fallback fails first.
async fn race_interfaces<T, F, Fut>(
    primary: Vec<String>,
    fallback: Vec<String>,
    delay: Duration,
    mut attempt: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    if let ([name], []) | ([], [name]) = (primary.as_slice(), fallback.as_slice()) {
        return attempt(name.clone()).await;
    }
    let mut running = tokio::task::JoinSet::new();
    for name in primary {
        running.spawn(attempt(name));
    }
    let mut pending = fallback.into_iter();
    let timer = tokio::time::sleep(delay);
    tokio::pin!(timer);
    let mut errors = Vec::new();
    loop {
        if running.is_empty() && pending.len() == 0 {
            break;
        }
        let next = tokio::select! {
            item = running.join_next(), if !running.is_empty() => item,
            _ = &mut timer, if pending.len() > 0 => None,
        };
        match next {
            Some(Ok(Ok(value))) => {
                running.shutdown().await;
                return Ok(value);
            }
            Some(Ok(Err(error))) => errors.push(error),
            Some(Err(error)) => errors.push(io::Error::other(error)),
            None => {}
        }
        for name in pending.by_ref() {
            running.spawn(attempt(name));
        }
    }
    if errors.is_empty() {
        return Err(interfaces::unavailable());
    }
    address_errors(errors)
}

pub(crate) async fn connect_tcp_with(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<tokio::net::TcpStream> {
    if options.connect_timeout_expired {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"));
    }
    let timeout = connect_budget(options);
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
pub(crate) async fn connect_mptcp(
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
pub(crate) async fn connect_mptcp(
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

#[cfg(test)]
mod beta6 {
    use super::*;
    use tokio::time::{sleep, Instant};

    #[test]
    fn defaults_and_overrides() {
        let mut d = DialerOptions::default();
        for v in [None, Some(Duration::ZERO)] {
            d.connect_timeout = v;
            d.fallback_delay = v;
            assert_eq!(connect_budget(&d), Duration::from_secs(5));
            assert_eq!(fallback_delay(&d), Duration::from_millis(300));
        }
        d.connect_timeout = Some(Duration::from_millis(60));
        d.fallback_delay = Some(Duration::from_millis(25));
        assert_eq!(connect_budget(&d), Duration::from_millis(60));
        assert_eq!(fallback_delay(&d), Duration::from_millis(25));
    }

    #[test]
    fn alternate_families_stably() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let c: SocketAddr = "[::1]:1".parse().unwrap();
        let d: SocketAddr = "[::1]:2".parse().unwrap();
        let m: SocketAddr = "[::ffff:127.0.0.1]:3".parse().unwrap();
        assert_eq!(interleave(&[a, b, c, d, m]), [a, c, b, d, m]);
        assert_eq!(interleave(&[c, d, a, b]), [c, a, d, b]);
        assert_eq!(interleave(&[a, m, b]), [a, m, b]);
        assert!(interleave(&[]).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn stagger_keeps_independent_connect_budgets() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let t = Instant::now();
        let result = race_connect(
            vec![a, b],
            Duration::from_millis(30),
            move |addr| async move {
                let job = async move {
                    sleep(Duration::from_millis(if addr == a { 120 } else { 50 })).await;
                    addr
                };
                tokio::time::timeout(Duration::from_millis(60), job)
                    .await
                    .map_err(io::Error::other)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, b);
        assert_eq!(t.elapsed(), Duration::from_millis(80));
    }

    #[tokio::test(start_paused = true)]
    async fn tfo_serial_attempts_do_not_overlap() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "[::1]:1".parse().unwrap();
        let t = Instant::now();
        let winner = serial_connect(vec![a, b], |addr| async move {
            sleep(Duration::from_secs(1)).await;
            if addr == a {
                Err(io::Error::other("unavailable"))
            } else {
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, b);
        assert_eq!(t.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_fallback_keeps_original_primary() {
        let mut started = Vec::new();
        let t = Instant::now();
        let result = race_interfaces(
            vec!["a".into()],
            vec!["b".into()],
            Duration::from_millis(25),
            |name| {
                started.push((name.clone(), t.elapsed().as_millis()));
                async move {
                    if name == "b" {
                        return Err(io::Error::other("unavailable"));
                    }
                    sleep(Duration::from_millis(90)).await;
                    Ok(name)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, "a");
        assert_eq!(started, [("a".into(), 0), ("b".into(), 25)]);
        assert_eq!(t.elapsed(), Duration::from_millis(90));
    }

    #[tokio::test(start_paused = true)]
    async fn primary_error_releases_every_fallback_and_waits_for_success() {
        let t = Instant::now();
        let result = race_interfaces(
            vec!["a".into()],
            vec!["b".into(), "c".into()],
            Duration::from_secs(1),
            |name| async move {
                sleep(Duration::from_millis(10)).await;
                if name == "c" {
                    Ok(name)
                } else {
                    Err(io::Error::other("unavailable"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, "c");
        assert_eq!(t.elapsed(), Duration::from_millis(20));
    }

    #[tokio::test(start_paused = true)]
    async fn hybrid_waits_for_a_winner_and_cancels_losers() {
        let t = Instant::now();
        let result = race_interfaces(
            vec!["a".into(), "b".into(), "c".into()],
            vec![],
            Duration::ZERO,
            |name| async move {
                if name == "a" {
                    return Err(io::Error::other("unavailable"));
                }
                sleep(Duration::from_millis(if name == "b" { 50 } else { 150 })).await;
                Ok(name)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, "b");
        assert_eq!(t.elapsed(), Duration::from_millis(50));
    }
}

#[cfg(test)]
mod batch112 {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn batch112_duplicate_targets_are_independent() {
        let addr: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let run = || async {
            let mut times = vec![];
            let clock = tokio::time::Instant::now();
            let result = race_connect(vec![addr, addr], Duration::from_millis(25), |_| {
                times.push(clock.elapsed().as_millis());
                let number = times.len();
                async move {
                    if number == 1 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        return Err(io::Error::other("slow"));
                    }
                    Ok(number)
                }
            })
            .await;
            assert_eq!(times, [0, 25]);
            assert_eq!(result.unwrap(), 2);
        };
        tokio::join!(run(), run());
    }
    #[tokio::test(start_paused = true)]
    async fn batch112_failure_order() {
        let a: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let b: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let start = tokio::time::Instant::now();
        let mut seen = Vec::new();
        let e = race_connect(interleave(&[a, a, b]), Duration::from_millis(10), |addr| {
            seen.push((addr, start.elapsed().as_millis()));
            async move {
                if addr == a {
                    tokio::time::sleep(Duration::from_millis(70)).await;
                    Err::<(), _>(io::Error::other("slow"))
                } else {
                    Err(io::Error::other("fast"))
                }
            }
        })
        .await
        .unwrap_err();
        assert_eq!(seen, [(a, 0), (b, 10), (a, 10)]);
        assert_eq!(e.to_string(), "(fast | slow)");
        let e = serial_connect(vec![a, b, a], |addr| async move {
            Err::<(), _>(io::Error::other(if addr == a { "slow" } else { "fast" }))
        })
        .await
        .unwrap_err();
        assert_eq!(e.to_string(), "(slow | fast)");
        assert_eq!(
            connect_tcp_any(&[]).await.unwrap_err().to_string(),
            "network: no destination addresses"
        );
    }
}
