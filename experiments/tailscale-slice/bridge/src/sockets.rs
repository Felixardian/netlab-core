use super::{NetworkState, Underlay, denied, stale};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream, UdpSocket},
};
use tokio_stream::{Stream, wrappers::WatchStream};

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
pub type SocketHandle<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
#[cfg(windows)]
pub type SocketHandle<'a> = std::os::windows::io::BorrowedSocket<'a>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    Tcp,
    Udp,
}

/// Synchronous only. Never retain or close the borrowed descriptor. Returning
/// false (including a platform exception) rejects this socket before use.
pub trait ProtectHook: Send + Sync {
    fn protect(&self, socket: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> bool;
}

pub trait Resolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        epoch: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;
}

pub(crate) struct Platform;
impl ProtectHook for Platform {
    fn protect(&self, _: SocketHandle<'_>, _: SocketKind, _: u64) -> bool {
        !cfg!(target_os = "android")
    }
}
impl Resolver for Platform {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            #[cfg(target_os = "android")]
            {
                let _ = host;
                Err(denied())
            }
            #[cfg(not(target_os = "android"))]
            {
                Ok(tokio::net::lookup_host((host, 0))
                    .await?
                    .map(|a| a.ip())
                    .collect())
            }
        })
    }
}

impl Underlay {
    fn lease(&self) -> io::Result<u64> {
        self.check_configured()?;
        let s = self.state();
        s.online.then_some(s.epoch).ok_or_else(stale)
    }

    // Linearize the nonblocking syscall with event publication. Never hold a
    // watch borrow across an await, a DNS lookup or a call into the host.
    fn admit<T>(&self, epoch: u64, f: impl FnOnce() -> T) -> io::Result<T> {
        let state = self.0.state.borrow();
        if !state.online || state.epoch != epoch {
            return Err(stale());
        }
        Ok(f())
    }

    fn prepare(&self, fd: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> io::Result<()> {
        self.admit(epoch, || ())?;
        let ok = catch_unwind(AssertUnwindSafe(|| self.0.hook.protect(fd, kind, epoch)))
            .unwrap_or(false);
        if !ok {
            self.0.denied.send_modify(|last| {
                *last = Some(last.unwrap_or(0).max(epoch));
            });
            tracing::error!(?kind, epoch, "socket protection failed");
            return Err(denied());
        }
        self.admit(epoch, || ())
    }

    async fn addresses(&self, host: &str, port: u16, epoch: u64) -> io::Result<Vec<SocketAddr>> {
        let literal = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = literal.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let ips = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            ips = self.0.resolver.resolve(host, epoch) => ips?,
        };
        self.admit(epoch, || ())?;
        if ips.is_empty() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.addresses(host, port, self.lease()?).await
    }

    pub async fn connect(&self, host: &str, port: u16) -> io::Result<GuardedTcp> {
        let epoch = self.lease()?;
        let mut last = io::ErrorKind::AddrNotAvailable.into();
        for peer in self.addresses(host, port, epoch).await? {
            match self.dial(peer, epoch).await {
                Ok(conn) => return Ok(conn),
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        || e.kind() == io::ErrorKind::NetworkDown =>
                {
                    return Err(e);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    pub async fn connect_addr(&self, peer: SocketAddr) -> io::Result<GuardedTcp> {
        self.dial(peer, self.lease()?).await
    }

    async fn dial(&self, peer: SocketAddr, epoch: u64) -> io::Result<GuardedTcp> {
        let socket = if peer.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Tcp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Tcp, epoch)?;
        let mut opening = pin!(socket.connect(peer));
        let stream = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            conn = std::future::poll_fn(|cx| self.admit(epoch, || opening.as_mut().poll(cx))?) => conn?,
        };
        let reads = WatchStream::from_changes(self.subscribe());
        let writes = WatchStream::from_changes(self.subscribe());
        self.admit(epoch, || GuardedTcp {
            stream,
            epoch,
            network: self.clone(),
            reads,
            writes,
        })
    }

    /// Determine the route-selected source for PCP without sending a packet.
    /// The route query gets the same pre-connect protection as UDP traffic.
    pub fn source_for(&self, peer: SocketAddr) -> io::Result<IpAddr> {
        let epoch = self.lease()?;
        let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Udp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Udp, epoch)?;
        self.admit(epoch, || socket.connect(&peer.into()))??;
        socket
            .local_addr()?
            .as_socket()
            .map(|s| s.ip())
            .ok_or_else(stale)
    }

    pub fn bind_udp(&self, local: SocketAddr) -> io::Result<GuardedUdp> {
        let epoch = self.lease()?;
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
        // IPv4 and IPv6 are owned by distinct actors' socket slots.
        if local.is_ipv6() && local.port() != 0 {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Udp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Udp, epoch)?;
        self.admit(epoch, || socket.bind(&local.into()))??;
        Ok(GuardedUdp {
            socket: UdpSocket::from_std(socket.into())?,
            network: self.clone(),
            epoch,
        })
    }
}

/// Keep invalidation active in HTTP/TLS drivers, including split read/write tasks.
#[derive(Debug)]
pub struct GuardedTcp {
    stream: TcpStream,
    network: Underlay,
    epoch: u64,
    reads: WatchStream<NetworkState>,
    writes: WatchStream<NetworkState>,
}

impl GuardedTcp {
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }
    fn poll_io<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: bool,
        f: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let signal = if write {
            &mut self.writes
        } else {
            &mut self.reads
        };
        if Pin::new(signal).poll_next(cx).is_ready() {
            return Poll::Ready(Err(stale()));
        }
        self.network
            .admit(self.epoch, || f(Pin::new(&mut self.stream), cx))?
    }
}
impl AsyncRead for GuardedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_io(cx, false, |s, c| s.poll_read(c, buf))
    }
}
impl AsyncWrite for GuardedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_io(cx, true, |s, c| s.poll_write(c, buf))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |s, c| s.poll_flush(c))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |s, c| s.poll_shutdown(c))
    }
}

#[derive(Debug)]
pub struct GuardedUdp {
    socket: UdpSocket,
    network: Underlay,
    epoch: u64,
}

impl GuardedUdp {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub async fn readable(&self) -> io::Result<()> {
        tokio::select! {
            biased;
            _ = self.network.invalidated(self.epoch) => Err(stale()),
            r = self.socket.readable() => r,
        }
    }
    pub fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.network
            .admit(self.epoch, || self.socket.try_recv_from(buf))?
    }
    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        loop {
            tokio::select! {
                biased;
                _ = self.network.invalidated(self.epoch) => return Err(stale()),
                r = self.socket.writable() => r?,
            }
            match self
                .network
                .admit(self.epoch, || self.socket.try_send_to(data, peer))?
            {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }
}
