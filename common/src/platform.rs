//! Host platform hooks (official: `experimental/libbox/platform.go`
//! `PlatformInterface`, `adapter/platform.go`).
//!
//! The egress socket protector mirrors libbox
//! `AutoDetectInterfaceControl(fd)`: on Android the host calls
//! `VpnService.protect(fd)` so kernel-originated sockets bypass the
//! VPN interface instead of looping into the tun inbound. It must run
//! *before* `connect` (a connected socket may already have routed
//! packets into the VPN), so TCP egress goes through
//! [`connect_tcp`], which creates the socket, protects its fd, then
//! connects. UDP egress binds first and protects before any send
//! ([`bind_udp`]).
//!
//! The registry is process-wide, like libbox's single registered
//! platform interface per process. The ffi layer installs the host
//! callback on service start and clears it on stop; with no protector
//! registered both helpers behave exactly like the plain tokio calls.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

/// Host callback: protect one egress socket fd. `Err` aborts the dial
/// (official: `AutoDetectInterfaceControl` error fails the dial).
pub type SocketProtector = Arc<dyn Fn(i32) -> io::Result<()> + Send + Sync>;

fn protector_slot() -> &'static Mutex<Option<SocketProtector>> {
    static SLOT: OnceLock<Mutex<Option<SocketProtector>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Install (or clear, with `None`) the process-wide socket protector.
pub fn set_socket_protector(protector: Option<SocketProtector>) {
    *protector_slot().lock().unwrap() = protector;
}

pub fn socket_protector() -> Option<SocketProtector> {
    protector_slot().lock().unwrap().clone()
}

/// Protect `fd` if a protector is registered; no-op otherwise.
pub fn protect_fd(fd: i32) -> io::Result<()> {
    match socket_protector() {
        Some(protector) => protector(fd),
        None => Ok(()),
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

/// TCP connect with pre-connect fd protection.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    protect_fd(raw_fd(&socket))?;
    socket.connect(addr).await
}

/// UDP bind with fd protection before any send/connect.
pub async fn bind_udp(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::bind(addr).await?;
    protect_fd(raw_fd(&socket))?;
    Ok(socket)
}

/// Synchronous variant for std sockets (QUIC endpoint construction).
pub fn protect_std_udp(socket: &std::net::UdpSocket) -> io::Result<()> {
    protect_fd(raw_fd(socket))
}

/// Connection owner lookup result (official:
/// `experimental/libbox/platform.go` `ConnectionOwner`, consumed by
/// `route/rule/rule_item_process*.go` / `rule_item_package_name.go`).
#[derive(Debug, Clone, Default)]
pub struct ConnectionOwner {
    pub user_id: i32,
    pub user_name: String,
    pub process_path: String,
    pub package_names: Vec<String>,
}

impl ConnectionOwner {
    /// Process name derived from the path basename, as upstream
    /// process search reports both name and path.
    pub fn process_name(&self) -> Option<String> {
        let base = self
            .process_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default();
        if base.is_empty() {
            None
        } else {
            Some(base.to_string())
        }
    }
}
