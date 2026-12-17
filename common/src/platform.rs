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
//! callback on service start and clears it on stop.
//!
//! Wiring (official `option/route.go` AutoDetectInterface +
//! libbox platform): the engine sets [`set_auto_detect_interface`]
//! from `route.auto_detect_interface` at start. Only then does
//! egress control apply: the host protector callback when one is
//! registered (Android `VpnService.protect`), otherwise binding
//! the socket to the host-pushed default interface
//! ([`set_default_interface`], fed by libbox
//! `UpdateDefaultInterface`; SO_BINDTODEVICE on Linux/Android).
//! With the option off, egress sockets are left alone exactly as
//! upstream leaves them. Without a host there is no interface
//! monitor in this kernel, so auto-detect with neither protector
//! nor pushed interface is a no-op (stated deviation: upstream
//! desktop builds watch the OS default route themselves).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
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

fn auto_detect_slot() -> &'static AtomicBool {
    static SLOT: AtomicBool = AtomicBool::new(false);
    &SLOT
}

/// `route.auto_detect_interface` of the running service.
pub fn set_auto_detect_interface(enabled: bool) {
    auto_detect_slot().store(enabled, Ordering::Relaxed);
}

pub fn auto_detect_interface() -> bool {
    auto_detect_slot().load(Ordering::Relaxed)
}

/// Host default interface (libbox `UpdateDefaultInterface`):
/// name + index, either may be empty/0 when the host only knows
/// the network type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultInterface {
    pub name: String,
    pub index: i32,
}

fn default_interface_slot() -> &'static Mutex<DefaultInterface> {
    static SLOT: OnceLock<Mutex<DefaultInterface>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(DefaultInterface::default()))
}

pub fn set_default_interface(interface: DefaultInterface) {
    *default_interface_slot().lock().unwrap() = interface;
}

pub fn default_interface() -> DefaultInterface {
    default_interface_slot().lock().unwrap().clone()
}

/// Bind `fd` to the named interface (official desktop
/// auto-detect: `bindToDevice` in the dialer control func).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_to_interface(fd: i32, name: &str) -> io::Result<()> {
    if fd < 0 || name.is_empty() {
        return Ok(());
    }
    // SO_BINDTODEVICE takes the interface name (not NUL-terminated
    // length semantics: the kernel reads up to IFNAMSIZ).
    let bytes = name.as_bytes();
    // SAFETY: fd is a live socket owned by the caller; the name
    // buffer outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_to_interface(_fd: i32, _name: &str) -> io::Result<()> {
    // No SO_BINDTODEVICE equivalent wired (IP_BOUND_IF on Apple
    // platforms is not ported); the protector callback is the
    // supported host control there.
    Ok(())
}

/// Apply auto-detect egress control to `fd`: no-op unless
/// `route.auto_detect_interface` is on; then the host protector
/// when registered, else default-interface binding. An error
/// aborts the dial, as upstream.
pub fn protect_fd(fd: i32) -> io::Result<()> {
    if !auto_detect_interface() {
        return Ok(());
    }
    match socket_protector() {
        Some(protector) => protector(fd),
        None => bind_to_interface(fd, &default_interface().name),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    /// Process-wide registry: this is the only test touching it,
    /// and it restores the defaults at the end.
    #[test]
    fn auto_detect_gate_controls_protect_and_binding() {
        let calls = Arc::new(AtomicI32::new(0));
        let seen = calls.clone();
        set_socket_protector(Some(Arc::new(move |_fd| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })));
        // Option off: egress control does not apply (upstream).
        set_auto_detect_interface(false);
        protect_fd(0).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // Option on: host protector is consulted.
        set_auto_detect_interface(true);
        protect_fd(0).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // No protector: bind to the host-pushed default interface.
        set_socket_protector(None);
        set_default_interface(DefaultInterface {
            name: "lo".into(),
            index: 1,
        });
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SO_BINDTODEVICE may require privilege on some
            // kernels; success or EPERM both prove the attempt.
            match protect_fd(socket.as_raw_fd()) {
                Ok(()) => {}
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
            }
            set_default_interface(DefaultInterface {
                name: "sbffi-no-such-iface".into(),
                index: 9999,
            });
            assert!(protect_fd(socket.as_raw_fd()).is_err());
        }
        set_auto_detect_interface(false);
        set_default_interface(DefaultInterface::default());
        set_socket_protector(None);
    }
}
