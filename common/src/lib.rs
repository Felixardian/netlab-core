//! Common network primitives shared by every layer
//! (official: `common/`, `adapter/` address types).

pub mod addr;
pub mod error;
pub mod log;
pub mod platform;
pub mod stream;

pub use addr::{
    build_icmp_echo_reply, build_icmp_unreachable, build_udp_packet, is_ip, parse_socksaddr,
    socks_udp_decode, socks_udp_encode, socksaddr, split_host_port, HostEnvironment, Target,
    TargetMeta, UdpAddr,
};
pub use error::{msg, CoreError};
pub use log::{Level as LogLevel, LogEntry, LogSink, Logger};
pub use platform::{
    auto_detect_interface, bind_udp, connect_tcp, default_interface, protect_fd, protect_std_udp,
    set_auto_detect_interface, set_default_interface, set_socket_protector, socket_protector,
    ConnectionOwner, DefaultInterface, SocketProtector,
};
pub use stream::{BoxStream, Io};
