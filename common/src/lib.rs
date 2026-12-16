//! Common network primitives shared by every layer
//! (official: `common/`, `adapter/` address types).

pub mod addr;
pub mod error;
pub mod log;
pub mod platform;
pub mod stream;

pub use addr::{
    build_udp_packet, is_ip, parse_socksaddr, socks_udp_decode, socks_udp_encode, socksaddr,
    split_host_port, HostEnvironment, Target, TargetMeta, UdpAddr,
};
pub use error::{msg, CoreError};
pub use log::{Level as LogLevel, LogEntry, LogSink, Logger};
pub use platform::{
    bind_udp, connect_tcp, protect_fd, protect_std_udp, set_socket_protector, socket_protector,
    ConnectionOwner, SocketProtector,
};
pub use stream::{BoxStream, Io};
