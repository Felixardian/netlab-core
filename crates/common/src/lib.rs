//! Common network primitives shared by every layer
//! (official: `common/`, `adapter/` address types).

pub mod addr;
pub mod dialer;
pub mod error;
pub mod flow;
pub mod inbound;
pub mod local_dns;
pub mod log;
pub mod packet;
pub mod route_types;
pub mod stream;
pub mod tls_options;
pub mod tun_options;

pub use addr::{
    build_icmp_echo_packet, build_icmp_echo_reply, build_icmp_fragment_time_exceeded,
    build_icmp_info_reply, build_icmp_packet, build_icmp_protocol_unreachable,
    build_icmp_unreachable, build_udp_packet, is_ip, normalize_mac_address, parse_socksaddr,
    socks_udp_decode, socks_udp_encode, socksaddr, split_host_port, HostEnvironment, Target,
    TargetMeta, UdpAddr,
};
pub use error::{msg, CoreError};
pub use local_dns::{LocalDnsExchangeFn, LocalDnsLookupFn, LocalDnsTransport};
pub use log::{instance_log_tag, Level as LogLevel, LogEntry, LogSink, Logger};
pub use stream::{
    box_stream_raw_fd, current_vision_splice, preserve_raw_fd, set_tcp_brutal, tag_stream,
    vision_splice_capture, with_vision_splice, with_vision_splice_capture, without_vision_splice,
    BoxStream, FdTaggedStream, Io, VisionSplice, VisionSpliceCapture,
};

/// Standard base64 (RFC 4648, padded). Moved here from the
/// removed MitM processing module; ui_nodes still needs it.
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub use dialer::{BindAddress, DialerOptions};
pub use packet::{
    channel_pair, BoxFuture, ConnectedPacket, DatagramTransport, PacketConn, PacketConnection,
};
pub use route_types::{RejectMethod, RouteOptionsFields};
pub use tls_options::{
    DomainResolver, EchOptions, QuicOptions, RealityOptions, TlsOptions, UtlsOptions,
};
pub use tun_options::{TunHttpProxyOptions, TunOptions, TunPlatformOptions};
