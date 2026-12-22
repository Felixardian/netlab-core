//! sing-box instance orchestration (official: `box.go`,
//! `cmd/sing-box`). Re-exports the engine surface for hosts
//! (SBR via the future ffi layer) and integration tests.

pub mod cli;
pub mod instance;
pub mod lifecycle;

pub use common::{BoxStream, CoreError, HostEnvironment, LogLevel, Logger, Target, TargetMeta};
pub use engine::services::NtpStatus;
pub use engine::Engine;
pub use instance::Instance;
pub use runtime::{CertRootsProvider, EngineScope};

pub mod dns {
    pub use engine::dns::*;
}
pub mod quic {
    pub use proto::outbound::quic::*;
    pub use transport::quic::{salamander_decode, salamander_encode, varint_decode, varint_encode};
}
pub mod tun {
    pub use adapter::{PacketChannel, PacketQueue};
    pub use proto::inbound::tun::*;
}
pub mod udp {
    pub use common::{socks_udp_decode, socks_udp_encode, UdpAddr};
    pub use engine::udp::*;
}

pub mod srs {
    pub use engine::srs::{parse_srs, write_srs};
}
