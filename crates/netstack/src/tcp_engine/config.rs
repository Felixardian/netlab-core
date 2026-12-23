//! Split from `tcp_engine.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_ECE: u8 = 0x40;
pub const FLAG_CWR: u8 = 0x80;

// sing-tun stack_go_tcp_input.go constants.
pub(crate) const RTO_FLOOR_MS: u64 = 300;
pub(crate) const RTO_INITIAL_MS: u64 = 1000;
pub(crate) const RTO_MAX_MS: u64 = 60_000;
pub(crate) const SYNACK_RETRANSMIT_MS: u64 = 500;
pub(crate) const SYNACK_ATTEMPTS: u32 = 5;
pub(crate) const RETRANSMIT_LIMIT: u32 = 8;
pub(crate) const DELAYED_ACK_MS: u64 = 25;
pub(crate) const INITIAL_WINDOW_SEGMENTS: u64 = 10;
pub(crate) const LOCAL_WINDOW_SHIFT: u8 = 7;
pub(crate) const FIN_WAIT2_TIMEOUT_MS: u64 = 60_000;
pub(crate) const TIME_WAIT_MS: u64 = 60_000;
pub(crate) const RESET_BURST_LIMIT: u32 = 32;
pub(crate) const MAX_CONGESTION_BYTES: u64 = 4 << 20;
pub(crate) const TS_OPTION_LEN: usize = 12;

pub use common::{BufferProfile, ProfileParams};

/// sing-tun `MemoryPressure` (stack.go). The host source is
/// the oom-killer service (`service/oomkiller`): its timer
/// pressure state maps armed -> Warning, triggered ->
/// Critical (`timer.go` memoryPressure), and
/// `protocol/tun/inbound.go` passes `oomKiller.MemoryPressure`
/// as the stack callback when the service exists. Values
/// match the wire order so a shared `AtomicU8` can carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryPressure {
    #[default]
    None,
    Warning,
    Critical,
}

impl MemoryPressure {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => MemoryPressure::Warning,
            2 => MemoryPressure::Critical,
            _ => MemoryPressure::None,
        }
    }
    pub fn as_u8(self) -> u8 {
        match self {
            MemoryPressure::None => 0,
            MemoryPressure::Warning => 1,
            MemoryPressure::Critical => 2,
        }
    }
}

/// Congestion control selection (sing-tun
/// `goLookupCongestionControl`: "" = cubic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    Reno,
    #[default]
    Cubic,
    Bbr,
}

impl CongestionControl {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "" | "cubic" => Ok(CongestionControl::Cubic),
            "reno" => Ok(CongestionControl::Reno),
            "bbr" => Ok(CongestionControl::Bbr),
            other => Err(format!("go: unknown congestion control: {other}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpEngineConfig {
    pub mtu: usize,
    pub profile: BufferProfile,
    pub congestion: CongestionControl,
    /// Accept SYNs with no prior dispatcher verdict (endpoint
    /// listener stacks). TUN leaves this off: judged SYNs enter
    /// via `accept_syn`, everything else is RST like sing-tun's
    /// answerNoFlow.
    pub accept_unknown_syn: bool,
}

impl Default for TcpEngineConfig {
    fn default() -> Self {
        TcpEngineConfig {
            mtu: 1500,
            profile: BufferProfile::platform_default(),
            congestion: CongestionControl::Cubic,
            accept_unknown_syn: false,
        }
    }
}
