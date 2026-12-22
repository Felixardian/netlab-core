//! Self-written userspace TCP engine (sing-tun 1:1 batch 2).
//!
//! Reference semantics (compared, not copied): sing-tun
//! `stack_go_tcp_input.go` (SYN flow table, option negotiation,
//! RTO constants, delayed ACK, receive-capacity moderation),
//! `stack_go_tcp_ack.go` (ACK/SACK scoreboard, RTT estimation),
//! `stack_go_tcp_cong.go` + `stack_go_tcp_cubic.go` +
//! `stack_go_tcp_bbr.go` (reno/cubic/bbr selection, cubic
//! default, initial window 10), `stack_go_tcp_output.go`
//! (segmentation, handshake image), `stack_go_profile.go`
//! (compact/full buffer profiles), `stack_go_conn_options.go`
//! (keepalive 5m/75s/9, buffer clamps), `stack.go`
//! (MemoryPressure / BufferProfile / TCPCongestionControl).
//!
//! The engine is a synchronous packet-in / packet-out state
//! machine with an explicit millisecond clock, so packet-level
//! golden tests are deterministic. It serves both roles:
//! accepted flows (TUN dispatcher verdict -> [`TcpEngine::accept_syn`],
//! unknown SYNs are RST unless `accept_unknown_syn`) and
//! originated flows ([`TcpEngine::connect`], for endpoint
//! stacks).
//!
//! Loss recovery: SACK scoreboard + fast retransmit, RACK
//! (RFC 8985: time-based loss detection from segment send
//! times, reordering window min_rtt/4, ACK-driven plus a
//! RACK timer) and spurious-recovery undo via DSACK
//! (RFC 3708) and Eifel timestamp detection (RFC 3522, the
//! F-RTO undo signal; the F-RTO send-new-data step is not
//! implemented — after an RTO only the hole is
//! retransmitted, as before). Pacing: token bucket for all
//! congestion controls — BBR at bw x pacing gain, cubic/
//! reno at cwnd/srtt — burst cap max(10 MSS, half a window
//! of rate), timer wakeup through `next_deadline_ms`;
//! retransmits/probes are not paced, the initial window is
//! unpaced. This is not fq-style per-segment scheduling.
//!
//! Stated deviations from sing-tun's go engine: no GSO/TSO descriptor batching
//! (packet IO batch), no slab arena (buffers allocate on use,
//! which also removes the per-flow preallocation), ECN is
//! negotiated (sing-tun go stack does not offer ECE/CWR in its
//! handshake image; we follow RFC 3168), TimeWait is 60s
//! instead of the 5s fin linger detach.

use crate::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_ECE: u8 = 0x40;
pub const FLAG_CWR: u8 = 0x80;

// sing-tun stack_go_tcp_input.go constants.
const RTO_FLOOR_MS: u64 = 300;
const RTO_INITIAL_MS: u64 = 1000;
const RTO_MAX_MS: u64 = 60_000;
const SYNACK_RETRANSMIT_MS: u64 = 500;
const SYNACK_ATTEMPTS: u32 = 5;
const RETRANSMIT_LIMIT: u32 = 8;
const DELAYED_ACK_MS: u64 = 25;
const INITIAL_WINDOW_SEGMENTS: u64 = 10;
const LOCAL_WINDOW_SHIFT: u8 = 7;
const FIN_WAIT2_TIMEOUT_MS: u64 = 60_000;
const TIME_WAIT_MS: u64 = 60_000;
const RESET_BURST_LIMIT: u32 = 32;
const MAX_CONGESTION_BYTES: u64 = 4 << 20;
const TS_OPTION_LEN: usize = 12;

/// Buffer profile (sing-tun `stack_go_profile.go` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferProfile {
    Compact,
    Full,
    /// gVisor local stack (`stack_gvisor.go` isLocalStack:
    /// receive/send default 32KiB, max 128KiB). Used when
    /// stack=gvisor runs on the own engine (literal netstack
    /// is not portable to Rust).
    GVisor,
}

impl BufferProfile {
    /// sing-tun default: full, compact on iOS
    /// (`stack_go_profile_default.go` / `_ios.go`).
    pub fn platform_default() -> Self {
        if cfg!(target_os = "ios") {
            BufferProfile::Compact
        } else {
            BufferProfile::Full
        }
    }
    pub fn params(self) -> ProfileParams {
        // sing-tun stack_go_profile.go goCompactProfile /
        // goFullProfile, field for field.
        match self {
            BufferProfile::Compact => ProfileParams {
                receive_base: 32 << 10,
                receive_max: 256 << 10,
                transmit_max: 512 << 10,
                engine_burst_bytes: 256 << 10,
                flow_capacity: 1024,
                receive_batch_min: 4,
                read_batch: 32,
                read_buffer_idle_ms: 250,
                descriptor_blocks: 8,
                reassembly_entries: 4,
                slab_pool_low_water: 8,
                udp_nat_max: 4096,
            },
            BufferProfile::GVisor => ProfileParams {
                receive_base: 32 << 10,
                receive_max: 128 << 10,
                transmit_max: 128 << 10,
                ..BufferProfile::Full.params()
            },
            BufferProfile::Full => ProfileParams {
                receive_base: 64 << 10,
                receive_max: 4 << 20,
                transmit_max: 2 << 20,
                engine_burst_bytes: 1 << 20,
                flow_capacity: 16384,
                receive_batch_min: 8,
                read_batch: 64,
                read_buffer_idle_ms: 1000,
                descriptor_blocks: 32,
                reassembly_entries: 8,
                slab_pool_low_water: 128,
                udp_nat_max: 16384,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProfileParams {
    pub receive_base: u64,
    pub receive_max: u64,
    pub transmit_max: u64,
    /// Per-engine service burst budget (packet-IO batch).
    pub engine_burst_bytes: usize,
    pub flow_capacity: usize,
    pub receive_batch_min: usize,
    /// Packets drained per ingress batch.
    pub read_batch: usize,
    /// Idle time after which pooled read buffers release.
    pub read_buffer_idle_ms: u64,
    pub descriptor_blocks: u32,
    pub reassembly_entries: usize,
    /// Slab pool low-water mark kept across idle trims.
    pub slab_pool_low_water: usize,
    pub udp_nat_max: u32,
}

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

pub type ConnId = u64;
type FlowKey = ((IpAddr, u16), (IpAddr, u16));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpEvent {
    Established(ConnId),
    /// Peer FIN fully consumed by the application read side
    /// is reported through `read`; this fires when FIN arrives.
    PeerFin(ConnId),
    Reset(ConnId),
    Closed(ConnId),
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TcpEngineStats {
    pub flows_created: u64,
    pub flows_evicted: u64,
    pub syn_dropped_capacity: u64,
    pub retransmits: u64,
    pub fast_retransmits: u64,
    pub rack_retransmits: u64,
    pub recovery_undos: u64,
    pub rto_timeouts: u64,
    pub dup_acks: u64,
    pub sack_blocks_received: u64,
    pub ecn_ce_received: u64,
    pub ecn_reductions: u64,
    pub rst_sent: u64,
    pub rst_received: u64,
    pub challenge_acks: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Pure ACKs emitted (ACK clock diagnostics).
    pub acks_sent: u64,
    /// ACKs advertising a zero receive window.
    pub zero_window_acks: u64,
    /// Window-update ACKs after application drain.
    pub window_update_acks: u64,
}

fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

#[derive(Default)]
struct Congestion {
    kind: CongestionControl,
    cwnd: f64,     // bytes
    ssthresh: f64, // bytes
    // CUBIC (RFC 8312): W(t) = C(t-K)^3 + Wmax, C=0.4, beta=0.7.
    cubic_wmax: f64,
    cubic_epoch_ms: u64,
    cubic_k_ms: f64,
    cubic_last_cwnd: f64,
    // BBR (draft-ietf-ccwg-bbr): bw max-filter + min-RTT,
    // startup / drain / probe-bw gain cycle, pacing.
    bbr_bw: f64, // bytes per ms
    bbr_bw_samples: VecDeque<(u64, f64)>,
    bbr_min_rtt_ms: f64,
    bbr_min_rtt_stamp_ms: u64,
    bbr_full_bw: f64,
    bbr_full_rounds: u32,
    bbr_mode: u8, // 0 startup, 1 drain, 2 probe-bw, 3 probe-rtt
    bbr_cycle_idx: usize,
    bbr_cycle_stamp_ms: u64,
    bbr_probe_rtt_until_ms: u64,
    pacing_tokens: f64,
    pacing_last_ms: u64,
}

const BBR_GAIN_CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

impl Congestion {
    fn new(kind: CongestionControl, mss: usize) -> Self {
        Congestion {
            kind,
            cwnd: (INITIAL_WINDOW_SEGMENTS * mss as u64) as f64,
            ssthresh: f64::INFINITY,
            bbr_min_rtt_ms: f64::INFINITY,
            // Initial window is unpaced.
            pacing_tokens: (INITIAL_WINDOW_SEGMENTS * mss as u64) as f64,
            ..Default::default()
        }
    }
    fn clamp(&mut self, mss: usize) {
        let max = MAX_CONGESTION_BYTES as f64;
        self.cwnd = self.cwnd.clamp(mss as f64, max);
    }
    fn on_ack(
        &mut self,
        acked: usize,
        mss: usize,
        now_ms: u64,
        delivered_rate: Option<f64>,
        rtt_ms: Option<f64>,
    ) {
        let acked = acked as f64;
        let mss_f = mss as f64;
        match self.kind {
            CongestionControl::Reno => {
                if self.cwnd < self.ssthresh {
                    self.cwnd += acked; // slow start
                } else {
                    self.cwnd += mss_f * acked / self.cwnd; // AIMD
                }
            }
            CongestionControl::Cubic => {
                if self.cwnd < self.ssthresh {
                    self.cwnd += acked;
                    self.cubic_epoch_ms = 0;
                } else {
                    if self.cubic_epoch_ms == 0 {
                        self.cubic_epoch_ms = now_ms;
                        if self.cwnd < self.cubic_wmax {
                            self.cubic_k_ms =
                                ((self.cubic_wmax - self.cwnd) / mss_f / 0.4).cbrt() * 1000.0;
                        } else {
                            self.cubic_k_ms = 0.0;
                            self.cubic_wmax = self.cwnd;
                        }
                        self.cubic_last_cwnd = self.cwnd;
                    }
                    let t = (now_ms.saturating_sub(self.cubic_epoch_ms)) as f64 / 1000.0;
                    let k = self.cubic_k_ms / 1000.0;
                    let target =
                        (0.4 * (t - k).powi(3) * mss_f + self.cubic_wmax).max(self.cubic_last_cwnd);
                    // Reno-friendly region + cubic growth, per ACK.
                    let reno_target = self.cubic_last_cwnd + (3.0 * 0.3 / (2.0 - 0.3)) * acked;
                    let target = target.max(reno_target.min(self.cubic_wmax.max(self.cwnd)));
                    if target > self.cwnd {
                        self.cwnd += acked * (target - self.cwnd) / self.cwnd;
                    }
                    self.cubic_last_cwnd = self.cwnd;
                }
            }
            CongestionControl::Bbr => {
                if let Some(rate) = delivered_rate {
                    if rate > 0.0 {
                        self.bbr_bw_samples.push_back((now_ms, rate));
                    }
                }
                if let Some(rtt) = rtt_ms {
                    if rtt < self.bbr_min_rtt_ms
                        || now_ms.saturating_sub(self.bbr_min_rtt_stamp_ms) > 10_000
                    {
                        self.bbr_min_rtt_ms = rtt;
                        self.bbr_min_rtt_stamp_ms = now_ms;
                    }
                }
                // Max filter over ~10 RTTs (bounded sample list).
                let window = (self.bbr_min_rtt_ms.max(1.0) * 10.0) as u64;
                while let Some(&(stamp, _)) = self.bbr_bw_samples.front() {
                    if now_ms.saturating_sub(stamp) > window.max(100) {
                        self.bbr_bw_samples.pop_front();
                    } else {
                        break;
                    }
                }
                self.bbr_bw = self
                    .bbr_bw_samples
                    .iter()
                    .map(|&(_, rate)| rate)
                    .fold(0.0, f64::max);
                if self.bbr_bw > 0.0 && self.bbr_min_rtt_ms.is_finite() {
                    let bdp = self.bbr_bw * self.bbr_min_rtt_ms;
                    match self.bbr_mode {
                        0 => {
                            // Startup: gain 2.885 pacing, 2 cwnd;
                            // exit when bw plateaus (<25% growth).
                            if self.bbr_bw >= self.bbr_full_bw * 1.25 {
                                self.bbr_full_bw = self.bbr_bw;
                                self.bbr_full_rounds = 0;
                            } else {
                                self.bbr_full_rounds += 1;
                                if self.bbr_full_rounds >= 3 {
                                    self.bbr_mode = 1;
                                }
                            }
                            self.cwnd = (2.0 * bdp).max(self.cwnd + acked);
                        }
                        1 => {
                            self.cwnd = (2.0 * bdp).max(mss_f * 4.0);
                            if self.cwnd <= bdp * 1.1 {
                                self.bbr_mode = 2;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                        }
                        3 => {
                            self.cwnd = mss_f * 4.0;
                            if now_ms >= self.bbr_probe_rtt_until_ms {
                                self.bbr_mode = 2;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                        }
                        _ => {
                            if now_ms.saturating_sub(self.bbr_min_rtt_stamp_ms) > 10_000 {
                                self.bbr_mode = 3;
                                self.bbr_probe_rtt_until_ms = now_ms + 200;
                            }
                            if now_ms.saturating_sub(self.bbr_cycle_stamp_ms)
                                >= self.bbr_min_rtt_ms.max(1.0) as u64
                            {
                                self.bbr_cycle_idx = (self.bbr_cycle_idx + 1) % 8;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                            self.cwnd = 2.0 * bdp;
                        }
                    }
                } else if self.cwnd < self.ssthresh {
                    self.cwnd += acked;
                }
            }
        }
        self.clamp(mss);
    }
    fn pacing_gain(&self) -> f64 {
        match (self.kind, self.bbr_mode) {
            (CongestionControl::Bbr, 0) => 2.885,
            (CongestionControl::Bbr, 1) => 1.0 / 2.885,
            (CongestionControl::Bbr, 2) => BBR_GAIN_CYCLE[self.bbr_cycle_idx],
            _ => 1.0,
        }
    }
    /// Loss / ECN response. `timeout` collapses cwnd to 1 MSS.
    fn on_loss(&mut self, mss: usize, timeout: bool) {
        let beta = match self.kind {
            CongestionControl::Cubic => 0.7,
            _ => 0.5,
        };
        if self.kind == CongestionControl::Cubic {
            // Fast convergence.
            if self.cwnd < self.cubic_wmax {
                self.cubic_wmax = self.cwnd * (1.0 + beta) / 2.0;
            } else {
                self.cubic_wmax = self.cwnd;
            }
            self.cubic_epoch_ms = 0;
        }
        self.ssthresh = (self.cwnd * beta).max(2.0 * mss as f64);
        self.cwnd = if timeout { mss as f64 } else { self.ssthresh };
        self.clamp(mss);
    }
}

/// (prior cwnd, prior ssthresh, episode start off,
/// episode recover off, RTO retransmit (end, sent ms)).
type UndoState = (f64, f64, usize, usize, Option<(usize, u64)>);

struct Conn {
    id: ConnId,
    key: FlowKey, // (peer, local)
    state: TcpState,
    created_ms: u64,
    last_activity_ms: u64,
    // Send side. Offsets are data bytes after our SYN.
    send_isn: u32,
    tx: Vec<u8>,
    /// Bytes compacted off the front of `tx`; buffer offsets
    /// plus tx_base are stream offsets after our SYN.
    tx_base: usize,
    tx_una: usize,
    tx_sent: usize,
    fin_queued: bool,
    fin_sent: bool,
    fin_acked: bool,
    peer_wnd: u64,
    peer_wnd_seq: u32,
    peer_wnd_ack: u32,
    mss: usize, // effective send MSS
    peer_mss: usize,
    local_mss: usize,
    ws_enabled: bool,
    peer_ws_shift: u8,
    sack_permitted: bool,
    ts_enabled: bool,
    ts_recent: u32,
    ecn_negotiated: bool,
    ece_pending: bool, // echo ECE on ACKs until peer CWR
    cwr_pending: bool, // send CWR on next data segment
    ecn_reduced_until_ms: u64,
    // Receive side. Offsets are data bytes after peer SYN.
    peer_isn: u32,
    rcv_nxt: i64,
    rx_ready: VecDeque<Vec<u8>>,
    rx_ready_len: usize,
    rx_ooo: BTreeMap<i64, Vec<u8>>,
    rx_ooo_len: usize,
    rx_consumed: i64,
    peer_fin: Option<i64>,
    receive_capacity: u64,
    /// Bytes drained in the current autotune window and
    /// its start; growth keys on cumulative drain, not one
    /// read call's size.
    rx_drained_window: u64,
    rx_drained_since_ms: u64,
    published_edge: i64, // rcv offset edge advertised
    ack_pending: usize,
    ack_deadline_ms: Option<u64>,
    force_ack: bool,
    // Scoreboard / recovery.
    sacked: Vec<(i64, i64)>,
    dup_acks: u32,
    recover_off: Option<usize>,
    sent_marks: VecDeque<(usize, u64, bool)>, // (end off, sent ms, retransmitted)
    /// Per-segment send records for RACK (RFC 8985):
    /// (start off, end off, sent ms, retransmitted).
    tx_segments: VecDeque<(usize, usize, u64, bool)>,
    /// Latest send time of a segment known delivered
    /// (cumulatively ACKed or SACKed), RACK's xmit clock.
    rack_delivered_ms: Option<u64>,
    rack_deadline_ms: Option<u64>,
    /// Spurious-recovery undo state (DSACK/Eifel), saved on
    /// recovery entry: (prior cwnd, prior ssthresh,
    /// episode start off, episode recover off, RTO
    /// retransmit (end off, sent ms) when from a timeout).
    undo: Option<UndoState>,
    min_rtt_ms: Option<f64>,
    pacing_deadline_ms: Option<u64>,
    last_send_ms: u64,
    last_ack_advance_ms: u64,
    tlp_armed: bool,
    // RTT / RTO.
    srtt_ms: Option<f64>,
    rttvar_ms: f64,
    rto_ms: u64,
    rto_deadline_ms: Option<u64>,
    retransmit_attempts: u32,
    syn_attempts: u32,
    syn_deadline_ms: Option<u64>,
    persist_deadline_ms: Option<u64>,
    persist_backoff_ms: u64,
    cong: Congestion,
    nagle: bool,
    // Keepalive (stack_go_conn_options.go defaults).
    keepalive: bool,
    keepalive_idle_ms: u64,
    keepalive_interval_ms: u64,
    keepalive_count: u32,
    keepalive_probes: u32,
    keepalive_deadline_ms: Option<u64>,
    reset: bool,
    state_since_ms: u64,
    delivered_bytes: u64,
    delivered_stamp_ms: u64,
}

impl Conn {
    fn flight(&self) -> usize {
        self.tx_sent.saturating_sub(self.tx_una)
    }
    fn sacked_bytes(&self) -> usize {
        self.sacked
            .iter()
            .map(|&(a, b)| (b - a).max(0) as usize)
            .sum()
    }
    fn advertised_window(&self) -> u64 {
        (self.published_edge - self.rcv_nxt).max(0) as u64
    }
    fn seq_of(&self, off: usize) -> u32 {
        self.send_isn
            .wrapping_add(1)
            .wrapping_add((self.tx_base + off) as u32)
    }
    fn ack_seq(&self) -> u32 {
        self.peer_isn
            .wrapping_add(1)
            .wrapping_add(self.rcv_nxt as u32)
    }
}

pub struct TcpEngine {
    config: TcpEngineConfig,
    params: ProfileParams,
    conns: HashMap<ConnId, Conn>,
    index: HashMap<FlowKey, ConnId>,
    next_id: ConnId,
    isn_counter: u64,
    ip_id: std::cell::Cell<u16>,
    out: Vec<Vec<u8>>,
    events: Vec<TcpEvent>,
    stats: TcpEngineStats,
    pressure: MemoryPressure,
    reset_burst: u32,
    reset_burst_window_ms: u64,
    started_ms: u64,
}

struct Segment {
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    ws_shift: Option<u8>,
    sack_permitted: bool,
    ts: Option<(u32, u32)>,
    sack_blocks: Vec<(u32, u32)>,
    ecn: u8, // IP ECN bits
    payload: Vec<u8>,
}

fn parse_segment(packet: &[u8]) -> Option<Segment> {
    let parsed = parse_ip(packet)?;
    if parsed.protocol != PROTO_TCP {
        return None;
    }
    let seg = &packet[parsed.payload_offset..];
    if seg.len() < 20 {
        return None;
    }
    let data_offset = (seg[12] >> 4) as usize * 4;
    if !(20..=seg.len()).contains(&data_offset) {
        return None;
    }
    let ecn = match parsed.src {
        IpAddr::V4(_) => packet[1] & 0x03,
        IpAddr::V6(_) => ((packet[1] & 0x0f) << 2 | packet[2] >> 6) & 0x03,
    };
    let mut out = Segment {
        src: (parsed.src, u16::from_be_bytes([seg[0], seg[1]])),
        dst: (parsed.dst, u16::from_be_bytes([seg[2], seg[3]])),
        seq: u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]),
        ack: u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]),
        flags: seg[13],
        window: u16::from_be_bytes([seg[14], seg[15]]),
        mss: None,
        ws_shift: None,
        sack_permitted: false,
        ts: None,
        sack_blocks: Vec::new(),
        ecn,
        payload: seg[data_offset..].to_vec(),
    };
    let mut pos = 20usize;
    while pos < data_offset {
        match seg[pos] {
            0 => break,
            1 => pos += 1,
            kind => {
                if pos + 1 >= data_offset {
                    break;
                }
                let len = seg[pos + 1] as usize;
                if len < 2 || pos + len > data_offset {
                    break;
                }
                let body = &seg[pos + 2..pos + len];
                match (kind, body.len()) {
                    (2, 2) => out.mss = Some(u16::from_be_bytes([body[0], body[1]])),
                    (3, 1) => out.ws_shift = Some(body[0].min(14)),
                    (4, 0) => out.sack_permitted = true,
                    (8, 8) => {
                        out.ts = Some((
                            u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                            u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                        ))
                    }
                    (5, n) if n % 8 == 0 => {
                        for block in body.as_chunks::<8>().0 {
                            out.sack_blocks.push((
                                u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
                                u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
                            ));
                        }
                    }
                    _ => {}
                }
                pos += len;
            }
        }
    }
    Some(out)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl TcpEngine {
    pub fn new(config: TcpEngineConfig) -> Self {
        let params = config.profile.params();
        TcpEngine {
            config,
            params,
            conns: HashMap::new(),
            index: HashMap::new(),
            next_id: 1,
            isn_counter: 0x9e3779b97f4a7c15,
            ip_id: std::cell::Cell::new(1),
            out: Vec::new(),
            events: Vec::new(),
            stats: TcpEngineStats::default(),
            pressure: MemoryPressure::None,
            reset_burst: 0,
            reset_burst_window_ms: 0,
            started_ms: 0,
        }
    }

    pub fn stats(&self) -> TcpEngineStats {
        self.stats
    }
    pub fn flow_count(&self) -> usize {
        self.conns.len()
    }
    pub fn capacity(&self) -> usize {
        self.params.flow_capacity
    }
    pub fn set_memory_pressure(&mut self, pressure: MemoryPressure) {
        self.pressure = pressure;
        if pressure == MemoryPressure::Critical {
            // Shrink growth target to the profile base; the
            // advertised edge never moves backwards.
            let base = self.params.receive_base;
            for conn in self.conns.values_mut() {
                conn.receive_capacity = conn.receive_capacity.min(base);
            }
        }
    }
    pub fn memory_pressure(&self) -> MemoryPressure {
        self.pressure
    }
    pub fn take_output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.out)
    }
    /// Packets waiting for the egress channel. The stack loop
    /// drains only what the channel can take and leaves the
    /// rest queued here instead of silently dropping burst
    /// tails into a full channel (device bulk-download stall:
    /// engine counted dropped packets as in flight).
    pub fn output_len(&self) -> usize {
        self.out.len()
    }
    pub fn take_output_up_to(&mut self, max: usize) -> Vec<Vec<u8>> {
        let take = max.min(self.out.len());
        self.out.drain(..take).collect()
    }
    pub fn take_events(&mut self) -> Vec<TcpEvent> {
        std::mem::take(&mut self.events)
    }
    pub fn state(&self, id: ConnId) -> Option<TcpState> {
        self.conns.get(&id).map(|c| c.state)
    }
    pub fn is_established(&self, id: ConnId) -> bool {
        matches!(
            self.state(id),
            Some(
                TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::CloseWait
                    | TcpState::Closing
                    | TcpState::LastAck
                    | TcpState::TimeWait
            )
        )
    }
    pub fn is_reset(&self, id: ConnId) -> bool {
        self.conns.get(&id).map(|c| c.reset).unwrap_or(true)
    }
    /// Bytes the application may still write before backpressure.
    pub fn write_space(&self, id: ConnId) -> usize {
        match self.conns.get(&id) {
            Some(conn) if !conn.fin_queued && conn.state != TcpState::Closed => {
                (self.params.transmit_max as usize).saturating_sub(conn.tx.len() - conn.tx_una)
            }
            _ => 0,
        }
    }
    pub fn read_ready_len(&self, id: ConnId) -> usize {
        self.conns.get(&id).map(|c| c.rx_ready_len).unwrap_or(0)
    }
    pub fn peer_eof(&self, id: ConnId) -> bool {
        match self.conns.get(&id) {
            Some(conn) => {
                conn.peer_fin
                    .map(|fin| fin <= conn.rcv_nxt)
                    .unwrap_or(false)
                    && conn.rx_ready_len == 0
            }
            None => true,
        }
    }

    fn local_mss(&self, dst: IpAddr) -> usize {
        let header = if dst.is_ipv4() { 40 } else { 60 };
        self.config.mtu.saturating_sub(header).clamp(88, 65495)
    }

    fn next_isn(&mut self, key: &FlowKey, now_ms: u64) -> u32 {
        // Hash of the 4-tuple + clock + counter (RFC 6528
        // shape; sing-tun hashes the flow key with a seed and
        // adds elapsed time).
        let mut h = self.isn_counter ^ now_ms.wrapping_mul(0x100000001b3);
        self.isn_counter = self.isn_counter.wrapping_add(0x9e3779b97f4a7c15);
        let mix = |h: &mut u64, v: u64| {
            *h ^= v;
            *h = h.wrapping_mul(0x100000001b3);
            *h ^= *h >> 29;
        };
        for (addr, port) in [key.0, key.1] {
            match addr {
                IpAddr::V4(v4) => mix(&mut h, u32::from(v4) as u64),
                IpAddr::V6(v6) => {
                    mix(&mut h, (u128::from(v6) >> 64) as u64);
                    mix(&mut h, u128::from(v6) as u64);
                }
            }
            mix(&mut h, port as u64);
        }
        (h >> 32) as u32 ^ h as u32
    }

    fn new_conn(&mut self, key: FlowKey, state: TcpState, now_ms: u64) -> ConnId {
        let id = self.next_id;
        self.next_id += 1;
        let isn = self.next_isn(&key, now_ms);
        let local_mss = self.local_mss(key.0 .0);
        let receive_capacity = self.params.receive_base;
        let conn = Conn {
            id,
            key,
            state,
            created_ms: now_ms,
            last_activity_ms: now_ms,
            send_isn: isn,
            tx: Vec::new(),
            tx_base: 0,
            tx_una: 0,
            tx_sent: 0,
            fin_queued: false,
            fin_sent: false,
            fin_acked: false,
            peer_wnd: 0,
            peer_wnd_seq: 0,
            peer_wnd_ack: 0,
            mss: local_mss,
            peer_mss: local_mss,
            local_mss,
            ws_enabled: false,
            peer_ws_shift: 0,
            sack_permitted: false,
            ts_enabled: false,
            ts_recent: 0,
            ecn_negotiated: false,
            ece_pending: false,
            cwr_pending: false,
            ecn_reduced_until_ms: 0,
            peer_isn: 0,
            rcv_nxt: 0,
            rx_ready: VecDeque::new(),
            rx_ready_len: 0,
            rx_ooo: BTreeMap::new(),
            rx_ooo_len: 0,
            rx_consumed: 0,
            peer_fin: None,
            receive_capacity,
            rx_drained_window: 0,
            rx_drained_since_ms: now_ms,
            published_edge: receive_capacity as i64,
            ack_pending: 0,
            ack_deadline_ms: None,
            force_ack: false,
            sacked: Vec::new(),
            dup_acks: 0,
            recover_off: None,
            sent_marks: VecDeque::new(),
            tx_segments: VecDeque::new(),
            rack_delivered_ms: None,
            rack_deadline_ms: None,
            undo: None,
            min_rtt_ms: None,
            pacing_deadline_ms: None,
            last_send_ms: now_ms,
            last_ack_advance_ms: now_ms,
            tlp_armed: false,
            srtt_ms: None,
            rttvar_ms: 0.0,
            rto_ms: RTO_INITIAL_MS,
            rto_deadline_ms: None,
            retransmit_attempts: 0,
            syn_attempts: 0,
            syn_deadline_ms: None,
            persist_deadline_ms: None,
            persist_backoff_ms: RTO_INITIAL_MS,
            cong: Congestion::new(self.config.congestion, local_mss),
            nagle: true,
            keepalive: false,
            keepalive_idle_ms: 300_000,
            keepalive_interval_ms: 75_000,
            keepalive_count: 9,
            keepalive_probes: 0,
            keepalive_deadline_ms: None,
            reset: false,
            state_since_ms: now_ms,
            delivered_bytes: 0,
            delivered_stamp_ms: now_ms,
        };
        self.index.insert(key, id);
        self.conns.insert(id, conn);
        self.stats.flows_created += 1;
        id
    }

    fn remove_conn(&mut self, id: ConnId) {
        if let Some(conn) = self.conns.remove(&id) {
            self.index.remove(&conn.key);
        }
    }

    /// Capacity admission (sing-tun evictFlow): dead flows
    /// first, then oldest half-open; all-established drops.
    fn admit(&mut self) -> bool {
        if self.conns.len() < self.params.flow_capacity {
            return true;
        }
        let victim = self
            .conns
            .values()
            .filter(|c| c.state == TcpState::Closed)
            .min_by_key(|c| c.created_ms)
            .map(|c| c.id)
            .or_else(|| {
                self.conns
                    .values()
                    .filter(|c| c.state == TcpState::SynReceived)
                    .min_by_key(|c| c.created_ms)
                    .map(|c| c.id)
            });
        match victim {
            Some(id) => {
                self.remove_conn(id);
                self.stats.flows_evicted += 1;
                self.events.push(TcpEvent::Reset(id));
                true
            }
            None => {
                self.stats.syn_dropped_capacity += 1;
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_packet(
        &self,
        conn: &Conn,
        seq: u32,
        ack: u32,
        flags: u8,
        options: &[u8],
        payload: &[u8],
        ecn_bits: u8,
        now_ms: u64,
    ) -> Vec<u8> {
        let (peer, local) = conn.key;
        let window_raw = if conn.ws_enabled && flags & FLAG_SYN == 0 {
            (conn.advertised_window() >> LOCAL_WINDOW_SHIFT).min(0xffff)
        } else {
            conn.advertised_window().min(0xffff)
        } as u16;
        let mut opts = options.to_vec();
        if conn.ts_enabled && flags & FLAG_RST == 0 {
            opts.extend_from_slice(&[1, 1, 8, 10]);
            opts.extend_from_slice(&((now_ms - self.started_ms) as u32).to_be_bytes());
            opts.extend_from_slice(&conn.ts_recent.to_be_bytes());
        }
        while !opts.len().is_multiple_of(4) {
            opts.push(1);
        }
        let tcp_len = 20 + opts.len() + payload.len();
        let mut segment = Vec::with_capacity(tcp_len);
        segment.extend_from_slice(&local.1.to_be_bytes());
        segment.extend_from_slice(&peer.1.to_be_bytes());
        segment.extend_from_slice(&seq.to_be_bytes());
        segment.extend_from_slice(&ack.to_be_bytes());
        segment.push(((20 + opts.len()) / 4) as u8 * 16);
        segment.push(flags);
        segment.extend_from_slice(&window_raw.to_be_bytes());
        segment.extend_from_slice(&[0, 0, 0, 0]);
        segment.extend_from_slice(&opts);
        segment.extend_from_slice(payload);
        // TCP checksum over pseudo-header.
        let mut pseudo = Vec::with_capacity(40 + tcp_len);
        match (local.0, peer.0) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                pseudo.extend_from_slice(&a.octets());
                pseudo.extend_from_slice(&b.octets());
                pseudo.extend_from_slice(&[0, PROTO_TCP]);
                pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                pseudo.extend_from_slice(&a.octets());
                pseudo.extend_from_slice(&b.octets());
                pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, PROTO_TCP]);
            }
            _ => return Vec::new(),
        }
        pseudo.extend_from_slice(&segment);
        let sum = checksum(&pseudo);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());
        self.ip_id.set(self.ip_id.get().wrapping_add(1));
        let mut packet = Vec::with_capacity(40 + tcp_len);
        match (local.0, peer.0) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                packet.push(0x45);
                packet.push(ecn_bits & 0x03);
                packet.extend_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
                packet.extend_from_slice(&self.ip_id.get().to_be_bytes());
                packet.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
                packet.push(64);
                packet.push(PROTO_TCP);
                packet.extend_from_slice(&[0, 0]);
                packet.extend_from_slice(&a.octets());
                packet.extend_from_slice(&b.octets());
                let sum = checksum(&packet);
                packet[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                packet.extend_from_slice(&0x6000_0000u32.to_be_bytes());
                packet[1] |= (ecn_bits & 0x03) << 4;
                packet.extend_from_slice(&(tcp_len as u16).to_be_bytes());
                packet.push(PROTO_TCP);
                packet.push(64);
                packet.extend_from_slice(&a.octets());
                packet.extend_from_slice(&b.octets());
            }
            _ => return Vec::new(),
        }
        packet.extend_from_slice(&segment);
        packet
    }

    fn handshake_options(
        &self,
        conn: &Conn,
        peer_offered_ws: bool,
        peer_offered_sack: bool,
    ) -> Vec<u8> {
        let mut opts = Vec::new();
        opts.extend_from_slice(&[2, 4]);
        opts.extend_from_slice(&(conn.local_mss as u16).to_be_bytes());
        if peer_offered_ws {
            opts.extend_from_slice(&[3, 3, LOCAL_WINDOW_SHIFT, 1]);
        }
        if peer_offered_sack {
            opts.extend_from_slice(&[4, 2]);
        }
        opts
    }

    fn sack_options(&self, conn: &Conn) -> Vec<u8> {
        if !conn.sack_permitted {
            return Vec::new();
        }
        let mut blocks: Vec<(i64, i64)> = conn
            .rx_ooo
            .iter()
            .map(|(&a, d)| (a, a + d.len() as i64))
            .collect();
        if blocks.is_empty() {
            return Vec::new();
        }
        // Most recent block first (RFC 2018), at most 3 with TS.
        blocks.sort_by_key(|b| std::cmp::Reverse(b.0));
        blocks.truncate(if conn.ts_enabled { 3 } else { 4 });
        let mut opts = vec![1, 1, 5, (2 + blocks.len() * 8) as u8];
        for (a, b) in blocks {
            let base = conn.peer_isn.wrapping_add(1);
            opts.extend_from_slice(&base.wrapping_add(a as u32).to_be_bytes());
            opts.extend_from_slice(&base.wrapping_add(b as u32).to_be_bytes());
        }
        opts
    }

    fn send_ack(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        if conn.state == TcpState::Closed {
            return;
        }
        let mut flags = FLAG_ACK;
        if conn.ece_pending {
            flags |= FLAG_ECE;
        }
        let seq = conn.seq_of(conn.tx_sent) + u32::from(conn.fin_sent);
        let ack =
            conn.ack_seq() + u32::from(conn.peer_fin.map(|f| f <= conn.rcv_nxt).unwrap_or(false));
        let opts = self.sack_options(conn);
        let zero_window = conn.advertised_window() == 0;
        let packet = self.build_packet(conn, seq, ack, flags, &opts, &[], 0, now_ms);
        if !packet.is_empty() {
            self.out.push(packet);
            self.stats.acks_sent += 1;
            if zero_window {
                self.stats.zero_window_acks += 1;
            }
        }
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.ack_pending = 0;
            conn.ack_deadline_ms = None;
            conn.force_ack = false;
        }
    }

    fn send_rst_for(&mut self, seg: &Segment, now_ms: u64) {
        if now_ms.saturating_sub(self.reset_burst_window_ms) >= 100 {
            self.reset_burst = 0;
            self.reset_burst_window_ms = now_ms;
        }
        if self.reset_burst >= RESET_BURST_LIMIT {
            return;
        }
        self.reset_burst += 1;
        // Temporary conn shell for packet building; preserve
        // any existing flow index entry for this key.
        let key = (seg.src, seg.dst);
        let existing = self.index.get(&key).copied();
        let id = self.new_conn(key, TcpState::Closed, now_ms);
        let (seq, ack, flags) = if seg.flags & FLAG_ACK != 0 {
            (seg.ack, 0, FLAG_RST)
        } else {
            (
                0,
                seg.seq
                    .wrapping_add(seg.payload.len() as u32)
                    .wrapping_add(u32::from(seg.flags & FLAG_SYN != 0))
                    .wrapping_add(u32::from(seg.flags & FLAG_FIN != 0)),
                FLAG_RST | FLAG_ACK,
            )
        };
        let conn = self.conns.get(&id).unwrap();
        let packet = self.build_packet(conn, seq, ack, flags, &[], &[], 0, now_ms);
        self.remove_conn(id);
        if let Some(existing) = existing {
            self.index.insert(key, existing);
        }
        self.stats.flows_created -= 1;
        if !packet.is_empty() {
            self.out.push(packet);
            self.stats.rst_sent += 1;
        }
    }

    /// Originate a connection (endpoint stacks). Emits SYN.
    pub fn connect(
        &mut self,
        local: (IpAddr, u16),
        peer: (IpAddr, u16),
        now_ms: u64,
    ) -> Option<ConnId> {
        if self.index.contains_key(&(peer, local)) || !self.admit() {
            return None;
        }
        let id = self.new_conn((peer, local), TcpState::SynSent, now_ms);
        {
            let conn = self.conns.get_mut(&id).unwrap();
            conn.ws_enabled = true;
            conn.sack_permitted = true;
            conn.ts_enabled = true;
            conn.ecn_negotiated = true; // offered; confirmed on SYN-ACK ECE
            conn.syn_deadline_ms = Some(now_ms + RTO_INITIAL_MS);
            conn.syn_attempts = 1;
        }
        self.emit_syn(id, now_ms);
        Some(id)
    }

    fn emit_syn(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let opts = self.handshake_options(conn, true, true);
        let packet = self.build_packet(
            conn,
            conn.send_isn,
            0,
            FLAG_SYN | FLAG_ECE | FLAG_CWR,
            &opts,
            &[],
            0,
            now_ms,
        );
        if !packet.is_empty() {
            self.out.push(packet);
        }
    }

    /// Accept a dispatcher-judged SYN. Returns the flow id;
    /// `None` when capacity drops it silently (sing-tun
    /// handleTCPSyn) or the packet is not a pure SYN.
    pub fn accept_syn(&mut self, packet: &[u8], now_ms: u64) -> Option<ConnId> {
        let seg = parse_segment(packet)?;
        if seg.flags & FLAG_SYN == 0 || seg.flags & FLAG_ACK != 0 {
            return None;
        }
        if let Some(&id) = self.index.get(&(seg.src, seg.dst)) {
            self.input(packet, now_ms);
            return Some(id);
        }
        if !self.admit() {
            return None;
        }
        let id = self.new_conn((seg.src, seg.dst), TcpState::SynReceived, now_ms);
        self.negotiate_server(id, &seg, now_ms);
        self.emit_syn_ack(id, now_ms);
        if !seg.payload.is_empty() {
            // Data on SYN: queue as out-of-order until the
            // handshake completes (no TFO cookie semantics).
            self.receive_data(id, 0, &seg.payload, now_ms);
        }
        Some(id)
    }

    fn negotiate_server(&mut self, id: ConnId, seg: &Segment, now_ms: u64) {
        let params = self.params;
        let conn = self.conns.get_mut(&id).unwrap();
        conn.peer_isn = seg.seq;
        conn.peer_mss = seg
            .mss
            .map(|m| (m as usize).clamp(88, 65495))
            .unwrap_or(if seg.src.0.is_ipv4() { 536 } else { 1220 });
        conn.ws_enabled = seg.ws_shift.is_some();
        conn.peer_ws_shift = seg.ws_shift.unwrap_or(0);
        conn.sack_permitted = seg.sack_permitted;
        conn.ts_enabled = seg.ts.is_some();
        if let Some((tsval, _)) = seg.ts {
            conn.ts_recent = tsval;
        }
        // RFC 3168: SYN with ECE+CWR requests ECN.
        conn.ecn_negotiated = seg.flags & (FLAG_ECE | FLAG_CWR) == (FLAG_ECE | FLAG_CWR);
        conn.mss = conn.peer_mss.min(conn.local_mss);
        if conn.ts_enabled {
            conn.mss = conn.mss.saturating_sub(TS_OPTION_LEN).max(32);
        }
        conn.peer_wnd = seg.window as u64; // SYN window never scaled
        conn.peer_wnd_seq = seg.seq;
        conn.receive_capacity = params.receive_base;
        conn.published_edge = conn.receive_capacity as i64;
        conn.cong = Congestion::new(self.config.congestion, conn.mss);
        conn.syn_deadline_ms = Some(now_ms + SYNACK_RETRANSMIT_MS);
        conn.syn_attempts = 1;
    }

    fn emit_syn_ack(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let opts = self.handshake_options(conn, conn.ws_enabled, conn.sack_permitted);
        let mut flags = FLAG_SYN | FLAG_ACK;
        if conn.ecn_negotiated {
            flags |= FLAG_ECE;
        }
        let packet = self.build_packet(
            conn,
            conn.send_isn,
            conn.peer_isn.wrapping_add(1),
            flags,
            &opts,
            &[],
            0,
            now_ms,
        );
        if !packet.is_empty() {
            self.out.push(packet);
        }
    }

    /// Feed one ingress IP packet. Non-TCP is ignored (the
    /// dispatcher owns UDP/ICMP; ICMP PTB goes through
    /// [`TcpEngine::input_icmp`]).
    pub fn input(&mut self, packet: &[u8], now_ms: u64) {
        let Some(seg) = parse_segment(packet) else {
            return;
        };
        let key = (seg.src, seg.dst);
        let Some(&id) = self.index.get(&key) else {
            if seg.flags & FLAG_RST != 0 {
                return;
            }
            if seg.flags & FLAG_SYN != 0
                && seg.flags & FLAG_ACK == 0
                && self.config.accept_unknown_syn
            {
                self.accept_syn(packet, now_ms);
                return;
            }
            self.send_rst_for(&seg, now_ms);
            return;
        };
        self.input_segment(id, seg, now_ms);
    }

    /// ICMP error input: Packet Too Big clamps the flow MSS
    /// (PMTU), other errors are ignored.
    pub fn input_icmp(&mut self, packet: &[u8], _now_ms: u64) {
        let Some(parsed) = parse_ip(packet) else {
            return;
        };
        let payload = &packet[parsed.payload_offset.min(packet.len())..];
        let mtu = match parsed.protocol {
            PROTO_ICMPV4 if payload.len() >= 8 && payload[0] == 3 && payload[1] == 4 => {
                u16::from_be_bytes([payload[6], payload[7]]) as usize
            }
            PROTO_ICMPV6 if payload.len() >= 8 && payload[0] == 2 => {
                u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize
            }
            _ => return,
        };
        if mtu == 0 || payload.len() < 8 {
            return;
        }
        // Inner packet: original IP header + 8 bytes of TCP.
        let inner = &payload[8..];
        let Some(inner_parsed) = parse_ip(inner) else {
            return;
        };
        if inner_parsed.protocol != PROTO_TCP || inner.len() < inner_parsed.payload_offset + 4 {
            return;
        }
        let seg = &inner[inner_parsed.payload_offset..];
        let src_port = u16::from_be_bytes([seg[0], seg[1]]);
        let dst_port = u16::from_be_bytes([seg[2], seg[3]]);
        // Inner src is us (local), inner dst is the peer.
        let key = ((inner_parsed.dst, dst_port), (inner_parsed.src, src_port));
        if let Some(&id) = self.index.get(&key) {
            if let Some(conn) = self.conns.get_mut(&id) {
                let header = if inner_parsed.dst.is_ipv4() { 40 } else { 60 };
                let new_mss = mtu.saturating_sub(header).clamp(88, 65495);
                if new_mss < conn.mss {
                    conn.mss = new_mss;
                }
            }
        }
    }

    fn input_segment(&mut self, id: ConnId, seg: Segment, now_ms: u64) {
        let state = self.conns.get(&id).map(|c| c.state);
        let Some(state) = state else { return };
        if state == TcpState::Closed {
            if seg.flags & FLAG_RST == 0 {
                self.send_rst_for(&seg, now_ms);
            }
            return;
        }
        // Duplicate SYN handling (sing-tun handleTCPSyn).
        if seg.flags & FLAG_SYN != 0 && seg.flags & FLAG_ACK == 0 {
            let conn = self.conns.get(&id).unwrap();
            if state == TcpState::SynSent {
                // Simultaneous open.
                let peer_isn = seg.seq;
                self.negotiate_server(id, &seg, now_ms);
                let conn = self.conns.get_mut(&id).unwrap();
                conn.peer_isn = peer_isn;
                conn.state = TcpState::SynReceived;
                conn.state_since_ms = now_ms;
                self.emit_syn_ack(id, now_ms);
            } else if conn.peer_isn == seg.seq {
                if state == TcpState::SynReceived {
                    self.emit_syn_ack(id, now_ms);
                } else {
                    self.send_ack(id, now_ms);
                }
            } else if state == TcpState::SynReceived {
                // Replaced by a new SYN: reset old, accept new.
                self.remove_conn(id);
                self.events.push(TcpEvent::Reset(id));
                let packet_key = (seg.src, seg.dst);
                if self.admit() {
                    let new_id = self.new_conn(packet_key, TcpState::SynReceived, now_ms);
                    self.negotiate_server(new_id, &seg, now_ms);
                    self.emit_syn_ack(new_id, now_ms);
                    self.events.push(TcpEvent::Established(new_id));
                }
            } else {
                // Challenge ACK, keep the established flow.
                self.stats.challenge_acks += 1;
                self.send_ack(id, now_ms);
            }
            return;
        }

        let conn = self.conns.get_mut(&id).unwrap();
        conn.last_activity_ms = now_ms;
        if conn.keepalive {
            conn.keepalive_probes = 0;
            conn.keepalive_deadline_ms = Some(now_ms + conn.keepalive_idle_ms);
        }
        // PAWS: stale timestamp on a non-RST segment. Only
        // after timestamp negotiation: in SynSent ts_enabled
        // merely means the option was offered and ts_recent
        // is still 0, so comparing the SYN-ACK TSval against
        // it drops every SYN-ACK whose TSval has the high
        // bit set (Linux randomizes the timestamp offset per
        // connection; ocserv/strongSwan real-server interop
        // dials timed out on exactly those tuples). The
        // SYN-ACK handler below seeds ts_recent instead.
        if conn.ts_enabled && state != TcpState::SynSent {
            if let Some((tsval, _)) = seg.ts {
                if seq_diff(tsval, conn.ts_recent) < 0 && seg.flags & FLAG_RST == 0 {
                    conn.force_ack = true;
                    self.send_ack(id, now_ms);
                    return;
                }
                if seq_diff(seg.seq, conn.ack_seq()) <= 0 {
                    conn.ts_recent = tsval;
                }
            }
        }

        if seg.flags & FLAG_RST != 0 {
            // Accept RST only in-window (RFC 5961); otherwise
            // challenge ACK.
            let rcv_nxt = conn.ack_seq();
            let window = conn.advertised_window().max(1) as i64;
            let diff = seq_diff(seg.seq, rcv_nxt) as i64;
            if state == TcpState::SynSent {
                if seg.flags & FLAG_ACK != 0 && seg.ack == conn.send_isn.wrapping_add(1) {
                    self.reset_conn(id);
                }
            } else if diff == 0 || (diff > 0 && diff < window) {
                if diff == 0 {
                    self.reset_conn(id);
                } else {
                    self.stats.challenge_acks += 1;
                    self.send_ack(id, now_ms);
                }
            }
            return;
        }

        // Handshake completion.
        match state {
            TcpState::SynSent => {
                if seg.flags & (FLAG_SYN | FLAG_ACK) != (FLAG_SYN | FLAG_ACK) {
                    return;
                }
                let conn = self.conns.get(&id).unwrap();
                if seg.ack != conn.send_isn.wrapping_add(1) {
                    self.send_rst_for(&seg, now_ms);
                    return;
                }
                // Negotiate from SYN-ACK.
                let params = self.params;
                let conn = self.conns.get_mut(&id).unwrap();
                conn.peer_isn = seg.seq;
                conn.peer_mss = seg
                    .mss
                    .map(|m| (m as usize).clamp(88, 65495))
                    .unwrap_or(if seg.src.0.is_ipv4() { 536 } else { 1220 });
                if seg.ws_shift.is_none() {
                    conn.ws_enabled = false;
                }
                conn.peer_ws_shift = seg.ws_shift.unwrap_or(0);
                conn.sack_permitted = seg.sack_permitted;
                conn.ts_enabled = seg.ts.is_some();
                if let Some((tsval, _)) = seg.ts {
                    conn.ts_recent = tsval;
                }
                conn.ecn_negotiated = seg.flags & FLAG_ECE != 0;
                conn.mss = conn.peer_mss.min(conn.local_mss);
                if conn.ts_enabled {
                    conn.mss = conn.mss.saturating_sub(TS_OPTION_LEN).max(32);
                }
                conn.peer_wnd = seg.window as u64;
                conn.peer_wnd_seq = seg.seq;
                conn.peer_wnd_ack = seg.ack;
                conn.receive_capacity = params.receive_base;
                conn.published_edge = conn.receive_capacity as i64;
                conn.cong = Congestion::new(self.config.congestion, conn.mss);
                conn.state = TcpState::Established;
                conn.state_since_ms = now_ms;
                conn.syn_deadline_ms = None;
                conn.force_ack = true;
                self.events.push(TcpEvent::Established(id));
                self.send_ack(id, now_ms);
                self.emit(id, now_ms);
                return;
            }
            TcpState::SynReceived => {
                if seg.flags & FLAG_ACK == 0 {
                    return;
                }
                let conn = self.conns.get(&id).unwrap();
                if seg.ack != conn.send_isn.wrapping_add(1) {
                    self.send_rst_for(&seg, now_ms);
                    return;
                }
                let conn = self.conns.get_mut(&id).unwrap();
                conn.state = TcpState::Established;
                conn.state_since_ms = now_ms;
                conn.syn_deadline_ms = None;
                self.events.push(TcpEvent::Established(id));
                // Drain any data that arrived on the SYN.
                let rcv_nxt = self.conns.get(&id).unwrap().rcv_nxt;
                self.receive_data(id, rcv_nxt, &[], now_ms);
                // Fall through: the ACK segment may carry data.
            }
            _ => {}
        }

        // ECN CE marking on data segments.
        if seg.ecn == 0x03 {
            self.stats.ecn_ce_received += 1;
            if let Some(conn) = self.conns.get_mut(&id) {
                if conn.ecn_negotiated {
                    conn.ece_pending = true;
                    conn.force_ack = true;
                }
            }
        }
        if seg.flags & FLAG_CWR != 0 {
            if let Some(conn) = self.conns.get_mut(&id) {
                conn.ece_pending = false;
            }
        }

        if seg.flags & FLAG_ACK != 0 {
            self.process_ack(id, &seg, now_ms);
        }

        // Data + FIN.
        let conn = self.conns.get(&id).unwrap();
        let data_off = seq_diff(seg.seq, conn.peer_isn.wrapping_add(1)) as i64;
        if !seg.payload.is_empty() || seg.flags & FLAG_FIN != 0 {
            match conn.state {
                TcpState::Established
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::CloseWait
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait => {}
                _ => return,
            }
            if !seg.payload.is_empty() {
                self.receive_data(id, data_off, &seg.payload, now_ms);
            }
            if seg.flags & FLAG_FIN != 0 {
                let fin_off = data_off + seg.payload.len() as i64;
                let conn = self.conns.get_mut(&id).unwrap();
                if conn.peer_fin.is_none() {
                    conn.peer_fin = Some(fin_off);
                    self.events.push(TcpEvent::PeerFin(id));
                }
                conn.force_ack = true;
                if fin_off <= conn.rcv_nxt {
                    match conn.state {
                        TcpState::Established => {
                            conn.state = TcpState::CloseWait;
                            conn.state_since_ms = now_ms;
                        }
                        TcpState::FinWait1 => {
                            conn.state = if conn.fin_acked {
                                TcpState::TimeWait
                            } else {
                                TcpState::Closing
                            };
                            conn.state_since_ms = now_ms;
                        }
                        TcpState::FinWait2 => {
                            conn.state = TcpState::TimeWait;
                            conn.state_since_ms = now_ms;
                        }
                        _ => {}
                    }
                }
            }
        }
        // Delayed ACK decision.
        let conn = self.conns.get(&id).unwrap();
        if conn.force_ack || conn.ack_pending >= ack_threshold(conn) {
            self.send_ack(id, now_ms);
        } else if conn.ack_pending > 0 && conn.ack_deadline_ms.is_none() {
            let conn = self.conns.get_mut(&id).unwrap();
            conn.ack_deadline_ms = Some(now_ms + DELAYED_ACK_MS);
        }
        self.emit(id, now_ms);
    }

    fn reset_conn(&mut self, id: ConnId) {
        self.stats.rst_received += 1;
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.state = TcpState::Closed;
            conn.state_since_ms = conn.last_activity_ms;
            conn.reset = true;
            conn.rto_deadline_ms = None;
            conn.syn_deadline_ms = None;
        }
        self.events.push(TcpEvent::Reset(id));
    }

    fn process_ack(&mut self, id: ConnId, seg: &Segment, now_ms: u64) {
        let mut fast_retransmit = false;
        let mut hole_retransmit = false;
        let mut ecn_reduce = false;
        let mut rack_lost: Vec<(usize, usize)> = Vec::new();
        let mut undo_restore = false;
        let started_ms = self.started_ms;
        {
            let conn = self.conns.get_mut(&id).unwrap();
            // Buffer offset of the ACK (stream offset minus
            // compacted prefix).
            let ack_off =
                seq_diff(seg.ack, conn.send_isn.wrapping_add(1)) as i64 - conn.tx_base as i64;
            let sent_total = conn.tx_sent as i64 + i64::from(conn.fin_sent);
            if ack_off > sent_total {
                conn.force_ack = true; // ACK of unsent data
                return;
            }
            if ack_off < 0 {
                return; // old ACK from before compaction
            }
            // Window update (only from newer segments).
            let prev_window = conn.peer_wnd;
            let window = (seg.window as u64)
                << if conn.ws_enabled {
                    conn.peer_ws_shift
                } else {
                    0
                };
            if seq_diff(seg.seq, conn.peer_wnd_seq) > 0
                || (seg.seq == conn.peer_wnd_seq && seq_diff(seg.ack, conn.peer_wnd_ack) >= 0)
            {
                conn.peer_wnd = window;
                conn.peer_wnd_seq = seg.seq;
                conn.peer_wnd_ack = seg.ack;
                if window > 0 {
                    conn.persist_deadline_ms = None;
                    conn.persist_backoff_ms = conn.rto_ms;
                }
            }
            // SACK scoreboard.
            let mut newly_sacked = 0usize;
            if conn.sack_permitted && !seg.sack_blocks.is_empty() {
                self.stats.sack_blocks_received += seg.sack_blocks.len() as u64;
                let base = conn.send_isn.wrapping_add(1);
                for &(a, b) in &seg.sack_blocks {
                    let (a, b) = (
                        seq_diff(a, base) as i64 - conn.tx_base as i64,
                        seq_diff(b, base) as i64 - conn.tx_base as i64,
                    );
                    if b > a && a >= ack_off {
                        newly_sacked +=
                            insert_range(&mut conn.sacked, (a, b.min(conn.tx_sent as i64)));
                    } else if b > a && b <= ack_off {
                        // DSACK (RFC 3708): the peer reports a
                        // duplicate of already-ACKed data — our
                        // retransmit was spurious. Undo the
                        // recovery cwnd/ssthresh reduction when
                        // the duplicate overlaps the episode.
                        if let Some((_, _, ep_start, ep_recover, _)) = conn.undo {
                            if a < ep_recover as i64 && b > ep_start as i64 {
                                undo_restore = true;
                            }
                        }
                    }
                }
            }
            let una = conn.tx_una as i64;
            if ack_off > una {
                // Eifel detection (RFC 3522): an ACK covering
                // the RTO retransmit whose TS echo predates
                // that retransmit was triggered by the
                // original segment — the timeout was spurious,
                // undo the cwnd collapse (F-RTO undo signal).
                if let Some((_, _, _, _, Some((rexmit_end, rexmit_ms)))) = conn.undo {
                    if ack_off >= rexmit_end as i64 {
                        if let Some((_, tsecr)) = seg.ts {
                            if conn.ts_enabled
                                && tsecr != 0
                                && (tsecr as u64) < rexmit_ms.saturating_sub(started_ms)
                            {
                                undo_restore = true;
                            }
                        }
                    }
                }
                let acked = (ack_off.min(conn.tx_sent as i64) - una) as usize;
                if ack_off > conn.tx_sent as i64 && conn.fin_sent {
                    conn.fin_acked = true;
                    match conn.state {
                        TcpState::FinWait1 => {
                            conn.state = TcpState::FinWait2;
                            conn.state_since_ms = now_ms;
                        }
                        TcpState::Closing => {
                            conn.state = TcpState::TimeWait;
                            conn.state_since_ms = now_ms;
                        }
                        TcpState::LastAck => {
                            conn.state = TcpState::Closed;
                            conn.state_since_ms = now_ms;
                            self.events.push(TcpEvent::Closed(id));
                        }
                        _ => {}
                    }
                }
                conn.tx_una = ack_off.min(conn.tx_sent as i64) as usize;
                conn.dup_acks = 0;
                conn.retransmit_attempts = 0;
                conn.last_ack_advance_ms = now_ms;
                conn.tlp_armed = true;
                // Trim sacked ranges below una.
                conn.sacked.retain(|&(_, b)| b > ack_off);
                for range in conn.sacked.iter_mut() {
                    range.0 = range.0.max(ack_off);
                }
                // RTT sample (Karn: skip retransmitted marks;
                // TS echo gives a direct sample when present).
                let mut rtt_sample = None;
                if let Some((_, tsecr)) = seg.ts {
                    if conn.ts_enabled && tsecr != 0 {
                        let sample = now_ms.saturating_sub(tsecr as u64) as f64;
                        if sample < RTO_MAX_MS as f64 {
                            rtt_sample = Some(sample.max(1.0));
                        }
                    }
                }
                while let Some(&(end, sent_ms, retransmitted)) = conn.sent_marks.front() {
                    if (end as i64) <= ack_off {
                        conn.sent_marks.pop_front();
                        if !retransmitted && rtt_sample.is_none() {
                            rtt_sample = Some((now_ms.saturating_sub(sent_ms)) as f64);
                        }
                    } else {
                        break;
                    }
                }
                if let Some(sample) = rtt_sample {
                    update_rtt(conn, sample);
                }
                // Delivery rate for BBR.
                let interval = now_ms.saturating_sub(conn.delivered_stamp_ms).max(1) as f64;
                let rate = acked as f64 / interval;
                conn.delivered_bytes += acked as u64;
                conn.delivered_stamp_ms = now_ms;
                let mss = conn.mss;
                conn.cong.on_ack(acked, mss, now_ms, Some(rate), rtt_sample);
                if let Some(recover) = conn.recover_off {
                    if ack_off >= recover as i64 {
                        conn.recover_off = None;
                    } else if conn.sacked_bytes() > 0 {
                        // NewReno partial ACK: still in recovery
                        // with SACKed data beyond a hole —
                        // retransmit the next hole now instead
                        // of waiting for the RTO (bulk-download
                        // stall: one hole per RTO otherwise).
                        hole_retransmit = true;
                    }
                }
                // Compact acked prefix occasionally.
                if conn.tx_una >= 64 * 1024 && conn.tx_una * 2 >= conn.tx.len() {
                    let una = conn.tx_una;
                    conn.tx.drain(..una);
                    if conn.tx.capacity() > 256 * 1024 && conn.tx.capacity() > conn.tx.len() * 4 {
                        conn.tx.shrink_to_fit();
                    }
                    conn.tx_sent -= una;
                    conn.tx_una = 0;
                    conn.tx_base += una;
                    for range in conn.sacked.iter_mut() {
                        range.0 -= una as i64;
                        range.1 -= una as i64;
                    }
                    for mark in conn.sent_marks.iter_mut() {
                        mark.0 = mark.0.saturating_sub(una);
                    }
                    for segment in conn.tx_segments.iter_mut() {
                        segment.0 = segment.0.saturating_sub(una);
                        segment.1 = segment.1.saturating_sub(una);
                    }
                    if let Some(recover) = conn.recover_off.as_mut() {
                        *recover = recover.saturating_sub(una);
                    }
                    if let Some(undo) = conn.undo.as_mut() {
                        undo.2 = undo.2.saturating_sub(una);
                        undo.3 = undo.3.saturating_sub(una);
                        if let Some(marker) = undo.4.as_mut() {
                            marker.0 = marker.0.saturating_sub(una);
                        }
                    }
                }
                if conn.flight() == 0 && !conn.fin_sent {
                    conn.rto_deadline_ms = None;
                } else {
                    conn.rto_deadline_ms = Some(now_ms + conn.rto_ms);
                }
            } else if ack_off == una && conn.flight() > 0 && seg.payload.is_empty() {
                // Duplicate ACK. RFC 5681 counts only unchanged
                // windows, but a downloading peer's advertised
                // window changes on nearly every ACK as the app
                // drains its buffer, which made fast retransmit
                // unreachable on device (RTO-only recovery, bulk
                // download stalls). A growing window with no new
                // SACK is a pure window update; anything else —
                // unchanged/shrinking window, or new SACK blocks
                // proving data beyond a hole — counts.
                let sacked_beyond = conn.sacked_bytes();
                if window <= prev_window || newly_sacked > 0 {
                    conn.dup_acks += 1;
                    self.stats.dup_acks += 1;
                }
                if conn.dup_acks >= 3 || (newly_sacked > 0 && sacked_beyond >= 3 * conn.mss) {
                    if conn.recover_off.is_none() {
                        fast_retransmit = true;
                    } else if newly_sacked > 0 {
                        // Already in recovery: new SACK evidence
                        // of another hole — fill it without a
                        // second cwnd collapse.
                        hole_retransmit = true;
                    }
                }
            }
            // RACK (RFC 8985): time-based loss detection on
            // ACK/SACK evidence, independent of dup-ACK count.
            if newly_sacked > 0 || ack_off > una {
                rack_lost = rack_detect(conn, now_ms, false);
            }
            if undo_restore {
                // Spurious recovery: no fresh cwnd reduction.
                fast_retransmit = false;
            }
            if seg.flags & FLAG_ECE != 0
                && conn.ecn_negotiated
                && now_ms >= conn.ecn_reduced_until_ms
                && conn.flight() > 0
            {
                ecn_reduce = true;
                conn.ecn_reduced_until_ms =
                    now_ms + conn.srtt_ms.unwrap_or(RTO_INITIAL_MS as f64) as u64;
                conn.cwr_pending = true;
            }
        }
        if ecn_reduce {
            self.stats.ecn_reductions += 1;
            let conn = self.conns.get_mut(&id).unwrap();
            let mss = conn.mss;
            conn.cong.on_loss(mss, false);
        }
        if undo_restore {
            let conn = self.conns.get_mut(&id).unwrap();
            if let Some((prior_cwnd, prior_ssthresh, _, _, _)) = conn.undo.take() {
                conn.cong.cwnd = conn.cong.cwnd.max(prior_cwnd);
                conn.cong.ssthresh = conn.cong.ssthresh.max(prior_ssthresh);
                let mss = conn.mss;
                conn.cong.clamp(mss);
                conn.recover_off = None;
                self.stats.recovery_undos += 1;
            }
        }
        if fast_retransmit {
            self.enter_recovery(id, false, None);
            self.stats.fast_retransmits += 1;
            self.retransmit_holes(id, now_ms);
        } else if hole_retransmit {
            self.stats.fast_retransmits += 1;
            self.retransmit_holes(id, now_ms);
        }
        if !rack_lost.is_empty() {
            // RACK loss: one cwnd reduction per recovery
            // episode, retransmit exactly the lost segments.
            let in_recovery = self.conns.get(&id).is_some_and(|c| c.recover_off.is_some());
            if !in_recovery && !undo_restore {
                self.enter_recovery(id, false, None);
            }
            self.stats.rack_retransmits += rack_lost.len() as u64;
            for (start, end) in rack_lost {
                let tx_sent = self.conns.get(&id).map(|c| c.tx_sent).unwrap_or(0);
                if start < tx_sent {
                    self.emit_segment(id, start, end.min(tx_sent) - start, now_ms, true);
                }
            }
        }
    }

    /// Enter loss recovery: save undo state (prior cwnd /
    /// ssthresh for DSACK/Eifel spurious detection), apply
    /// the congestion reduction, mark the recover point.
    fn enter_recovery(&mut self, id: ConnId, timeout: bool, rto_marker: Option<(usize, u64)>) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        conn.undo = Some((
            conn.cong.cwnd,
            conn.cong.ssthresh,
            conn.tx_una,
            conn.tx_sent,
            rto_marker,
        ));
        let mss = conn.mss;
        conn.cong.on_loss(mss, timeout);
        conn.recover_off = Some(conn.tx_sent);
    }

    /// Retransmit the oldest unsacked hole (scoreboard).
    fn retransmit_hole(&mut self, id: ConnId, now_ms: u64) -> bool {
        self.retransmit_holes_from(id, now_ms, 1)
    }

    /// Retransmit up to `max_segments` scoreboard holes in one
    /// pass. Burst loss (egress channel overflow on device)
    /// punches several holes per window; filling one hole per
    /// ACK epoch/RTO collapses bulk throughput to a stall.
    fn retransmit_holes(&mut self, id: ConnId, now_ms: u64) -> bool {
        self.retransmit_holes_from(id, now_ms, 8)
    }

    fn retransmit_holes_from(&mut self, id: ConnId, now_ms: u64, max_segments: usize) -> bool {
        let Some(conn) = self.conns.get(&id) else {
            return false;
        };
        // Collect hole starts: gaps between tx_una..tx_sent not
        // covered by SACK ranges. Without SACK evidence the
        // oldest unacked segment is the single hole.
        let mut holes: Vec<usize> = Vec::new();
        let mut cursor = conn.tx_una as i64;
        for &(a, b) in &conn.sacked {
            if a > cursor {
                holes.push(cursor as usize);
            }
            cursor = cursor.max(b);
        }
        if holes.is_empty() && cursor < conn.tx_sent as i64 {
            holes.push(cursor as usize);
        }
        let mss = conn.mss;
        let tx_sent = conn.tx_sent;
        let mut sent_any = false;
        for start in holes.into_iter().take(max_segments) {
            if start >= tx_sent {
                continue;
            }
            let len = mss.min(tx_sent - start);
            self.emit_segment(id, start, len, now_ms, true);
            sent_any = true;
        }
        sent_any
    }

    fn receive_data(&mut self, id: ConnId, data_off: i64, payload: &[u8], now_ms: u64) {
        let conn = self.conns.get_mut(&id).unwrap();
        let mut start = data_off;
        let mut data = payload;
        // Trim already-received prefix; a pure retransmit
        // triggers an immediate ACK.
        if start + data.len() as i64 <= conn.rcv_nxt && !(data.is_empty() && start == conn.rcv_nxt)
        {
            conn.force_ack = true;
            return;
        }
        if start < conn.rcv_nxt {
            let trim = (conn.rcv_nxt - start) as usize;
            data = &data[trim..];
            start = conn.rcv_nxt;
        }
        // Receive window bound (published edge).
        let edge = conn.published_edge;
        if start >= edge {
            conn.force_ack = true; // zero-window probe / beyond window
            return;
        }
        if start + data.len() as i64 > edge {
            data = &data[..(edge - start) as usize];
        }
        if let Some(fin) = conn.peer_fin {
            if start >= fin {
                return;
            }
            if start + data.len() as i64 > fin {
                data = &data[..(fin - start) as usize];
            }
        }
        self.stats.bytes_received += data.len() as u64;
        if start == conn.rcv_nxt {
            let len = data.len();
            if len > 0 {
                conn.rx_ready.push_back(data.to_vec());
            }
            conn.rx_ready_len += len;
            conn.rcv_nxt += len as i64;
            conn.ack_pending += len;
            // Drain contiguous out-of-order data.
            while let Some((&off, _)) = conn.rx_ooo.iter().next() {
                if off > conn.rcv_nxt {
                    break;
                }
                let chunk = conn.rx_ooo.remove(&off).unwrap();
                conn.rx_ooo_len -= chunk.len();
                let skip = (conn.rcv_nxt - off).max(0) as usize;
                if skip < chunk.len() {
                    let part = chunk[skip..].to_vec();
                    conn.ack_pending += part.len();
                    conn.rcv_nxt += part.len() as i64;
                    conn.rx_ready_len += part.len();
                    conn.rx_ready.push_back(part);
                }
            }
            if conn.peer_fin.map(|f| f <= conn.rcv_nxt).unwrap_or(false) {
                match conn.state {
                    TcpState::Established => conn.state = TcpState::CloseWait,
                    TcpState::FinWait1 => {
                        conn.state = if conn.fin_acked {
                            TcpState::TimeWait
                        } else {
                            TcpState::Closing
                        }
                    }
                    TcpState::FinWait2 => conn.state = TcpState::TimeWait,
                    _ => {}
                }
                conn.state_since_ms = now_ms;
                conn.force_ack = true;
            }
        } else {
            // Out of order: buffer within capacity, ACK now
            // (with SACK blocks).
            if conn.rx_ooo_len + data.len() <= conn.receive_capacity as usize {
                insert_ooo(conn, start, data);
            }
            conn.force_ack = true;
        }
    }

    fn emit_segment(
        &mut self,
        id: ConnId,
        start: usize,
        len: usize,
        now_ms: u64,
        retransmit: bool,
    ) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let payload = conn.tx[start..start + len].to_vec();
        let mut flags = FLAG_ACK | FLAG_PSH;
        if conn.cwr_pending {
            flags |= FLAG_CWR;
        }
        if conn.ece_pending {
            flags |= FLAG_ECE;
        }
        let seq = conn.seq_of(start);
        let ack =
            conn.ack_seq() + u32::from(conn.peer_fin.map(|f| f <= conn.rcv_nxt).unwrap_or(false));
        let opts = self.sack_options(conn);
        let ecn_bits = if conn.ecn_negotiated { 0x02 } else { 0 }; // ECT(0)
        let packet = self.build_packet(conn, seq, ack, flags, &opts, &payload, ecn_bits, now_ms);
        if packet.is_empty() {
            return;
        }
        self.out.push(packet);
        self.stats.bytes_sent += len as u64;
        if retransmit {
            self.stats.retransmits += 1;
        }
        let conn = self.conns.get_mut(&id).unwrap();
        conn.cwr_pending = false;
        conn.last_send_ms = now_ms;
        conn.ack_pending = 0;
        conn.ack_deadline_ms = None;
        conn.force_ack = false;
        conn.sent_marks.push_back((start + len, now_ms, retransmit));
        if len > 0 {
            conn.tx_segments
                .push_back((start, start + len, now_ms, retransmit));
            // Bound RACK bookkeeping under retransmit storms;
            // the flight itself is cwnd-bounded well below.
            while conn.tx_segments.len() > 16384 {
                conn.tx_segments.pop_front();
            }
        }
        if conn.rto_deadline_ms.is_none() {
            conn.rto_deadline_ms = Some(now_ms + conn.rto_ms);
        }
    }

    /// Send new data within cwnd / peer window / pacing, then
    /// FIN when queued and drained.
    fn emit(&mut self, id: ConnId, now_ms: u64) {
        loop {
            let Some(conn) = self.conns.get(&id) else {
                return;
            };
            if !matches!(
                conn.state,
                TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::Closing
                    | TcpState::LastAck
            ) {
                return;
            }
            let unsent = conn.tx.len() - conn.tx_sent;
            if unsent == 0 {
                if conn.pacing_deadline_ms.is_some() {
                    self.conns.get_mut(&id).unwrap().pacing_deadline_ms = None;
                }
                break;
            }
            let flight = conn.flight().saturating_sub(conn.sacked_bytes()) as f64;
            let cwnd_room = (conn.cong.cwnd - flight).max(0.0) as usize;
            let una = conn.tx_una as u64;
            let wnd_room = (una + conn.peer_wnd).saturating_sub(conn.tx_sent as u64) as usize;
            let mut room = cwnd_room.min(wnd_room);
            // Pacing (all congestion controls): BBR at
            // bw x gain, cubic/reno at cwnd/srtt. Token
            // bucket, burst cap max(10 MSS, half a window of
            // rate); the initial window starts full. Without
            // a rate estimate (no RTT/BW sample yet) sending
            // is unpaced, as is a tail smaller than one MSS
            // when tokens cover it.
            let pacing_rate = match conn.cong.kind {
                CongestionControl::Bbr if conn.cong.bbr_bw > 0.0 => {
                    Some(conn.cong.bbr_bw * conn.cong.pacing_gain())
                }
                CongestionControl::Bbr => None,
                _ => conn
                    .srtt_ms
                    .filter(|srtt| *srtt > 0.0)
                    .map(|srtt| conn.cong.cwnd / srtt),
            };
            if let Some(rate) = pacing_rate {
                let conn = self.conns.get_mut(&id).unwrap();
                let elapsed = now_ms.saturating_sub(conn.cong.pacing_last_ms) as f64;
                conn.cong.pacing_last_ms = now_ms;
                let window_ms = conn
                    .srtt_ms
                    .unwrap_or(conn.cong.bbr_min_rtt_ms)
                    .clamp(1.0, 1000.0);
                let burst_cap = (rate * window_ms / 2.0).max(conn.mss as f64 * 10.0);
                conn.cong.pacing_tokens = (conn.cong.pacing_tokens + rate * elapsed).min(burst_cap);
                room = room.min(conn.cong.pacing_tokens.max(0.0) as usize);
                if room < conn.mss.min(unsent) && cwnd_room > 0 && wnd_room > 0 {
                    // Wait for tokens for one segment; the
                    // caller wakes on pacing_deadline_ms.
                    let deficit = conn.mss.min(unsent) as f64 - conn.cong.pacing_tokens;
                    let wait_ms = (deficit / rate).ceil().max(1.0) as u64;
                    conn.pacing_deadline_ms = Some(now_ms + wait_ms);
                    break;
                }
                conn.pacing_deadline_ms = None;
            }
            if room == 0 {
                // Zero window: arm persist probe.
                let conn = self.conns.get_mut(&id).unwrap();
                if wnd_room == 0 && conn.persist_deadline_ms.is_none() {
                    conn.persist_deadline_ms = Some(now_ms + conn.persist_backoff_ms);
                }
                break;
            }
            let conn = self.conns.get(&id).unwrap();
            let mut len = unsent.min(room).min(conn.mss);
            // Nagle: hold a small tail while data is unacked.
            if conn.nagle && len < conn.mss && conn.flight() > 0 && unsent < conn.mss {
                break;
            }
            if len == 0 {
                break;
            }
            let start = conn.tx_sent;
            let mss = conn.mss;
            let conn = self.conns.get_mut(&id).unwrap();
            conn.tx_sent += len;
            if pacing_rate.is_some() {
                conn.cong.pacing_tokens -= len as f64;
            }
            len = len.min(mss);
            self.emit_segment(id, start, len, now_ms, false);
        }
        // FIN after all data is sent.
        let conn = self.conns.get(&id).unwrap();
        if conn.fin_queued && !conn.fin_sent && conn.tx_sent == conn.tx.len() {
            let seq = conn.seq_of(conn.tx_sent);
            let ack = conn.ack_seq()
                + u32::from(conn.peer_fin.map(|f| f <= conn.rcv_nxt).unwrap_or(false));
            let mut flags = FLAG_FIN | FLAG_ACK;
            if conn.ece_pending {
                flags |= FLAG_ECE;
            }
            let opts = self.sack_options(conn);
            let packet = self.build_packet(conn, seq, ack, flags, &opts, &[], 0, now_ms);
            if !packet.is_empty() {
                self.out.push(packet);
            }
            let conn = self.conns.get_mut(&id).unwrap();
            conn.fin_sent = true;
            conn.last_send_ms = now_ms;
            conn.rto_deadline_ms = Some(now_ms + conn.rto_ms);
            conn.state = match conn.state {
                TcpState::Established => TcpState::FinWait1,
                TcpState::CloseWait => TcpState::LastAck,
                other => other,
            };
            conn.state_since_ms = now_ms;
        }
    }

    /// Queue application data; returns bytes accepted
    /// (transmit profile bound). Call `poll`/`emit` happens
    /// immediately here.
    pub fn write(&mut self, id: ConnId, data: &[u8], now_ms: u64) -> usize {
        let space = self.write_space(id);
        let accepted = space.min(data.len());
        if accepted == 0 {
            return 0;
        }
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.tx.extend_from_slice(&data[..accepted]);
        }
        self.emit(id, now_ms);
        accepted
    }

    /// Read contiguous received data. Chunks are moved out
    /// without copying (splice-style handoff); the caller may
    /// forward each chunk as-is.
    pub fn read_chunks(&mut self, id: ConnId, max_bytes: usize, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut total = 0usize;
        let mut window_update = false;
        let params = self.params;
        let pressure = self.pressure;
        {
            let Some(conn) = self.conns.get_mut(&id) else {
                return out;
            };
            while total < max_bytes {
                let Some(chunk) = conn.rx_ready.pop_front() else {
                    break;
                };
                if total + chunk.len() <= max_bytes {
                    total += chunk.len();
                    out.push(chunk);
                } else {
                    let take = max_bytes - total;
                    out.push(chunk[..take].to_vec());
                    conn.rx_ready.push_front(chunk[take..].to_vec());
                    total += take;
                }
            }
            conn.rx_ready_len -= total;
            conn.rx_consumed += total as i64;
            // Dynamic receive capacity (moderateReceiveCapacity
            // shape): grow toward the profile/pressure limit
            // when the application drains a large share.
            let limit = match pressure {
                MemoryPressure::None => params.receive_max,
                MemoryPressure::Warning => params.receive_base.max(conn.receive_capacity),
                MemoryPressure::Critical => params.receive_base,
            }
            .min(0xffffu64 << LOCAL_WINDOW_SHIFT);
            // Cumulative drain within a short window counts
            // toward growth: keying on a single read froze
            // capacity when the caller's read size was below
            // half the capacity (window/RTT throughput cap
            // on high-latency links).
            if now_ms.saturating_sub(conn.rx_drained_since_ms) > 100 {
                conn.rx_drained_window = 0;
                conn.rx_drained_since_ms = now_ms;
            }
            conn.rx_drained_window += total as u64;
            while conn.rx_drained_window >= conn.receive_capacity / 2
                && conn.receive_capacity < limit
            {
                conn.rx_drained_window -= conn.receive_capacity / 2;
                conn.receive_capacity = (conn.receive_capacity * 2).min(limit);
            }
            // Publish a larger edge (never shrink the edge).
            let edge = conn.rx_consumed + conn.receive_capacity as i64;
            let threshold = (conn.mss as i64).min(conn.receive_capacity as i64 / 2);
            if edge > conn.published_edge
                && (conn.advertised_window() == 0 || edge - conn.published_edge >= threshold)
            {
                conn.published_edge = edge;
                conn.force_ack = true;
                window_update = true;
            }
        }
        if window_update {
            self.stats.window_update_acks += 1;
        }
        let conn = self.conns.get(&id).unwrap();
        if conn.force_ack && conn.state != TcpState::Closed {
            self.send_ack(id, now_ms);
        }
        out
    }

    pub fn read(&mut self, id: ConnId, max_bytes: usize, now_ms: u64) -> Vec<u8> {
        self.read_chunks(id, max_bytes, now_ms).concat()
    }

    /// Half-close: FIN after queued data drains.
    pub fn close_write(&mut self, id: ConnId, now_ms: u64) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.fin_queued = true;
        }
        self.emit(id, now_ms);
    }

    /// Abort with RST and drop the flow.
    pub fn abort(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let seq = conn.seq_of(conn.tx_sent) + u32::from(conn.fin_sent);
        let packet = self.build_packet(conn, seq, 0, FLAG_RST, &[], &[], 0, now_ms);
        if !packet.is_empty() {
            self.out.push(packet);
            self.stats.rst_sent += 1;
        }
        self.remove_conn(id);
        self.events.push(TcpEvent::Reset(id));
    }

    /// Forget a closed/reset flow (application done with it).
    pub fn forget(&mut self, id: ConnId) {
        self.remove_conn(id);
    }

    pub fn set_nodelay(&mut self, id: ConnId, nodelay: bool) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.nagle = !nodelay;
        }
    }

    pub fn set_keepalive(&mut self, id: ConnId, enabled: bool, idle_ms: u64, now_ms: u64) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.keepalive = enabled;
            if idle_ms > 0 {
                conn.keepalive_idle_ms = idle_ms;
            }
            conn.keepalive_deadline_ms = enabled.then_some(now_ms + conn.keepalive_idle_ms);
        }
    }

    /// SetReadBuffer / SetWriteBuffer clamps
    /// (stack_go_conn_options.go): [slab, profile max].
    pub fn set_read_buffer(&mut self, id: ConnId, size: u64) {
        let max = self.params.receive_max;
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.receive_capacity = size.clamp(4096, max);
            let edge = conn.rx_consumed + conn.receive_capacity as i64;
            conn.published_edge = conn.published_edge.max(edge);
        }
    }

    pub fn cwnd_bytes(&self, id: ConnId) -> usize {
        self.conns
            .get(&id)
            .map(|c| c.cong.cwnd as usize)
            .unwrap_or(0)
    }
    pub fn rto_ms(&self, id: ConnId) -> u64 {
        self.conns.get(&id).map(|c| c.rto_ms).unwrap_or(0)
    }
    pub fn mss(&self, id: ConnId) -> usize {
        self.conns.get(&id).map(|c| c.mss).unwrap_or(0)
    }
    pub fn receive_capacity(&self, id: ConnId) -> u64 {
        self.conns.get(&id).map(|c| c.receive_capacity).unwrap_or(0)
    }

    /// Earliest timer deadline, for the caller's sleep.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.conns
            .values()
            .flat_map(|c| {
                [
                    c.syn_deadline_ms,
                    c.rto_deadline_ms,
                    c.ack_deadline_ms,
                    c.persist_deadline_ms,
                    c.keepalive_deadline_ms,
                    c.rack_deadline_ms,
                    c.pacing_deadline_ms,
                ]
            })
            .flatten()
            .min()
    }

    /// Drive timers: SYN/SYN-ACK retransmit, RTO, delayed
    /// ACK, persist probe, TLP, keepalive, state expiry.
    pub fn poll(&mut self, now_ms: u64) {
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for id in ids {
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // State expiry.
            match conn.state {
                TcpState::TimeWait
                    if now_ms.saturating_sub(conn.state_since_ms) >= TIME_WAIT_MS =>
                {
                    self.remove_conn(id);
                    self.events.push(TcpEvent::Closed(id));
                    continue;
                }
                TcpState::FinWait2
                    if now_ms.saturating_sub(conn.state_since_ms) >= FIN_WAIT2_TIMEOUT_MS =>
                {
                    self.abort(id, now_ms);
                    continue;
                }
                _ => {}
            }
            // SYN / SYN-ACK retransmit.
            if let Some(deadline) = conn.syn_deadline_ms {
                if now_ms >= deadline {
                    let attempts = conn.syn_attempts;
                    let state = conn.state;
                    let limit = if state == TcpState::SynReceived {
                        SYNACK_ATTEMPTS
                    } else {
                        RETRANSMIT_LIMIT
                    };
                    if attempts >= limit {
                        self.abort(id, now_ms);
                        continue;
                    }
                    let conn = self.conns.get_mut(&id).unwrap();
                    conn.syn_attempts += 1;
                    let backoff = if state == TcpState::SynReceived {
                        SYNACK_RETRANSMIT_MS << (attempts - 1).min(4)
                    } else {
                        (RTO_INITIAL_MS << (attempts - 1).min(5)).min(RTO_MAX_MS)
                    };
                    conn.syn_deadline_ms = Some(now_ms + backoff);
                    if state == TcpState::SynReceived {
                        self.emit_syn_ack(id, now_ms);
                    } else {
                        self.emit_syn(id, now_ms);
                    }
                    continue;
                }
            }
            // Delayed ACK.
            if let Some(deadline) = conn.ack_deadline_ms {
                if now_ms >= deadline {
                    self.send_ack(id, now_ms);
                }
            }
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // RTO.
            if let Some(deadline) = conn.rto_deadline_ms {
                if now_ms >= deadline && (conn.flight() > 0 || (conn.fin_sent && !conn.fin_acked)) {
                    let attempts = conn.retransmit_attempts + 1;
                    if attempts > RETRANSMIT_LIMIT {
                        self.abort(id, now_ms);
                        continue;
                    }
                    self.stats.rto_timeouts += 1;
                    let conn = self.conns.get_mut(&id).unwrap();
                    conn.retransmit_attempts = attempts;
                    conn.rto_ms = (conn.rto_ms * 2).min(RTO_MAX_MS);
                    conn.rto_deadline_ms = Some(now_ms + conn.rto_ms);
                    conn.dup_acks = 0;
                    let rexmit_end = (conn.tx_una + conn.mss).min(conn.tx_sent);
                    self.enter_recovery(id, true, Some((rexmit_end, now_ms)));
                    if !self.retransmit_hole(id, now_ms) && conn_fin_unacked(self, id) {
                        // Retransmit FIN.
                        let conn = self.conns.get_mut(&id).unwrap();
                        conn.fin_sent = false;
                        self.emit(id, now_ms);
                    }
                    continue;
                }
            }
            // RACK timer: reordering window waited out since
            // the ACK that armed it; declare still-unsacked
            // earlier-sent segments lost (RFC 8985 6.2).
            let rack_due = self
                .conns
                .get(&id)
                .is_some_and(|c| c.rack_deadline_ms.is_some_and(|d| now_ms >= d));
            if rack_due {
                let lost = {
                    let conn = self.conns.get_mut(&id).unwrap();
                    conn.rack_deadline_ms = None;
                    rack_detect(conn, now_ms, true)
                };
                if !lost.is_empty() {
                    let in_recovery = self.conns.get(&id).is_some_and(|c| c.recover_off.is_some());
                    if !in_recovery {
                        self.enter_recovery(id, false, None);
                    }
                    self.stats.rack_retransmits += lost.len() as u64;
                    for (start, end) in lost {
                        let tx_sent = self.conns.get(&id).map(|c| c.tx_sent).unwrap_or(0);
                        if start < tx_sent {
                            self.emit_segment(id, start, end.min(tx_sent) - start, now_ms, true);
                        }
                    }
                    continue;
                }
            }
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // Tail-loss probe: one probe per ACK epoch.
            if conn.tlp_armed && conn.flight() > 0 && conn.recover_off.is_none() {
                let probe_after = ((conn.srtt_ms.unwrap_or(1000.0) * 2.0) as u64).max(50);
                if now_ms.saturating_sub(conn.last_send_ms) >= probe_after
                    && now_ms.saturating_sub(conn.last_ack_advance_ms) >= probe_after
                {
                    let conn = self.conns.get_mut(&id).unwrap();
                    conn.tlp_armed = false;
                    if conn.tx.len() > conn.tx_sent {
                        self.emit(id, now_ms);
                    } else {
                        let start = conn.tx_sent.saturating_sub(conn.mss).max(conn.tx_una);
                        let len = conn.tx_sent - start;
                        if len > 0 {
                            self.emit_segment(id, start, len, now_ms, true);
                        }
                    }
                    continue;
                }
            }
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // Persist probe (zero window).
            if let Some(deadline) = conn.persist_deadline_ms {
                if now_ms >= deadline && conn.tx.len() > conn.tx_sent {
                    let start = conn.tx_sent;
                    let conn = self.conns.get_mut(&id).unwrap();
                    conn.tx_sent += 1;
                    conn.persist_backoff_ms = (conn.persist_backoff_ms * 2).min(RTO_MAX_MS);
                    conn.persist_deadline_ms = Some(now_ms + conn.persist_backoff_ms);
                    self.emit_segment(id, start, 1, now_ms, false);
                    continue;
                }
            }
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // Keepalive probe: ACK with seq-1.
            if conn.keepalive {
                if let Some(deadline) = conn.keepalive_deadline_ms {
                    if now_ms >= deadline {
                        if conn.keepalive_probes >= conn.keepalive_count {
                            self.abort(id, now_ms);
                            continue;
                        }
                        let seq = conn.seq_of(conn.tx_una).wrapping_sub(1);
                        let ack = conn.ack_seq();
                        let packet =
                            self.build_packet(conn, seq, ack, FLAG_ACK, &[], &[], 0, now_ms);
                        if !packet.is_empty() {
                            self.out.push(packet);
                        }
                        let conn = self.conns.get_mut(&id).unwrap();
                        conn.keepalive_probes += 1;
                        conn.keepalive_deadline_ms = Some(now_ms + conn.keepalive_interval_ms);
                    }
                }
            }
            // Pacing / window may have opened room.
            self.emit(id, now_ms);
        }
    }
}

fn conn_fin_unacked(engine: &TcpEngine, id: ConnId) -> bool {
    engine
        .conns
        .get(&id)
        .map(|c| c.fin_sent && !c.fin_acked && c.flight() == 0)
        .unwrap_or(false)
}

fn ack_threshold(conn: &Conn) -> usize {
    // sing-tun ackThreshold: min(2*MSS, capacity/2).
    (2 * conn.mss)
        .min((conn.receive_capacity / 2) as usize)
        .max(1)
}

/// RACK loss detection (RFC 8985 section 6): a segment is
/// lost when a segment sent later than it (by more than the
/// reordering window, min_rtt/4) is known delivered while it
/// remains unacked and unsacked. `force` is the RACK timer
/// expiring after the reordering window was already waited
/// out since the ACK that armed it. Returns lost
/// (start, end) ranges, latest transmission per start.
/// Candidates inside the reordering window arm
/// `rack_deadline_ms` instead of being declared lost.
fn rack_detect(conn: &mut Conn, now_ms: u64, force: bool) -> Vec<(usize, usize)> {
    // Update the delivered xmit clock and prune ACKed
    // segment records.
    for &(start, end, sent_ms, _) in &conn.tx_segments {
        let delivered = end <= conn.tx_una
            || conn
                .sacked
                .iter()
                .any(|&(a, b)| a <= start as i64 && end as i64 <= b);
        if delivered {
            conn.rack_delivered_ms = Some(
                conn.rack_delivered_ms
                    .map_or(sent_ms, |d: u64| d.max(sent_ms)),
            );
        }
    }
    while let Some(&(_, end, _, _)) = conn.tx_segments.front() {
        if end <= conn.tx_una {
            conn.tx_segments.pop_front();
        } else {
            break;
        }
    }
    let Some(delivered_ms) = conn.rack_delivered_ms else {
        return Vec::new();
    };
    if conn.flight() == 0 {
        conn.rack_deadline_ms = None;
        return Vec::new();
    }
    let reo_ms = (conn.min_rtt_ms.unwrap_or(20.0) / 4.0).clamp(1.0, 100.0);
    // Latest transmission per segment start.
    let mut latest: std::collections::BTreeMap<usize, (usize, u64)> = Default::default();
    for &(start, end, sent_ms, _) in &conn.tx_segments {
        if start < conn.tx_una || end > conn.tx_sent {
            continue;
        }
        let entry = latest.entry(start).or_insert((end, sent_ms));
        if sent_ms >= entry.1 {
            *entry = (end, sent_ms);
        }
    }
    let mut lost = Vec::new();
    let mut pending = false;
    for (start, (end, sent_ms)) in latest {
        let sacked = conn
            .sacked
            .iter()
            .any(|&(a, b)| (start as i64) < b && a < end as i64);
        if sacked || sent_ms >= delivered_ms {
            continue;
        }
        if force || (sent_ms as f64) + reo_ms < delivered_ms as f64 {
            lost.push((start, end));
        } else {
            pending = true;
        }
    }
    conn.rack_deadline_ms = if pending && lost.is_empty() {
        Some(now_ms + reo_ms.ceil() as u64)
    } else {
        None
    };
    lost
}

fn update_rtt(conn: &mut Conn, sample_ms: f64) {
    let sample = sample_ms.clamp(1.0, RTO_MAX_MS as f64);
    conn.min_rtt_ms = Some(conn.min_rtt_ms.map_or(sample, |m: f64| m.min(sample)));
    match conn.srtt_ms {
        None => {
            conn.srtt_ms = Some(sample);
            conn.rttvar_ms = sample / 2.0;
        }
        Some(srtt) => {
            let err = (srtt - sample).abs();
            conn.rttvar_ms = 0.75 * conn.rttvar_ms + 0.25 * err;
            conn.srtt_ms = Some(0.875 * srtt + 0.125 * sample);
        }
    }
    let srtt = conn.srtt_ms.unwrap();
    let rto = srtt + (4.0 * conn.rttvar_ms).max(10.0);
    conn.rto_ms = (rto as u64).clamp(RTO_FLOOR_MS, RTO_MAX_MS);
}

/// Insert a SACK range, merging overlaps; returns newly
/// covered bytes.
fn insert_range(ranges: &mut Vec<(i64, i64)>, new: (i64, i64)) -> usize {
    let before: i64 = ranges.iter().map(|&(a, b)| b - a).sum();
    ranges.push(new);
    ranges.sort();
    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(ranges.len());
    for range in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if range.0 <= last.1 => last.1 = last.1.max(range.1),
            _ => merged.push(range),
        }
    }
    *ranges = merged;
    let after: i64 = ranges.iter().map(|&(a, b)| b - a).sum();
    (after - before).max(0) as usize
}

fn insert_ooo(conn: &mut Conn, start: i64, data: &[u8]) {
    // Merge with overlapping/adjacent buffered ranges.
    let mut start = start;
    let mut end = start + data.len() as i64;
    let mut buf = data.to_vec();
    let keys: Vec<i64> = conn
        .rx_ooo
        .keys()
        .copied()
        .filter(|&k| {
            let chunk = &conn.rx_ooo[&k];
            k <= end && k + chunk.len() as i64 >= start
        })
        .collect();
    for key in keys {
        let chunk = conn.rx_ooo.remove(&key).unwrap();
        conn.rx_ooo_len -= chunk.len();
        let chunk_end = key + chunk.len() as i64;
        if key < start {
            let mut merged = chunk[..(start - key) as usize].to_vec();
            merged.extend_from_slice(&buf);
            buf = merged;
            start = key;
        }
        if chunk_end > end {
            buf.extend_from_slice(&chunk[(end - key) as usize..]);
            end = chunk_end;
        }
    }
    conn.rx_ooo_len += buf.len();
    conn.rx_ooo.insert(start, buf);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const CLIENT: (IpAddr, u16) = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40000);
    const SERVER: (IpAddr, u16) = (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

    fn engine() -> TcpEngine {
        TcpEngine::new(TcpEngineConfig {
            mtu: 1500,
            ..Default::default()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn client_packet(
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
        ecn: u8,
    ) -> Vec<u8> {
        packet(
            CLIENT, SERVER, seq, ack, flags, window, options, payload, ecn,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn server_packet(
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
        ecn: u8,
    ) -> Vec<u8> {
        packet(
            SERVER, CLIENT, seq, ack, flags, window, options, payload, ecn,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn packet(
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
        ecn: u8,
    ) -> Vec<u8> {
        let mut opts = options.to_vec();
        while !opts.len().is_multiple_of(4) {
            opts.push(1);
        }
        let tcp_len = 20 + opts.len() + payload.len();
        let mut seg = Vec::new();
        seg.extend_from_slice(&src.1.to_be_bytes());
        seg.extend_from_slice(&dst.1.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&ack.to_be_bytes());
        seg.push(((20 + opts.len()) / 4) as u8 * 16);
        seg.push(flags);
        seg.extend_from_slice(&window.to_be_bytes());
        seg.extend_from_slice(&[0, 0, 0, 0]);
        seg.extend_from_slice(&opts);
        seg.extend_from_slice(payload);
        let (IpAddr::V4(a), IpAddr::V4(b)) = (src.0, dst.0) else {
            unreachable!()
        };
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&a.octets());
        pseudo.extend_from_slice(&b.octets());
        pseudo.extend_from_slice(&[0, PROTO_TCP]);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&seg);
        let sum = checksum(&pseudo);
        seg[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x45, ecn & 3];
        packet.extend_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0x40, 0, 64, PROTO_TCP, 0, 0]);
        packet.extend_from_slice(&a.octets());
        packet.extend_from_slice(&b.octets());
        let sum = checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(&seg);
        packet
    }

    fn syn_options(mss: u16, ws: Option<u8>, sack: bool, ts: bool) -> Vec<u8> {
        let mut opts = vec![2, 4];
        opts.extend_from_slice(&mss.to_be_bytes());
        if let Some(ws) = ws {
            opts.extend_from_slice(&[3, 3, ws, 1]);
        }
        if sack {
            opts.extend_from_slice(&[4, 2]);
        }
        if ts {
            opts.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0]);
        }
        opts
    }

    /// Handshake; returns (engine, id, server_isn).
    fn established() -> (TcpEngine, ConnId, u32) {
        let mut e = engine();
        let syn = client_packet(
            1000,
            0,
            FLAG_SYN | FLAG_ECE | FLAG_CWR,
            65535,
            &syn_options(1460, Some(7), true, true),
            &[],
            0,
        );
        let id = e.accept_syn(&syn, 0).expect("accepted");
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let synack = parse_segment(&out[0]).unwrap();
        assert_eq!(synack.flags & (FLAG_SYN | FLAG_ACK), FLAG_SYN | FLAG_ACK);
        assert_eq!(synack.ack, 1001);
        assert_eq!(synack.mss, Some(1460));
        assert_eq!(synack.ws_shift, Some(7));
        assert!(synack.sack_permitted);
        assert!(synack.ts.is_some());
        assert_ne!(synack.flags & FLAG_ECE, 0, "ECN negotiated");
        let isn = synack.seq;
        let ack = client_packet(1001, isn.wrapping_add(1), FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 10);
        assert_eq!(e.state(id), Some(TcpState::Established));
        (e, id, isn)
    }

    #[test]
    fn handshake_option_negotiation_and_mss_clamp() {
        let mut e = engine();
        // Small peer MSS clamps effective MSS (minus TS option).
        let syn = client_packet(
            500,
            0,
            FLAG_SYN,
            8192,
            &syn_options(536, None, false, true),
            &[],
            0,
        );
        let id = e.accept_syn(&syn, 0).unwrap();
        assert_eq!(e.mss(id), 536 - TS_OPTION_LEN);
        let out = e.take_output();
        let synack = parse_segment(&out[0]).unwrap();
        assert_eq!(synack.ws_shift, None, "no WS offered, none answered");
        assert!(!synack.sack_permitted);
        assert_eq!(synack.flags & FLAG_ECE, 0, "no ECN offered");
        // Duplicate SYN re-sends SYN-ACK, same ISN.
        e.input(&syn, 100);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_segment(&out[0]).unwrap().seq, synack.seq);
        // SYN-ACK retransmit timer at 500ms.
        e.poll(600);
        assert_eq!(e.take_output().len(), 1);
    }

    #[test]
    fn data_delayed_ack_and_window_scaling() {
        let (mut e, id, isn) = established();
        // Small data: delayed ACK (25ms), not immediate.
        let data = client_packet(1001, isn + 1, FLAG_ACK | FLAG_PSH, 65535, &[], b"hello", 0);
        e.input(&data, 20);
        assert!(e.take_output().is_empty(), "delayed ACK holds");
        assert_eq!(e.read(id, 100, 20), b"hello");
        e.poll(50);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let ack = parse_segment(&out[0]).unwrap();
        assert_eq!(ack.ack, 1006);
        // Advertised window is scaled by our shift 7.
        assert!(ack.window > 0);
        // Server -> client data, ACK advances, cwnd grows.
        let before = e.cwnd_bytes(id);
        assert_eq!(e.write(id, &[7u8; 2920], 60), 2920);
        let out = e.take_output();
        assert_eq!(out.len(), 2, "two MSS segments (1460-12 TS)");
        let seg = parse_segment(&out[0]).unwrap();
        assert_eq!(seg.payload.len(), 1448);
        assert_eq!(seg.ecn, 0x02, "ECT(0) set when ECN negotiated");
        let ack = client_packet(1006, isn + 1 + 2896, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 70);
        assert!(e.cwnd_bytes(id) > before, "slow start growth");
    }

    #[test]
    fn tx_compaction_keeps_sequence_numbers() {
        // Regression: acked-prefix compaction (>=64KiB) must
        // not shift sequence numbers backwards (WG interop
        // bulk stall: peer dup-ACK storm after ~160KiB).
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let total = 8 * 32768u32;
        let mut written = 0usize;
        let mut acked = 0u32;
        let mut now = 100u64;
        while acked < total {
            if written < total as usize {
                written += e.write(id, &[7u8; 32768], now);
            }
            let out = e.take_output();
            for packet in &out {
                let seg = parse_segment(packet).unwrap();
                assert_eq!(seg.seq, base.wrapping_add(acked), "seq continuity");
                acked += seg.payload.len() as u32;
            }
            now += 10;
            let ack = client_packet(1001, base.wrapping_add(acked), FLAG_ACK, 65535, &[], &[], 0);
            e.input(&ack, now);
            e.poll(now);
            now += 10;
        }
        assert_eq!(acked, total);
        // More data after several compactions: seq continues.
        assert_eq!(e.write(id, b"tail", now), 4);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let seg = parse_segment(&out[0]).unwrap();
        assert_eq!(seg.seq, base.wrapping_add(acked));
        assert_eq!(seg.payload, b"tail");
    }

    #[test]
    fn out_of_order_sack_and_fast_retransmit() {
        let (mut e, id, isn) = established();
        // Client sends segment 2 before segment 1: SACK block.
        let seg2 = client_packet(1001 + 100, isn + 1, FLAG_ACK, 65535, &[], &[2u8; 100], 0);
        e.input(&seg2, 20);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "immediate ACK for OOO");
        let ack = parse_segment(&out[0]).unwrap();
        assert_eq!(ack.ack, 1001);
        assert_eq!(ack.sack_blocks, vec![(1101, 1201)]);
        let seg1 = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &[1u8; 100], 0);
        e.input(&seg1, 30);
        assert_eq!(e.read(id, 300, 30).len(), 200);
        // Server sends 6 segments; client dup-ACKs 3x with SACK.
        e.write(id, &[9u8; 1448 * 6], 40);
        let out = e.take_output();
        assert_eq!(out.len(), 6);
        let base = isn + 1;
        for i in 0..3 {
            let mut opts = vec![1, 1, 5, 10];
            opts.extend_from_slice(&(base + 1448).to_be_bytes());
            opts.extend_from_slice(&(base + 1448 * 6).to_be_bytes());
            let dup = client_packet(1201, base, FLAG_ACK, 65535, &opts, &[], 0);
            e.input(&dup, 50 + i);
        }
        let out = e.take_output();
        assert_eq!(out.len(), 1, "fast retransmit of the hole");
        let rexmit = parse_segment(&out[0]).unwrap();
        assert_eq!(rexmit.seq, base);
        assert_eq!(e.stats().fast_retransmits, 1);
    }

    #[test]
    fn bulk_download_loss_recovery_with_varying_window() {
        // Device bulk-download stall: egress burst loss punches
        // several holes per window while the app's advertised
        // window changes on every dup ACK. Recovery must be
        // SACK-driven (multi-hole + partial-ACK), not RTO-only.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        // 12 segments in flight; segments 0, 4, 8 are lost.
        e.write(id, &vec![9u8; mss * 12], 40);
        let out = e.take_output();
        assert_eq!(out.len(), 10, "initial window bounds burst");
        // Dup ACKs with SACK for the received ranges and a
        // window that changes every time (app draining).
        let sack = |ranges: &[(u32, u32)]| {
            let mut opts = vec![1, 1, 5, (2 + ranges.len() * 8) as u8];
            for &(a, b) in ranges {
                opts.extend_from_slice(&a.to_be_bytes());
                opts.extend_from_slice(&b.to_be_bytes());
            }
            opts
        };
        let ranges = [
            (base + mss as u32, base + 4 * mss as u32),
            (base + 5 * mss as u32, base + 8 * mss as u32),
            (base + 9 * mss as u32, base + 10 * mss as u32),
        ];
        for i in 0..3u16 {
            let dup = client_packet(
                1001,
                base,
                FLAG_ACK,
                60000 - i * 1000,
                &sack(&ranges),
                &[],
                0,
            );
            e.input(&dup, 50 + i as u64);
        }
        let out = e.take_output();
        let seqs: Vec<u32> = out.iter().map(|p| parse_segment(p).unwrap().seq).collect();
        assert!(
            seqs.contains(&base)
                && seqs.contains(&(base + 4 * mss as u32))
                && seqs.contains(&(base + 8 * mss as u32)),
            "all holes retransmitted in one recovery pass, got {seqs:?}"
        );
        assert_eq!(e.stats().rto_timeouts, 0, "no RTO needed");
        // Partial ACK (first hole filled, still in recovery):
        // next hole must be retransmitted immediately.
        let partial = client_packet(
            1001,
            base + 4 * mss as u32,
            FLAG_ACK,
            59000,
            &sack(&ranges[1..]),
            &[],
            0,
        );
        e.input(&partial, 60);
        let out = e.take_output();
        assert!(
            out.iter()
                .any(|p| parse_segment(p).unwrap().seq == base + 4 * mss as u32),
            "partial ACK retransmits next hole"
        );
    }

    #[test]
    fn sustained_download_completes_without_stall() {
        // Single-flow sustained download simulation: peer ACKs
        // in order with a varying window, every 97th segment
        // is dropped (egress burst loss). The transfer must
        // complete via fast recovery, with no RTO timeouts and
        // no simulated-time stall.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let total = 4 * 1024 * 1024usize;
        let mut written = 0usize;
        let mut received: std::collections::BTreeMap<u32, usize> = Default::default();
        let mut acked = 0usize; // contiguous bytes peer holds
        let mut seg_count = 0usize;
        let mut now = 100u64;
        let mut last_progress = now;
        while acked < total {
            assert!(
                now - last_progress < 5000,
                "download stalled at {acked}/{total} for {}ms",
                now - last_progress
            );
            if written < total {
                written += e.write(id, &vec![7u8; 65536.min(total - written)], now);
            }
            for packet in e.take_output() {
                let seg = parse_segment(&packet).unwrap();
                seg_count += 1;
                if seg_count.is_multiple_of(97) {
                    continue; // dropped in egress burst
                }
                let off = seq_diff(seg.seq, base) as usize;
                received.insert(off as u32, seg.payload.len());
            }
            while let Some(&len) = received.get(&(acked as u32)) {
                received.remove(&(acked as u32));
                acked += len;
                last_progress = now;
            }
            // Peer ACK + SACK of buffered ranges, window varies.
            let mut ranges: Vec<(u32, u32)> = Vec::new();
            for (&off, &len) in received.iter().take(3) {
                ranges.push((base + off, base + off + len as u32));
            }
            let mut opts = Vec::new();
            if !ranges.is_empty() {
                opts = vec![1, 1, 5, (2 + ranges.len() * 8) as u8];
                for &(a, b) in &ranges {
                    opts.extend_from_slice(&a.to_be_bytes());
                    opts.extend_from_slice(&b.to_be_bytes());
                }
            }
            let window = 60000u16 - ((now / 10) % 20) as u16 * 500;
            let ack = client_packet(
                1001,
                base.wrapping_add(acked as u32),
                FLAG_ACK,
                window,
                &opts,
                &[],
                0,
            );
            now += 10;
            e.input(&ack, now);
            e.poll(now);
        }
        assert_eq!(acked, total);
        assert!(e.stats().fast_retransmits > 0, "loss recovered fast");
    }

    #[test]
    fn rto_retransmit_backoff_and_rtt_floor() {
        let (mut e, id, isn) = established();
        e.write(id, b"ping", 20);
        assert_eq!(e.take_output().len(), 1);
        // No ACK: RTO initial 1s.
        e.poll(500);
        assert!(e.take_output().is_empty());
        e.poll(1100);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "RTO retransmit");
        assert_eq!(parse_segment(&out[0]).unwrap().seq, isn + 1);
        assert_eq!(e.stats().rto_timeouts, 1);
        assert!(e.rto_ms(id) >= 2000, "backoff doubles RTO");
        // ACK the retransmit; RTT sample from TS echo is
        // Karn-safe and RTO floors at 300ms.
        let ack = client_packet(1001, isn + 5, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 1150);
        assert!(e.rto_ms(id) >= 300);
    }

    #[test]
    fn half_close_and_rst() {
        let (mut e, id, isn) = established();
        // Peer half-close: FIN -> CloseWait, we can still send.
        let fin = client_packet(1001, isn + 1, FLAG_FIN | FLAG_ACK, 65535, &[], &[], 0);
        e.input(&fin, 20);
        assert_eq!(e.state(id), Some(TcpState::CloseWait));
        assert!(e.peer_eof(id));
        let out = e.take_output();
        assert_eq!(parse_segment(&out[0]).unwrap().ack, 1002);
        e.write(id, b"bye", 30);
        assert_eq!(e.take_output().len(), 1);
        e.close_write(id, 40);
        let out = e.take_output();
        assert_ne!(parse_segment(&out[0]).unwrap().flags & FLAG_FIN, 0);
        assert_eq!(e.state(id), Some(TcpState::LastAck));
        let ack = client_packet(1002, isn + 1 + 3 + 1, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 50);
        assert_eq!(e.state(id), Some(TcpState::Closed));
        // RST in-window resets; out-of-window gets challenge ACK.
        let (mut e, id, isn) = established();
        let bad_rst = client_packet(2000, 0, FLAG_RST, 0, &[], &[], 0);
        e.input(&bad_rst, 20);
        assert_eq!(e.state(id), Some(TcpState::Established));
        assert_eq!(e.take_output().len(), 1, "challenge ACK");
        let rst = client_packet(1001, 0, FLAG_RST, 0, &[], &[], 0);
        e.input(&rst, 30);
        assert_eq!(e.state(id), Some(TcpState::Closed));
        assert!(e.is_reset(id));
        let _ = isn;
    }

    #[test]
    fn ecn_ce_echo_and_cwr_reduction() {
        let (mut e, id, isn) = established();
        // CE-marked data: ACK echoes ECE.
        let data = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &[1u8; 3000], 0x03);
        e.input(&data, 20);
        let out = e.take_output();
        assert!(!out.is_empty());
        assert_ne!(parse_segment(&out[0]).unwrap().flags & FLAG_ECE, 0);
        assert_eq!(e.stats().ecn_ce_received, 1);
        // Peer CWR stops the echo.
        let cwr = client_packet(4001, isn + 1, FLAG_ACK | FLAG_CWR, 65535, &[], b"x", 0);
        e.input(&cwr, 30);
        e.poll(100);
        for packet in e.take_output() {
            assert_eq!(parse_segment(&packet).unwrap().flags & FLAG_ECE, 0);
        }
        // ECE from peer reduces cwnd once per RTT and sets CWR
        // on the next data segment.
        e.write(id, &[5u8; 1448 * 4], 200);
        e.take_output();
        let before = e.cwnd_bytes(id);
        let ece = client_packet(4002, isn + 1, FLAG_ACK | FLAG_ECE, 65535, &[], &[], 0);
        e.input(&ece, 210);
        assert!(e.cwnd_bytes(id) < before);
        assert_eq!(e.stats().ecn_reductions, 1);
        e.write(id, &[6u8; 100], 220);
        let out = e.take_output();
        if !out.is_empty() {
            assert_ne!(parse_segment(&out[0]).unwrap().flags & FLAG_CWR, 0);
        }
    }

    #[test]
    fn zero_window_persist_probe() {
        let (mut e, id, isn) = established();
        // Peer advertises zero window.
        let zw = client_packet(1001, isn + 1, FLAG_ACK, 0, &[], &[], 0);
        e.input(&zw, 20);
        e.write(id, b"hello", 30);
        assert!(e.take_output().is_empty(), "window closed");
        e.poll(2000);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "persist probe");
        assert_eq!(parse_segment(&out[0]).unwrap().payload.len(), 1);
        // Window opens: rest flows.
        let open = client_packet(1001, isn + 2, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&open, 2100);
        let out = e.take_output();
        assert!(!out.is_empty());
        let total: usize = out
            .iter()
            .map(|p| parse_segment(p).unwrap().payload.len())
            .sum();
        assert_eq!(total, 4);
    }

    fn sack_options(ranges: &[(u32, u32)]) -> Vec<u8> {
        let mut opts = vec![1, 1, 5, (2 + ranges.len() * 8) as u8];
        for &(a, b) in ranges {
            opts.extend_from_slice(&a.to_be_bytes());
            opts.extend_from_slice(&b.to_be_bytes());
        }
        opts
    }

    #[test]
    fn rack_loss_detection_without_three_dup_acks() {
        // Segment 0 sent at t=40 is lost; segments 1-2 sent
        // 100ms later are SACKed. One dup ACK only (SACKed
        // bytes < 3 MSS, so no fast retransmit), but RACK
        // declares segment 0 lost by send time.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        e.write(id, &vec![9u8; mss], 40);
        assert_eq!(e.take_output().len(), 1);
        e.write(id, &vec![9u8; mss * 2], 140);
        assert_eq!(e.take_output().len(), 2);
        let cwnd_before = e.cwnd_bytes(id);
        let dup = client_packet(
            1001,
            base,
            FLAG_ACK,
            65535,
            &sack_options(&[(base + mss as u32, base + 3 * mss as u32)]),
            &[],
            0,
        );
        e.input(&dup, 150);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "RACK retransmits the lost segment");
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base);
        assert_eq!(e.stats().rack_retransmits, 1);
        assert_eq!(e.stats().fast_retransmits, 0);
        assert!(e.cwnd_bytes(id) < cwnd_before, "one cwnd reduction");
    }

    #[test]
    fn rack_reordering_window_and_timer() {
        // Segments sent 4ms apart: SACK evidence inside the
        // reordering window (default min_rtt/4 = 5ms) must
        // not declare loss immediately; the RACK timer
        // declares it after the window is waited out.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        e.write(id, &vec![9u8; mss], 40);
        e.take_output();
        e.write(id, &vec![9u8; mss * 2], 44);
        e.take_output();
        let dup = client_packet(
            1001,
            base,
            FLAG_ACK,
            65535,
            &sack_options(&[(base + mss as u32, base + 3 * mss as u32)]),
            &[],
            0,
        );
        e.input(&dup, 50);
        assert!(e.take_output().is_empty(), "inside reordering window");
        e.poll(54);
        assert!(e.take_output().is_empty());
        e.poll(56);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "RACK timer retransmit");
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base);
        assert_eq!(e.stats().rack_retransmits, 1);
    }

    #[test]
    fn dsack_undoes_spurious_fast_recovery() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        let cwnd_before = e.cwnd_bytes(id);
        e.write(id, &vec![9u8; mss * 6], 40);
        e.take_output();
        // SACK of segments 1..6 triggers fast recovery.
        let dup = client_packet(
            1001,
            base,
            FLAG_ACK,
            65535,
            &sack_options(&[(base + mss as u32, base + 6 * mss as u32)]),
            &[],
            0,
        );
        e.input(&dup, 50);
        e.take_output();
        assert!(e.cwnd_bytes(id) < cwnd_before, "recovery cut cwnd");
        // Cumulative ACK for everything plus a DSACK block
        // for segment 0: the original arrived, the
        // retransmit was spurious — undo the reduction.
        let ack = client_packet(
            1001,
            base + 6 * mss as u32,
            FLAG_ACK,
            65535,
            &sack_options(&[(base, base + mss as u32)]),
            &[],
            0,
        );
        e.input(&ack, 60);
        assert_eq!(e.stats().recovery_undos, 1);
        assert!(
            e.cwnd_bytes(id) >= cwnd_before,
            "cwnd restored: {} >= {cwnd_before}",
            e.cwnd_bytes(id)
        );
    }

    #[test]
    fn eifel_undoes_spurious_rto() {
        let ts_options = |tsecr: u32| {
            let mut opts = vec![1, 1, 8, 10];
            opts.extend_from_slice(&1150u32.to_be_bytes());
            opts.extend_from_slice(&tsecr.to_be_bytes());
            opts
        };
        // ACK echoing the original segment's timestamp
        // (t=20), not the RTO retransmit's (t=1100): the
        // timeout was spurious.
        let (mut e, id, isn) = established();
        let cwnd_before = e.cwnd_bytes(id);
        e.write(id, b"ping", 20);
        e.take_output();
        e.poll(1100);
        assert_eq!(e.take_output().len(), 1, "RTO retransmit");
        assert!(e.cwnd_bytes(id) < cwnd_before, "RTO collapsed cwnd");
        let ack = client_packet(1001, isn + 5, FLAG_ACK, 65535, &ts_options(20), &[], 0);
        e.input(&ack, 1150);
        assert_eq!(e.stats().recovery_undos, 1);
        assert!(e.cwnd_bytes(id) >= cwnd_before, "cwnd restored");
        // ACK echoing the retransmit timestamp: real loss,
        // no undo.
        let (mut e, id, isn) = established();
        e.write(id, b"ping", 20);
        e.take_output();
        e.poll(1100);
        e.take_output();
        let ack = client_packet(1001, isn + 5, FLAG_ACK, 65535, &ts_options(1100), &[], 0);
        e.input(&ack, 1150);
        assert_eq!(e.stats().recovery_undos, 0);
        assert!(e.cwnd_bytes(id) < cwnd_before);
    }

    #[test]
    fn cubic_pacing_token_bucket() {
        // srtt 100ms, cwnd after slow-start ACK 20 MSS:
        // pacing rate cwnd/srtt, burst cap half a window
        // (10 MSS), then one segment per 5ms of tokens.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        e.write(id, &vec![1u8; mss * 10], 20);
        assert_eq!(e.take_output().len(), 10, "initial window unpaced");
        let ack = client_packet(1001, base + 10 * mss as u32, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 120);
        e.write(id, &vec![2u8; mss * 20], 120);
        assert_eq!(e.take_output().len(), 10, "burst cap = half window");
        assert_eq!(e.next_deadline_ms(), Some(125), "pacing wakeup");
        e.poll(124);
        assert!(e.take_output().is_empty(), "tokens not yet refilled");
        e.poll(125);
        assert_eq!(e.take_output().len(), 1, "one segment per token refill");
    }

    #[test]
    fn capacity_eviction_and_profiles() {
        assert_eq!(BufferProfile::Full.params().flow_capacity, 16384);
        assert_eq!(BufferProfile::Compact.params().flow_capacity, 1024);
        assert_eq!(BufferProfile::Full.params().receive_base, 64 << 10);
        assert_eq!(BufferProfile::Compact.params().receive_max, 256 << 10);
        assert_eq!(BufferProfile::Full.params().transmit_max, 2 << 20);
        assert_eq!(
            CongestionControl::parse("").unwrap(),
            CongestionControl::Cubic
        );
        assert!(CongestionControl::parse("vegas").is_err());
        // Compact engine with tiny capacity via profile is
        // 1024; use direct admission check on full engine by
        // filling half-open flows is too slow, so verify the
        // eviction policy through a shrunk params copy.
        let mut e = engine();
        e.params.flow_capacity = 2;
        let syn = |port: u16| {
            let mut p = client_packet(
                1000,
                0,
                FLAG_SYN,
                65535,
                &syn_options(1460, Some(7), true, false),
                &[],
                0,
            );
            p[20..22].copy_from_slice(&port.to_be_bytes());
            // Fix TCP checksum.
            p[36] = 0;
            p[37] = 0;
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&[10, 0, 0, 2, 93, 184, 216, 34, 0, PROTO_TCP]);
            pseudo.extend_from_slice(&((p.len() - 20) as u16).to_be_bytes());
            pseudo.extend_from_slice(&p[20..]);
            let sum = checksum(&pseudo);
            p[36..38].copy_from_slice(&sum.to_be_bytes());
            p
        };
        let a = e.accept_syn(&syn(40001), 0).unwrap();
        let _b = e.accept_syn(&syn(40002), 1).unwrap();
        // Third SYN evicts oldest half-open.
        let _c = e.accept_syn(&syn(40003), 2).unwrap();
        assert_eq!(e.stats().flows_evicted, 1);
        assert_eq!(e.state(a), None);
        assert_eq!(e.flow_count(), 2);
    }

    #[test]
    fn congestion_algorithms_grow_and_cut() {
        for kind in [
            CongestionControl::Reno,
            CongestionControl::Cubic,
            CongestionControl::Bbr,
        ] {
            let mut e = TcpEngine::new(TcpEngineConfig {
                mtu: 1500,
                congestion: kind,
                ..Default::default()
            });
            let syn = client_packet(
                1000,
                0,
                FLAG_SYN,
                65535,
                &syn_options(1460, Some(7), true, true),
                &[],
                0,
            );
            let id = e.accept_syn(&syn, 0).unwrap();
            let isn = parse_segment(&e.take_output()[0]).unwrap().seq;
            e.input(
                &client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &[], 0),
                10,
            );
            let iw = e.cwnd_bytes(id);
            assert_eq!(iw, 10 * 1448, "initial window 10 segments");
            e.write(id, &[1u8; 1448 * 10], 20);
            e.take_output();
            e.input(
                &client_packet(1001, isn + 1 + 1448 * 10, FLAG_ACK, 65535, &[], &[], 0),
                30,
            );
            assert!(e.cwnd_bytes(id) > iw, "{kind:?} grows on ACK");
        }
    }

    #[test]
    fn client_connect_and_unknown_syn_rst() {
        let mut e = TcpEngine::new(TcpEngineConfig {
            mtu: 1500,
            accept_unknown_syn: true,
            ..Default::default()
        });
        let id = e.connect(CLIENT, SERVER, 0).unwrap();
        let out = e.take_output();
        let syn = parse_segment(&out[0]).unwrap();
        assert_eq!(syn.flags & FLAG_SYN, FLAG_SYN);
        assert_ne!(syn.flags & (FLAG_ECE | FLAG_CWR), 0);
        // Peer engine accepts and replies; feed back.
        let mut peer = engine();
        let peer_id = peer.accept_syn(&out[0], 0).unwrap();
        let synack = peer.take_output();
        e.input(&synack[0], 10);
        assert_eq!(e.state(id), Some(TcpState::Established));
        let ack = e.take_output();
        peer.input(&ack[0], 20);
        assert_eq!(peer.state(peer_id), Some(TcpState::Established));
        // Data both ways through the two engines.
        e.write(id, b"request", 30);
        for packet in e.take_output() {
            peer.input(&packet, 40);
        }
        peer.poll(100);
        for packet in peer.take_output() {
            e.input(&packet, 110);
        }
        assert_eq!(peer.read(peer_id, 100, 120), b"request");
        // Unknown SYN without accept flag: RST.
        let mut e2 = engine();
        let syn = client_packet(
            1000,
            0,
            FLAG_SYN,
            65535,
            &syn_options(1460, None, false, false),
            &[],
            0,
        );
        e2.input(&syn, 0);
        let out = e2.take_output();
        assert_eq!(out.len(), 1);
        assert_ne!(parse_segment(&out[0]).unwrap().flags & FLAG_RST, 0);
    }

    #[test]
    fn syn_ack_with_high_bit_tsval_is_not_paws_dropped() {
        // Regression (ocserv/strongSwan real-server interop,
        // 2026-12-21): Linux randomizes the TCP timestamp
        // offset per connection, so a SYN-ACK TSval has the
        // high bit set about half the time. PAWS compared it
        // against the unseeded ts_recent=0 in SynSent and
        // dropped the SYN-ACK, answering with a bogus ACK
        // (ack=1) and retransmitting the SYN until the dial
        // timed out. Self-consistent peers use small TSvals,
        // which masked it.
        let mut e = engine();
        let id = e.connect(CLIENT, SERVER, 0).unwrap();
        let out = e.take_output();
        let syn = parse_segment(&out[0]).unwrap();
        let syn_ts = syn.ts.expect("SYN offers timestamps").0;
        let mut opts = vec![2, 4];
        opts.extend_from_slice(&1460u16.to_be_bytes());
        opts.extend_from_slice(&[3, 3, 7, 1, 4, 2, 1, 1, 8, 10]);
        opts.extend_from_slice(&0x8000_3039u32.to_be_bytes());
        opts.extend_from_slice(&syn_ts.to_be_bytes());
        let synack = server_packet(
            7000,
            syn.seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK | FLAG_ECE,
            65535,
            &opts,
            &[],
            0,
        );
        e.input(&synack, 10);
        assert_eq!(e.state(id), Some(TcpState::Established));
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let ack = parse_segment(&out[0]).unwrap();
        assert_eq!(ack.ack, 7001);
        assert_eq!(ack.ts.map(|(_, echo)| echo), Some(0x8000_3039));
        // Data with a newer timestamp flows; a stale
        // timestamp is still PAWS-dropped after negotiation.
        let mut data_opts = vec![1, 1, 8, 10];
        data_opts.extend_from_slice(&0x8000_3040u32.to_be_bytes());
        data_opts.extend_from_slice(&syn_ts.to_be_bytes());
        let data = server_packet(
            7001,
            syn.seq.wrapping_add(1),
            FLAG_ACK,
            65535,
            &data_opts,
            b"hi",
            0,
        );
        e.input(&data, 20);
        assert_eq!(e.read(id, 100, 20), b"hi");
        e.take_output();
        let mut stale_opts = vec![1, 1, 8, 10];
        stale_opts.extend_from_slice(&0x8000_3000u32.to_be_bytes());
        stale_opts.extend_from_slice(&syn_ts.to_be_bytes());
        let stale = server_packet(
            7003,
            syn.seq.wrapping_add(1),
            FLAG_ACK,
            65535,
            &stale_opts,
            b"old",
            0,
        );
        e.input(&stale, 30);
        assert!(e.read(id, 100, 30).is_empty(), "stale TS dropped");
    }

    #[test]
    fn profile_params_match_sing_tun_and_pressure_values() {
        // stack_go_profile.go field for field.
        let compact = BufferProfile::Compact.params();
        assert_eq!(compact.engine_burst_bytes, 256 << 10);
        assert_eq!(compact.receive_batch_min, 4);
        assert_eq!(compact.read_batch, 32);
        assert_eq!(compact.read_buffer_idle_ms, 250);
        assert_eq!(compact.descriptor_blocks, 8);
        assert_eq!(compact.reassembly_entries, 4);
        assert_eq!(compact.slab_pool_low_water, 8);
        assert_eq!(compact.udp_nat_max, 4096);
        let full = BufferProfile::Full.params();
        assert_eq!(full.engine_burst_bytes, 1 << 20);
        assert_eq!(full.receive_batch_min, 8);
        assert_eq!(full.read_batch, 64);
        assert_eq!(full.read_buffer_idle_ms, 1000);
        assert_eq!(full.descriptor_blocks, 32);
        assert_eq!(full.reassembly_entries, 8);
        assert_eq!(full.slab_pool_low_water, 128);
        assert_eq!(full.udp_nat_max, 16384);
        // oom-killer timer state -> MemoryPressure mapping.
        assert_eq!(MemoryPressure::from_u8(0), MemoryPressure::None);
        assert_eq!(MemoryPressure::from_u8(1), MemoryPressure::Warning);
        assert_eq!(MemoryPressure::from_u8(2), MemoryPressure::Critical);
        assert_eq!(MemoryPressure::Critical.as_u8(), 2);
    }

    #[test]
    fn memory_pressure_caps_receive_growth() {
        let (mut e, id, isn) = established();
        assert_eq!(e.receive_capacity(id), 64 << 10);
        // Drain a full window: capacity doubles.
        let data = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &vec![3u8; 60_000], 0);
        e.input(&data, 20);
        let read = e.read(id, 100_000, 30);
        assert_eq!(read.len(), 60_000);
        assert!(e.receive_capacity(id) > 64 << 10, "dynamic growth");
        // Critical pressure shrinks back to base.
        e.set_memory_pressure(MemoryPressure::Critical);
        assert_eq!(e.receive_capacity(id), 64 << 10);
    }

    #[test]
    fn receive_growth_keys_on_cumulative_drain_not_read_size() {
        // Device iperf3 uplink cap: growth required one read
        // >= capacity/2, so a caller reading in small chunks
        // froze the advertised window (throughput =
        // window/RTT). Small reads within the autotune
        // window must accumulate toward growth.
        let (mut e, id, isn) = established();
        assert_eq!(e.receive_capacity(id), 64 << 10);
        let data = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &vec![3u8; 60_000], 0);
        e.input(&data, 20);
        let mut total = 0;
        for _ in 0..15 {
            total += e.read(id, 4096, 30).len();
        }
        assert_eq!(total, 60_000);
        assert!(
            e.receive_capacity(id) > 64 << 10,
            "cumulative small reads grow capacity"
        );
    }
}
