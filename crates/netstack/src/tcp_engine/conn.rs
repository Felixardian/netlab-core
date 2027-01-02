//! Split from `tcp_engine.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub type ConnId = u64;
pub(crate) type FlowKey = ((IpAddr, u16), (IpAddr, u16));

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
    /// ACKs (including piggybacked ones) that carry new drain credit.
    pub window_update_acks: u64,
    /// Packets dropped at the bounded engine output
    /// queue (egress channel stalled); TCP loss recovery
    /// (RTO/RACK/SYN-ACK and FIN retransmit timers)
    /// re-emits them.
    pub out_dropped: u64,
    /// Oldest RTT send-marks trimmed at the per-flow cap
    /// (pure-ACK marks coalesce first; trimming only
    /// loses an RTT sample, never data).
    pub sent_marks_trimmed: u64,
    /// Oldest BBR bandwidth samples trimmed at the
    /// per-flow cap under an ACK flood.
    pub bbr_samples_trimmed: u64,
}

/// (prior cwnd, prior ssthresh, episode start off,
/// episode recover off, RTO retransmit (end, sent ms)).
pub(crate) type UndoState = (f64, f64, usize, usize, Option<(usize, u64)>);

pub(crate) struct Conn {
    pub(crate) id: ConnId,
    pub(crate) key: FlowKey, // (peer, local)
    pub(crate) state: TcpState,
    pub(crate) created_ms: u64,
    pub(crate) last_activity_ms: u64,
    // Send side. Offsets are data bytes after our SYN.
    pub(crate) send_isn: u32,
    pub(crate) tx: super::TransmitStore,
    /// Bytes compacted off the front of `tx`; buffer offsets
    /// plus tx_base are stream offsets after our SYN.
    pub(crate) tx_base: usize,
    pub(crate) tx_una: usize,
    pub(crate) tx_sent: usize,
    pub(crate) fin_queued: bool,
    pub(crate) fin_sent: bool,
    pub(crate) fin_acked: bool,
    pub(crate) peer_wnd: u64,
    pub(crate) peer_wnd_seq: u32,
    pub(crate) peer_wnd_ack: u32,
    pub(crate) mss: usize, // effective send MSS
    pub(crate) peer_mss: usize,
    pub(crate) local_mss: usize,
    pub(crate) ws_enabled: bool,
    pub(crate) peer_ws_shift: u8,
    pub(crate) sack_permitted: bool,
    pub(crate) ts_enabled: bool,
    pub(crate) ts_recent: u32,
    pub(crate) ecn_negotiated: bool,
    pub(crate) ece_pending: bool, // echo ECE on ACKs until peer CWR
    pub(crate) cwr_pending: bool, // send CWR on next data segment
    pub(crate) ecn_reduced_until_ms: u64,
    // Receive side. Offsets are data bytes after peer SYN.
    pub(crate) peer_isn: u32,
    pub(crate) rcv_nxt: i64,
    pub(crate) rx_ready: VecDeque<TcpReadChunk>,
    pub(crate) rx_ready_len: usize,
    pub(crate) rx_ooo: BTreeMap<i64, Vec<u8>>,
    pub(crate) rx_ooo_len: usize,
    pub(crate) rx_consumed: i64,
    pub(crate) peer_fin: Option<i64>,
    pub(crate) receive_capacity: u64,
    /// Bytes drained in the current autotune window and
    /// its start; growth keys on cumulative drain, not one
    /// read call's size.
    pub(crate) rx_drained_window: u64,
    pub(crate) rx_drained_since_ms: u64,
    pub(crate) published_edge: i64, // rcv offset edge advertised
    pub(crate) ack_pending: usize,
    // A bulk ACK can wait for one bridge drain or the next tick.
    pub(crate) backlog_ack: bool,
    pub(crate) ack_deadline_ms: Option<u64>,
    pub(crate) force_ack: bool,
    pub(crate) window_update_pending: bool,
    // Scoreboard / recovery.
    pub(crate) sacked: Vec<(i64, i64)>,
    pub(crate) dup_acks: u32,
    pub(crate) recover_off: Option<usize>,
    pub(crate) sent_marks: VecDeque<(usize, u64, bool)>, // (end off, sent ms, retransmitted)
    /// Per-segment send records for RACK (RFC 8985):
    /// (start off, end off, sent ms, retransmitted).
    pub(crate) tx_segments: VecDeque<(usize, usize, u64, bool)>,
    /// Number of entries through the last retransmission or backwards
    /// clock step. The suffix is sequential first sends in time order.
    pub(crate) rack_unordered_prefix: usize,
    /// Latest send time of a segment known delivered
    /// (cumulatively ACKed or SACKed), RACK's xmit clock.
    pub(crate) rack_delivered_ms: Option<u64>,
    pub(crate) rack_deadline_ms: Option<u64>,
    /// Spurious-recovery undo state (DSACK/Eifel), saved on
    /// recovery entry: (prior cwnd, prior ssthresh,
    /// episode start off, episode recover off, RTO
    /// retransmit (end off, sent ms) when from a timeout).
    pub(crate) undo: Option<UndoState>,
    pub(crate) min_rtt_ms: Option<f64>,
    pub(crate) pacing_deadline_ms: Option<u64>,
    pub(crate) small_segment_deadline_ms: Option<u64>,
    /// Absolute stream offset of the last explicit push (survives TX retirement).
    pub(crate) push_until: usize,
    pub(crate) last_send_ms: u64,
    pub(crate) last_ack_advance_ms: u64,
    pub(crate) tlp_armed: bool,
    // RTT / RTO.
    pub(crate) srtt_ms: Option<f64>,
    pub(crate) rttvar_ms: f64,
    pub(crate) rto_ms: u64,
    pub(crate) rto_deadline_ms: Option<u64>,
    pub(crate) retransmit_attempts: u32,
    pub(crate) syn_attempts: u32,
    pub(crate) syn_deadline_ms: Option<u64>,
    pub(crate) persist_deadline_ms: Option<u64>,
    pub(crate) persist_backoff_ms: u64,
    pub(crate) cong: Congestion,
    pub(crate) nagle: bool,
    // Keepalive (stack_go_conn_options.go defaults).
    pub(crate) keepalive: bool,
    pub(crate) keepalive_idle_ms: u64,
    pub(crate) keepalive_interval_ms: u64,
    pub(crate) keepalive_count: u32,
    pub(crate) keepalive_probes: u32,
    pub(crate) keepalive_deadline_ms: Option<u64>,
    pub(crate) reset: bool,
    pub(crate) state_since_ms: u64,
    pub(crate) delivered_bytes: u64,
    pub(crate) delivered_stamp_ms: u64,
}

impl Conn {
    pub(crate) fn flight(&self) -> usize {
        self.tx_sent.saturating_sub(self.tx_una)
    }
    pub(crate) fn sacked_bytes(&self) -> usize {
        self.sacked
            .iter()
            .map(|&(a, b)| (b - a).max(0) as usize)
            .sum()
    }
    pub(crate) fn advertised_window(&self) -> u64 {
        (self.published_edge - self.rcv_nxt).max(0) as u64
    }
    /// Bytes represented by one non-SYN receive window unit.
    pub(crate) fn window_unit(&self) -> u64 {
        if self.ws_enabled {
            1 << LOCAL_WINDOW_SHIFT
        } else {
            1
        }
    }

    pub(crate) fn schedule_ack(&mut self, due: u64) {
        // New data must never postpone the first outstanding deadline.
        self.ack_deadline_ms = Some(self.ack_deadline_ms.map_or(due, |old| old.min(due)));
    }

    /// Only a successful enqueue commits a pure or piggybacked ACK.
    pub(crate) fn ack_enqueued(&mut self, stats: &mut TcpEngineStats) {
        stats.window_update_acks += u64::from(self.window_update_pending);
        self.window_update_pending = false;
        self.ack_pending = 0;
        self.backlog_ack = false;
        self.ack_deadline_ms = None;
        self.force_ack = false;
    }

    pub(crate) fn seq_of(&self, off: usize) -> u32 {
        self.send_isn
            .wrapping_add(1)
            .wrapping_add((self.tx_base + off) as u32)
    }
    pub(crate) fn ack_seq(&self) -> u32 {
        self.peer_isn
            .wrapping_add(1)
            .wrapping_add(self.rcv_nxt as u32)
    }
}
