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
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

mod config;
#[allow(unused_imports)]
use config::*;
pub use config::{
    BufferProfile, CongestionControl, MemoryPressure, ProfileParams, TcpEngineConfig, FLAG_ACK,
    FLAG_CWR, FLAG_ECE, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN,
};
#[allow(unused_imports)]
pub(crate) use config::{
    DELAYED_ACK_MS, FIN_WAIT2_TIMEOUT_MS, INITIAL_WINDOW_SEGMENTS, LOCAL_WINDOW_SHIFT,
    MAX_CONGESTION_BYTES, RESET_BURST_LIMIT, RETRANSMIT_LIMIT, RTO_FLOOR_MS, RTO_INITIAL_MS,
    RTO_MAX_MS, SYNACK_ATTEMPTS, SYNACK_RETRANSMIT_MS, TIME_WAIT_MS, TS_OPTION_LEN,
};
mod conn;
#[allow(unused_imports)]
use conn::*;
#[allow(unused_imports)]
pub(crate) use conn::{Conn, FlowKey, UndoState};
pub use conn::{ConnId, TcpEngineStats, TcpEvent, TcpState};
mod congestion;
#[allow(unused_imports)]
use congestion::*;
#[allow(unused_imports)]
pub(crate) use congestion::{Congestion, BBR_GAIN_CYCLE, PACING_GAIN};
mod segment;
#[allow(unused_imports)]
use segment::*;
#[allow(unused_imports)]
pub(crate) use segment::{checksum, checksum_parts, parse_segment, seq_diff, Segment};
mod loss;
#[allow(unused_imports)]
use loss::*;
#[allow(unused_imports)]
pub(crate) use loss::{
    ack_threshold, conn_fin_unacked, insert_ooo, insert_range, rack_detect, update_rtt,
};

/// A contiguous range of received TCP bytes. The TUN bridge can
/// forward this view directly, without exposing IP/TCP headers.
#[derive(Debug, Default)]
pub struct TcpReadChunk {
    storage: Vec<u8>,
    start: usize,
}

impl TcpReadChunk {
    fn from_packet(packet: Cow<'_, [u8]>, payload: std::ops::Range<usize>) -> Self {
        // Bound retained capacity *after* all TCP trimming. A tiny
        // suffix or a frame backed by a large read slot must not pin
        // the entire allocation behind a blocked upstream. Allow at
        // most 1/8 extra, including headers and unused capacity.
        match packet {
            Cow::Owned(mut storage) if storage.capacity() - payload.len() <= payload.len() / 8 => {
                storage.truncate(payload.end);
                Self {
                    storage,
                    start: payload.start,
                }
            }
            other => other[payload].to_vec().into(),
        }
    }

    fn into_vec(mut self) -> Vec<u8> {
        if self.start != 0 {
            self.storage.drain(..self.start);
        }
        self.storage
    }
}

impl From<Vec<u8>> for TcpReadChunk {
    fn from(storage: Vec<u8>) -> Self {
        Self { storage, start: 0 }
    }
}

impl std::ops::Deref for TcpReadChunk {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.storage[self.start..]
    }
}

// sing-tun stack_go_tcp_input.go: flush each ingress turn during startup.
const ACK_RAMP_BYTES: i64 = 256 * 1024;

// Allow one short send before the earliest TLP (50 ms) if the peer
// cannot open a full MSS. ACKs can release a full segment sooner.
const SMALL_SEGMENT_WAIT_MS: u64 = 40;

/// Ordered retransmit storage, inspired by sing-tun goTransmitStore.
/// A bridge read can become an owned run. Small borrowed writes coalesce
/// into bounded chunks, so byte-sized writes cannot create a descriptor
/// per byte. All offsets exposed to TCP remain relative to tx_base.
#[derive(Default)]
pub(crate) struct TransmitStore {
    runs: VecDeque<(usize, Vec<u8>)>,
    base: usize,
    len: usize,
}

impl TransmitStore {
    const BLOCK: usize = 64 * 1024;
    fn len(&self) -> usize {
        self.len
    }
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn push(&mut self, data: Cow<'_, [u8]>) {
        if let Cow::Owned(v) = data {
            if (4096..=Self::BLOCK).contains(&v.len()) && v.capacity() - v.len() <= v.len() / 8 {
                let pos = self.base + self.len;
                self.len += v.len();
                self.runs.push_back((pos, v));
                return;
            }
            self.append_bytes(&v);
        } else {
            self.append_bytes(&data);
        }
    }
    fn append_bytes(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self
                .runs
                .back()
                .is_none_or(|(_, run)| run.len() == Self::BLOCK)
            {
                self.runs.push_back((
                    self.base + self.len,
                    Vec::with_capacity(input.len().min(Self::BLOCK)),
                ));
            }
            let tail = &mut self.runs.back_mut().unwrap().1;
            let n = input.len().min(Self::BLOCK - tail.len());
            tail.extend_from_slice(&input[..n]);
            self.len += n;
            input = &input[n..];
        }
    }
    fn retire(&mut self, n: usize) {
        self.len -= n;
        self.base += n;
        while self
            .runs
            .front()
            .is_some_and(|(start, v)| start + v.len() <= self.base)
        {
            self.runs.pop_front();
        }
        // Keep run positions independent of total stream length
        // even on 32-bit hosts. A partially retired first block
        // can still start before the live byte range.
        if self.base >= 1 << 30 {
            let shift = self.runs.front().map_or(self.base, |(start, _)| *start);
            for (start, _) in &mut self.runs {
                *start -= shift;
            }
            self.base -= shift;
        }
        if self.len == 0 {
            self.base = 0;
            if self.runs.capacity() > 64 {
                self.runs = VecDeque::new();
            }
        }
    }
    fn append_range(&self, start: usize, len: usize, out: &mut Vec<u8>) {
        if len == 0 {
            return;
        }
        debug_assert!(start + len <= self.len);
        let mut pos = self.base + start;
        let end = pos + len;
        let mut i = if self
            .runs
            .front()
            .is_some_and(|(first, run)| pos < first + run.len())
        {
            0
        } else {
            self.runs.partition_point(|(start, _)| *start <= pos) - 1
        };
        while pos < end {
            let (base, v) = &self.runs[i];
            let next = end.min(*base + v.len());
            out.extend_from_slice(&v[pos - *base..next - *base]);
            pos = next;
            i += 1;
        }
    }
}

pub struct TcpEngine {
    config: TcpEngineConfig,
    params: ProfileParams,
    conns: HashMap<ConnId, Conn>,
    index: HashMap<FlowKey, ConnId>,
    // A run of packets from one flow needs only a tuple comparison.
    // The index remains authoritative on every miss.
    last_tun_flow: Option<(FlowKey, ConnId)>,
    next_id: ConnId,
    isn_counter: u64,
    ip_id: std::cell::Cell<u16>,
    out: Vec<Vec<u8>>,
    out_bytes: usize,
    events: Vec<TcpEvent>,
    stats: TcpEngineStats,
    pressure: MemoryPressure,
    reset_burst: u32,
    reset_burst_window_ms: u64,
    started_ms: u64,
    burst_acks: bool,
    retry_emit: bool,
    poll_ids: Vec<ConnId>,
    pacing_clock_us: u64,
}

impl Conn {
    // Return the offered window even for an old segment: duplicate ACK
    // processing compares it with the previously accepted window.
    fn update_peer_window(&mut self, seg: &Segment) -> u64 {
        // RFC 7323 §2.2: a retransmitted or crossed SYN-ACK can also
        // reach this ACK path. A SYN window is always in bytes.
        let window = (seg.window as u64)
            << if self.ws_enabled && seg.flags & FLAG_SYN == 0 {
                self.peer_ws_shift
            } else {
                0
            };
        if seq_diff(seg.seq, self.peer_wnd_seq) > 0
            || (seg.seq == self.peer_wnd_seq && seq_diff(seg.ack, self.peer_wnd_ack) >= 0)
        {
            self.peer_wnd = window;
            self.peer_wnd_seq = seg.seq;
            self.peer_wnd_ack = seg.ack;
            if window > 0 {
                self.persist_deadline_ms = None;
                self.persist_backoff_ms = self.rto_ms;
            }
        }
        window
    }

    // Check the actual send allowance even with a full TX queue. The PSH
    // automatically set on every data packet is not a caller's push.
    fn hold_small_segment(&mut self, len: usize, now_ms: u64) -> bool {
        if !self.nagle || len >= self.mss || self.flight() == 0 {
            return false;
        }
        let sent = self.tx_base + self.tx_sent;
        if sent < self.push_until && self.push_until <= sent + len {
            return false;
        }
        // Keep the first deadline across partial ACKs. Test before pacing:
        // a token refill cannot open the peer window or cwnd.
        let due = self
            .small_segment_deadline_ms
            .get_or_insert_with(|| now_ms.saturating_add(SMALL_SEGMENT_WAIT_MS));
        now_ms < *due
    }

    /// True requests an immediate ACK. Otherwise keep the earliest timer.
    fn ack_due(&mut self, burst_acks: bool, now_ms: u64) -> bool {
        let due = self.ack_pending >= ack_threshold(self);
        let closing_window =
            burst_acks && self.ack_pending > 0 && self.advertised_window() < self.window_unit();
        if self.force_ack || closing_window || (!burst_acks && due) {
            return true;
        }
        if self.ack_pending > 0 {
            // Due now means the end of this bounded TUN turn. A
            // piggyback or a forced ACK may still cover the batch.
            let deadline = if burst_acks && due && self.backlogged_upload() {
                // There is already a large receive queue for the bridge
                // to drain. Combine a small run with its next credit,
                // but never wait for an entire delayed-ACK interval.
                self.backlog_ack = true;
                now_ms.saturating_add(1)
            } else if burst_acks && (self.rcv_nxt < ACK_RAMP_BYTES || due) {
                now_ms
            } else {
                now_ms.saturating_add(DELAYED_ACK_MS)
            };
            self.schedule_ack(deadline);
        }
        false
    }

    fn backlogged_upload(&self) -> bool {
        // With a small MSS even a full burst may be the whole
        // flight. In that case use only the already-queued policy.
        self.ws_enabled
            && self.mss >= 1024
            && self.rx_ready_len >= 256 * 1024
            && self.ack_pending < 128 * 1024
            && self.rcv_nxt - self.ack_pending as i64 >= ACK_RAMP_BYTES
            && self.advertised_window() >= (2 * self.mss) as u64
            && self.rx_ooo.is_empty()
            && self.state == TcpState::Established
            && !self.ece_pending
            && self.peer_fin.is_none()
            && !self.fin_queued
            && self.tx.is_empty()
    }

    fn can_combine_ack(&self) -> bool {
        let cap = (self.receive_capacity as usize / 4)
            .min(128 * 1024)
            .min(64 * self.mss);
        !self.backlog_ack
            && self.ack_pending >= ack_threshold(self)
            && self.ack_pending < cap
            && self.rcv_nxt - self.ack_pending as i64 >= ACK_RAMP_BYTES
            && self.ws_enabled
            && self.advertised_window() > self.receive_capacity / 2
            && (self.rx_ready_len < self.ack_pending || self.ack_pending >= 32 * 1024)
            && self.rx_ooo.is_empty()
            && self.state == TcpState::Established
            && !self.force_ack
            && !self.ece_pending
            && self.peer_fin.is_none()
            && !self.fin_queued
            && self.tx.is_empty()
    }

    fn append_contiguous(&mut self, packet: Cow<'_, [u8]>, data: std::ops::Range<usize>) {
        let len = data.len();
        if len > 0 {
            self.rx_ready
                .push_back(TcpReadChunk::from_packet(packet, data));
            self.rx_ready_len += len;
            self.rcv_nxt += len as i64;
            self.ack_pending += len;
        }
    }
}

impl TcpEngine {
    pub fn new(config: TcpEngineConfig) -> Self {
        let params = config.profile.params();
        TcpEngine {
            config,
            params,
            conns: HashMap::new(),
            index: HashMap::new(),
            last_tun_flow: None,
            next_id: 1,
            isn_counter: 0x9e3779b97f4a7c15,
            ip_id: std::cell::Cell::new(1),
            out: Vec::new(),
            out_bytes: 0,
            events: Vec::new(),
            stats: TcpEngineStats::default(),
            pressure: MemoryPressure::None,
            reset_burst: 0,
            reset_burst_window_ms: 0,
            started_ms: 0,
            burst_acks: false,
            retry_emit: false,
            poll_ids: Vec::new(),
            pacing_clock_us: 0,
        }
    }

    /// For TUN owners that call poll after each bounded ingress
    /// batch, combine ordinary cumulative ACKs with drain credit.
    /// Before the ramp, even a short tail is due at the next poll.
    /// Endpoints retain the per-segment delayed-ACK policy.
    pub fn enable_burst_acks(&mut self) {
        self.burst_acks = true;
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
    /// Byte cap of the engine output queue: the profile
    /// transmit maximum (full 2MiB, compact 512KiB). The
    /// queue previously grew without bound while the
    /// egress channel was full: poll/input kept emitting
    /// ACKs, retransmits and data for every flow into a
    /// Vec nobody drained. Packets over the cap drop and
    /// count. New data and FIN stay unsent, a failed pure
    /// ACK arms a retry, and retransmissions retain their timers.
    pub fn output_capacity_bytes(&self) -> usize {
        self.params.transmit_max as usize
    }
    pub fn output_bytes(&self) -> usize {
        self.out_bytes
    }
    fn push_out(&mut self, packet: Vec<u8>) -> bool {
        if packet.is_empty() {
            return false;
        }
        if !self.out.is_empty() && self.out_bytes + packet.len() > self.output_capacity_bytes() {
            self.stats.out_dropped += 1;
            return false;
        }
        self.out_bytes += packet.len();
        self.out.push(packet);
        true
    }
    pub fn take_output(&mut self) -> Vec<Vec<u8>> {
        self.out_bytes = 0;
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
    /// Drain up to `max` output packets in egress-scheduled
    /// order (netstack::egress): pure ACK/SYN/FIN/RST and
    /// ICMP are not head-of-line blocked behind a bulk data
    /// burst, and an ACK flood cannot starve bulk data of
    /// the channel-capacity budget. `take_output` stays a
    /// plain FIFO drain of everything (test/inspection).
    pub fn take_output_up_to(&mut self, max: usize) -> Vec<Vec<u8>> {
        let drained = crate::egress::schedule(&mut self.out, max);
        self.out_bytes -= drained.iter().map(|packet| packet.len()).sum::<usize>();
        drained
    }
    /// Keep a bounded set of empty output slots for the next
    /// TUN drain. The packet storage has moved to the host channel.
    pub fn recycle_output_slots(&mut self, empty: Vec<Vec<u8>>) {
        if empty.is_empty()
            && self.out.is_empty()
            && empty.capacity() <= 256
            && self.out.capacity() < empty.capacity()
        {
            self.out = empty;
        }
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
            tx: TransmitStore::default(),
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
            backlog_ack: false,
            ack_deadline_ms: None,
            force_ack: false,
            window_update_pending: false,
            sacked: Vec::new(),
            dup_acks: 0,
            recover_off: None,
            sent_marks: VecDeque::new(),
            tx_segments: VecDeque::new(),
            rack_unordered_prefix: 0,
            rack_delivered_ms: None,
            rack_deadline_ms: None,
            undo: None,
            min_rtt_ms: None,
            pacing_deadline_ms: None,
            small_segment_deadline_ms: None,
            push_until: 0,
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
        self.last_tun_flow = None;
        self.index.insert(key, id);
        self.conns.insert(id, conn);
        self.stats.flows_created += 1;
        id
    }

    fn remove_conn(&mut self, id: ConnId) {
        if let Some(conn) = self.conns.remove(&id) {
            self.last_tun_flow = None;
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
        self.build_frame(
            conn,
            seq,
            ack,
            flags,
            options,
            payload.len(),
            ecn_bits,
            now_ms,
            |out| out.extend_from_slice(payload),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_frame(
        &self,
        conn: &Conn,
        seq: u32,
        ack: u32,
        flags: u8,
        options: &[u8],
        payload_len: usize,
        ecn_bits: u8,
        now_ms: u64,
        append: impl FnOnce(&mut Vec<u8>),
    ) -> Vec<u8> {
        // Single allocation, payload copied exactly once.
        // The previous shape built a segment Vec (payload
        // copy 1), a pseudo-header Vec holding another copy
        // of the whole segment for the checksum (copy 2),
        // then copied the segment into the IP packet
        // (copy 3), plus an options Vec. Here the IP header
        // is written first, options/TS/payload go straight
        // into the packet, and the TCP checksum runs over
        // a stack pseudo-header plus the in-place segment.
        let (peer, local) = conn.key;
        let ip_len = match (local.0, peer.0) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 20,
            (IpAddr::V6(_), IpAddr::V6(_)) => 40,
            _ => return Vec::new(),
        };
        let window_raw = if conn.ws_enabled && flags & FLAG_SYN == 0 {
            (conn.advertised_window() >> LOCAL_WINDOW_SHIFT).min(0xffff)
        } else {
            conn.advertised_window().min(0xffff)
        } as u16;
        let ts_len = if conn.ts_enabled && flags & FLAG_RST == 0 {
            12
        } else {
            0
        };
        let opts_len = (options.len() + ts_len).next_multiple_of(4);
        let tcp_len = 20 + opts_len + payload_len;
        self.ip_id.set(self.ip_id.get().wrapping_add(1));
        let mut packet = Vec::with_capacity(ip_len + tcp_len);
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
            _ => unreachable!("address families checked above"),
        }
        let seg_start = packet.len();
        packet.extend_from_slice(&local.1.to_be_bytes());
        packet.extend_from_slice(&peer.1.to_be_bytes());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&ack.to_be_bytes());
        packet.push(((20 + opts_len) / 4) as u8 * 16);
        packet.push(flags);
        packet.extend_from_slice(&window_raw.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent
        packet.extend_from_slice(options);
        if ts_len > 0 {
            packet.extend_from_slice(&[1, 1, 8, 10]);
            packet.extend_from_slice(&((now_ms - self.started_ms) as u32).to_be_bytes());
            packet.extend_from_slice(&conn.ts_recent.to_be_bytes());
        }
        while packet.len() - seg_start < 20 + opts_len {
            packet.push(1); // NOP padding to a 4-byte boundary
        }
        append(&mut packet);
        // TCP checksum over the pseudo-header (stack array,
        // no allocation) and the segment in place.
        let mut pseudo = [0u8; 40];
        let pseudo_len = match (local.0, peer.0) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                pseudo[..4].copy_from_slice(&a.octets());
                pseudo[4..8].copy_from_slice(&b.octets());
                pseudo[9] = PROTO_TCP;
                pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
                12
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                pseudo[..16].copy_from_slice(&a.octets());
                pseudo[16..32].copy_from_slice(&b.octets());
                pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
                pseudo[39] = PROTO_TCP;
                40
            }
            _ => unreachable!("address families checked above"),
        };
        let sum = checksum_parts(&[&pseudo[..pseudo_len], &packet[seg_start..]]);
        packet[seg_start + 16..seg_start + 18].copy_from_slice(&sum.to_be_bytes());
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
        // BTreeMap is ordered by offset. Keep the same highest
        // ranges without sorting and allocating the whole scoreboard.
        let count = conn.rx_ooo.len().min(if conn.ts_enabled { 3 } else { 4 });
        if count == 0 {
            return Vec::new();
        }
        let mut opts = vec![1, 1, 5, (2 + count * 8) as u8];
        for (&a, data) in conn.rx_ooo.iter().rev().take(count) {
            let b = a + data.len() as i64;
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
        let zero_window = conn.advertised_window() < conn.window_unit();
        let packet = self.build_packet(conn, seq, ack, flags, &opts, &[], 0, now_ms);
        if !self.push_out(packet) {
            // No ACK was enqueued. Keep the latest state and retry
            // without spinning on an expired timer under backpressure.
            if let Some(c) = self.conns.get_mut(&id) {
                c.ack_deadline_ms = Some(now_ms.saturating_add(DELAYED_ACK_MS));
                c.backlog_ack = false;
                c.force_ack = false;
            }
            return;
        }
        self.stats.acks_sent += 1;
        if zero_window {
            self.stats.zero_window_acks += 1;
        }
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.ack_enqueued(&mut self.stats);
        }
    }

    /// Delayed-ACK decision after an emit attempt: a data
    /// (or FIN) segment just sent already carries the ACK
    /// and cleared the pending state, so a pure ACK is
    /// emitted only when nothing piggybacked it. Sending
    /// the pure ACK first and the data segment right
    /// behind it (the previous order in `input_segment`,
    /// handshake completion, `poll` and `read_chunks`)
    /// put two ACK-bearing packets on the wire for one
    /// receive event.
    fn ack_decision(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        if conn.ack_due(self.burst_acks, now_ms) {
            self.send_ack(id, now_ms);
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
                    .wrapping_add(seg.payload_len() as u32)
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
        if self.push_out(packet) {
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
            self.push_out(packet);
        }
    }

    /// Accept a dispatcher-judged SYN. Returns the flow id;
    /// `None` when capacity drops it silently (sing-tun
    /// handleTCPSyn) or the packet is not a pure SYN.
    pub fn accept_syn(&mut self, packet: &[u8], now_ms: u64) -> Option<ConnId> {
        self.open_syn(packet, now_ms, false)
    }

    /// Charge the normal half-open capacity without sending anything.
    /// The TUN bridge calls confirm_syn on dial success, abort on failure.
    pub fn reserve_syn(&mut self, packet: &[u8], now_ms: u64) -> Option<ConnId> {
        self.open_syn(packet, now_ms, true)
    }

    fn open_syn(&mut self, packet: &[u8], now_ms: u64, defer: bool) -> Option<ConnId> {
        let seg = parse_segment(packet)?;
        if seg.flags & FLAG_SYN == 0 || seg.flags & FLAG_ACK != 0 {
            return None;
        }
        let key = (seg.src, seg.dst);
        if let Some(&id) = self.index.get(&key) {
            self.input_segment(id, seg, Cow::Borrowed(packet), now_ms);
            // A new ISN may have replaced the old id.
            return self.index.get(&key).copied();
        }
        self.install_syn(&seg, packet, now_ms, defer)
    }

    fn install_syn(
        &mut self,
        seg: &Segment,
        packet: &[u8],
        now_ms: u64,
        defer: bool,
    ) -> Option<ConnId> {
        if !self.admit() {
            return None;
        }
        let id = self.new_conn((seg.src, seg.dst), TcpState::SynReceived, now_ms);
        self.negotiate_server(id, seg);
        if !defer {
            self.confirm_syn(id, now_ms);
        }
        if seg.payload_len() > 0 {
            // The TUN bridge holds SYN data until the final ACK.
            // This does not negotiate a TCP Fast Open cookie.
            self.receive_data(
                id,
                0,
                Cow::Borrowed(seg.payload(packet)),
                0..seg.payload_len(),
                now_ms,
            );
        }
        Some(id)
    }

    fn negotiate_server(&mut self, id: ConnId, seg: &Segment) {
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
        // A crossed SYN-ACK uses the same sequence as the SYN. Compare
        // its ACK against our ISN, not zero (sequence numbers wrap).
        conn.peer_wnd_ack = conn.send_isn;
        conn.receive_capacity = params.receive_base;
        conn.published_edge = conn.receive_capacity as i64;
        conn.cong = Congestion::new(self.config.congestion, conn.mss);
        // Also disarm the active-open SYN timer on a crossed SYN.
        conn.syn_deadline_ms = None;
        conn.syn_attempts = 0;
    }

    /// Start retransmission time at the first SYN-ACK, never at dial start.
    /// A late or repeated completion cannot revive a removed or reset flow.
    pub fn confirm_syn(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        if conn.state != TcpState::SynReceived || conn.syn_attempts != 0 {
            return;
        }
        conn.syn_deadline_ms = Some(now_ms + SYNACK_RETRANSMIT_MS);
        conn.syn_attempts = 1;
        self.emit_syn_ack(id, now_ms);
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
            self.push_out(packet);
        }
    }

    /// Feed one ingress IP packet. Non-TCP is ignored (the
    /// dispatcher owns UDP/ICMP; ICMP PTB goes through
    /// [`TcpEngine::input_icmp`]).
    pub fn input(&mut self, packet: &[u8], now_ms: u64) {
        self.input_packet(Cow::Borrowed(packet), now_ms);
    }

    /// Like [`Self::input`], transferring an ingress allocation for
    /// possible reuse by [`Self::read_payloads`].
    pub fn input_owned(&mut self, packet: Vec<u8>, now_ms: u64) {
        self.input_packet(Cow::Owned(packet), now_ms);
    }

    fn input_packet(&mut self, packet: Cow<'_, [u8]>, now_ms: u64) {
        let Some(seg) = parse_segment(&packet) else {
            return;
        };
        self.dispatch_segment(packet, seg, now_ms);
    }

    /// For the tunnel's established-flow path. The IP metadata must
    /// describe this same reassembled, length-checked packet. TCP
    /// options and header length are still parsed by the common parser.
    pub fn input_parsed_owned(
        &mut self,
        packet: Vec<u8>,
        ip: &crate::stack::ParsedPacket,
        now_ms: u64,
    ) {
        if let Some(seg) = segment::parse_tcp(&packet, ip) {
            self.dispatch_segment(Cow::Owned(packet), seg, now_ms);
        }
    }

    fn dispatch_segment(&mut self, packet: Cow<'_, [u8]>, seg: Segment, now_ms: u64) {
        let key = (seg.src, seg.dst);
        let id = match self.last_tun_flow {
            Some((last, id)) if last == key => Some(id),
            _ => self.index.get(&key).copied().inspect(|&id| {
                if self.burst_acks {
                    self.last_tun_flow = Some((key, id));
                }
            }),
        };
        let Some(id) = id else {
            if seg.flags & FLAG_RST != 0 {
                return;
            }
            if seg.flags & FLAG_SYN != 0
                && seg.flags & FLAG_ACK == 0
                && self.config.accept_unknown_syn
            {
                self.accept_syn(&packet, now_ms);
                return;
            }
            self.send_rst_for(&seg, now_ms);
            return;
        };
        self.input_segment(id, seg, packet, now_ms);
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

    fn input_segment(&mut self, id: ConnId, seg: Segment, packet: Cow<'_, [u8]>, now_ms: u64) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let state = conn.state;
        if state == TcpState::Closed {
            if seg.flags & FLAG_RST == 0 {
                self.send_rst_for(&seg, now_ms);
            }
            return;
        }
        let is_syn = seg.flags & (FLAG_SYN | FLAG_ACK) == FLAG_SYN;
        if is_syn && state == TcpState::SynReceived && conn.peer_isn != seg.seq {
            // Reuse the passive-open path, including its dial gate and
            // any SYN payload. Only the final ACK can publish Established.
            let defer = conn.syn_attempts == 0;
            self.remove_conn(id);
            self.events.push(TcpEvent::Reset(id));
            self.install_syn(&seg, &packet, now_ms, defer);
            return;
        }
        // While the bridge is dialing, neither a duplicate SYN nor an
        // unsolicited ACK may start/complete the server handshake.
        if state == TcpState::SynReceived && conn.syn_attempts == 0 {
            if seg.flags & FLAG_RST != 0 && seg.seq == conn.ack_seq() {
                self.reset_conn(id);
            }
            return;
        }
        // Duplicate SYN handling (sing-tun handleTCPSyn).
        if is_syn {
            if state == TcpState::SynSent {
                // Simultaneous open.
                conn.state = TcpState::SynReceived;
                conn.state_since_ms = now_ms;
                self.negotiate_server(id, &seg);
                self.confirm_syn(id, now_ms);
            } else if conn.peer_isn == seg.seq {
                if state == TcpState::SynReceived {
                    self.emit_syn_ack(id, now_ms);
                } else {
                    self.send_ack(id, now_ms);
                }
            } else {
                // Challenge ACK, keep the established flow.
                self.stats.challenge_acks += 1;
                self.send_ack(id, now_ms);
            }
            return;
        }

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

        // In-order TUN upload, after the normal activity, keepalive
        // and PAWS checks. Before the first local data byte there is
        // no send flight, loss scoreboard or piggyback opportunity.
        // Use the same window, ownership and ACK rules without looking
        // up the connection again for each step. All other traffic
        // (including CE, SACK, gaps and window trims) takes the full path.
        if self.burst_acks
            && state == TcpState::Established
            && seg.flags & !FLAG_PSH == FLAG_ACK
            && seg.ecn != 3
            && seg.sack_blocks.is_empty()
            && conn.tx_base == 0
            && conn.tx.is_empty()
            && !conn.fin_queued
            && seg.ack == conn.send_isn.wrapping_add(1)
            && seg.payload_len() > 0
            && seq_diff(seg.seq, conn.peer_isn.wrapping_add(1)) as i64 == conn.rcv_nxt
            && seg.payload_len() as u64 <= conn.advertised_window()
            && conn.peer_fin.is_none()
            && conn.rx_ooo.is_empty()
        {
            conn.update_peer_window(&seg);
            self.stats.bytes_received += seg.payload_len() as u64;
            conn.append_contiguous(packet, seg.payload_range);
            if conn.ack_due(true, now_ms) {
                self.send_ack(id, now_ms);
            }
            return;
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
                // Queued data ACKs the SYN-ACK itself; only
                // fall back to a pure ACK when idle.
                self.emit(id, now_ms);
                self.ack_decision(id, now_ms);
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
                self.receive_data(id, rcv_nxt, Cow::Borrowed(&[]), 0..0, now_ms);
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

        if seg.flags & FLAG_ACK != 0 && !self.process_ack(id, &seg, now_ms) {
            // Do not deliver data or FIN from a segment acknowledging
            // unsent bytes (sing-tun stack_go_tcp_ack.go processAck).
            return;
        }

        // Data + FIN.
        let conn = self.conns.get(&id).unwrap();
        let data_off = seq_diff(seg.seq, conn.peer_isn.wrapping_add(1)) as i64;
        if seg.payload_len() > 0 || seg.flags & FLAG_FIN != 0 {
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
            if seg.payload_len() > 0 {
                self.receive_data(id, data_off, packet, seg.payload_range.clone(), now_ms);
            }
            if seg.flags & FLAG_FIN != 0 {
                let fin_off = data_off + seg.payload_len() as i64;
                let conn = self.conns.get_mut(&id).unwrap();
                // FIN consumes one sequence number and is subject to
                // the receive window just like data.  Remembering a FIN
                // that arrived beyond the right edge lets a peer close a
                // connection before the missing data is accepted, and
                // also truncates later retransmissions at that forged
                // offset.  sing-tun keeps the FIN pending only when it is
                // inside the advertised window.
                let fin_in_window = fin_off >= conn.rcv_nxt
                    && fin_off < conn.published_edge
                    && fin_off - conn.rcv_nxt < conn.advertised_window() as i64;
                if fin_in_window && conn.peer_fin.is_none() {
                    conn.peer_fin = Some(fin_off);
                    self.events.push(TcpEvent::PeerFin(id));
                }
                conn.force_ack = true;
                if fin_in_window && fin_off <= conn.rcv_nxt {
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
        // Emit first so queued data piggybacks the ACK;
        // the delayed-ACK decision then only fires a pure
        // ACK when nothing was sent.
        self.emit(id, now_ms);
        self.ack_decision(id, now_ms);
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

    fn process_ack(&mut self, id: ConnId, seg: &Segment, now_ms: u64) -> bool {
        let mut fast_retransmit = false;
        let mut hole_retransmit = false;
        let mut partial_ack = false;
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
                return false;
            }
            if ack_off < 0 {
                return true; // stale ACK, payload may still be new
            }
            // Window update (only from newer segments).
            let prev_window = conn.peer_wnd;
            let window = conn.update_peer_window(seg);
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
                // Cwnd validation (RFC 7661): flight before
                // this ACK did not fill cwnd and the sender
                // had nothing queued behind it (or the
                // receiver window was the binding limit), so
                // the ACK must not grow cwnd / feed BBR.
                let flight_before = conn.flight() + acked;
                let unsent = conn.tx.len() - conn.tx_sent;
                let wnd_room =
                    (conn.tx_una as u64 + conn.peer_wnd).saturating_sub(conn.tx_sent as u64);
                let app_limited = (flight_before as f64) < conn.cong.cwnd - mss as f64
                    && (unsent == 0 || wnd_room < mss as u64);
                let trimmed =
                    conn.cong
                        .on_ack(acked, mss, now_ms, Some(rate), rtt_sample, app_limited);
                self.stats.bbr_samples_trimmed += trimmed;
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
                        partial_ack = true;
                    }
                }
                // Compact acked prefix occasionally.
                if conn.tx_una >= 64 * 1024 && conn.tx_una * 2 >= conn.tx.len() {
                    let una = conn.tx_una;
                    conn.tx.retire(una);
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
            } else if ack_off == una && conn.flight() > 0 && seg.payload_len() == 0 {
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
        }
        if (fast_retransmit || hole_retransmit)
            && self.retransmit_holes_from(id, now_ms, 8, fast_retransmit || partial_ack, &rack_lost)
        {
            self.stats.fast_retransmits += 1;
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
        true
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
        self.retransmit_holes_from(id, now_ms, 1, true, &[])
    }

    /// SACK growth beyond the same gap does not mean that the repair
    /// itself was lost. Respect in-flight repairs and the RACK decision
    /// from this ACK. Still probe the head on entry, partial ACK or RTO.
    fn retransmit_holes_from(
        &mut self,
        id: ConnId,
        now_ms: u64,
        max_segments: usize,
        retry_head: bool,
        rack_lost: &[(usize, usize)],
    ) -> bool {
        let Some(conn) = self.conns.get(&id) else {
            return false;
        };
        // Preserve the burst limit even for a fragmented scoreboard.
        // Decide on the first eight gaps before searching retry records.
        let mut holes = [(0, 0); 8];
        let max_segments = max_segments.clamp(1, holes.len());
        let mut count = 0;
        let mut cursor = conn.tx_una;
        for &(left, right) in &conn.sacked {
            let left = (left.max(0) as usize).min(conn.tx_sent);
            if cursor < left {
                holes[count] = (cursor, left);
                count += 1;
                if count == max_segments {
                    break;
                }
            }
            cursor = cursor.max(right.max(0) as usize);
        }
        // No SACK beyond a hole: probe only the oldest unsacked bytes.
        if count == 0 && cursor < conn.tx_sent {
            holes[0] = (cursor, conn.tx_sent);
            count = 1;
        }
        let mut repairs = 0;
        for i in 0..count {
            let (start, limit) = holes[i];
            // RACK returns ranges sorted by start. If it owns part of
            // this gap, leave that part to RACK without hiding the prefix.
            let mut end = (start + conn.mss).min(limit);
            if let Some(&(a, _)) = rack_lost.iter().find(|&&(_, b)| b > start) {
                end = end.min(a);
            }
            if end <= start {
                continue;
            }
            if !(retry_head && i == 0)
                && conn
                    .tx_segments
                    .iter()
                    .take(conn.rack_unordered_prefix)
                    .rev()
                    .any(|&(a, b, _, retry)| retry && a <= start && start < b)
            {
                continue;
            }
            holes[repairs] = (start, end - start);
            repairs += 1;
        }
        let mut sent_any = false;
        for &(start, len) in &holes[..repairs] {
            sent_any |= self.emit_segment(id, start, len, now_ms, true);
        }
        sent_any
    }

    fn receive_data(
        &mut self,
        id: ConnId,
        data_off: i64,
        packet: Cow<'_, [u8]>,
        mut data: std::ops::Range<usize>,
        now_ms: u64,
    ) {
        let conn = self.conns.get_mut(&id).unwrap();
        let mut start = data_off;
        // Trim already-received prefix; a pure retransmit
        // triggers an immediate ACK.
        if start + data.len() as i64 <= conn.rcv_nxt && !(data.is_empty() && start == conn.rcv_nxt)
        {
            conn.force_ack = true;
            return;
        }
        if start < conn.rcv_nxt {
            let trim = (conn.rcv_nxt - start) as usize;
            data.start += trim;
            start = conn.rcv_nxt;
        }
        // Receive window bound (published edge).
        let edge = conn.published_edge;
        if start >= edge {
            conn.force_ack = true; // zero-window probe / beyond window
            return;
        }
        if start + data.len() as i64 > edge {
            data.end = data.start + (edge - start) as usize;
        }
        if let Some(fin) = conn.peer_fin {
            if start >= fin {
                return;
            }
            if start + data.len() as i64 > fin {
                data.end = data.start + (fin - start) as usize;
            }
        }
        self.stats.bytes_received += data.len() as u64;
        if start == conn.rcv_nxt {
            conn.append_contiguous(packet, data);
            // Immediately acknowledge a repaired gap, even when
            // only a short prefix of the missing range arrived.
            if self.burst_acks && !conn.rx_ooo.is_empty() {
                conn.force_ack = true;
            }
            // Drain contiguous out-of-order data.
            while let Some((&off, _)) = conn.rx_ooo.iter().next() {
                if off > conn.rcv_nxt {
                    break;
                }
                let chunk = conn.rx_ooo.remove(&off).unwrap();
                conn.rx_ooo_len -= chunk.len();
                let skip = (conn.rcv_nxt - off).max(0) as usize;
                if skip < chunk.len() {
                    let end = chunk.len();
                    let part = TcpReadChunk::from_packet(Cow::Owned(chunk), skip..end);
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
                insert_ooo(conn, start, &packet[data]);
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
    ) -> bool {
        let Some(conn) = self.conns.get(&id) else {
            return false;
        };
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
                                                                   // Borrow the payload straight out of the transmit
                                                                   // buffer; build_packet copies it once into the
                                                                   // packet. (This used to clone the slice first.)
        let packet = self.build_frame(conn, seq, ack, flags, &opts, len, ecn_bits, now_ms, |out| {
            conn.tx.append_range(start, len, out)
        });
        // A few free bytes need not fit the entire packet. A
        // rejected packet did not go on the wire: it cannot consume
        // ACK state or sequence space, hide a future repair retry,
        // or move the RACK transmission clock.
        if packet.is_empty() || !self.push_out(packet) {
            return false;
        }
        self.stats.bytes_sent += len as u64;
        if retransmit {
            self.stats.retransmits += 1;
        }
        let conn = self.conns.get_mut(&id).unwrap();
        conn.cwr_pending = false;
        conn.last_send_ms = now_ms;
        if !retransmit && len > 0 {
            // New data re-arms the tail-loss probe (RFC 8985
            // section 7: PTO armed on transmit while flight
            // is outstanding), not only ACK advance.
            conn.tlp_armed = true;
        }
        conn.ack_enqueued(&mut self.stats);
        // RTT send-marks: pure ACKs (len 0) and retransmits
        // of the same tail share the end offset of the mark
        // already queued, so coalesce instead of pushing
        // one mark per ACK while data stays unacked (a peer
        // flooding data we ACK would otherwise grow this
        // without bound). Hard cap as backstop, oldest
        // trim counted like tx_segments below.
        let end = start + len;
        if conn
            .sent_marks
            .back()
            .is_none_or(|&(last_end, _, last_retransmit)| {
                last_end != end || last_retransmit != retransmit
            })
        {
            conn.sent_marks.push_back((end, now_ms, retransmit));
            while conn.sent_marks.len() > 16384 {
                conn.sent_marks.pop_front();
                self.stats.sent_marks_trimmed += 1;
            }
        }
        if len > 0 {
            let reordered = retransmit
                || conn
                    .tx_segments
                    .back()
                    .is_some_and(|&(_, _, ms, _)| ms > now_ms);
            conn.tx_segments
                .push_back((start, start + len, now_ms, retransmit));
            if reordered {
                conn.rack_unordered_prefix = conn.tx_segments.len();
            }
            // Bound RACK bookkeeping under retransmit storms;
            // the flight itself is cwnd-bounded well below.
            while conn.tx_segments.len() > 16384 {
                conn.tx_segments.pop_front();
                conn.rack_unordered_prefix = conn.rack_unordered_prefix.saturating_sub(1);
            }
        }
        if conn.rto_deadline_ms.is_none() {
            conn.rto_deadline_ms = Some(now_ms + conn.rto_ms);
        }
        true
    }

    /// Refine the millisecond clock for token accrual only. No clock
    /// syscall per segment. Callers without a finer clock retain the
    /// same millisecond behavior and all timers remain in milliseconds.
    pub fn set_pacing_clock(&mut self, elapsed: std::time::Duration) {
        if self.burst_acks {
            self.pacing_clock_us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        }
    }

    /// Send new data within cwnd / peer window / pacing, then
    /// FIN when queued and drained.
    fn emit(&mut self, id: ConnId, now_ms: u64) {
        loop {
            let output_full = self.out_bytes >= self.output_capacity_bytes();
            let Some(conn) = self.conns.get_mut(&id) else {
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
            if output_full {
                self.retry_emit |= unsent > 0 || (conn.fin_queued && !conn.fin_sent);
                return;
            }
            conn.pacing_deadline_ms = None;
            if unsent == 0 {
                conn.small_segment_deadline_ms = None;
                break;
            }
            let flight = conn.flight().saturating_sub(conn.sacked_bytes()) as f64;
            let cwnd_room = (conn.cong.cwnd - flight).max(0.0) as usize;
            let una = conn.tx_una as u64;
            let wnd_room = (una + conn.peer_wnd).saturating_sub(conn.tx_sent as u64) as usize;
            // Like sing-tun GoConn.nextTransmitLength, size the next
            // segment before pacing. More tokens cannot expand either
            // window. Waiting for a full MSS here used to rearm a 1 ms
            // timer forever when a positive window was smaller than MSS.
            let len = unsent.min(conn.mss).min(cwnd_room).min(wnd_room);
            if len == 0 {
                conn.small_segment_deadline_ms = None;
                if wnd_room == 0 && conn.persist_deadline_ms.is_none() {
                    conn.persist_deadline_ms = Some(now_ms + conn.persist_backoff_ms);
                }
                break;
            }
            if conn.hold_small_segment(len, now_ms) {
                break;
            }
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
                // 1.2x headroom over cwnd/srtt (see
                // PACING_GAIN): pacing smooths bursts, cwnd
                // bounds flight.
                _ => conn
                    .srtt_ms
                    .filter(|srtt| *srtt > 0.0)
                    .map(|srtt| PACING_GAIN * conn.cong.cwnd / srtt),
            };
            if let Some(rate) = pacing_rate {
                // Multiple ACK turns can occur in a single millisecond.
                // Only use a sample from this exact tick. As before, one
                // timestamp cannot replenish the same tokens twice.
                let now_us = if self.pacing_clock_us / 1000 == now_ms {
                    self.pacing_clock_us
                } else {
                    now_ms.saturating_mul(1000)
                };
                let elapsed = now_us.saturating_sub(conn.cong.pacing_last_us) as f64 / 1000.0;
                conn.cong.pacing_last_us = conn.cong.pacing_last_us.max(now_us);
                let window_ms = conn
                    .srtt_ms
                    .unwrap_or(conn.cong.bbr_min_rtt_ms)
                    .clamp(1.0, 1000.0);
                // Burst cap: half a window of rate, but
                // never more than half of cwnd, so pacing
                // headroom / BBR startup gain cannot turn
                // into a larger unpaced burst after a pause.
                let burst_cap = (rate * window_ms / 2.0)
                    .min(conn.cong.cwnd / 2.0)
                    .max(conn.mss as f64 * 10.0);
                conn.cong.pacing_tokens = (conn.cong.pacing_tokens + rate * elapsed).min(burst_cap);
                if len as f64 > conn.cong.pacing_tokens {
                    let deficit = len as f64 - conn.cong.pacing_tokens;
                    let wait_ms = (deficit / rate).ceil().max(1.0) as u64;
                    conn.pacing_deadline_ms = Some(now_ms + wait_ms);
                    break;
                }
            }
            let start = conn.tx_sent;
            if !self.emit_segment(id, start, len, now_ms, false) {
                self.retry_emit = true;
                return;
            }
            let conn = self.conns.get_mut(&id).unwrap();
            conn.tx_sent += len;
            conn.small_segment_deadline_ms = None;
            if pacing_rate.is_some() {
                conn.cong.pacing_tokens -= len as f64;
            }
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
            if !self.push_out(packet) {
                self.retry_emit = true;
                return;
            }
            let conn = self.conns.get_mut(&id).unwrap();
            conn.fin_sent = true;
            conn.ack_enqueued(&mut self.stats);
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
        self.queue_write(id, Cow::Borrowed(&data[..accepted]), now_ms);
        accepted
    }

    /// Adopt one entire bridge read if credit permits. On a short
    /// window the caller retains the chunk and handles partial writes.
    pub fn write_owned(&mut self, id: ConnId, data: Vec<u8>, now_ms: u64) -> Result<(), Vec<u8>> {
        if data.is_empty() || data.len() > self.write_space(id) {
            return Err(data);
        }
        self.queue_write(id, Cow::Owned(data), now_ms);
        Ok(())
    }

    fn queue_write(&mut self, id: ConnId, data: Cow<'_, [u8]>, now_ms: u64) {
        if let Some(conn) = self.conns.get_mut(&id) {
            // Idle restart: nothing in flight and no send
            // for longer than the RTO (srtt known proves a
            // previous flight was ACKed, so a fresh
            // connection's first write is exempt).
            if conn.flight() == 0
                && conn.srtt_ms.is_some()
                && now_ms.saturating_sub(conn.last_send_ms) > conn.rto_ms
            {
                let mss = conn.mss;
                conn.cong.on_idle_restart(mss, now_ms);
                if self.pacing_clock_us / 1000 == now_ms {
                    conn.cong.pacing_last_us = self.pacing_clock_us;
                }
            }
            conn.tx.push(data);
        }
        self.emit(id, now_ms);
    }

    /// Read contiguous received data as standalone payload vectors.
    pub fn read_chunks(&mut self, id: ConnId, max_bytes: usize, now_ms: u64) -> Vec<Vec<u8>> {
        self.drain_chunks(
            id,
            max_bytes,
            usize::MAX,
            now_ms,
            false,
            TcpReadChunk::into_vec,
        )
    }

    /// Forward complete chunks as payload views. Split reads own
    /// their prefix and retain a bounded view of the remaining bytes.
    pub fn read_payloads(
        &mut self,
        id: ConnId,
        max_bytes: usize,
        now_ms: u64,
    ) -> Vec<TcpReadChunk> {
        self.read_payload_batch(id, max_bytes, usize::MAX, now_ms)
    }

    /// Transfer only what fits in a reserved bridge message. Bound
    /// metadata for tiny segments independently of the byte budget.
    pub fn read_payload_batch(
        &mut self,
        id: ConnId,
        max_bytes: usize,
        max_chunks: usize,
        now_ms: u64,
    ) -> Vec<TcpReadChunk> {
        self.drain_chunks(
            id,
            max_bytes,
            max_chunks,
            now_ms,
            false,
            std::convert::identity,
        )
    }

    /// Prefer a whole packet at a normal bridge boundary. Always split
    /// an oversized first chunk to guarantee forward progress.
    pub fn read_whole_batch(
        &mut self,
        id: ConnId,
        max_bytes: usize,
        max_chunks: usize,
        now_ms: u64,
    ) -> Vec<TcpReadChunk> {
        self.drain_chunks(
            id,
            max_bytes,
            max_chunks,
            now_ms,
            true,
            std::convert::identity,
        )
    }

    fn drain_chunks<T>(
        &mut self,
        id: ConnId,
        max_bytes: usize,
        max_chunks: usize,
        now_ms: u64,
        prefer_whole: bool,
        convert: impl Fn(TcpReadChunk) -> T,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let mut total = 0usize;
        let params = self.params;
        let pressure = self.pressure;
        {
            let Some(conn) = self.conns.get_mut(&id) else {
                return out;
            };
            // One allocation for the common case of a burst of MTU
            // frames. Never reserve for an unbounded caller limit.
            out.reserve(conn.rx_ready.len().min(max_chunks).min(64));
            while total < max_bytes && out.len() < max_chunks {
                let Some(chunk) = conn.rx_ready.pop_front() else {
                    break;
                };
                if total + chunk.len() <= max_bytes {
                    total += chunk.len();
                    out.push(convert(chunk));
                } else if prefer_whole && total != 0 {
                    conn.rx_ready.push_front(chunk);
                    break;
                } else {
                    let take = max_bytes - total;
                    out.push(convert(chunk[..take].to_vec().into()));
                    // Avoid copying the entire remaining out-of-order
                    // run at each 64 KiB cut. Reuse only within the same
                    // 1/8 retention bound as a newly received packet.
                    let rest = chunk.start + take..chunk.storage.len();
                    conn.rx_ready
                        .push_front(TcpReadChunk::from_packet(Cow::Owned(chunk.storage), rest));
                    total += take;
                }
            }
            if total == 0 {
                return out;
            }
            conn.rx_ready_len -= total;
            conn.rx_consumed += total as i64;
            // Even a sender with a small flight can make progress
            // as soon as the bridge accepts any of the backlog.
            if conn.backlog_ack {
                conn.schedule_ack(now_ms);
            }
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
            let unit = conn.window_unit();
            let window = conn.advertised_window();
            // A scaled field can encode zero with 1..127 bytes
            // remaining. Reopen as soon as a whole unit fits.
            let reopen = window < unit && edge - conn.rcv_nxt >= unit as i64;
            let mut threshold = (conn.mss as i64).min(conn.receive_capacity as i64 / 2);
            let ample = window > conn.receive_capacity / 2;
            let room_for_credit = ample || (conn.ws_enabled && window > 128 * 1024);
            if self.burst_acks && conn.ack_pending == 0 && room_for_credit {
                // Only standalone credit on a roomy window uses this
                // higher threshold, never the cumulative data ACK.
                threshold = threshold.max((conn.receive_capacity / 4).min(256 * 1024) as i64);
            }
            if edge > conn.published_edge && (reopen || edge - conn.published_edge >= threshold) {
                conn.published_edge = edge;
                conn.window_update_pending = true;
                if !self.burst_acks || reopen {
                    conn.force_ack = true;
                } else if !room_for_credit || conn.ack_deadline_ms.is_none() {
                    // Up to four bridge drains can share this poll.
                    // Keep an existing data deadline on a roomy window.
                    conn.schedule_ack(now_ms);
                }
            }
        }
        // A queued data segment advertises the reopened
        // window itself; pure window-update ACK only when
        // nothing piggybacked it.
        if self
            .conns
            .get(&id)
            .is_some_and(|c| c.force_ack && c.state != TcpState::Closed)
        {
            self.emit(id, now_ms);
            if self
                .conns
                .get(&id)
                .is_some_and(|c| c.force_ack && c.state != TcpState::Closed)
            {
                self.send_ack(id, now_ms);
            }
        }
        out
    }

    pub fn read(&mut self, id: ConnId, max_bytes: usize, now_ms: u64) -> Vec<u8> {
        self.read_chunks(id, max_bytes, now_ms).concat()
    }

    /// Push the current write boundary as soon as window and pacing allow.
    /// Later writes retain normal small-segment suppression.
    pub fn flush(&mut self, id: ConnId, now_ms: u64) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.push_until = conn.tx_base + conn.tx.len();
        }
        self.emit(id, now_ms);
    }

    /// Half-close: FIN after queued data drains.
    pub fn close_write(&mut self, id: ConnId, now_ms: u64) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.fin_queued = true;
        }
        self.flush(id, now_ms);
    }

    /// Abort with RST and drop the flow.
    pub fn abort(&mut self, id: ConnId, now_ms: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let seq = conn.seq_of(conn.tx_sent) + u32::from(conn.fin_sent);
        let (seq, ack, flags) = match conn.state {
            // No SYN-ACK was sent. The client is still in SYN-SENT and
            // will only accept a reset acknowledging its original SYN.
            TcpState::SynReceived if conn.syn_attempts == 0 => {
                (0, conn.ack_seq(), FLAG_RST | FLAG_ACK)
            }
            TcpState::SynSent | TcpState::SynReceived => (seq, 0, FLAG_RST),
            _ => (seq, conn.ack_seq(), FLAG_RST | FLAG_ACK),
        };
        let packet = self.build_packet(conn, seq, ack, flags, &[], &[], 0, now_ms);
        if self.push_out(packet) {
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

    /// Tail-loss probe deadline (RFC 8985 section 7):
    /// max(2*srtt, 50ms) after the later of last send and
    /// last ACK advance, while flight is outstanding and
    /// not in recovery. Shared by `poll` and
    /// `next_deadline_ms` so the caller actually wakes for
    /// the probe instead of sleeping through to the RTO.
    fn tlp_deadline_ms(conn: &Conn) -> Option<u64> {
        if !conn.tlp_armed || conn.flight() == 0 || conn.recover_off.is_some() {
            return None;
        }
        let probe_after = ((conn.srtt_ms.unwrap_or(1000.0) * 2.0) as u64).max(50);
        Some(conn.last_send_ms.max(conn.last_ack_advance_ms) + probe_after)
    }

    /// Earliest timer deadline, for the caller's sleep.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        // The last drain can leave no in-flight bytes and hence no
        // RTO to wake a rejected data/FIN write. Retry once empty.
        if self.retry_emit && self.out.is_empty() {
            return Some(0);
        }
        self.conns
            .values()
            .filter(|c| c.state != TcpState::Closed)
            .flat_map(|c| {
                [
                    // Expire these states even if no packets arrive and
                    // the caller has no periodic maintenance to perform.
                    match c.state {
                        TcpState::TimeWait => Some(c.state_since_ms.saturating_add(TIME_WAIT_MS)),
                        TcpState::FinWait2 => {
                            Some(c.state_since_ms.saturating_add(FIN_WAIT2_TIMEOUT_MS))
                        }
                        _ => None,
                    },
                    c.syn_deadline_ms,
                    // Match poll's eligibility. A completed persist byte
                    // may still have a backed-off deadline while its ACK
                    // advertises a zero window. With no unsent byte it
                    // cannot make progress, so don't wake on it forever.
                    c.rto_deadline_ms
                        .filter(|_| c.flight() > 0 || (c.fin_sent && !c.fin_acked)),
                    c.ack_deadline_ms,
                    c.persist_deadline_ms.filter(|_| c.tx.len() > c.tx_sent),
                    c.keepalive_deadline_ms,
                    c.rack_deadline_ms,
                    // Pacing takes over after release. Even a non-full
                    // queue can reject a packet. In that case retry_emit
                    // wakes us on drain instead of spinning on an expired hold.
                    c.pacing_deadline_ms
                        .or(c.small_segment_deadline_ms.filter(|_| !self.retry_emit))
                        .filter(|_| self.out_bytes < self.output_capacity_bytes()),
                    Self::tlp_deadline_ms(c),
                ]
            })
            .flatten()
            .min()
    }

    /// Drive timers: SYN/SYN-ACK retransmit, RTO, delayed
    /// ACK, persist probe, TLP, keepalive, state expiry.
    pub fn poll(&mut self, now_ms: u64) {
        self.poll_with_ingress(now_ms, false);
    }

    /// A nonempty ingress queue can cover another turn in the same
    /// clock tick. Never wait for more input or move an ACK deadline.
    pub fn poll_with_ingress(&mut self, now_ms: u64, queued: bool) {
        self.retry_emit = false;
        // Snapshot before running timers that can remove a connection.
        let mut ids = std::mem::take(&mut self.poll_ids);
        ids.extend(self.conns.keys().copied());
        for id in ids.drain(..) {
            let Some(conn) = self.conns.get(&id) else {
                continue;
            };
            // State expiry.
            match conn.state {
                TcpState::Closed => continue,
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
            // Never hold back a small blocked upload. With a large
            // continuous train, permit a further ready turn even if
            // earlier packets are still with the bridge. Stop at one
            // frame batch for small MSS, and before exhausting the
            // receive window. Leave the earliest deadline armed.
            let combine = queued
                && self.burst_acks
                && conn.ack_deadline_ms == Some(now_ms)
                && conn.can_combine_ack();
            // Delayed ACK. When data is queued, defer to
            // the emit at the end of this poll pass so the
            // segment piggybacks the ACK instead of a pure
            // ACK preceding it; the deadline stays armed
            // and the post-emit flush below fires it if
            // emit was blocked (cwnd/pacing/Nagle).
            if let Some(deadline) = conn.ack_deadline_ms {
                let piggyback_possible =
                    conn.tx.len() > conn.tx_sent || (conn.fin_queued && !conn.fin_sent);
                if !combine && now_ms >= deadline && !piggyback_possible {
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
            // Tail-loss probe: one probe per arming.
            if let Some(deadline) = Self::tlp_deadline_ms(conn) {
                if now_ms >= deadline {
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
                    let queued = self.emit_segment(id, start, 1, now_ms, false);
                    let conn = self.conns.get_mut(&id).unwrap();
                    if queued {
                        conn.tx_sent += 1;
                        conn.persist_backoff_ms = (conn.persist_backoff_ms * 2).min(RTO_MAX_MS);
                    }
                    conn.persist_deadline_ms = Some(now_ms + conn.persist_backoff_ms);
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
                            common::power::TCP_KEEPALIVE.inc();
                            self.push_out(packet);
                        }
                        let conn = self.conns.get_mut(&id).unwrap();
                        conn.keepalive_probes += 1;
                        conn.keepalive_deadline_ms = Some(now_ms + conn.keepalive_interval_ms);
                    }
                }
            }
            // Pacing / window may have opened room.
            self.emit(id, now_ms);
            // Deferred delayed ACK: emit piggybacked it
            // (state cleared) or was blocked, in which
            // case the expired deadline fires a pure ACK.
            if !combine
                && self
                    .conns
                    .get(&id)
                    .is_some_and(|c| c.ack_deadline_ms.is_some_and(|d| now_ms >= d))
            {
                self.send_ack(id, now_ms);
            }
        }
        // Avoid retaining a previous high connection count indefinitely.
        if ids.capacity() <= 1024 {
            self.poll_ids = ids;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod small_segments;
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
        establish(engine())
    }

    #[test]
    fn closing_states_supply_their_own_wakeup() {
        for (state, ttl) in [
            (TcpState::TimeWait, TIME_WAIT_MS),
            (TcpState::FinWait2, FIN_WAIT2_TIMEOUT_MS),
        ] {
            let (mut tcp, id, _) = established();
            let conn = tcp.conns.get_mut(&id).unwrap();
            conn.state = state;
            conn.state_since_ms = 73;
            assert_eq!(tcp.next_deadline_ms(), Some(73 + ttl));
            tcp.poll(72 + ttl);
            assert_eq!(tcp.state(id), Some(state));
            tcp.poll(73 + ttl);
            assert!(tcp.state(id).is_none_or(|s| s == TcpState::Closed));
            assert_eq!(tcp.next_deadline_ms(), None);
        }
    }

    fn tun_established() -> (TcpEngine, ConnId, u32) {
        let mut e = TcpEngine::new(TcpEngineConfig {
            profile: BufferProfile::Android,
            ..Default::default()
        });
        e.enable_burst_acks();
        establish(e)
    }

    fn establish(mut e: TcpEngine) -> (TcpEngine, ConnId, u32) {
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
    fn output_queue_is_byte_bounded() {
        let mut e = engine();
        let cap = e.output_capacity_bytes();
        assert!(cap > 0);
        // Fill past the cap without draining (stalled
        // egress): the queue stops at the cap and the
        // excess drops counted instead of growing.
        for _ in 0..(cap / 1024 + 16) {
            e.push_out(vec![0u8; 1024]);
        }
        assert!(e.output_bytes() <= cap, "{} > {cap}", e.output_bytes());
        assert!(e.stats().out_dropped > 0);
        // Partial drain keeps the byte accounting exact.
        let drained = e.take_output_up_to(4);
        assert_eq!(drained.len(), 4);
        assert_eq!(e.output_bytes(), cap - cap % 1024 - 4 * 1024);
        let rest = e.take_output();
        assert!(!rest.is_empty());
        assert_eq!(e.output_bytes(), 0);
        assert_eq!(e.output_len(), 0);
    }

    #[test]
    fn sent_marks_coalesce_pure_acks_and_bbr_samples_are_capped() {
        // One unacked data segment, then a peer data flood
        // we keep ACKing: pure-ACK marks share the tail end
        // offset and must coalesce, not grow per ACK.
        let (mut e, id, isn) = established();
        assert_eq!(e.write(id, &[7u8; 1448], 20), 1448);
        let _ = e.take_output();
        let mut seq = 1001u32;
        for round in 0..200u64 {
            let data = client_packet(
                seq,
                isn + 1,
                FLAG_ACK | FLAG_PSH,
                65535,
                &[],
                &[9u8; 100],
                0,
            );
            seq += 100;
            e.input(&data, 30 + round * 30);
            e.poll(55 + round * 30);
            let _ = e.take_output();
            let _ = e.read(id, 4096, 55 + round * 30);
        }
        let marks = e.conns[&id].sent_marks.len();
        assert!(marks <= 4, "sent_marks grew to {marks}");
        assert_eq!(e.stats().sent_marks_trimmed, 0);
        // BBR: ACK flood inside one max-filter window caps
        // the sample list and counts trims.
        let mut cong = Congestion::new(CongestionControl::Bbr, 1448);
        let mut trimmed = 0u64;
        for now_ms in 0..5000u64 {
            trimmed += cong.on_ack(1448, 1448, now_ms, Some(1.0), Some(10_000.0), false);
        }
        assert!(cong.bbr_bw_samples.len() <= MAX_BBR_BW_SAMPLES);
        assert!(trimmed > 0, "trims counted");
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
    fn owned_upload_reuses_only_accepted_bytes_and_preserves_ack() {
        let (mut e, id, isn) = established();
        let prefix = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], b"head", 0);
        e.input(&prefix, 11);
        // Overlap four bytes at the left, clip eight at the right.
        // TCP options also move the start of the retained view.
        e.conns.get_mut(&id).unwrap().published_edge = 1440;
        let data: Vec<_> = (0..1448).map(|i| i as u8).collect();
        let packet = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[1; 12], &data, 0);
        let ptr = packet[52 + 4..].as_ptr();
        e.input_owned(packet, 12);
        assert_eq!(e.read_ready_len(id), 1440);
        assert_eq!(e.stats().bytes_received, 1440);
        assert_eq!(e.conns[&id].ack_seq(), 1001 + 1440);
        let chunks = e.read_payloads(id, 1440, 13);
        assert_eq!(chunks.len(), 2);
        assert_eq!(&*chunks[0], b"head");
        assert_eq!(chunks[1].as_ptr(), ptr);
        assert_eq!(&*chunks[1], &data[4..1440]);
        assert_eq!(e.read_ready_len(id), 0);
        assert_eq!(e.conns[&id].rx_consumed, 1440);
    }

    #[test]
    fn owned_upload_bounds_retention_after_trim_and_for_large_slots() {
        for (size, extra_capacity, accepted) in [(16, 0, 16), (1460, 65536, 1460), (1460, 0, 1)] {
            let (mut e, id, isn) = established();
            e.conns.get_mut(&id).unwrap().published_edge = accepted as i64;
            let mut packet = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &vec![7; size], 0);
            packet.reserve(extra_capacity);
            e.input_owned(packet, 11);
            let chunks = e.read_payloads(id, 1500, 12);
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0].storage.capacity(), accepted);
            assert_eq!(chunks[0].start, 0);
            assert_eq!(&*chunks[0], vec![7; accepted]);
        }
    }

    #[test]
    fn owned_upload_gap_duplicate_partial_read_and_fin() {
        let (mut e, id, isn) = established();
        let data: Vec<_> = (0..1460).map(|i| i as u8).collect();
        let later = client_packet(2461, isn + 1, FLAG_ACK | FLAG_FIN, 65535, &[], b"end", 0);
        e.input_owned(later, 11);
        assert_eq!(e.read_ready_len(id), 0);
        assert!(!e.peer_eof(id));
        let first = client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &data, 0);
        e.input_owned(first.clone(), 12);
        e.input_owned(first, 13);
        assert_eq!(e.read_ready_len(id), 1463);
        assert_eq!(e.stats().bytes_received, 1463);
        assert!(e.read_payloads(id, 0, 14).is_empty());
        let front = e.read_payloads(id, 17, 15);
        assert_eq!(front.len(), 1);
        assert_eq!(&*front[0], &data[..17]);
        assert!(!e.peer_eof(id));
        assert_eq!(
            e.read_chunks(id, 4096, 16),
            vec![data[17..].to_vec(), b"end".to_vec()]
        );
        assert!(e.peer_eof(id));
    }

    #[test]
    fn owned_upload_respects_early_fin_and_legacy_vec_reader() {
        let (mut e, id, isn) = established();
        let fin = client_packet(2401, isn + 1, FLAG_ACK | FLAG_FIN, 65535, &[], &[], 0);
        e.input_owned(fin, 11);
        let data: Vec<_> = (0..1460).map(|i| i as u8).collect();
        e.input_owned(
            client_packet(1001, isn + 1, FLAG_ACK, 65535, &[], &data, 0),
            12,
        );
        assert_eq!(e.read_ready_len(id), 1400);
        assert_eq!(e.read_chunks(id, 4096, 13), vec![data[..1400].to_vec()]);
        assert!(e.peer_eof(id));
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
        // Server -> client data filling cwnd, ACK
        // advances, cwnd grows (slow start). The write
        // must exceed the initial window: a flight that
        // never fills cwnd is app-limited and, per cwnd
        // validation, must not grow the window (see
        // app_limited_ack_does_not_grow_cwnd).
        let before = e.cwnd_bytes(id);
        assert_eq!(e.write(id, &[7u8; 29200], 60), 29200);
        let out = e.take_output();
        assert_eq!(out.len(), 10, "initial window of MSS segments (1460-12 TS)");
        let seg = parse_segment(&out[0]).unwrap();
        assert_eq!(seg.payload_len(), 1448);
        assert_eq!(seg.ecn, 0x02, "ECT(0) set when ECN negotiated");
        let ack = client_packet(1006, isn + 1 + 2896, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 70);
        assert!(e.cwnd_bytes(id) > before, "slow start growth");
    }

    #[test]
    fn tun_backlog_bulk_can_cover_a_full_mtu_turn_but_never_two() {
        let (mut e, id, isn) = tun_established();
        e.set_read_buffer(id, 1024 * 1024);
        let ack = isn.wrapping_add(1);
        let mut seq = 1001;
        for _ in 0..8 {
            e.input_owned(
                client_packet(seq, ack, FLAG_ACK, 65535, &[], &[3; 32768], 0),
                19,
            );
            seq += 32768;
        }
        e.poll(19);
        assert_eq!(e.take_output().len(), 1);
        for turn in 0..2 {
            for _ in 0..64 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[4; 1448], 0),
                    20,
                );
                seq += 1448;
            }
            e.poll_with_ingress(20, true);
            assert_eq!(e.output_len(), turn);
        }
        assert_eq!(parse_segment(&e.take_output()[0]).unwrap().ack, seq);
        assert_eq!(e.next_deadline_ms(), None);
    }

    #[test]
    fn tun_backlog_small_mss_limit_and_bridge_release() {
        for (mss, drain) in [(512, false), (1460, true), (1460, false)] {
            let (mut e, id, isn) = tun_established();
            e.set_read_buffer(id, 1024 * 1024);
            e.conns.get_mut(&id).unwrap().mss = mss;
            let ack = isn.wrapping_add(1);
            let mut seq = 1001;
            for _ in 0..8 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[3; 32768], 0),
                    19,
                );
                seq += 32768;
            }
            e.poll(19);
            assert_eq!(e.take_output().len(), 1);
            for _ in 0..64 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[4; 512], 0),
                    20,
                );
                seq += 512;
            }
            if drain {
                assert_eq!(e.next_deadline_ms(), Some(21));
                assert_eq!(e.read(id, 64 * 1024, 20).len(), 64 * 1024);
            }
            let due = if drain || mss == 512 { 20 } else { 21 };
            assert_eq!(e.next_deadline_ms(), Some(due));
            e.poll_with_ingress(due, true);
            let out = e.take_output();
            assert_eq!(out.len(), 1);
            assert_eq!(parse_segment(&out[0]).unwrap().ack, seq);
            assert!(!e.conns[&id].backlog_ack);
        }
    }

    #[test]
    fn tun_backlog_flushes_on_byte_limit_or_first_tick_and_never_holds_a_gap() {
        for gap in [false, true] {
            let (mut e, id, isn) = tun_established();
            e.set_read_buffer(id, 1024 * 1024);
            let mut seq = 1001;
            let ack = isn.wrapping_add(1);
            for _ in 0..8 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[9; 32768], 0),
                    19,
                );
                seq += 32768;
            }
            e.poll(19);
            assert_eq!(e.take_output().len(), 1);
            for _ in 0..4 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[7; 32768], 0),
                    20,
                );
                seq += 32768;
            }
            e.poll(20);
            assert_eq!(e.take_output().len(), 1);
            e.input_owned(
                client_packet(seq, ack, FLAG_ACK, 65535, &[], &[8; 32768], 0),
                21,
            );
            seq += 32768;
            e.poll(21);
            assert!(e.take_output().is_empty());
            assert_eq!(e.next_deadline_ms(), Some(22));
            if gap {
                e.input_owned(
                    client_packet(seq + 100, ack, FLAG_ACK, 65535, &[], &[8; 100], 0),
                    21,
                );
            } else {
                e.poll(22);
            }
            let out = e.take_output();
            assert_eq!(out.len(), 1);
            assert_eq!(parse_segment(&out[0]).unwrap().ack, seq);
        }
    }

    #[test]
    fn tun_coalescing_respects_window_pressure_and_segment_budget() {
        let (mut e, id, _) = tun_established();
        let c = e.conns.get_mut(&id).unwrap();
        c.receive_capacity = 1 << 20;
        c.rcv_nxt = 1 << 20;
        c.published_edge = 2 << 20;
        c.ack_pending = 32768;
        c.rx_ready_len = 65536;
        assert!(c.can_combine_ack());
        c.mss = 512;
        assert!(!c.can_combine_ack());
        c.mss = 1460;
        c.ack_pending = 128 * 1024;
        assert!(!c.can_combine_ack());
        c.ack_pending = 32768;
        c.published_edge = c.rcv_nxt + (1 << 19);
        assert!(!c.can_combine_ack());
        c.published_edge += 1;
        assert!(c.can_combine_ack());
        c.ece_pending = true;
        assert!(!c.can_combine_ack());
        c.ece_pending = false;
        c.force_ack = true;
        assert!(!c.can_combine_ack());
    }

    #[test]
    fn tun_ack_only_spans_ready_drained_turns_in_one_tick() {
        for (next_ms, queued, drain, expected) in [
            (20, false, true, 1),
            (21, true, true, 1),
            (20, true, false, 1),
            (20, true, true, 0),
        ] {
            let (mut e, id, isn) = tun_established();
            e.set_read_buffer(id, 1024 * 1024);
            let mut seq = 1001;
            let ack = isn.wrapping_add(1);
            for _ in 0..8 {
                e.input_owned(
                    client_packet(seq, ack, FLAG_ACK, 65535, &[], &[7; 32768], 0),
                    19,
                );
                seq += 32768;
            }
            assert_eq!(e.read(id, 262144, 19).len(), 262144);
            e.poll_with_ingress(19, true);
            assert_eq!(e.take_output().len(), 1);
            e.input_owned(
                client_packet(seq, ack, FLAG_ACK, 65535, &[], &[1; 4096], 0),
                20,
            );
            if drain {
                assert_eq!(e.read(id, 4096, 20).len(), 4096);
            }
            e.poll_with_ingress(next_ms, queued);
            assert_eq!(e.output_len(), expected);
            if expected == 0 {
                assert_eq!(e.next_deadline_ms(), Some(20));
                e.input_owned(
                    client_packet(seq + 4096, ack, FLAG_ACK, 65535, &[], &[2; 4096], 0),
                    20,
                );
                assert_eq!(e.read(id, 4096, 20).len(), 4096);
                e.poll(20);
                seq += 4096;
            }
            let out = e.take_output();
            assert_eq!(out.len(), 1);
            assert_eq!(parse_segment(&out[0]).unwrap().ack, seq + 4096);
            assert_eq!(e.next_deadline_ms(), None);
        }
    }

    #[test]
    fn whole_batch_keeps_packet_storage_and_splits_only_for_progress() {
        let (mut e, id, isn) = tun_established();
        let mut body = Vec::new();
        for i in 0..3 {
            let data = [i as u8; 1460];
            let p = client_packet(
                1001 + i * 1460,
                isn.wrapping_add(1),
                FLAG_ACK,
                65535,
                &[],
                &data,
                0,
            );
            body.push(p[40..].as_ptr());
            e.input_owned(p, 20);
        }
        let first = e.read_whole_batch(id, 2000, 64, 21);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].as_ptr(), body[0]);
        assert_eq!(e.read_ready_len(id), 2920);
        let second = e.read_whole_batch(id, 2000, 64, 22);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].as_ptr(), body[1]);
        assert_eq!(&*second[0], &[1; 1460]);
        let third = e.read_whole_batch(id, 500, 64, 23);
        assert_eq!(&*third[0], &[2; 500]);
        assert_eq!(e.read(id, 2000, 24), vec![2; 960]);
        assert_eq!(e.read_ready_len(id), 0);
    }

    #[test]
    fn tun_flow_hint_is_invalidated_before_tuple_reuse() {
        let (mut e, id, isn) = tun_established();
        let old = client_packet(1001, isn.wrapping_add(1), FLAG_ACK, 65535, &[], b"x", 0);
        e.input(&old, 20);
        assert_eq!(e.last_tun_flow.unwrap().1, id);
        e.forget(id);
        assert!(e.last_tun_flow.is_none());
        e.input(&old, 21);
        assert_ne!(
            parse_segment(&e.take_output()[0]).unwrap().flags & FLAG_RST,
            0
        );
        let (mut e, next, isn) = establish(e);
        assert_ne!(next, id);
        e.input(
            &client_packet(1001, isn.wrapping_add(1), FLAG_ACK, 65535, &[], b"new", 0),
            22,
        );
        assert_eq!(e.read(next, 3, 23), b"new");
    }

    #[test]
    fn tun_burst_combines_ack_and_drain_without_delaying_tail() {
        let (mut e, id, isn) = tun_established();
        for i in 0..32 {
            e.input_owned(
                client_packet(
                    1001 + i * 1448,
                    isn.wrapping_add(1),
                    FLAG_ACK,
                    65535,
                    &[],
                    &[7; 1448],
                    0,
                ),
                20,
            );
        }
        assert_eq!(e.output_len(), 0);
        assert_eq!(e.next_deadline_ms(), Some(20));
        let chunks = e.read_payload_batch(id, 65536, 32, 20);
        assert_eq!(chunks.len(), 32);
        e.poll(20);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let ack = parse_segment(&out[0]).unwrap();
        assert_eq!(ack.ack, 1001 + 32 * 1448);
        assert!(ack.window >= 512);
        assert_eq!(e.next_deadline_ms(), None);
        assert_eq!(e.stats().acks_sent, 1);
        e.input(
            &client_packet(
                1001 + 32 * 1448,
                isn.wrapping_add(1),
                FLAG_ACK,
                65535,
                &[],
                b"x",
                0,
            ),
            21,
        );
        e.poll(21);
        assert_eq!(e.take_output().len(), 1);
    }

    #[test]
    fn tun_burst_preserves_sack_and_retries_full_output() {
        let (mut e, id, isn) = tun_established();
        for i in 1..=3 {
            e.input(
                &client_packet(
                    1001 + i * 100,
                    isn.wrapping_add(1),
                    FLAG_ACK,
                    65535,
                    &[],
                    &[7; 100],
                    0,
                ),
                20,
            );
            let out = e.take_output();
            assert_eq!(out.len(), 1);
            let seg = parse_segment(&out[0]).unwrap();
            assert_eq!(seg.ack, 1001);
            assert_eq!(seg.sack_blocks, vec![(1101, 1101 + i * 100)]);
        }
        assert_eq!(e.conns[&id].rx_ooo_len, 300);
        assert!(e.push_out(vec![0; e.output_capacity_bytes()]));
        e.input(
            &client_packet(
                1001,
                isn.wrapping_add(1),
                FLAG_ACK,
                65535,
                &[],
                &[9; 100],
                0,
            ),
            21,
        );
        assert_eq!(e.stats().out_dropped, 1);
        e.take_output();
        assert_eq!(e.next_deadline_ms(), Some(21 + DELAYED_ACK_MS));
        e.poll(21 + DELAYED_ACK_MS);
        let out = e.take_output();
        assert_eq!(parse_segment(&out[0]).unwrap().ack, 1401);
        assert_eq!(e.read(id, 400, 50), [vec![9; 100], vec![7; 300]].concat());
    }

    #[test]
    fn tun_scaled_zero_reopens_only_with_consumed_credit() {
        let (mut e, id, isn) = tun_established();
        e.conns.get_mut(&id).unwrap().published_edge = 65536;
        e.input(
            &client_packet(
                1001,
                isn.wrapping_add(1),
                FLAG_ACK,
                65535,
                &[],
                &[2; 65500 - 40],
                0,
            ),
            20,
        );
        let out = e.take_output();
        assert_eq!(parse_segment(&out[0]).unwrap().window, 0);
        assert!(e.read_payload_batch(id, 1024, 0, 20).is_empty());
        assert_eq!(e.conns[&id].rx_consumed, 0);
        assert_eq!(e.stats().zero_window_acks, 1);
        // 76 raw bytes remained. 51 more still round to zero.
        assert_eq!(e.read_payload_batch(id, 51, 1, 21)[0].len(), 51);
        assert!(e.take_output().is_empty());
        assert_eq!(e.read_payload_batch(id, 1, 1, 22)[0].len(), 1);
        let out = e.take_output();
        assert_eq!(parse_segment(&out[0]).unwrap().window, 1);
        assert_eq!(e.conns[&id].rx_consumed, 52);
        assert_eq!(e.stats().window_update_acks, 1);
    }

    #[test]
    fn tun_four_drains_publish_one_final_window_and_keep_tail_deadline() {
        let (mut e, id, isn) = tun_established();
        e.set_read_buffer(id, 1 << 20);
        let mut seq = 1001;
        let ack = isn.wrapping_add(1);
        for _ in 0..8 {
            e.input_owned(
                client_packet(seq, ack, FLAG_ACK, 65535, &[], &[7; 32768], 0),
                20,
            );
            seq += 32768;
        }
        for _ in 0..4 {
            assert_eq!(e.read_payload_batch(id, 65536, 64, 20).len(), 2);
            assert_eq!(e.output_len(), 0);
        }
        e.poll(20);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let seg = parse_segment(&out[0]).unwrap();
        assert_eq!(seg.ack, seq);
        assert_eq!(seg.window as u64 * 128, e.receive_capacity(id));
        assert_eq!(e.stats().window_update_acks, 1);
        // Once past startup, a second small packet cannot extend
        // the deadline of the first, even when both are drained.
        for now in [21, 39] {
            e.input(&client_packet(seq, ack, FLAG_ACK, 65535, &[], b"x", 0), now);
            seq += 1;
            assert_eq!(e.read(id, 1, now), b"x");
            assert_eq!(e.next_deadline_ms(), Some(21 + DELAYED_ACK_MS));
        }
        e.poll(21 + DELAYED_ACK_MS - 1);
        assert!(e.take_output().is_empty());
        e.poll(21 + DELAYED_ACK_MS);
        assert_eq!(parse_segment(&e.take_output()[0]).unwrap().ack, seq);
        // A blocked bridge must not suppress a due cumulative ACK.
        e.input(
            &client_packet(seq, ack, FLAG_ACK, 65535, &[], &[8; 2896], 0),
            50,
        );
        assert_eq!(e.next_deadline_ms(), Some(50));
        e.poll(50);
        assert_eq!(parse_segment(&e.take_output()[0]).unwrap().ack, seq + 2896);
        assert_eq!(e.read_ready_len(id), 2896);
    }

    #[test]
    fn tun_window_only_credit_accumulates_without_delaying_data_ack() {
        let (mut e, id, isn) = tun_established();
        e.set_read_buffer(id, 256 * 1024);
        for i in 0..4 {
            e.input_owned(
                client_packet(
                    1001 + i * 16384,
                    isn.wrapping_add(1),
                    FLAG_ACK,
                    65535,
                    &[],
                    &[3; 16384],
                    0,
                ),
                20,
            );
        }
        // The bridge was full when the original data ACK went out.
        e.poll(20);
        let initial = e.take_output();
        assert_eq!(initial.len(), 1);
        let ack = parse_segment(&initial[0]).unwrap();
        assert_eq!(ack.ack, 1001 + 65536);
        assert_eq!(ack.window as usize * 128, 192 * 1024);
        for now in 21..=24 {
            assert_eq!(e.read_payload_batch(id, 16384, 1, now)[0].len(), 16384);
            e.poll(now);
            if now < 24 {
                assert_eq!(e.output_len(), 0);
            }
        }
        let updates = e.take_output();
        assert_eq!(updates.len(), 1);
        let update = parse_segment(&updates[0]).unwrap();
        assert_eq!(update.ack, ack.ack);
        assert_eq!(update.window as usize * 128, 256 * 1024);
        assert_eq!(e.stats().window_update_acks, 1);
        assert_eq!(e.next_deadline_ms(), None);
    }

    #[test]
    fn tun_rejected_piggyback_keeps_sequence_and_ack_until_retry() {
        for fin in [false, true] {
            let (mut e, id, isn) = tun_established();
            e.input(
                &client_packet(1001, isn.wrapping_add(1), FLAG_ACK, 65535, &[], b"x", 0),
                21,
            );
            // A nonempty queue with room for one byte cannot fit
            // even a header. No successful send, no RTO or ACK commit.
            assert!(e.push_out(vec![0; e.output_capacity_bytes() - 1]));
            if fin {
                e.close_write(id, 21);
            } else {
                assert_eq!(e.write(id, b"reply", 21), 5);
            }
            let c = &e.conns[&id];
            assert_eq!(c.tx_sent, 0);
            assert!(!c.fin_sent);
            assert_eq!(c.ack_pending, 1);
            assert_eq!(c.rto_deadline_ms, None);
            assert_eq!(e.take_output().len(), 1);
            assert_eq!(e.next_deadline_ms(), Some(0));
            e.poll(22);
            let out = e.take_output();
            assert_eq!(out.len(), 1);
            let seg = parse_segment(&out[0]).unwrap();
            assert_eq!(seg.ack, 1002);
            assert_eq!(seg.flags & FLAG_FIN != 0, fin);
            assert_eq!(seg.payload_len(), if fin { 0 } else { 5 });
            assert_eq!(e.conns[&id].ack_deadline_ms, None);
            assert_eq!(e.stats().acks_sent, 0);
        }
    }

    #[test]
    fn tun_chunk_limit_retains_fin_and_order_through_split_reads() {
        let (mut e, id, isn) = tun_established();
        let ack = isn.wrapping_add(1);
        for i in 0..65u8 {
            let flags = if i == 64 {
                FLAG_ACK | FLAG_FIN
            } else {
                FLAG_ACK
            };
            e.input_owned(
                client_packet(1001 + u32::from(i), ack, flags, 65535, &[], &[i], 0),
                20,
            );
        }
        let chunks = e.read_payload_batch(id, 65536, 64, 20);
        assert_eq!(chunks.len(), 64);
        assert!(chunks
            .iter()
            .enumerate()
            .all(|(i, chunk)| **chunk == [i as u8]));
        assert_eq!(e.read_ready_len(id), 1);
        assert!(!e.peer_eof(id));
        assert_eq!(e.read(id, 1, 21), [64]);
        assert!(e.peer_eof(id));
        assert_eq!(e.conns[&id].rx_consumed, 65);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_segment(&out[0]).unwrap().ack, 1067);
    }

    #[test]
    fn app_limited_ack_does_not_grow_cwnd() {
        let (mut e, id, isn) = established();
        let before = e.cwnd_bytes(id);
        // Two segments: flight never fills the initial
        // window and nothing is queued behind it.
        assert_eq!(e.write(id, &[7u8; 2896], 20), 2896);
        assert_eq!(e.take_output().len(), 2);
        let ack = client_packet(1001, isn + 1 + 2896, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 30);
        assert_eq!(
            e.cwnd_bytes(id),
            before,
            "app-limited ACK must not inflate cwnd"
        );
    }

    #[test]
    fn idle_restart_cuts_cwnd_and_pacing_bucket() {
        let (mut e, id, isn) = established();
        // Grow cwnd well past the initial window, then
        // drain the flight completely.
        assert_eq!(e.write(id, &[7u8; 29200], 20), 29200);
        e.take_output();
        let ack = client_packet(1001, isn + 1 + 14480, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 30);
        e.take_output();
        let ack = client_packet(1001, isn + 1 + 28960, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 40);
        e.take_output();
        let ack = client_packet(1001, isn + 1 + 29200, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 50);
        e.take_output();
        let grown = e.cwnd_bytes(id);
        let iw = 10 * 1448;
        assert!(grown > iw, "cwnd grew: {grown}");
        // Idle far past the RTO, then write again: cwnd
        // restarts at max(IW, cwnd/2), not the stale value.
        assert_eq!(e.write(id, &[7u8; 1448], 5000), 1448);
        let restarted = e.cwnd_bytes(id);
        assert!(
            restarted <= iw.max(grown / 2),
            "idle restart: {restarted} vs grown {grown}"
        );
    }

    #[test]
    fn ack_piggybacks_on_data_segment() {
        let (mut e, id, isn) = established();
        // Fill cwnd so data stays queued behind it.
        assert_eq!(e.write(id, &[7u8; 29200], 20), 29200);
        assert_eq!(e.take_output().len(), 10);
        // One segment that both ACKs the flight (opening
        // cwnd for the queued data) and carries 2 MSS of
        // data (crossing the delayed-ACK threshold): the
        // emitted data segments must carry the ACK, with
        // no pure ACK packet in front of them.
        let data = client_packet(
            1001,
            isn + 1 + 14480,
            FLAG_ACK | FLAG_PSH,
            65535,
            &[],
            &[9u8; 2896],
            0,
        );
        e.input(&data, 30);
        let out = e.take_output();
        assert!(!out.is_empty(), "queued data emitted");
        for packet in &out {
            let seg = parse_segment(packet).unwrap();
            assert!(seg.payload_len() > 0, "no pure ACK before data");
            assert_eq!(seg.ack, 1001 + 2896, "ACK piggybacked");
        }
    }

    #[test]
    fn tun_pacing_respects_a_sub_mss_peer_window() {
        let (mut e, id, isn) = tun_established();
        let base = isn.wrapping_add(1);
        // First ACK measures RTT and advertises one scaled window unit.
        e.write(id, b"r", 20);
        e.take_output();
        let ack = base.wrapping_add(1);
        e.input(&client_packet(1001, ack, FLAG_ACK, 1, &[], &[], 0), 30);
        let window = 1 << 7;
        let mss = e.mss(id);
        assert!(e.conns[&id].srtt_ms.is_some() && window < mss);
        e.write(id, &vec![7; 2 * mss], 31);
        // With enough tokens the window can make progress immediately.
        // The old check rearmed a 1 ms wake even with a full bucket.
        let out = e.take_output();
        assert_eq!(out.len(), 1, "a narrow window must not stall the flow");
        assert_eq!(parse_segment(&out[0]).unwrap().payload_len(), window);
        assert_eq!(e.conns[&id].pacing_deadline_ms, None);
        assert!(e.next_deadline_ms().is_some_and(|due| due > 32));
        // A real zero window retains persist. A subsequent window update
        // must drain the rest without re-sending the first bytes.
        let ack = ack.wrapping_add(window as u32);
        e.input(&client_packet(1001, ack, FLAG_ACK, 0, &[], &[], 0), 33);
        assert!(e.take_output().is_empty());
        assert!(e.conns[&id].persist_deadline_ms.is_some());
        e.input(&client_packet(1001, ack, FLAG_ACK, 100, &[], &[], 0), 34);
        let out = e.take_output();
        assert_eq!(parse_segment(&out[0]).unwrap().seq, ack);
        // Nagle holds the short tail until this full segment is ACKed.
        assert_eq!(e.conns[&id].flight(), mss);
        let ack = ack.wrapping_add(mss as u32);
        e.input(&client_packet(1001, ack, FLAG_ACK, 100, &[], &[], 0), 35);
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let tail = parse_segment(&out[0]).unwrap();
        assert_eq!(tail.seq, ack);
        assert_eq!(tail.payload_len(), mss - window);
    }

    #[test]
    fn tun_pacing_waits_only_for_tokens_the_window_can_use() {
        let (mut e, id, _) = tun_established();
        let mss = e.mss(id);
        let c = e.conns.get_mut(&id).unwrap();
        c.cong.cwnd = (10 * mss) as f64;
        c.srtt_ms = Some(100.0);
        c.cong.pacing_tokens = 0.0;
        c.cong.pacing_last_us = 20_000;
        c.peer_wnd = 64;
        e.write(id, &vec![1; mss], 20);
        assert!(e.take_output().is_empty());
        assert_eq!(e.next_deadline_ms(), Some(21));
        e.poll(21);
        assert_eq!(e.conns[&id].flight(), 64);
        assert_eq!(e.conns[&id].pacing_deadline_ms, None);
        assert!(e.next_deadline_ms().is_some_and(|due| due > 22));
    }

    #[test]
    fn tun_pacing_grants_only_elapsed_credit_within_a_tick() {
        let (mut e, id, _) = tun_established();
        let mss = e.mss(id);
        let c = e.conns.get_mut(&id).unwrap();
        c.cong.cwnd = (10 * mss) as f64;
        c.srtt_ms = Some(1.0);
        c.cong.pacing_last_us = 11_000;
        c.cong.pacing_tokens = 0.0;
        e.set_pacing_clock(std::time::Duration::from_micros(11_100));
        assert_eq!(e.write(id, &vec![0; 6 * mss], 11), 6 * mss);
        assert_eq!(e.take_output().len(), 1);
        e.poll(11);
        assert!(e.take_output().is_empty());
        e.set_pacing_clock(std::time::Duration::from_micros(11_300));
        e.poll(11);
        assert_eq!(e.take_output().len(), 2);
        assert_eq!(e.conns[&id].flight(), 3 * mss);
    }

    #[test]
    fn adopted_transmit_ranges_survive_compaction_and_repair() {
        let mut store = TransmitStore::default();
        let first = vec![1; 65536];
        let ptr = first.as_ptr();
        store.push(Cow::Owned(first));
        assert_eq!(store.runs[0].1.as_ptr(), ptr);
        store.push(Cow::Owned(vec![2; 65536]));
        store.push(Cow::Borrowed(&[3; 19]));
        store.retire(65533);
        let mut out = Vec::new();
        store.append_range(0, 7, &mut out);
        assert_eq!(out, [1, 1, 1, 2, 2, 2, 2]);
        store.retire(3);
        assert_eq!(store.runs.len(), 2);
        out.clear();
        store.append_range(65534, 5, &mut out);
        assert_eq!(out, [2, 2, 3, 3, 3]);
        store.retire(store.len());
        assert!(store.runs.is_empty());
        for _ in 0..1000 {
            store.push(Cow::Borrowed(b"x"));
        }
        assert_eq!(store.runs.len(), 1);
    }

    #[test]
    fn checksum_carries_across_blocks_and_odd_parts() {
        for n in [0, 1, 15, 20, 1501, 65535, 65536, 65537, 196615] {
            let mut data = vec![0xffu8; n];
            for i in (0..n).step_by(257) {
                data[i] = i as u8;
            }
            let mut sum = 0u64;
            for pair in data.chunks(2) {
                sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u64;
            }
            while sum > 65535 {
                sum = (sum & 65535) + (sum >> 16);
            }
            for k in [0, 1, 7, 65535, 65536, n] {
                let (a, b) = data.split_at(k.min(n));
                assert_eq!(checksum_parts(&[a, &[], b]), !(sum as u16));
            }
        }
    }

    #[test]
    fn tun_upload_keeps_window_and_falls_back_for_control() {
        let (mut e, id, isn) = tun_established();
        let ack = isn.wrapping_add(1);
        let data = vec![0x71; 1448];
        let p = client_packet(1001, ack, FLAG_PSH | FLAG_ACK, 17, &[], &data, 0);
        e.input_owned(p.clone(), 11);
        assert_eq!(e.read_ready_len(id), data.len());
        assert_eq!(e.conns[&id].peer_wnd, 17 << 7);
        assert_eq!(e.conns[&id].ack_pending, data.len());
        assert_eq!(e.output_len(), 0);
        e.input_owned(p, 12);
        assert_eq!(e.read_ready_len(id), data.len());
        assert_eq!(e.take_output().len(), 1);
        let next = 1001 + data.len() as u32;
        let p = client_packet(next, ack, FLAG_ACK, 0, &[], b"x", 3);
        e.input_owned(p, 13);
        assert_eq!(e.stats().ecn_ce_received, 1);
        assert_eq!(e.conns[&id].peer_wnd, 0);
        assert_eq!(e.read(id, 4096, 14), [data.as_slice(), b"x"].concat());
        let fin = client_packet(next + 1, ack, FLAG_FIN | FLAG_ACK, 7, &[], &[], 0);
        e.input_owned(fin, 15);
        assert!(e.peer_eof(id));
    }

    #[test]
    fn checksum_parts_matches_concatenation() {
        let data: Vec<u8> = (0..5001u32).map(|i| (i * 37 % 251) as u8).collect();
        let whole = checksum(&data);
        for split in [0usize, 1, 2, 3, 12, 40, 1447, 5000, 5001] {
            assert_eq!(
                checksum_parts(&[&data[..split], &data[split..]]),
                whole,
                "split at {split}"
            );
        }
        assert_eq!(
            checksum_parts(&[&data[..1], &[], &data[1..3], &data[3..]]),
            whole
        );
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
                acked += seg.payload_len() as u32;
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
        assert_eq!(seg.payload(&out[0]), b"tail");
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
                received.insert(off as u32, seg.payload_len());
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
    fn out_of_window_fin_does_not_close_or_truncate_flow() {
        let (mut e, id, isn) = established();
        let far = client_packet(
            1001,
            isn.wrapping_add(65537),
            FLAG_FIN | FLAG_ACK,
            65535,
            &[],
            &[],
            0,
        );
        e.input(&far, 20);
        assert_eq!(e.state(id), Some(TcpState::Established));
        assert!(!e.peer_eof(id));

        let fin = client_packet(1001, isn + 1, FLAG_FIN | FLAG_ACK, 65535, &[], &[], 0);
        e.input(&fin, 30);
        assert_eq!(e.state(id), Some(TcpState::CloseWait));
        assert!(e.peer_eof(id));
    }

    #[test]
    fn ack_beyond_sent_tail_does_not_deliver_payload_or_fin() {
        let (mut e, id, isn) = established();
        for (i, ack) in [isn.wrapping_add(2), isn.wrapping_add(1)]
            .into_iter()
            .enumerate()
        {
            let packet = client_packet(1001, ack, FLAG_ACK | FLAG_FIN, 65535, &[], b"data", 0);
            e.input(&packet, 20 + i as u64);
            let conn = &e.conns[&id];
            if i == 0 {
                assert_eq!(conn.rcv_nxt, 0);
                assert_eq!(conn.rx_ready_len, 0);
                assert_eq!(conn.peer_fin, None);
            } else {
                assert_eq!(conn.rx_ready_len, 4);
                assert_eq!(conn.peer_fin, Some(4));
                assert_eq!(conn.state, TcpState::CloseWait);
            }
        }
    }

    #[test]
    fn fin_at_receive_right_edge_is_not_remembered() {
        let (mut e, id, isn) = established();
        let edge = e.conns[&id].published_edge as u32;
        assert!(edge > 1);
        for offset in [edge, edge + 1] {
            let fin = client_packet(
                1001u32.wrapping_add(offset),
                isn.wrapping_add(1),
                FLAG_FIN | FLAG_ACK,
                65535,
                &[],
                &[],
                0,
            );
            e.input(&fin, 20);
            assert_eq!(e.conns[&id].peer_fin, None);
            assert_eq!(e.state(id), Some(TcpState::Established));
            assert!(!e.peer_eof(id));
        }
        let inside = client_packet(
            1001u32.wrapping_add(edge - 1),
            isn.wrapping_add(1),
            FLAG_FIN | FLAG_ACK,
            65535,
            &[],
            &[],
            0,
        );
        e.input(&inside, 30);
        assert_eq!(e.conns[&id].peer_fin, Some(i64::from(edge - 1)));
        assert!(!e.peer_eof(id));
    }

    #[test]
    fn abort_established_flow_emits_acknowledged_rst() {
        let (mut e, id, _) = established();
        e.abort(id, 20);
        let output = e.take_output();
        assert_eq!(output.len(), 1);
        let segment = parse_segment(&output[0]).expect("RST segment");
        assert_eq!(segment.flags & (FLAG_RST | FLAG_ACK), FLAG_RST | FLAG_ACK);
        assert_ne!(segment.ack, 0);
        assert_eq!(segment.ack, 1001);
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
    fn drained_persist_does_not_keep_waking_idle_stack() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        e.input(&client_packet(1001, base, FLAG_ACK, 0, &[], &[], 0), 20);
        e.take_output();
        assert_eq!(e.write(id, &[1], 21), 1);
        let first = e.next_deadline_ms().expect("persist armed");
        e.poll(first);
        assert_eq!(e.take_output().len(), 1);
        // ACK the last probe, still advertising zero. There is no
        // outstanding or unsent byte. No due deadline may recur.
        e.input(
            &client_packet(1001, base.wrapping_add(1), FLAG_ACK, 0, &[], &[], 0),
            first + 1,
        );
        let later = first + 5_000;
        e.poll(later);
        assert!(e.next_deadline_ms().is_none_or(|d| d > later));
        // A later write still allows a probe and a window update still
        // sends the remaining data.
        e.take_output();
        assert_eq!(e.write(id, &[2, 3], later + 1), 2);
        let next = e.next_deadline_ms().unwrap().max(later + 1);
        e.poll(next);
        assert_eq!(e.take_output().len(), 1);
        e.input(
            &client_packet(1001, base.wrapping_add(2), FLAG_ACK, 65535, &[], &[], 0),
            next + 1,
        );
        assert!(!e.take_output().is_empty());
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
        assert_eq!(parse_segment(&out[0]).unwrap().payload_len(), 1);
        // Window opens: rest flows.
        let open = client_packet(1001, isn + 2, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&open, 2100);
        let out = e.take_output();
        assert!(!out.is_empty());
        let total: usize = out
            .iter()
            .map(|p| parse_segment(p).unwrap().payload_len())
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
    fn download_ordered_ack_retires_prefix_without_losing_rack_evidence() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let m = 1448u32;
        for t in [20, 21, 22] {
            e.write(id, &[1; 1448], t);
            e.take_output();
        }
        e.input(
            &client_packet(1001, base + m, FLAG_ACK, 65535, &[], &[], 0),
            25,
        );
        let c = &e.conns[&id];
        assert_eq!(c.tx_segments.len(), 2);
        assert_eq!(c.rack_delivered_ms, Some(20));
        assert_eq!(c.rack_deadline_ms, None);
        // A new SACK must still arm RACK for the missing second segment.
        let opt = sack_options(&[(base + 2 * m, base + 3 * m)]);
        e.input(
            &client_packet(1001, base + m, FLAG_ACK, 65535, &opt, &[], 0),
            26,
        );
        assert!(e.conns[&id].rack_deadline_ms.is_some());
        e.poll(35);
        assert_eq!(e.stats().rack_retransmits, 1);
        assert_ne!(e.conns[&id].rack_unordered_prefix, 0);
        e.input(
            &client_packet(1001, base + 3 * m, FLAG_ACK, 65535, &[], &[], 0),
            36,
        );
        assert_eq!(e.conns[&id].rack_unordered_prefix, 0);
        assert_eq!(e.conns[&id].rack_deadline_ms, None);
    }

    #[test]
    fn download_growing_sack_repairs_each_gap_once_and_keeps_timeout() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let m = 1448u32;
        e.write(id, &[1; 1448 * 10], 40);
        e.take_output();
        for j in 4..=8 {
            let opt = sack_options(&[(base + m, base + j * m)]);
            e.input(
                &client_packet(1001, base, FLAG_ACK, 65535, &opt, &[], 0),
                50 + j as u64,
            );
        }
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base);
        let opt = sack_options(&[(base + m, base + 8 * m), (base + 9 * m, base + 10 * m)]);
        e.input(
            &client_packet(1001, base, FLAG_ACK, 65535, &opt, &[], 0),
            60,
        );
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base + 8 * m);
        e.poll(1100);
        let retry = e.take_output();
        assert!(retry.iter().any(|p| parse_segment(p).unwrap().seq == base));
        assert_eq!(e.stats().rto_timeouts, 1);
    }

    #[test]
    fn download_sack_boundary_and_partial_ack_keep_the_repair_bounded() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let m = 1448u32;
        e.write(id, &[8; 1448 * 8], 40);
        e.take_output();
        // Both holes end inside an original MSS, and the second
        // must be retried when the cumulative ACK reaches it.
        let blocks = [
            (base + 300, base + 4 * m),
            (base + 4 * m + 200, base + 8 * m),
        ];
        e.input(
            &client_packet(1001, base, FLAG_ACK, 65535, &sack_options(&blocks), &[], 0),
            50,
        );
        let out = e.take_output();
        let sizes: Vec<_> = out
            .iter()
            .map(|p| parse_segment(p).unwrap().payload_len())
            .collect();
        assert_eq!(sizes, [300, 200]);
        e.input(
            &client_packet(
                1001,
                base + 4 * m,
                FLAG_ACK,
                65535,
                &sack_options(&blocks[1..]),
                &[],
                0,
            ),
            60,
        );
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        let retry = parse_segment(&out[0]).unwrap();
        assert_eq!((retry.seq, retry.payload_len()), (base + 4 * m, 200));
    }

    #[test]
    fn download_rejected_repair_does_not_mask_the_next_attempt() {
        let (mut e, id, _) = established();
        e.write(id, &[5; 1448], 40);
        e.take_output();
        let cap = e.output_capacity_bytes();
        assert!(e.push_out(vec![0; cap]));
        assert!(!e.retransmit_hole(id, 50));
        assert_eq!(e.stats().retransmits, 0);
        assert_eq!(e.conns[&id].rack_unordered_prefix, 0);
        assert_eq!(e.conns[&id].tx_segments.len(), 1);
        e.take_output();
        assert!(e.retransmit_hole(id, 51));
        assert_eq!(e.stats().retransmits, 1);
    }

    #[test]
    fn download_same_ack_rack_and_fast_do_not_double_send() {
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let m = 1448u32;
        e.write(id, &[2; 1448], 40);
        e.write(id, &[3; 1448 * 4], 140);
        e.take_output();
        let opt = sack_options(&[(base + m, base + 5 * m)]);
        e.input(
            &client_packet(1001, base, FLAG_ACK, 65535, &opt, &[], 0),
            150,
        );
        let out = e.take_output();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base);
        assert_eq!(e.stats().retransmits, 1);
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
    fn tlp_probe_wakeup_before_rto_and_rearm_on_send() {
        // Tail loss: probe must wake the caller at the probe
        // deadline (max(2*srtt, 50ms) after last send/ACK),
        // not sleep through to the RTO floor (300ms) where
        // cwnd collapses first. Sending new data re-arms it.
        let (mut e, id, isn) = established();
        let base = isn.wrapping_add(1);
        let mss = 1448usize;
        e.write(id, &vec![1u8; mss * 2], 20);
        assert_eq!(e.take_output().len(), 2);
        let ack = client_packet(1001, base + 2 * mss as u32, FLAG_ACK, 65535, &[], &[], 0);
        e.input(&ack, 30); // srtt = 10ms
        e.write(id, &vec![2u8; mss], 40); // unacked tail
        assert_eq!(e.take_output().len(), 1);
        assert_eq!(e.next_deadline_ms(), Some(90), "TLP wakeup, not RTO");
        e.poll(89);
        assert!(e.take_output().is_empty(), "probe not early");
        e.poll(90);
        let out = e.take_output();
        assert_eq!(out.len(), 1, "one tail probe segment");
        assert_eq!(parse_segment(&out[0]).unwrap().seq, base + 2 * mss as u32);
        assert_eq!(e.stats().rto_timeouts, 0);
        // New data after the probe (no ACK advance) re-arms.
        e.write(id, &vec![3u8; mss], 100);
        assert_eq!(e.take_output().len(), 1);
        assert_eq!(e.next_deadline_ms(), Some(150), "re-armed on send");
        e.poll(150);
        assert_eq!(e.take_output().len(), 1, "second tail probe");
        assert_eq!(e.stats().rto_timeouts, 0);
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
    fn p1_f02_ipv6_ecn_is_independent_of_flow_label() {
        let mut packet = vec![0; 60];
        packet[0] = 0x6f;
        packet[4..6].copy_from_slice(&20u16.to_be_bytes());
        packet[6] = PROTO_TCP;
        packet[52] = 5 << 4;
        for ecn in 0..4 {
            for label in 0..4 {
                packet[1] = 0xcf | (ecn << 4);
                packet[2] = label << 6;
                assert_eq!(parse_segment(&packet).unwrap().ecn, ecn);
            }
        }
    }

    #[test]
    fn p1_f02_ipv6_ce_reaches_the_ack_path() {
        let a = ("2001:db8::1".parse().unwrap(), 8000);
        let b = ("2001:db8::2".parse().unwrap(), 443);
        let (mut tx, mut rx) = (engine(), engine());
        let id = tx.connect(a, b, 0).unwrap();
        rx.accept_syn(&tx.take_output()[0], 1).unwrap();
        tx.input(&rx.take_output()[0], 2);
        rx.input(&tx.take_output()[0], 3);
        tx.write(id, b"data", 4);
        let mut packet = tx.take_output().remove(0);
        packet[1] |= 0x30; // CE in Traffic Class, flow label unchanged.
        rx.input(&packet, 5);
        assert_eq!(rx.stats().ecn_ce_received, 1);
        assert!(rx
            .take_output()
            .iter()
            .any(|ack| parse_segment(ack).unwrap().flags & FLAG_ECE != 0));
    }

    #[test]
    fn p2_f05_replaced_syn_establishes_once_on_ack() {
        let mut e = engine();
        let client = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);
        let server = (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443);
        let segment = |seq, ack, flags| packet(client, server, seq, ack, flags, 4096, &[], &[], 0);
        let old = e.accept_syn(&segment(10, 0, FLAG_SYN), 0).unwrap();
        e.take_output();
        let replacement = segment(20, 0, FLAG_SYN);
        e.input(&replacement, 1);
        let id = e.index[&(client, server)];
        assert_ne!(old, id);
        assert_eq!(e.state(old), None);
        assert_eq!(e.state(id), Some(TcpState::SynReceived));
        let syn_ack = parse_segment(&e.take_output()[0]).unwrap();
        assert_eq!(syn_ack.ack, 21);
        let before = e.take_events();
        e.input(&replacement, 2);
        assert_eq!(parse_segment(&e.take_output()[0]).unwrap().seq, syn_ack.seq);
        assert!(e.take_events().is_empty());
        let ack = segment(21, syn_ack.seq.wrapping_add(1), FLAG_ACK);
        e.input(&ack, 3);
        e.input(&ack, 4);
        assert_eq!(e.state(id), Some(TcpState::Established));
        let after = e.take_events();
        assert_eq!(
            (before, after),
            (vec![TcpEvent::Reset(old)], vec![TcpEvent::Established(id)])
        );
    }

    #[test]
    fn p2_f09_only_confirmed_syn_can_retransmit_or_establish() {
        let mut e = engine();
        let client = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);
        let server = (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443);
        let syn = packet(client, server, 100, 0, FLAG_SYN, 4096, &[], b"early", 0);
        let old_syn = packet(client, server, 99, 0, FLAG_SYN, 4096, &[], &[], 0);
        let old = e.reserve_syn(&old_syn, 0).unwrap();
        let id = e.reserve_syn(&syn, 1).unwrap();
        assert_ne!(id, old);
        assert_eq!(e.take_events(), [TcpEvent::Reset(old)]);
        e.confirm_syn(old, 1);
        assert_eq!(e.flow_count(), 1);
        assert_eq!(e.next_deadline_ms(), None);
        let ack = packet(
            client,
            server,
            106,
            e.conns[&id].send_isn.wrapping_add(1),
            FLAG_ACK,
            4096,
            &[],
            &[],
            0,
        );
        e.input(&syn, 2);
        e.input(&ack, 3);
        e.poll(5000);
        assert!(e.take_output().is_empty());
        assert!(e.take_events().is_empty());
        e.confirm_syn(id, 5000);
        e.confirm_syn(id, 5001);
        assert_eq!(e.take_output().len(), 1);
        assert_eq!(e.next_deadline_ms(), Some(5000 + SYNACK_RETRANSMIT_MS));
        e.poll(5000 + SYNACK_RETRANSMIT_MS);
        assert_eq!(e.take_output().len(), 1);
        e.input(&ack, 6000);
        assert_eq!(e.take_events(), [TcpEvent::Established(id)]);
        assert_eq!(e.read(id, 32, 6001), b"early");
        e.forget(id);
        let id = e.reserve_syn(&syn, 7000).unwrap();
        e.input(
            &packet(client, server, 106, 0, FLAG_RST, 0, &[], &[], 0),
            7001,
        );
        e.confirm_syn(id, 7002);
        assert!(e.is_reset(id));
        assert!(e.take_output().is_empty());
    }

    #[test]
    fn p1_f04_repeated_and_crossed_syn_ack_keep_raw_window() {
        for crossed in [false, true] {
            let mut e = engine();
            let id = e.connect(CLIENT, SERVER, 0).unwrap();
            let ack = parse_segment(&e.take_output()[0])
                .unwrap()
                .seq
                .wrapping_add(1);
            let opts = syn_options(1460, Some(7), false, false);
            if crossed {
                e.input(&server_packet(100, 0, FLAG_SYN, 9, &opts, &[], 0), 1);
                assert_eq!(e.state(id), Some(TcpState::SynReceived));
                let reply = e.take_output();
                assert_eq!(parse_segment(&reply[0]).unwrap().window, u16::MAX);
            }
            let reply = server_packet(100, ack, FLAG_SYN | FLAG_ACK, 17, &opts, &[], 0);
            e.input(&reply, 2);
            assert_eq!(e.state(id), Some(TcpState::Established));
            assert_eq!(e.conns[&id].peer_wnd, 17);
            e.input(&reply, 3);
            assert_eq!(e.conns[&id].peer_wnd, 17);
            e.input(&server_packet(101, ack, FLAG_ACK, 19, &[], &[], 0), 4);
            assert_eq!(e.conns[&id].peer_wnd, 19 << 7);
            e.input(&reply, 5);
            assert_eq!(e.conns[&id].peer_wnd, 19 << 7);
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
