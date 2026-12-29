//! Split from `tcp_engine.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) fn conn_fin_unacked(engine: &TcpEngine, id: ConnId) -> bool {
    engine
        .conns
        .get(&id)
        .map(|c| c.fin_sent && !c.fin_acked && c.flight() == 0)
        .unwrap_or(false)
}

pub(crate) fn ack_threshold(conn: &Conn) -> usize {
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
pub(crate) fn rack_detect(conn: &mut Conn, now_ms: u64, force: bool) -> Vec<(usize, usize)> {
    // Cumulative ACKs retire the front in amortized constant time per
    // original segment. Account for their send times even after compaction.
    while let Some(&(_, end, sent_ms, _)) = conn.tx_segments.front() {
        if end > conn.tx_una {
            break;
        }
        conn.rack_delivered_ms = Some(conn.rack_delivered_ms.unwrap_or(0).max(sent_ms));
        conn.tx_segments.pop_front();
        conn.rack_unordered_prefix = conn.rack_unordered_prefix.saturating_sub(1);
    }
    // No SACK, no retry record behind an unacked segment, and every
    // remaining send is at least as recent as the delivery clock. No
    // packet can be lost by RACK's strict send-time rule in this case.
    if conn.sacked.is_empty()
        && conn.rack_unordered_prefix == 0
        && conn
            .tx_segments
            .front()
            .is_none_or(|&(_, _, ms, _)| ms >= conn.rack_delivered_ms.unwrap_or(0))
    {
        conn.rack_deadline_ms = None;
        return Vec::new();
    }
    // Retransmits may be ACKed behind a hole. Keep the full evidence
    // path, including newer copies of an earlier sequence number.
    for &(start, end, sent_ms, _) in &conn.tx_segments {
        if end <= conn.tx_una
            || conn
                .sacked
                .iter()
                .any(|&(a, b)| a <= start as i64 && end as i64 <= b)
        {
            conn.rack_delivered_ms = Some(conn.rack_delivered_ms.unwrap_or(0).max(sent_ms));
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
    let mut lost = Vec::new();
    let mut pending = false;
    let mut inspect = |start: usize, end: usize, sent_ms: u64| {
        if sent_ms >= delivered_ms || start < conn.tx_una || end > conn.tx_sent {
            return;
        }
        if conn
            .sacked
            .iter()
            .any(|&(a, b)| (start as i64) < b && a < end as i64)
        {
            return;
        }
        if force || (sent_ms as f64) + reo_ms < delivered_ms as f64 {
            lost.push((start, end));
        } else {
            pending = true;
        }
    };
    if conn.rack_unordered_prefix == 0 {
        // First sends already have unique, increasing offsets. Once
        // their times catch up with the delivery clock, no later entry
        // can qualify, even on the RACK timer.
        for &(start, end, sent_ms, _) in &conn.tx_segments {
            if sent_ms >= delivered_ms {
                break;
            }
            inspect(start, end, sent_ms);
        }
    } else {
        // Select the newest copy before comparing to the delivery clock.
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
        for (start, (end, sent_ms)) in latest {
            inspect(start, end, sent_ms);
        }
    }
    conn.rack_deadline_ms = if pending && lost.is_empty() {
        Some(now_ms + reo_ms.ceil() as u64)
    } else {
        None
    };
    lost
}

pub(crate) fn update_rtt(conn: &mut Conn, sample_ms: f64) {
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
pub(crate) fn insert_range(ranges: &mut Vec<(i64, i64)>, new: (i64, i64)) -> usize {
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

pub(crate) fn insert_ooo(conn: &mut Conn, start: i64, data: &[u8]) {
    // Loss in a device burst often leaves a long consecutive tail
    // beyond the first gap. Extend it amortized-linearly. Overlaps
    // and gap bridging still use the general merge below.
    if let Some(mut tail) = conn.rx_ooo.last_entry() {
        if *tail.key() + tail.get().len() as i64 == start {
            tail.get_mut().extend_from_slice(data);
            conn.rx_ooo_len += data.len();
            return;
        }
    }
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
