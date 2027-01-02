//! Synthetic TCP packets only. No socket, wall clock or external peer.
use super::*;

const APP: (IpAddr, u16) = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);
const REMOTE: (IpAddr, u16) = (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 443);
const MSS: usize = 1320;
const WINDOW: usize = 4 * MSS;
const RAW: u16 = (WINDOW >> 3) as u16;

fn android() -> TcpEngine {
    let mut tcp = TcpEngine::new(TcpEngineConfig {
        mtu: MSS + 40,
        profile: BufferProfile::Android,
        ..Default::default()
    });
    tcp.enable_burst_acks();
    tcp
}

fn ack(port: u16, seq: u32, window: u16) -> Vec<u8> {
    packet(
        (APP.0, port),
        REMOTE,
        1001,
        seq,
        FLAG_ACK,
        window,
        &[],
        &[],
        0,
    )
}

fn open(tcp: &mut TcpEngine, port: u16, window: u16) -> (ConnId, u32) {
    let syn = packet(
        (APP.0, port),
        REMOTE,
        1000,
        0,
        FLAG_SYN,
        window,
        &syn_options(1460, Some(3), false, false),
        &[],
        0,
    );
    let id = tcp.accept_syn(&syn, 0).unwrap();
    let synack = parse_segment(&tcp.take_output()[0]).unwrap();
    assert_eq!(synack.mss, Some(MSS as u16));
    assert_eq!(tcp.conns[&id].peer_wnd, u64::from(window));
    let base = synack.seq.wrapping_add(1);
    tcp.input(&ack(port, base, window), 10);
    assert_eq!(tcp.state(id), Some(TcpState::Established));
    assert_eq!(tcp.mss(id), MSS);
    assert_eq!(tcp.conns[&id].peer_wnd, u64::from(window) << 3);
    (id, base)
}

// One full window is already in flight. First open its right edge 12 bytes
// at a time. Either keep that external drive fixed, or let each subsequent
// data packet clock exactly one ACK (including the last short tail).
fn download(feedback: bool) {
    const TOTAL: usize = 1 << 20;
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write_owned(id, vec![7; TOTAL], 20).unwrap();
    let mut sent = 0;
    let mut acked = 0;
    let mut lengths = Vec::new();
    let mut next = WINDOW / MSS;
    let mut acks = 0;
    loop {
        for pkt in tcp.take_output() {
            let seg = parse_segment(&pkt).unwrap();
            assert_eq!(seg.seq, base.wrapping_add(sent as u32));
            let n = seg.payload_len();
            assert!((1..=MSS).contains(&n));
            assert_eq!(pkt.len(), n + 40);
            sent += n;
            lengths.push(n);
        }
        if acked == TOTAL {
            break;
        }
        let step = if feedback && acked >= WINDOW {
            let n = lengths[next];
            next += 1;
            n
        } else {
            12.min(TOTAL - acked)
        };
        assert!(acked + step <= sent);
        if acks == 0 {
            let c = &tcp.conns[&id];
            assert_eq!(c.flight(), WINDOW);
            let after = c.flight() - step;
            let cwnd_room = c.cong.cwnd as usize - after;
            let peer_room = c.peer_wnd as usize - after;
            assert_eq!((cwnd_room, peer_room), (7932, 12));
            assert!(c.cong.pacing_tokens >= MSS as f64);
            eprintln!(
                "mss={MSS} flight={} cwnd_room={cwnd_room} peer_room={peer_room} tokens={}",
                c.flight(),
                c.cong.pacing_tokens
            );
        }
        acked += step;
        acks += 1;
        let us = 20_000 + acked as u64 * 1000 / 900;
        tcp.set_pacing_clock(std::time::Duration::from_micros(us));
        tcp.input_owned(ack(APP.1, base.wrapping_add(acked as u32), RAW), us / 1000);
        let c = &tcp.conns[&id];
        assert!(c.flight() <= WINDOW);
        if acks == 1 {
            assert_eq!(c.tx_una, 12);
            assert_eq!(c.peer_wnd, WINDOW as u64);
            assert_eq!(c.cong.cwnd as usize, 10 * MSS);
        }
    }
    assert_eq!(sent, TOTAL);
    assert_eq!(tcp.stats().retransmits, 0);
    assert_eq!(tcp.stats().bytes_sent, TOTAL as u64);
    let full = lengths.iter().filter(|&&n| n == MSS).count();
    let tiny = lengths.iter().filter(|&&n| n == 12).count();
    eprintln!(
        "feedback={feedback} bytes={sent} packets={} full={full} tiny={tiny} other={} last={} acks={acks}",
        lengths.len(), lengths.len() - full - tiny, lengths.last().unwrap()
    );
    assert_eq!(full, TOTAL / MSS);
    assert_eq!(tiny, 0);
    assert_eq!(lengths.len(), TOTAL.div_ceil(MSS));
    assert_eq!(lengths.last(), Some(&(TOTAL % MSS)));
    if feedback {
        assert_eq!(acks, WINDOW / 12 + (TOTAL - WINDOW).div_ceil(MSS));
    }
}

#[test]
fn download_fixed_12_byte_acks() {
    download(false);
}

#[test]
fn download_packet_feedback() {
    download(true);
}

fn take_data(tcp: &mut TcpEngine, seq: u32, bytes: usize) {
    let out = tcp.take_output();
    assert_eq!(out.len(), 1);
    let seg = parse_segment(&out[0]).unwrap();
    assert_eq!((seg.seq, seg.payload_len()), (seq, bytes));
    assert_ne!(seg.flags & FLAG_PSH, 0);
}

#[test]
fn unacked_tail_waits_unless_explicitly_pushed_or_closed() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    assert_eq!(tcp.write(id, b"a", 20), 1);
    take_data(&mut tcp, base, 1);
    tcp.write(id, b"bc", 21);
    assert!(tcp.take_output().is_empty());
    tcp.flush(id, 22);
    take_data(&mut tcp, base.wrapping_add(1), 2);
    tcp.write(id, b"d", 23);
    assert!(tcp.take_output().is_empty());
    tcp.close_write(id, 24);
    let out = tcp.take_output();
    assert_eq!(out.len(), 2);
    let data = parse_segment(&out[0]).unwrap();
    let fin = parse_segment(&out[1]).unwrap();
    assert_eq!((data.seq, data.payload_len()), (base.wrapping_add(3), 1));
    assert_eq!(fin.seq, base.wrapping_add(4));
    assert_ne!(fin.flags & FLAG_FIN, 0);
    assert_eq!(tcp.conns[&id].small_segment_deadline_ms, None);
}

#[test]
fn push_survives_a_closed_window_and_does_not_disable_nagle() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write(id, b"a", 20);
    take_data(&mut tcp, base, 1);
    tcp.input(&ack(APP.1, base, 0), 21);
    tcp.write(id, b"bc", 22);
    tcp.flush(id, 23);
    assert!(tcp.take_output().is_empty());
    tcp.input(&ack(APP.1, base, 1), 24);
    take_data(&mut tcp, base.wrapping_add(1), 2);
    tcp.write(id, b"d", 25);
    assert!(tcp.take_output().is_empty());
    tcp.set_nodelay(id, true);
    tcp.write(id, b"e", 26);
    take_data(&mut tcp, base.wrapping_add(3), 2);
    assert_eq!(tcp.conns[&id].small_segment_deadline_ms, None);
}

#[test]
fn cwnd_limited_backlog_waits_for_credit() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, u16::MAX);
    tcp.write(id, &[7; 12 * MSS], 20);
    assert_eq!(tcp.take_output().len(), 10);
    tcp.input(&ack(APP.1, base.wrapping_add(12), u16::MAX), 21);
    let c = &tcp.conns[&id];
    assert_eq!(c.cong.cwnd as usize - c.flight(), 24); // ACK + slow start
    assert!(c.peer_wnd as usize - c.flight() > MSS);
    assert!(tcp.take_output().is_empty());
    tcp.input(&ack(APP.1, base.wrapping_add(660), u16::MAX), 22);
    take_data(&mut tcp, base.wrapping_add(10 * MSS as u32), MSS);
}

#[test]
fn window_update_releases_a_full_segment_and_zero_cancels_the_wait() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write(id, &[7; WINDOW + 2 * MSS], 20);
    assert_eq!(tcp.take_output().len(), 4);
    tcp.input(&ack(APP.1, base, RAW + 1), 21);
    assert!(tcp.take_output().is_empty());
    assert_eq!(tcp.next_deadline_ms(), Some(61));
    tcp.input(&ack(APP.1, base, 0), 22);
    assert_eq!(tcp.conns[&id].small_segment_deadline_ms, None);
    assert!(tcp.conns[&id].persist_deadline_ms.is_some());
    tcp.input(&ack(APP.1, base, RAW + 1), 23);
    assert_eq!(tcp.next_deadline_ms(), Some(63));
    tcp.input(&ack(APP.1, base, RAW + (MSS >> 3) as u16), 24);
    take_data(&mut tcp, base.wrapping_add(WINDOW as u32), MSS);
    assert_eq!(tcp.conns[&id].small_segment_deadline_ms, None);
}

#[test]
fn short_retransmit_bypasses_a_held_write() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write(id, b"first", 20);
    take_data(&mut tcp, base, 5);
    tcp.write(id, b"next", 21);
    assert!(tcp.retransmit_hole(id, 22));
    take_data(&mut tcp, base, 5);
    assert_eq!(tcp.stats().retransmits, 1);
    assert_eq!(tcp.conns[&id].flight(), 5);
    tcp.input(&ack(APP.1, base.wrapping_add(5), RAW), 23);
    take_data(&mut tcp, base.wrapping_add(5), 4);
}

#[test]
fn expired_hold_waits_for_real_tokens_without_rearming_or_spinning() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write(id, b"a", 20);
    take_data(&mut tcp, base, 1);
    let c = tcp.conns.get_mut(&id).unwrap();
    c.srtt_ms = Some(1000.0);
    c.cong.pacing_tokens = 0.0;
    c.cong.pacing_last_us = 21_000;
    tcp.write(id, &[2; 1000], 21);
    assert_eq!(tcp.next_deadline_ms(), Some(61));
    tcp.poll(61);
    assert!(tcp.take_output().is_empty());
    let due = tcp.next_deadline_ms().unwrap();
    assert_eq!(due, 85);
    tcp.poll(due);
    take_data(&mut tcp, base.wrapping_add(1), 1000);
    assert!(tcp.next_deadline_ms().is_none_or(|d| d > due));
}

#[test]
fn expired_hold_sleeps_until_blocked_egress_drains() {
    let mut tcp = android();
    let (id, base) = open(&mut tcp, APP.1, RAW);
    tcp.write(id, b"a", 20);
    take_data(&mut tcp, base, 1);
    tcp.write(id, b"b", 21);
    assert!(tcp.push_out(vec![0; tcp.output_capacity_bytes() - 1]));
    tcp.poll(61);
    assert!(tcp.next_deadline_ms().is_none_or(|d| d > 61));
    tcp.take_output();
    assert_eq!(tcp.next_deadline_ms(), Some(0));
    tcp.poll(62);
    take_data(&mut tcp, base.wrapping_add(1), 1);
}

#[test]
fn idle_128_byte_windows_do_not_rearm_a_millisecond_scan() {
    const FLOWS: usize = 256;
    let mut tcp = android();
    for port in APP.1..APP.1 + FLOWS as u16 {
        let (id, base) = open(&mut tcp, port, 16);
        tcp.write(id, b"a", 20);
        take_data(&mut tcp, base, 1);
        tcp.input(&ack(port, base.wrapping_add(1), 16), 30);
        tcp.write(id, &[3; 2 * MSS], 31);
        take_data(&mut tcp, base.wrapping_add(1), 128);
        let c = tcp.conns.get_mut(&id).unwrap();
        c.cong.pacing_tokens = 0.0;
        c.cong.pacing_last_us = 32_000;
        tcp.input(&ack(port, base.wrapping_add(13), 16), 32);
        tcp.input(&ack(port, base.wrapping_add(25), 16), 40);
        assert_eq!(tcp.conns[&id].pacing_deadline_ms, None);
        assert_eq!(tcp.conns[&id].small_segment_deadline_ms, Some(72));
    }
    assert_eq!(tcp.next_deadline_ms(), Some(72));
    tcp.poll(71);
    assert!(tcp.take_output().is_empty());
    assert_eq!(tcp.next_deadline_ms(), Some(72));
    tcp.poll(72);
    let out = tcp.take_output();
    assert_eq!(out.len(), FLOWS);
    assert!(out
        .iter()
        .all(|p| parse_segment(p).unwrap().payload_len() == 24));
    assert!(tcp.next_deadline_ms().unwrap() >= 122);
}

#[test]
fn receive_credit_waits_for_mss_or_half_buffer_under_pressure() {
    for capacity in [4096, 2048] {
        let mut tcp = android();
        let (id, base) = open(&mut tcp, APP.1, RAW);
        tcp.params.receive_max = capacity;
        let c = tcp.conns.get_mut(&id).unwrap();
        c.receive_capacity = capacity;
        c.published_edge = capacity as i64;
        let n = capacity as usize * 3 / 4;
        tcp.input(
            &packet(APP, REMOTE, 1001, base, FLAG_ACK, RAW, &[], &vec![7; n], 0),
            20,
        );
        tcp.poll(50);
        tcp.take_output();
        let threshold = MSS.min(capacity as usize / 2);
        assert_eq!(tcp.read(id, threshold - 1, 51).len(), threshold - 1);
        tcp.poll(51);
        assert!(tcp.take_output().is_empty());
        assert_eq!(tcp.conns[&id].published_edge, capacity as i64);
        assert_eq!(tcp.read(id, 1, 52), [7]);
        tcp.poll(52);
        assert_eq!(tcp.take_output().len(), 1);
        assert_eq!(tcp.stats().window_update_acks, 1);
    }
}
