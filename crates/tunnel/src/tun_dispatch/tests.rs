//! Packet-level golden tests for the flow dispatcher:
//! verdict caching, judging hold, NAT rewrite both ways,
//! tombstone, timeouts, reject synthesis, UDP mapping /
//! filtering, selector exhaustion, tracker callbacks.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct FakePort {
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    mtu: u32,
    written: Mutex<Vec<Vec<u8>>>,
    returns: Mutex<Vec<Arc<dyn FlowReturn>>>,
}

impl FakePort {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            v4: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            v6: Some(IpAddr::V6(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]))),
            mtu: 0,
            written: Mutex::new(Vec::new()),
            returns: Mutex::new(Vec::new()),
        })
    }
    fn written(&self) -> Vec<Vec<u8>> {
        self.written.lock().unwrap().clone()
    }
    fn deliver_return(&self, packet: &[u8]) -> bool {
        let returns = self.returns.lock().unwrap().clone();
        returns.iter().any(|path| path.return_packet(packet))
    }
}

impl FlowPort for FakePort {
    fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        (self.v4, self.v6)
    }
    fn port_mtu(&self) -> u32 {
        self.mtu
    }
    fn attach_return(&self, return_path: Arc<dyn FlowReturn>) -> Result<(), common::CoreError> {
        self.returns.lock().unwrap().push(return_path);
        Ok(())
    }
    fn detach_return(&self, return_path: &Arc<dyn FlowReturn>) {
        self.returns
            .lock()
            .unwrap()
            .retain(|path| !Arc::ptr_eq(path, return_path));
    }
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), common::CoreError> {
        self.written.lock().unwrap().extend(packets.iter().cloned());
        Ok(())
    }
}

#[derive(Default)]
struct FakeTracker {
    forward: AtomicUsize,
    reverse: AtomicUsize,
    established: AtomicUsize,
    closed: Mutex<Vec<FlowCloseReason>>,
    handle: Mutex<Option<Arc<dyn FlowHandle>>>,
}

impl FlowTracker for FakeTracker {
    fn attach_flow(&self, handle: Arc<dyn FlowHandle>) {
        *self.handle.lock().unwrap() = Some(handle);
    }
    fn count_forward(&self, bytes: usize) {
        self.forward.fetch_add(bytes, Ordering::Relaxed);
    }
    fn count_reverse(&self, bytes: usize) {
        self.reverse.fetch_add(bytes, Ordering::Relaxed);
    }
    fn flow_established(&self) {
        self.established.fetch_add(1, Ordering::Relaxed);
    }
    fn close_flow(&self, reason: FlowCloseReason) {
        self.closed.lock().unwrap().push(reason);
    }
}

fn dispatcher() -> (Arc<FlowDispatcher>, mpsc::Receiver<Vec<u8>>) {
    let (host_tx, host_rx) = mpsc::channel(64);
    (
        FlowDispatcher::new(DispatcherConfig::default(), host_tx),
        host_rx,
    )
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend_from_slice(&src);
    packet.extend_from_slice(&dst);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn tcp_segment(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.extend_from_slice(&[0x50, flags]);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(payload);
    segment
}

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let segment = tcp_segment(src_port, dst_port, seq, ack, flags, payload);
    let mut packet = ipv4_packet(src, dst, PROTO_TCP, &segment);
    let info = packet_info(&packet).unwrap();
    fix_checksums(&mut packet, &info, false);
    packet
}

fn udp_packet(src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(payload);
    let mut packet = ipv4_packet(src, dst, PROTO_UDP, &segment);
    let info = packet_info(&packet).unwrap();
    fix_checksums(&mut packet, &info, false);
    packet
}

struct TcpHeaderView {
    seq: u32,
    flags: u8,
}

fn parse_tcp_header(packet: &[u8], offset: usize) -> TcpHeaderView {
    TcpHeaderView {
        seq: u32::from_be_bytes(packet[offset + 4..offset + 8].try_into().unwrap()),
        flags: packet[offset + 13],
    }
}

fn judge(
    dispatcher: &Arc<FlowDispatcher>,
    packet: Vec<u8>,
    verdict: FlowVerdict,
) -> Vec<DispatchOutput> {
    match dispatcher.begin(packet) {
        Begin::Judge { key, .. } => dispatcher.finish(key, verdict),
        Begin::Outputs(outputs) => outputs,
        Begin::Unhandled(_) => panic!("flow packet must dispatch"),
    }
}

fn flow_verdict(port: &Arc<FakePort>, tracker: Option<Arc<FakeTracker>>) -> FlowVerdict {
    let mut verdict = FlowVerdict::new(FlowAction::Flow);
    verdict.port = Some(port.clone());
    verdict.tracker = tracker.map(|tracker| tracker as Arc<dyn FlowTracker>);
    verdict
}

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [203, 0, 113, 7];

#[test]
fn tcp_flow_nat_rewrite_and_return_golden() {
    let (dispatcher, mut host_rx) = dispatcher();
    let port = FakePort::new();
    let tracker = Arc::new(FakeTracker::default());
    // SYN client:1234 -> server:443, judged flow.
    let syn = tcp_packet(CLIENT, 1234, SERVER, 443, 100, 0, 0x02, &[]);
    let outputs = judge(
        &dispatcher,
        syn.clone(),
        flow_verdict(&port, Some(tracker.clone())),
    );
    assert!(dispatcher
        .next_sweep_delay()
        .is_some_and(|d| d > Duration::from_secs(1) && d <= SWEEP_INTERVAL));
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    let written = port.written();
    assert_eq!(written.len(), 1);
    let forwarded = &written[0];
    // Source NATed to the port address; selector preserved
    // (1234 was claimable); destination untouched.
    assert_eq!(&forwarded[12..16], &[192, 0, 2, 1]);
    assert_eq!(&forwarded[16..20], &SERVER);
    assert_eq!(u16::from_be_bytes([forwarded[20], forwarded[21]]), 1234);
    assert_eq!(u16::from_be_bytes([forwarded[22], forwarded[23]]), 443);
    // Checksums valid after rewrite.
    assert_eq!(checksum(&forwarded[..20]), 0);
    let info = packet_info(forwarded).unwrap();
    let mut probe = forwarded.clone();
    fix_checksums(&mut probe, &info, false);
    assert_eq!(probe, *forwarded, "transport checksum must be exact");
    assert_eq!(tracker.forward.load(Ordering::Relaxed), syn.len());

    // Second packet hits the verdict cache: no re-judge.
    let ack = tcp_packet(CLIENT, 1234, SERVER, 443, 101, 201, 0x10, b"hi");
    match dispatcher.begin(ack) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("cache hit must not re-judge"),
    }
    assert_eq!(port.written().len(), 2);
    assert_eq!(dispatcher.stats().judged, 1);
    assert_eq!(dispatcher.stats().cache_hits, 1);

    // SYN-ACK return: rewritten back to the client tuple,
    // tracker established + reverse count.
    let syn_ack = tcp_packet(SERVER, 443, [192, 0, 2, 1], 1234, 200, 101, 0x12, &[]);
    assert!(port.deliver_return(&syn_ack));
    let reply = host_rx.try_recv().expect("reply to host");
    assert_eq!(&reply[12..16], &SERVER);
    assert_eq!(&reply[16..20], &CLIENT);
    assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), 1234);
    assert_eq!(tracker.established.load(Ordering::Relaxed), 1);
    assert_eq!(tracker.reverse.load(Ordering::Relaxed), syn_ack.len());

    // Unmatched return packet is not consumed.
    let stray = tcp_packet(SERVER, 443, [192, 0, 2, 1], 9999, 1, 1, 0x10, &[]);
    assert!(!port.deliver_return(&stray));
}

#[test]
fn rst_tombstones_flow() {
    let (dispatcher, _host_rx) = dispatcher();
    let port = FakePort::new();
    let tracker = Arc::new(FakeTracker::default());
    let syn = tcp_packet(CLIENT, 2000, SERVER, 80, 1, 0, 0x02, &[]);
    judge(&dispatcher, syn, flow_verdict(&port, Some(tracker.clone())));
    // Client RST: forwarded once, tracker reset, tombstone.
    let rst = tcp_packet(CLIENT, 2000, SERVER, 80, 2, 0, 0x04, &[]);
    match dispatcher.begin(rst) {
        Begin::Outputs(_) => {}
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("hit expected"),
    }
    assert_eq!(port.written().len(), 2, "RST itself is forwarded");
    assert_eq!(
        tracker.closed.lock().unwrap().as_slice(),
        &[FlowCloseReason::Reset]
    );
    // A new SYN on the same tuple is dropped by the tombstone,
    // not re-judged.
    let syn2 = tcp_packet(CLIENT, 2000, SERVER, 80, 50, 0, 0x02, &[]);
    match dispatcher.begin(syn2) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("tombstone must not re-judge"),
    }
    assert_eq!(port.written().len(), 2);
    assert_eq!(dispatcher.stats().tombstone_dropped, 1);
    // After the tombstone timeout + sweep the tuple is free.
    dispatcher.sweep_at(Instant::now() + TOMBSTONE_TIMEOUT + Duration::from_secs(1));
    assert_eq!(dispatcher.entry_count(), 0);
    let syn3 = tcp_packet(CLIENT, 2000, SERVER, 80, 60, 0, 0x02, &[]);
    match dispatcher.begin(syn3) {
        Begin::Judge { .. } => {}
        Begin::Outputs(_) | Begin::Unhandled(_) => panic!("expired tombstone must re-judge"),
    }
}

#[test]
fn fin_both_sides_closing_timeout_and_finished() {
    let (dispatcher, mut host_rx) = dispatcher();
    let port = FakePort::new();
    let tracker = Arc::new(FakeTracker::default());
    judge(
        &dispatcher,
        tcp_packet(CLIENT, 3000, SERVER, 80, 1, 0, 0x02, &[]),
        flow_verdict(&port, Some(tracker.clone())),
    );
    assert!(port.deliver_return(&tcp_packet(
        SERVER,
        80,
        [192, 0, 2, 1],
        3000,
        1,
        2,
        0x12,
        &[]
    )));
    let _ = host_rx.try_recv();
    // FIN both ways, then final ACK reports finished.
    let _ = dispatcher.begin(tcp_packet(CLIENT, 3000, SERVER, 80, 2, 2, 0x11, &[]));
    assert!(port.deliver_return(&tcp_packet(
        SERVER,
        80,
        [192, 0, 2, 1],
        3000,
        2,
        3,
        0x11,
        &[]
    )));
    let _ = host_rx.try_recv();
    let _ = dispatcher.begin(tcp_packet(CLIENT, 3000, SERVER, 80, 3, 3, 0x10, &[]));
    assert_eq!(
        tracker.closed.lock().unwrap().as_slice(),
        &[FlowCloseReason::Finished]
    );
    // Closing entry expires after 10s (not 2h4m).
    dispatcher.sweep_at(Instant::now() + TCP_CLOSING_TIMEOUT + Duration::from_secs(1));
    assert_eq!(dispatcher.entry_count(), 0);
}

#[test]
fn established_idle_timeout_is_2h4m() {
    assert_eq!(TCP_ESTABLISHED_TIMEOUT, Duration::from_secs(7440));
    assert_eq!(TCP_TRANSITORY_TIMEOUT, Duration::from_secs(240));
    assert_eq!(TCP_CLOSING_TIMEOUT, Duration::from_secs(10));
    assert_eq!(TOMBSTONE_TIMEOUT, Duration::from_secs(240));
    let (dispatcher, mut host_rx) = dispatcher();
    let port = FakePort::new();
    let tracker = Arc::new(FakeTracker::default());
    judge(
        &dispatcher,
        tcp_packet(CLIENT, 4000, SERVER, 80, 1, 0, 0x02, &[]),
        flow_verdict(&port, Some(tracker.clone())),
    );
    // Half-open: transitory 4m expiry.
    dispatcher.sweep_at(Instant::now() + TCP_TRANSITORY_TIMEOUT + Duration::from_secs(1));
    assert_eq!(dispatcher.entry_count(), 0);
    assert_eq!(
        tracker.closed.lock().unwrap().as_slice(),
        &[FlowCloseReason::Timeout]
    );

    // Established: survives 4m, expires at 2h4m idle.
    let tracker = Arc::new(FakeTracker::default());
    judge(
        &dispatcher,
        tcp_packet(CLIENT, 4001, SERVER, 80, 1, 0, 0x02, &[]),
        flow_verdict(&port, Some(tracker.clone())),
    );
    assert!(port.deliver_return(&tcp_packet(
        SERVER,
        80,
        [192, 0, 2, 1],
        4001,
        1,
        2,
        0x12,
        &[]
    )));
    let _ = host_rx.try_recv();
    dispatcher.sweep_at(Instant::now() + Duration::from_secs(3600));
    assert_eq!(dispatcher.entry_count(), 1, "established survives 1h idle");
    dispatcher.sweep_at(Instant::now() + TCP_ESTABLISHED_TIMEOUT + Duration::from_secs(60));
    assert_eq!(dispatcher.entry_count(), 0);
}

#[test]
fn judging_holds_later_packets_in_order() {
    let (dispatcher, _host_rx) = dispatcher();
    let port = FakePort::new();
    let syn = tcp_packet(CLIENT, 5000, SERVER, 80, 1, 0, 0x02, &[]);
    let key = match dispatcher.begin(syn) {
        Begin::Judge { key, .. } => key,
        Begin::Outputs(_) | Begin::Unhandled(_) => panic!("first packet judges"),
    };
    // Retransmitted SYN + data while judging: held, consumed.
    for packet in [
        tcp_packet(CLIENT, 5000, SERVER, 80, 1, 0, 0x02, &[]),
        tcp_packet(CLIENT, 5000, SERVER, 80, 2, 1, 0x18, b"data"),
    ] {
        match dispatcher.begin(packet) {
            Begin::Outputs(outputs) => {
                assert!(matches!(outputs[0], DispatchOutput::Consumed))
            }
            Begin::Judge { .. } | Begin::Unhandled(_) => panic!("held packet must not re-judge"),
        }
    }
    assert_eq!(dispatcher.stats().held, 2);
    let outputs = dispatcher.finish(key, flow_verdict(&port, None));
    assert_eq!(outputs.len(), 3);
    assert_eq!(port.written().len(), 3, "held packets forwarded in order");
}

#[test]
fn reject_verdicts_preserve_method_semantics() {
    let (dispatcher, _host_rx) = dispatcher();
    // TCP reject default: SYN goes to the stack (RST there),
    // cached for retransmits.
    let mut verdict = FlowVerdict::new(FlowAction::Reject {
        method: common::RejectMethod::Default,
        no_drop: false,
    });
    let outputs = judge(
        &dispatcher,
        tcp_packet(CLIENT, 6000, SERVER, 80, 1, 0, 0x02, &[]),
        verdict.clone(),
    );
    assert!(matches!(outputs[0], DispatchOutput::Stack { .. }));
    // TCP reject drop: silent.
    verdict.action = FlowAction::Reject {
        method: common::RejectMethod::Drop,
        no_drop: false,
    };
    let outputs = judge(
        &dispatcher,
        tcp_packet(CLIENT, 6001, SERVER, 80, 1, 0, 0x02, &[]),
        verdict.clone(),
    );
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    // UDP reject default: ICMP port-unreachable golden shape.
    verdict.action = FlowAction::Reject {
        method: common::RejectMethod::Default,
        no_drop: false,
    };
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 6002, SERVER, 53, b"query"),
        verdict,
    );
    match &outputs[0] {
        DispatchOutput::Reply(reply) => {
            assert_eq!(&reply[12..16], &SERVER);
            assert_eq!(&reply[16..20], &CLIENT);
            assert_eq!(reply[20], 3, "ICMP destination unreachable");
            assert_eq!(reply[21], 3, "port unreachable");
            assert_eq!(checksum(&reply[20..]), 0);
        }
        _ => panic!("expected ICMP reply"),
    }
}

#[test]
fn bypass_without_port_accepts_with_port_flows() {
    let (dispatcher, _host_rx) = dispatcher();
    // Bypass, no port: plain TUN falls back to accept.
    let outputs = judge(
        &dispatcher,
        tcp_packet(CLIENT, 7000, SERVER, 80, 1, 0, 0x02, &[]),
        FlowVerdict::new(FlowAction::Bypass),
    );
    assert!(matches!(outputs[0], DispatchOutput::Stack { .. }));
    // Bypass with port: packet forwarding.
    let port = FakePort::new();
    let mut verdict = FlowVerdict::new(FlowAction::Bypass);
    verdict.port = Some(port.clone());
    let outputs = judge(
        &dispatcher,
        tcp_packet(CLIENT, 7001, SERVER, 80, 1, 0, 0x02, &[]),
        verdict,
    );
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    assert_eq!(port.written().len(), 1);
}

#[test]
fn udp_mapping_reuse_and_filtering() {
    let (host_tx, mut host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            udp_mapping: NatBehavior::EndpointIndependent,
            udp_filtering: NatBehavior::AddressAndPortDependent,
            ..Default::default()
        },
        host_tx,
    );
    let port = FakePort::new();
    // Two destinations from one client socket share a selector.
    judge(
        &dispatcher,
        udp_packet(CLIENT, 8000, SERVER, 53, b"a"),
        flow_verdict(&port, None),
    );
    judge(
        &dispatcher,
        udp_packet(CLIENT, 8000, [198, 51, 100, 9], 53, b"b"),
        flow_verdict(&port, None),
    );
    let written = port.written();
    let selector = |packet: &[u8]| u16::from_be_bytes([packet[20], packet[21]]);
    assert_eq!(selector(&written[0]), selector(&written[1]));
    assert_eq!(selector(&written[0]), 8000);
    // Exact peer reply consumed and rewritten to the client.
    assert!(port.deliver_return(&udp_packet(SERVER, 53, [192, 0, 2, 1], 8000, b"r")));
    let reply = host_rx.try_recv().unwrap();
    assert_eq!(&reply[16..20], &CLIENT);
    // Address-and-port filtering: unknown peer not consumed.
    assert!(!port.deliver_return(&udp_packet(
        [203, 0, 113, 99],
        53,
        [192, 0, 2, 1],
        8000,
        b"x"
    )));
}

#[test]
fn udp_mapping_key_keeps_egress_interface_class() {
    let base = MappingKey {
        port_id: 7,
        client: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 8000),
        server_addr: None,
        server_port: None,
        egress_class: 1,
    };
    let mut other = base.clone();
    other.egress_class = 2;
    assert_ne!(base, other);
}

#[test]
fn dnat_destination_rewrite_both_ways() {
    let (dispatcher, mut host_rx) = dispatcher();
    let port = FakePort::new();
    let mut verdict = flow_verdict(&port, None);
    verdict.destination = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        8080,
    ));
    judge(
        &dispatcher,
        tcp_packet(CLIENT, 9000, SERVER, 80, 1, 0, 0x02, &[]),
        verdict,
    );
    let written = port.written();
    assert_eq!(&written[0][16..20], &[198, 51, 100, 20]);
    assert_eq!(u16::from_be_bytes([written[0][22], written[0][23]]), 8080);
    assert!(port.deliver_return(&tcp_packet(
        [198, 51, 100, 20],
        8080,
        [192, 0, 2, 1],
        9000,
        1,
        2,
        0x12,
        &[]
    )));
    let reply = host_rx.try_recv().unwrap();
    // Client sees the original destination again.
    assert_eq!(&reply[12..16], &SERVER);
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 80);
    assert_eq!(&reply[16..20], &CLIENT);
}

#[test]
fn unsupported_family_falls_back_to_accept_and_closes_tracker() {
    let (dispatcher, _host_rx) = dispatcher();
    let port = Arc::new(FakePort {
        v4: None,
        v6: None,
        mtu: 0,
        written: Mutex::new(Vec::new()),
        returns: Mutex::new(Vec::new()),
    });
    let tracker = Arc::new(FakeTracker::default());
    let outputs = judge(
        &dispatcher,
        tcp_packet(CLIENT, 10000, SERVER, 80, 1, 0, 0x02, &[]),
        flow_verdict(&port, Some(tracker.clone())),
    );
    assert!(matches!(outputs[0], DispatchOutput::Stack { .. }));
    assert_eq!(
        tracker.closed.lock().unwrap().as_slice(),
        &[FlowCloseReason::Reset],
        "fallback must not leak the tracker registration"
    );
}

#[test]
fn tracker_handle_closes_flow() {
    let (dispatcher, _host_rx) = dispatcher();
    let port = FakePort::new();
    let tracker = Arc::new(FakeTracker::default());
    judge(
        &dispatcher,
        tcp_packet(CLIENT, 11000, SERVER, 80, 1, 0, 0x02, &[]),
        flow_verdict(&port, Some(tracker.clone())),
    );
    let handle = tracker.handle.lock().unwrap().clone().unwrap();
    handle.close_flow();
    assert_eq!(
        tracker.closed.lock().unwrap().as_slice(),
        &[FlowCloseReason::Reset]
    );
    // Tombstoned afterwards.
    match dispatcher.begin(tcp_packet(CLIENT, 11000, SERVER, 80, 9, 0, 0x02, &[])) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("closed flow tombstones"),
    }
}

#[test]
fn mss_clamp_and_oversized_tcp_segmentation() {
    let (host_tx, _host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            mtu: 576,
            ..Default::default()
        },
        host_tx,
    );
    let port = FakePort::new();
    // SYN with MSS 1460 option: clamped to 576-40=536.
    let mut segment = tcp_segment(12000, 80, 1, 0, 0x02, &[]);
    segment[12] = 0x60; // data offset 24
    segment.extend_from_slice(&[2, 4, 0x05, 0xb4]);
    let mut syn = ipv4_packet(CLIENT, SERVER, PROTO_TCP, &segment);
    let info = packet_info(&syn).unwrap();
    fix_checksums(&mut syn, &info, false);
    judge(&dispatcher, syn, flow_verdict(&port, None));
    let written = port.written();
    let mss = u16::from_be_bytes([written[0][42], written[0][43]]);
    assert_eq!(mss, 536);
    // Oversized data packet segmented to the MTU.
    let payload = vec![7u8; 2000];
    let _ = dispatcher.begin(tcp_packet(CLIENT, 12000, SERVER, 80, 2, 1, 0x18, &payload));
    let written = port.written();
    assert!(written.len() > 2);
    for segment in &written[1..] {
        assert!(segment.len() <= 576, "segment {} > mtu", segment.len());
    }
    let total_payload: usize = written[1..].iter().map(|s| s.len() - 40).sum();
    assert_eq!(total_payload, 2000);

    // A large SYN payload (TCP Fast Open shape) consumes the SYN
    // sequence number once.  Later MTU segments must not repeat SYN
    // or reuse the first segment's sequence space.
    let fast_open = tcp_packet(CLIENT, 12001, SERVER, 80, 100, 0, 0x12, &vec![3u8; 2000]);
    let info = packet_info(&fast_open).unwrap();
    let before = port.written().len();
    match relay_packets(fast_open, &info, 576) {
        Relay::Packets(packets) => {
            assert!(packets.len() > 1);
            let first = parse_tcp_header(&packets[0], info.payload_offset);
            assert_ne!(first.flags & 0x02, 0);
            let first_seq = first.seq;
            for (index, packet) in packets.iter().enumerate().skip(1) {
                let segment = parse_tcp_header(packet, info.payload_offset);
                assert_eq!(segment.flags & 0x02, 0);
                let expected = first_seq
                    .wrapping_add(1)
                    .wrapping_add((index * (576 - 40)) as u32);
                assert_eq!(segment.seq, expected);
            }
        }
        _ => panic!("SYN payload should be segmented"),
    }
    assert_eq!(port.written().len(), before);
}

#[test]
fn icmp_flow_selector_remap_and_return() {
    // Direct ping port shape: unspecified port address; the
    // client identifier is preserved as selector when
    // claimable and restored on the reply.
    let (host_tx, mut host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(DispatcherConfig::default(), host_tx);
    let port = Arc::new(FakePort {
        v4: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        v6: Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        mtu: 0,
        written: Mutex::new(Vec::new()),
        returns: Mutex::new(Vec::new()),
    });
    let echo = |src: [u8; 4], dst: [u8; 4], kind: u8, id: u16| {
        let mut message = vec![kind, 0, 0, 0];
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&7u16.to_be_bytes());
        message.extend_from_slice(b"ping");
        let mut packet = ipv4_packet(src, dst, PROTO_ICMPV4, &message);
        let info = packet_info(&packet).unwrap();
        fix_checksums(&mut packet, &info, false);
        packet
    };
    let outputs = judge(
        &dispatcher,
        echo(CLIENT, SERVER, 8, 0x1234),
        flow_verdict(&port, None),
    );
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    let written = port.written();
    assert_eq!(written.len(), 1);
    assert_eq!(&written[0][12..16], &[0, 0, 0, 0], "src = port addr");
    let selector = u16::from_be_bytes([written[0][24], written[0][25]]);
    assert_eq!(selector, 0x1234, "identifier preserved as selector");
    let reply = echo(SERVER, [0, 0, 0, 0], 0, selector);
    assert!(port.deliver_return(&reply), "reply consumed");
    let host_packet = host_rx.try_recv().expect("host reply");
    assert_eq!(&host_packet[12..16], &SERVER);
    assert_eq!(&host_packet[16..20], &CLIENT);
    assert_eq!(
        u16::from_be_bytes([host_packet[24], host_packet[25]]),
        0x1234,
        "identifier restored"
    );
    assert_eq!(dispatcher.stats().icmp_returned, 1);
}

// ---- batch 3: accepted UDP / ICMP / multicast ----

fn accept_verdict(target: Option<common::Target>, disable_unmapping: bool) -> FlowVerdict {
    let mut verdict = FlowVerdict::accept();
    verdict.target = target;
    verdict.udp_disable_domain_unmapping = disable_unmapping;
    verdict
}

fn target(host: &str, port: u16) -> common::Target {
    common::Target {
        host: host.to_string(),
        port,
        network: "udp".into(),
        inbound: "tun-in".into(),
        meta: Default::default(),
    }
}

#[test]
fn accepted_udp_session_grouping_filtering_and_unmapping() {
    let (host_tx, mut host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            udp_mapping: NatBehavior::EndpointIndependent,
            udp_filtering: NatBehavior::AddressAndPortDependent,
            ..Default::default()
        },
        host_tx,
    );
    // FakeIP destination 198.18.0.5:53 judged to a domain.
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 8000, [198, 18, 0, 5], 53, b"q"),
        accept_verdict(Some(target("example.com", 53)), false),
    );
    let session = match &outputs[0] {
        DispatchOutput::Udp { session, .. } => session.expect("dispatcher session"),
        _ => panic!("accepted UDP output expected"),
    };
    assert_eq!(dispatcher.udp_session_count(), 1);
    // Second destination from the same client socket reuses
    // the endpoint-independent session (no new NAT session).
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 8000, SERVER, 123, b"x"),
        accept_verdict(None, false),
    );
    match &outputs[0] {
        DispatchOutput::Udp {
            session: second, ..
        } => assert_eq!(*second, Some(session)),
        _ => panic!("accepted UDP output expected"),
    }
    assert_eq!(dispatcher.udp_session_count(), 1);
    // Reply from the resolved address is unmapped back to the
    // FakeIP origin the client sent to.
    dispatcher.udp_reply(session, common::UdpAddr::new("203.0.113.53", 53), b"answer");
    let reply = host_rx.try_recv().expect("unmapped reply");
    assert_eq!(
        &reply[12..16],
        &[198, 18, 0, 5],
        "source unmapped to FakeIP"
    );
    assert_eq!(&reply[16..20], &CLIENT);
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 53);
    assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), 8000);
    assert_eq!(&reply[28..], b"answer");
    assert_eq!(checksum(&reply[..20]), 0);
    assert_eq!(dispatcher.stats().udp_unmapped, 1);
    assert_eq!(dispatcher.stats().udp_returned, 1);
    // Address-and-port filtering: a peer never contacted (and
    // not the domain destination port) is dropped. Note the
    // domain session admits replies on the destination port;
    // a different port is filtered.
    dispatcher.udp_reply(session, common::UdpAddr::new("203.0.113.99", 9999), b"bad");
    assert!(host_rx.try_recv().is_err());
    assert_eq!(dispatcher.stats().udp_reply_filtered, 1);
}

#[test]
fn accepted_udp_disable_domain_unmapping_keeps_resolved_ip() {
    let (dispatcher, mut host_rx) = dispatcher();
    // Override: client sent to SERVER:53, verdict target is
    // 198.51.100.20:8080 with unmapping disabled.
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 8001, SERVER, 53, b"q"),
        accept_verdict(Some(target("198.51.100.20", 8080)), true),
    );
    let session = match &outputs[0] {
        DispatchOutput::Udp { session, .. } => session.unwrap(),
        _ => panic!("accepted UDP output expected"),
    };
    dispatcher.udp_reply(
        session,
        common::UdpAddr::new("198.51.100.20", 8080),
        b"answer",
    );
    let reply = host_rx.try_recv().expect("reply");
    // Resolved IP kept, overridden port mapped back to 53.
    assert_eq!(&reply[12..16], &[198, 51, 100, 20]);
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 53);
    assert_eq!(dispatcher.stats().udp_unmapped, 0);
}

#[test]
fn accepted_udp_session_cap_evicts_oldest() {
    let (host_tx, _host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            udp_nat_max: 2,
            ..Default::default()
        },
        host_tx,
    );
    for port in [8100u16, 8101, 8102] {
        judge(
            &dispatcher,
            udp_packet(CLIENT, port, SERVER, 53, b"q"),
            accept_verdict(None, false),
        );
    }
    assert_eq!(dispatcher.udp_session_count(), 2);
    assert_eq!(dispatcher.stats().udp_sessions_evicted, 1);
}

#[test]
fn non_unicast_and_multicast_policy() {
    let (dispatcher, _host_rx) = dispatcher();
    // Multicast UDP drops before judging by default.
    match dispatcher.begin(udp_packet(CLIENT, 8200, [224, 0, 0, 251], 5353, b"mdns")) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("multicast must not judge"),
    }
    // Link-local / broadcast destinations drop. Loopback
    // is judged (stated deviation for packet-channel hosts).
    match dispatcher.begin(udp_packet(CLIENT, 8203, [127, 0, 0, 1], 53, b"q")) {
        Begin::Judge { .. } => {}
        Begin::Outputs(_) | Begin::Unhandled(_) => panic!("loopback must judge"),
    }
    for dst in [[169, 254, 1, 1], [255, 255, 255, 255]] {
        match dispatcher.begin(udp_packet(CLIENT, 8201, dst, 53, b"q")) {
            Begin::Outputs(_) => {}
            Begin::Judge { .. } | Begin::Unhandled(_) => panic!("non-unicast must drop"),
        }
    }
    assert_eq!(dispatcher.stats().non_unicast_dropped, 3);
    // ForwardMulticast: multicast UDP is judged/accepted.
    let (host_tx, _host_rx) = mpsc::channel(64);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            forward_multicast: true,
            ..Default::default()
        },
        host_tx,
    );
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 8202, [224, 0, 0, 251], 5353, b"mdns"),
        accept_verdict(None, false),
    );
    assert!(matches!(outputs[0], DispatchOutput::Udp { .. }));
    assert_eq!(dispatcher.stats().multicast_forwarded, 1);
}

fn icmp_packet(src: [u8; 4], dst: [u8; 4], kind: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, code, 0, 0];
    message.extend_from_slice(rest);
    let mut packet = ipv4_packet(src, dst, PROTO_ICMPV4, &message);
    let info = packet_info(&packet).unwrap();
    fix_checksums(&mut packet, &info, false);
    packet
}

#[test]
fn non_echo_icmp_forwarded_through_port_accept_drops() {
    let (dispatcher, _host_rx) = dispatcher();
    let port = FakePort::new();
    // Timestamp request (type 13, identifier-carrying).
    let mut rest = Vec::new();
    rest.extend_from_slice(&0x2222u16.to_be_bytes());
    rest.extend_from_slice(&1u16.to_be_bytes());
    rest.extend_from_slice(&[0u8; 12]);
    let outputs = judge(
        &dispatcher,
        icmp_packet(CLIENT, SERVER, 13, 0, &rest),
        flow_verdict(&port, None),
    );
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    assert_eq!(port.written().len(), 1);
    assert_eq!(&port.written()[0][12..16], &[192, 0, 2, 1]);
    assert_eq!(dispatcher.stats().icmp_non_echo_forwarded, 1);
    // Accepted (proxy) non-echo: dropped counted, no output.
    let outputs = judge(
        &dispatcher,
        icmp_packet(CLIENT, [198, 51, 100, 7], 13, 0, &rest),
        accept_verdict(None, false),
    );
    assert!(matches!(outputs[0], DispatchOutput::Consumed));
    assert_eq!(dispatcher.stats().icmp_error_dropped, 1);
    // Link-local control (router solicitation) never judges.
    match dispatcher.begin(icmp_packet(CLIENT, SERVER, 10, 0, &[0, 0, 0, 0])) {
        Begin::Outputs(_) => {}
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("local-link must drop"),
    }
}

#[test]
fn generated_icmp_replies_are_rate_limited_before_host_queue() {
    let (host_tx, mut host_rx) = mpsc::channel(256);
    let dispatcher = FlowDispatcher::new(DispatcherConfig::default(), host_tx);
    let packet = icmp_packet(CLIENT, SERVER, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
    // Freeze refill across the loop, even under long scheduler pauses.
    dispatcher.icmp_limiter.lock().unwrap().last += Duration::from_secs(60);
    for _ in 0..110 {
        let _ = dispatcher.send_host(packet.clone());
    }
    let mut delivered = 0;
    while host_rx.try_recv().is_ok() {
        delivered += 1;
    }
    assert_eq!(delivered, 100);
    assert_eq!(dispatcher.stats().icmp_rate_limited, 10);
    assert_eq!(dispatcher.stats().host_queue_dropped, 0);
    assert_eq!(dispatcher.stats().host_enqueued, 100);
    assert!(dispatcher.send_host(udp_packet(CLIENT, 9001, SERVER, 53, b"q")));
    assert_eq!(dispatcher.stats().host_enqueued, 101);
}

#[test]
fn icmp_error_return_translation_and_ingress_session_close() {
    let (dispatcher, mut host_rx) = dispatcher();
    let port = FakePort::new();
    judge(
        &dispatcher,
        udp_packet(CLIENT, 8300, SERVER, 53, b"q"),
        flow_verdict(&port, None),
    );
    let forwarded = port.written()[0].clone();
    // Port-unreachable from the server quoting the forwarded
    // packet (port_addr:8300 -> server:53).
    let mut rest = vec![0, 0, 0, 0];
    rest.extend_from_slice(&forwarded[..28]);
    let error = icmp_packet(SERVER, [192, 0, 2, 1], 3, 3, &rest);
    assert!(port.deliver_return(&error), "error consumed");
    let host_packet = host_rx.try_recv().expect("translated error");
    assert_eq!(&host_packet[12..16], &SERVER);
    assert_eq!(&host_packet[16..20], &CLIENT);
    assert_eq!(host_packet[20], 3);
    assert_eq!(host_packet[21], 3);
    // Embedded quote restored to the client tuple.
    assert_eq!(&host_packet[28 + 12..28 + 16], &CLIENT);
    assert_eq!(&host_packet[28 + 16..28 + 20], &SERVER);
    assert_eq!(dispatcher.stats().icmp_error_translated, 1);

    // Ingress error quoting an accepted UDP reply closes the
    // session and tombstones the entry.
    let outputs = judge(
        &dispatcher,
        udp_packet(CLIENT, 8301, SERVER, 53, b"q"),
        accept_verdict(None, false),
    );
    assert!(matches!(outputs[0], DispatchOutput::Udp { .. }));
    assert_eq!(dispatcher.udp_session_count(), 1);
    let quoted = udp_packet(SERVER, 53, CLIENT, 8301, b"r");
    let mut rest = vec![0, 0, 0, 0];
    rest.extend_from_slice(&quoted[..28]);
    let error = icmp_packet(CLIENT, SERVER, 3, 3, &rest);
    match dispatcher.begin(error) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("ingress error must be handled"),
    }
    assert_eq!(dispatcher.udp_session_count(), 0);
    // Tombstoned: next packet on the tuple drops, not re-judge.
    match dispatcher.begin(udp_packet(CLIENT, 8301, SERVER, 53, b"q2")) {
        Begin::Outputs(outputs) => assert!(matches!(outputs[0], DispatchOutput::Consumed)),
        Begin::Judge { .. } | Begin::Unhandled(_) => panic!("tombstone expected"),
    }
}

#[test]
fn judge_hold_pressure_per_flow_and_global_caps() {
    // Judge verdict delayed (1/5/10s in production terms):
    // held packets cap at 128/flow and 512 global; excess
    // drops counted, never unbounded growth.
    let (d, _host_rx) = dispatcher();
    let first = udp_packet(CLIENT, 4000, SERVER, 53, b"q");
    assert!(matches!(d.begin(first.clone()), Begin::Judge { .. }));
    for _ in 0..300 {
        let _ = d.begin(first.clone());
    }
    let stats = d.stats();
    assert_eq!(
        stats.held, 127,
        "per-flow hold cap (first packet held uncounted)"
    );
    assert!(
        stats.held_dropped >= 300 - 127,
        "excess counted: {}",
        stats.held_dropped
    );
    // Global cap: many distinct judging flows.
    let (dispatcher2, _host_rx) = dispatcher();
    for port in 0..600u16 {
        let packet = udp_packet(CLIENT, 10000 + port, SERVER, 53, b"q");
        let _ = dispatcher2.begin(packet);
    }
    let stats = dispatcher2.stats();
    assert!(stats.held <= 512, "global hold cap: {}", stats.held);
    assert!(stats.held_dropped >= 88, "global excess counted");
}

#[test]
fn host_queue_full_counts_dropped_not_returned() {
    let (host_tx, _host_rx) = mpsc::channel(1);
    let dispatcher = FlowDispatcher::new(DispatcherConfig::default(), host_tx);
    assert!(dispatcher.send_host(vec![1]));
    assert!(!dispatcher.send_host(vec![2]));
    assert_eq!(dispatcher.stats().host_queue_dropped, 1);
}

#[test]
fn mtu_segment_flags_wrap_options_and_checksums() {
    // Two exact chunks and a one-byte tail, including options.
    for (flags, len) in [(0xda, 73), (0x59, 72), (0x18, 36), (0x02, 37)] {
        let payload: Vec<u8> = (0..len).collect();
        let mut tcp = tcp_segment(12010, 80, u32::MAX - 12, 404, flags, &[]);
        tcp[12] = 0x60;
        tcp.extend_from_slice(&[1, 1, 1, 0]);
        tcp.extend_from_slice(&payload);
        for v6 in [false, true] {
            let mut packet = if v6 {
                let mut ip = vec![0x60, 0, 0, 0];
                ip.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
                ip.extend_from_slice(&[PROTO_TCP, 64]);
                ip.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                ip.extend_from_slice(&Ipv6Addr::from(2u128).octets());
                ip.extend_from_slice(&tcp);
                ip
            } else {
                ipv4_packet(CLIENT, SERVER, PROTO_TCP, &tcp)
            };
            let info = packet_info(&packet).unwrap();
            fix_checksums(&mut packet, &info, false);
            let at = info.payload_offset;
            let mtu = at + 24 + 36;
            let Relay::Packets(parts) = relay_packets(packet, &info, mtu as u32) else {
                panic!("TCP segmentation")
            };
            assert_eq!(parts.len(), payload.len().div_ceil(36));
            let mut bytes = Vec::new();
            let mut seq = u32::MAX - 12;
            for (i, part) in parts.iter().enumerate() {
                let hdr = parse_tcp_header(part, at);
                assert_eq!(hdr.seq, seq);
                let mut expected = flags;
                if i > 0 {
                    expected &= !0x82;
                }
                if i + 1 < parts.len() {
                    expected &= !0x09;
                }
                assert_eq!(hdr.flags, expected);
                assert_eq!(&part[at + 8..at + 12], &404u32.to_be_bytes());
                assert_eq!(&part[at + 20..at + 24], &[1, 1, 1, 0]);
                assert!(part.len() <= mtu);
                if v6 {
                    assert_eq!(
                        u16::from_be_bytes([part[4], part[5]]) as usize + 40,
                        part.len()
                    );
                } else {
                    assert_eq!(checksum(&part[..at]), 0);
                    assert_eq!(u16::from_be_bytes([part[2], part[3]]) as usize, part.len());
                }
                let mut pseudo = if v6 {
                    part[8..40].to_vec()
                } else {
                    part[12..20].to_vec()
                };
                pseudo.extend_from_slice(&[0, PROTO_TCP]);
                pseudo.extend_from_slice(&((part.len() - at) as u16).to_be_bytes());
                pseudo.extend_from_slice(&part[at..]);
                assert_eq!(checksum(&pseudo), 0);
                let data = &part[at + 24..];
                seq = seq.wrapping_add(data.len() as u32 + u32::from(hdr.flags & 2 != 0));
                bytes.extend_from_slice(data);
            }
            assert_eq!(bytes, payload);
        }
    }
    for offset in [0x00, 0x40, 0xf0] {
        let mut bad = tcp_packet(CLIENT, 12011, SERVER, 80, 1, 2, 0x10, &[0; 30]);
        let info = packet_info(&bad).unwrap();
        bad[32] = offset;
        assert!(packet_info(&bad).is_none());
        assert!(matches!(relay_packets(bad, &info, 48), Relay::Drop));
    }
}

#[test]
fn udp_mtu_fragments_and_original_ptb_quote() {
    let mut packet = udp_packet(CLIENT, 18000, SERVER, 443, &[5; 1201]);
    let info = packet_info(&packet).unwrap();
    let (host, _) = mpsc::channel(4);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            mtu: 576,
            ..Default::default()
        },
        host,
    );
    let port = FakePort::new();
    let out = judge(&dispatcher, packet.clone(), flow_verdict(&port, None));
    let [DispatchOutput::Reply(ptb)] = out.as_slice() else {
        panic!("expected IPv4 PTB")
    };
    assert!(port.written().is_empty());
    assert_eq!(&ptb[12..16], &SERVER);
    assert_eq!(&ptb[16..20], &CLIENT);
    assert_eq!(&ptb[20..22], &[3, 4]);
    assert_eq!(&ptb[26..28], &576u16.to_be_bytes());
    assert_eq!(&ptb[28..], &packet[..548]);
    assert_eq!(checksum(&ptb[..20]), 0);
    assert_eq!(checksum(&ptb[20..]), 0);

    packet[6] = 0;
    fix_checksums(&mut packet, &info, false);
    for mtu in [28, 576] {
        let Relay::Packets(parts) = relay_packets(packet.clone(), &info, mtu) else {
            panic!("DF clear")
        };
        let mut data = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            let more = idx + 1 < parts.len();
            let field = u16::from_be_bytes([part[6], part[7]]);
            assert_eq!(part[4..6], packet[4..6]);
            assert_eq!(part.len(), u16::from_be_bytes([part[2], part[3]]) as usize);
            assert!(part.len() <= mtu as usize);
            assert_eq!(checksum(&part[..20]), 0);
            assert_eq!((field & 0x1fff) as usize * 8, data.len());
            assert_eq!(field >> 13, u16::from(more));
            if more {
                assert_eq!((part.len() - 20) % 8, 0);
            }
            data.extend_from_slice(&part[20..]);
        }
        assert_eq!(&data, &packet[20..]);
    }
    let v6 = common::build_udp_packet(
        Ipv6Addr::LOCALHOST.into(),
        18000,
        Ipv6Addr::from(2u128).into(),
        443,
        &[3; 1500],
    );
    let info = packet_info(&v6).unwrap();
    assert!(matches!(
        relay_packets(v6.clone(), &info, 1280),
        Relay::TooBig
    ));
    let reply = common::addr::build_icmp_packet_too_big(&v6, 1280);
    assert_eq!(reply.len(), 1280);
    assert!(crate::tun::transport_checksum_valid(
        info.destination.ip(),
        info.source.ip(),
        PROTO_ICMPV6,
        &reply[40..]
    ));
}

#[test]
fn icmp_quote_skips_noninitial_fragment_and_accepts_short_tcp_quote() {
    let mut original = tcp_packet(CLIENT, 12001, SERVER, 443, 1, 0, 2, &[]);
    let marked = |pkt: &[u8]| {
        let mut rest = vec![0; 4];
        rest.extend_from_slice(&pkt[..28]);
        icmp_packet(SERVER, CLIENT, 3, 1, &rest)
    };
    let (inner, _) = embedded_info(&marked(&original)).unwrap();
    assert_eq!(
        (inner.source.port(), inner.destination.port()),
        (12001, 443)
    );
    original[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert!(embedded_info(&marked(&original)).is_none());
}

#[test]
fn icmp_budget_refills_exactly_and_is_shared() {
    let budget = Arc::new(Mutex::new(IcmpRateLimiter::default()));
    let now = Instant::now() + Duration::from_secs(60);
    {
        let mut limiter = budget.lock().unwrap();
        for _ in 0..100 {
            assert!(limiter.allow(now));
        }
        assert!(!limiter.allow(now + Duration::from_millis(9)));
        assert!(limiter.allow(now + Duration::from_millis(10)));
        assert!(!limiter.allow(now + Duration::from_millis(10)));
    }
    let (tx, mut rx) = mpsc::channel(1);
    let dispatcher =
        FlowDispatcher::with_icmp_limiter(DispatcherConfig::default(), tx, budget.clone());
    let packet = icmp_packet(CLIENT, SERVER, 0, 0, &[0; 8]);
    assert!(!dispatcher.send_host(packet.clone()));
    assert!(rx.try_recv().is_err());
    assert_eq!(dispatcher.stats().icmp_rate_limited, 1);
    let later = now + Duration::from_secs(10);
    let mut limiter = budget.lock().unwrap();
    for _ in 0..100 {
        assert!(limiter.allow(later));
    }
    assert!(!limiter.allow(later));
}

#[test]
fn reverse_ptb_quotes_port_tuple_and_uses_same_budget() {
    let (host, mut rx) = mpsc::channel(4);
    let dispatcher = FlowDispatcher::new(
        DispatcherConfig {
            mtu: 576,
            ..Default::default()
        },
        host,
    );
    let port = FakePort::new();
    judge(
        &dispatcher,
        udp_packet(CLIENT, 18003, SERVER, 443, b"q"),
        flow_verdict(&port, None),
    );
    let forwarded = port.written()[0].clone();
    let selector = u16::from_be_bytes([forwarded[20], forwarded[21]]);
    let reply = udp_packet(SERVER, 443, [192, 0, 2, 1], selector, &[1; 800]);
    assert!(port.deliver_return(&reply));
    let written = port.written();
    assert_eq!(written.len(), 2);
    let ptb = &written[1];
    assert_eq!(&ptb[12..16], &[192, 0, 2, 1]);
    assert_eq!(&ptb[16..20], &SERVER);
    assert_eq!(&ptb[28..], &reply[..548]);
    assert_eq!(checksum(&ptb[20..]), 0);
    assert!(rx.try_recv().is_err());
    {
        let mut limiter = dispatcher.icmp_limiter.lock().unwrap();
        limiter.credit = Duration::ZERO;
        limiter.last += Duration::from_secs(60);
    }
    assert!(port.deliver_return(&reply));
    assert_eq!(port.written().len(), 2);
    assert_eq!(dispatcher.stats().icmp_rate_limited, 1);
    assert_eq!(dispatcher.stats().flow_returned, 0);
}

// Simulate a real FlowPort, including selector allocation, out-of-order
// delivery, duplicate arrival, reverse translation and transport checksums.
fn fragmented_udp_return(v6: bool) {
    let (dispatcher, mut rx) = dispatcher();
    let port = FakePort::new();
    let (client, server): (IpAddr, IpAddr) = if v6 {
        (
            "2001:db8:1::2".parse().unwrap(),
            "2001:db8:2::7".parse().unwrap(),
        )
    } else {
        (CLIENT.into(), SERVER.into())
    };
    let original = common::build_udp_packet(client, 18000, server, 443, b"query");
    judge(&dispatcher, original, flow_verdict(&port, None));
    let info = packet_info(&port.written()[0]).unwrap();
    let data = [0x35; 31];
    let reply = common::build_udp_packet(server, 443, info.source.ip(), info.source.port(), &data);
    let fragment = |start: usize, end: usize, more: bool| {
        if v6 {
            let mut out = reply[..40].to_vec();
            out[6] = 44;
            out[4..6].copy_from_slice(&((end - start + 8) as u16).to_be_bytes());
            out.extend([17, 0]);
            out.extend(((start as u16) | u16::from(more)).to_be_bytes());
            out.extend(135u32.to_be_bytes());
            out.extend(&reply[40 + start..40 + end]);
            out
        } else {
            let mut out = reply[..20].to_vec();
            out[2..4].copy_from_slice(&((end - start + 20) as u16).to_be_bytes());
            out[4..6].copy_from_slice(&135u16.to_be_bytes());
            out[6..8]
                .copy_from_slice(&(((start / 8) as u16) | (u16::from(more) << 13)).to_be_bytes());
            out[10..12].fill(0);
            let sum = checksum(&out);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            out.extend(&reply[20 + start..20 + end]);
            out
        }
    };
    let head = fragment(0, 16, true);
    let tail = fragment(16, 39, false);
    let mut corrupt = tail.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(!port.deliver_return(&head));
    assert!(!port.deliver_return(&corrupt));
    assert!(rx.try_recv().is_err());
    assert!(!port.deliver_return(&tail));
    assert!(!port.deliver_return(&tail));
    assert!(rx.try_recv().is_err());
    assert!(port.deliver_return(&head));
    let received = rx.try_recv().unwrap();
    let packet = packet_info(&received).unwrap();
    assert_eq!(packet.destination, SocketAddr::new(client, 18000));
    assert_eq!(packet.source, SocketAddr::new(server, 443));
    assert_eq!(&received[packet.payload_offset + 8..], &data);
    assert!(crate::tun::transport_checksum_valid(
        server,
        client,
        17,
        &received[packet.payload_offset..]
    ));
    assert_eq!(dispatcher.stats().flow_returned, 1);
}
#[test]
fn batch135_ipv4_fragmented_reverse_nat() {
    fragmented_udp_return(false);
}
#[test]
fn batch135_ipv6_fragmented_reverse_nat() {
    fragmented_udp_return(true);
}

fn local_fragment_flow(v6: bool) {
    let (client, server): (IpAddr, IpAddr) = if v6 {
        (
            "2001:db8:1::2".parse().unwrap(),
            "2001:db8:2::7".parse().unwrap(),
        )
    } else {
        (CLIENT.into(), SERVER.into())
    };
    let mtu = if v6 { 1280 } else { 576 };
    let (tx, mut rx) = mpsc::channel(16);
    let d = FlowDispatcher::new(
        DispatcherConfig {
            mtu,
            ..Default::default()
        },
        tx,
    );
    let original = common::build_udp_packet(client, 18000, server, 443, b"query");
    let out = judge(&d, original, accept_verdict(None, false));
    let DispatchOutput::Udp {
        session: Some(id), ..
    } = out[0]
    else {
        panic!("missing session")
    };
    let data = vec![0x35; 2999];
    for round in 1..=2 {
        d.udp_reply(id, common::UdpAddr::new(server.to_string(), 443), &data);
        let mut packets = Vec::new();
        while let Ok(p) = rx.try_recv() {
            assert!(p.len() <= mtu as usize);
            assert!(parse_ip(&p).unwrap().fragmented);
            let (key, _, _, more, bytes) = crate::tun::parse_fragment(&p).unwrap();
            assert_eq!(key.2, round);
            assert!(!more || bytes.len() % 8 == 0);
            packets.push(p);
        }
        assert!(packets.len() >= 3);
        let mut cache = crate::tun::FragmentCache::default();
        let assembled = packets
            .iter()
            .rev()
            .filter_map(|p| cache.push(p))
            .collect::<Vec<_>>();
        assert_eq!(assembled.len(), 1);
        let p = &assembled[0];
        let info = packet_info(p).unwrap();
        assert_eq!(info.destination, SocketAddr::new(client, 18000));
        assert_eq!(info.source, SocketAddr::new(server, 443));
        assert!(crate::tun::transport_checksum_valid(
            server,
            client,
            17,
            &p[info.payload_offset..]
        ));
        assert_eq!(&p[info.payload_offset + 8..], &data);
        assert_eq!(d.stats().udp_returned, u64::from(round));
    }
    let (tx, mut rx) = mpsc::channel(1);
    let d = FlowDispatcher::new(
        DispatcherConfig {
            mtu,
            ..Default::default()
        },
        tx,
    );
    assert!(!d.send_udp_datagram(common::build_udp_packet(server, 443, client, 18000, &data)));
    assert_eq!(d.stats().host_queue_dropped, 1);
    assert!(rx.try_recv().is_err());
}
#[test]
fn batch135_ipv4_local_mtu() {
    local_fragment_flow(false)
}
#[test]
fn batch135_ipv6_local_mtu() {
    local_fragment_flow(true)
}

#[test]
fn idle_dispatcher_parks_and_pending_log_uses_short_gate() {
    let (dispatcher, _rx) = dispatcher();
    assert_eq!(dispatcher.next_sweep_delay(), None);
    dispatcher.inner.lock().unwrap().exhausted_pending_log = true;
    assert_eq!(dispatcher.next_sweep_delay(), Some(Duration::ZERO));
}

#[test]
fn p1_f01_icmp_requires_exact_udp_flow() {
    // Even when reply filtering admits another port, that port cannot
    // close a different UDP flow. Test both quote directions.
    for reply in [false, true] {
        let (d, _rx) = dispatcher();
        let sent = udp_packet(CLIENT, 8301, SERVER, 53, b"q");
        judge(&d, sent.clone(), accept_verdict(None, false));
        let error = |port, ty, code| {
            let quoted = if reply {
                udp_packet(SERVER, port, CLIENT, 8301, b"r")
            } else {
                udp_packet(CLIENT, 8301, SERVER, port, b"q")
            };
            let mut rest = vec![0; 4];
            rest.extend_from_slice(&quoted[..28]);
            icmp_packet(CLIENT, SERVER, ty, code, &rest)
        };
        let mut short = vec![0; 4];
        short.extend_from_slice(&sent[..24]);
        let _ = d.begin(icmp_packet(CLIENT, SERVER, 3, 3, &short));
        assert_eq!(d.udp_session_count(), 1);
        for (port, ty, code) in [(54, 3, 3), (53, 3, 4), (53, 5, 1), (53, 4, 0)] {
            let _ = d.begin(error(port, ty, code));
            assert_eq!(
                d.udp_session_count(),
                1,
                "port={port}, type={ty}, code={code}"
            );
        }
        let _ = d.begin(error(53, 3, 3));
        assert_eq!(d.udp_session_count(), 0);
        assert!(matches!(d.begin(sent), Begin::Outputs(_)));
    }
}

#[test]
fn p1_f03_bounded_accepted_and_forwarded_udp_peers() {
    for forwarded in [false, true] {
        let (tx, mut rx) = mpsc::channel(8);
        let d = FlowDispatcher::new(
            DispatcherConfig {
                udp_mapping: NatBehavior::EndpointIndependent,
                udp_filtering: NatBehavior::AddressDependent,
                ..Default::default()
            },
            tx,
        );
        let port = FakePort::new();
        let addr = |i: usize| [198, 51, (i >> 8) as u8, i as u8];
        let mut session = None;
        let mut send = |i| {
            let verdict = if forwarded {
                flow_verdict(&port, None)
            } else {
                accept_verdict(None, false)
            };
            let out = judge(&d, udp_packet(CLIENT, 8400, addr(i), 53, b"q"), verdict);
            if let Some(DispatchOutput::Udp { session: id, .. }) = out.first() {
                session = *id;
            }
        };
        let cap = crate::udp::SENT_PEERS_MAX;
        for i in 1..=cap {
            send(i);
        }
        send(1); // A cached hit must refresh the peer.
        send(cap + 1);
        for (i, accepted) in [(1, true), (2, false), (cap + 1, true)] {
            let ip = addr(i);
            if forwarded {
                let _ = port.deliver_return(&udp_packet(ip, 54, [192, 0, 2, 1], 8400, b"r"));
            } else {
                d.udp_reply(
                    session.unwrap(),
                    common::UdpAddr::new(Ipv4Addr::from(ip).to_string(), 54),
                    b"r",
                );
            }
            assert_eq!(
                rx.try_recv().is_ok(),
                accepted,
                "forwarded={forwarded} peer={i}"
            );
        }
    }
}

#[test]
fn p1_f01_ipv6_shared_session_survives_other_flow_errors() {
    let (d, mut rx) = dispatcher();
    let client: IpAddr = "2001:db8:1::2".parse().unwrap();
    let server: IpAddr = "2001:db8:2::7".parse().unwrap();
    let send = |port| common::build_udp_packet(client, 8301, server, port, b"q");
    let reply = |port| common::build_udp_packet(server, port, client, 8301, b"r");
    let open = |port| match judge(&d, send(port), accept_verdict(None, false))[0] {
        DispatchOutput::Udp {
            session: Some(id), ..
        } => id,
        _ => panic!("expected UDP session"),
    };
    let id = open(53);
    assert_eq!(open(123), id);
    let _ = d.begin(build_icmp_unreachable(&reply(54), true));
    let _ = d.begin(common::addr::build_icmp_packet_too_big(&reply(53), 1280));
    assert_eq!(open(53), id);
    let _ = d.begin(build_icmp_unreachable(&reply(53), true));
    assert!(
        matches!(d.begin(send(53)), Begin::Outputs(v) if matches!(v[0], DispatchOutput::Consumed))
    );
    assert_eq!(open(123), id);
    d.udp_reply(id, common::UdpAddr::new(server.to_string(), 123), b"r");
    assert_eq!(
        packet_info(&rx.try_recv().unwrap()).unwrap().source.port(),
        123
    );
    let _ = d.begin(build_icmp_unreachable(&reply(123), true));
    assert_eq!(d.udp_session_count(), 0);
}

#[test]
fn p1_f03_filter_modes_use_only_their_own_keys() {
    use NatBehavior::*;
    let addr = |port| SocketAddr::new(SERVER.into(), port);
    for mode in [
        EndpointIndependent,
        AddressDependent,
        AddressAndPortDependent,
    ] {
        let mut peers = UdpPeers::default();
        let cap = crate::udp::SENT_PEERS_MAX;
        for port in 1..=cap + 1 {
            peers.record(mode, addr(port as u16));
        }
        let expected = match mode {
            EndpointIndependent => 0,
            AddressDependent => 1,
            AddressAndPortDependent => cap,
        };
        assert_eq!(peers.0.len(), expected);
        assert_eq!(peers.allows(mode, addr(1)), mode != AddressAndPortDependent);
        assert!(peers.allows(mode, addr(2)));
        assert_eq!(
            peers.allows(mode, SocketAddr::new(CLIENT.into(), 2)),
            mode == EndpointIndependent
        );
    }
}
