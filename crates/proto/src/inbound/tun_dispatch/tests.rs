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
        method: option::RejectMethod::Default,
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
        method: option::RejectMethod::Drop,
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
        method: option::RejectMethod::Default,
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
