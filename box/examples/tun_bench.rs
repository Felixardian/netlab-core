//! TUN data-plane performance baseline harness (stage-4).
//!
//! In-memory packet channel + userspace stack + direct outbound
//! to a loopback echo server; a raw-packet TCP client drives N
//! concurrent flows. Measures bulk throughput, per-flow
//! fairness (min/mean/max bytes in a fixed window), ping-pong
//! tail latency, and process RSS growth per flow. This is a
//! regression baseline for the own-engine stack, not a claim
//! about real-device throughput: no TUN fd, no kernel, no NIC,
//! loopback echo on the same host.
//!
//! Usage: cargo run --release --example tun_bench -p sing-box-box --
//!          [--flows N] [--seconds S] [--payload BYTES] [--rtt-rounds N]
//! Output: one JSON object per line.

use singbox::tun::PacketChannel;
use singbox::Engine;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push(5 << 4);
    segment.push(flags);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let sum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let total = 20 + segment.len();
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    let ip_sum = checksum(&packet);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet.extend_from_slice(&segment);
    packet
}

struct TcpView {
    #[allow(dead_code)]
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total > packet.len() || total < ihl + 20 {
        return None;
    }
    let segment = &packet[ihl..total];
    let data_offset = (segment[12] >> 4) as usize * 4;
    if data_offset < 20 || data_offset > segment.len() {
        return None;
    }
    Some(TcpView {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload_len: segment.len() - data_offset,
    })
}

#[derive(Clone)]
struct ClientFlow {
    client_port: u16,
    isn: u32,
    send_seq: u32,
    recv_next: u32,
    established: bool,
    sent: u64,
    received: u64,
    acked: u64,
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse()
                    .ok()
            })
        })
        .unwrap_or(0)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn arg(args: &[String], name: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .and_then(|pair| pair[1].parse().ok())
        .unwrap_or(default)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let flow_count = arg(&args, "--flows", 8) as usize;
    let seconds = arg(&args, "--seconds", 5);
    let payload_len = arg(&args, "--payload", 32768) as usize;
    let rtt_rounds = arg(&args, "--rtt-rounds", 200) as usize;

    let echo = echo_server().await;
    let server_ip = match echo.ip() {
        IpAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "mtu": 65535
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client_ip = Ipv4Addr::new(172, 19, 0, 3);
    let rss_before = rss_kib();

    // --- bulk + fairness ---
    let mut flows: HashMap<u16, ClientFlow> = HashMap::new();
    for i in 0..flow_count {
        let port = 30000 + i as u16;
        let isn = 1000 + i as u32 * 100000;
        flows.insert(
            port,
            ClientFlow {
                client_port: port,
                isn,
                send_seq: isn + 1,
                recv_next: 0,
                established: false,
                sent: 0,
                received: 0,
                acked: 0,
            },
        );
        host.tx
            .send(tcp_packet(
                client_ip,
                port,
                server_ip,
                echo.port(),
                isn,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
    }
    let payload = vec![0x5au8; payload_len];
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let started = Instant::now();
    // In-flight window per flow: respect the stack's
    // advertised 64KiB receive window (no window scaling in
    // the bench SYN). Overrunning it drops segments the
    // bench client never retransmits, stalling the flow at
    // a sequence gap.
    const WINDOW: u64 = 48 * 1024;
    while Instant::now() < deadline {
        // Send while any flow has window room.
        let mut sent_any = false;
        for flow in flows.values_mut() {
            if flow.established && flow.sent - flow.acked < WINDOW {
                let packet = tcp_packet(
                    client_ip,
                    flow.client_port,
                    server_ip,
                    echo.port(),
                    flow.send_seq,
                    flow.recv_next,
                    0x18,
                    &payload,
                );
                if host.tx.try_send(packet).is_ok() {
                    flow.send_seq = flow.send_seq.wrapping_add(payload_len as u32);
                    flow.sent += payload_len as u64;
                    sent_any = true;
                }
            }
        }
        let recv_timeout = if sent_any {
            Duration::from_micros(200)
        } else {
            Duration::from_millis(5)
        };
        match tokio::time::timeout(recv_timeout, host.rx.recv()).await {
            Ok(Some(packet)) => {
                if let Some(view) = parse_tcp(&packet) {
                    if let Some(flow) = flows.get_mut(&view.dst_port) {
                        if view.flags & 0x12 == 0x12 && !flow.established {
                            flow.established = true;
                            flow.recv_next = view.seq.wrapping_add(1);
                            let ack = tcp_packet(
                                client_ip,
                                flow.client_port,
                                server_ip,
                                echo.port(),
                                flow.send_seq,
                                flow.recv_next,
                                0x10,
                                &[],
                            );
                            let _ = host.tx.try_send(ack);
                        } else {
                            if view.payload_len > 0 && view.seq == flow.recv_next {
                                flow.recv_next =
                                    flow.recv_next.wrapping_add(view.payload_len as u32);
                                flow.received += view.payload_len as u64;
                                let ack = tcp_packet(
                                    client_ip,
                                    flow.client_port,
                                    server_ip,
                                    echo.port(),
                                    flow.send_seq,
                                    flow.recv_next,
                                    0x10,
                                    &[],
                                );
                                let _ = host.tx.try_send(ack);
                            }
                            if view.flags & 0x10 != 0 {
                                let acked = view.ack.wrapping_sub(flow.isn + 1) as u64;
                                if acked > flow.acked && acked <= flow.sent {
                                    flow.acked = acked;
                                }
                            }
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let received: Vec<u64> = flows.values().map(|f| f.received).collect();
    let total_received: u64 = received.iter().sum();
    let min = received.iter().min().copied().unwrap_or(0);
    let max = received.iter().max().copied().unwrap_or(0);
    let mean = if flow_count > 0 {
        total_received / flow_count as u64
    } else {
        0
    };
    let rss_after = rss_kib();
    println!(
        "{{\"kind\":\"bulk\",\"flows\":{},\"seconds\":{:.3},\"payload\":{},\"total_received_bytes\":{},\"throughput_mib_s\":{:.2},\"per_flow_min_bytes\":{},\"per_flow_mean_bytes\":{},\"per_flow_max_bytes\":{},\"fairness_min_over_mean\":{:.3},\"rss_before_kib\":{},\"rss_after_kib\":{},\"stats\":{:?}}}",
        flow_count,
        elapsed,
        payload_len,
        total_received,
        total_received as f64 / elapsed / 1048576.0,
        min,
        mean,
        max,
        if mean > 0 {
            min as f64 / mean as f64
        } else {
            0.0
        },
        rss_before,
        rss_after,
        handle.stats()
    );

    // Reset bulk flows and drain retransmits so the RTT flow
    // is not starved behind bulk leftovers.
    for flow in flows.values() {
        let _ = host.tx.try_send(tcp_packet(
            client_ip,
            flow.client_port,
            server_ip,
            echo.port(),
            flow.send_seq,
            flow.recv_next,
            0x04,
            &[],
        ));
    }
    while tokio::time::timeout(Duration::from_millis(300), host.rx.recv())
        .await
        .is_ok()
    {}

    // --- ping-pong tail latency on one fresh flow ---
    let port = 39999u16;
    let isn = 777000u32;
    host.tx
        .send(tcp_packet(
            client_ip,
            port,
            server_ip,
            echo.port(),
            isn,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let mut send_seq = isn + 1;
    let mut recv_next: u32;
    // Wait for SYN-ACK (skipping bulk leftovers).
    loop {
        let packet = tokio::time::timeout(Duration::from_secs(10), host.rx.recv())
            .await
            .expect("synack timeout")
            .expect("channel closed");
        if let Some(view) = parse_tcp(&packet) {
            if view.dst_port == port && view.flags & 0x12 == 0x12 {
                recv_next = view.seq.wrapping_add(1);
                break;
            }
        }
    }
    let mut samples: Vec<f64> = Vec::new();
    for _ in 0..rtt_rounds {
        let t0 = Instant::now();
        host.tx
            .send(tcp_packet(
                client_ip,
                port,
                server_ip,
                echo.port(),
                send_seq,
                recv_next,
                0x18,
                b"rtt-probe",
            ))
            .await
            .unwrap();
        send_seq = send_seq.wrapping_add(9);
        loop {
            let packet = tokio::time::timeout(Duration::from_secs(10), host.rx.recv())
                .await
                .expect("rtt timeout")
                .expect("channel closed");
            if let Some(view) = parse_tcp(&packet) {
                if view.dst_port == port && view.payload_len > 0 && view.seq == recv_next {
                    recv_next = recv_next.wrapping_add(view.payload_len as u32);
                    let ack = tcp_packet(
                        client_ip,
                        port,
                        server_ip,
                        echo.port(),
                        send_seq,
                        recv_next,
                        0x10,
                        &[],
                    );
                    let _ = host.tx.try_send(ack);
                    break;
                }
            }
        }
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let percentile = |p: f64| -> f64 {
        if samples.is_empty() {
            0.0
        } else {
            samples[((samples.len() as f64 * p) as usize).min(samples.len() - 1)]
        }
    };
    println!(
        "{{\"kind\":\"rtt\",\"rounds\":{},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3},\"max_ms\":{:.3}}}",
        samples.len(),
        percentile(0.50),
        percentile(0.95),
        percentile(0.99),
        samples.last().copied().unwrap_or(0.0)
    );
    handle.shutdown().await;
}
