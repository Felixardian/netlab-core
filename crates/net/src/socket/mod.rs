//! Socket construction and UDP batch primitives (Phase 2a
//! extraction from `platform::platform`, pure move).
//! Egress sockets are created here so the host protector
//! (`platform::protect_fd_for`) runs before connect/send;
//! inbound listeners face clients and skip protect.

use common::{BindAddress, DialerOptions};
pub use interfaces::{with_interface_history, InterfaceHistory};
#[cfg(any(target_os = "linux", target_os = "android"))]
use platform::{format_os_error, resolve_netns};
use platform::{interface_index, protect_fd, protect_fd_for, resolve_netns_path, set_socket_mark};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

mod scope;
#[allow(unused_imports)]
use scope::*;
pub use scope::{
    current_dialer_options, current_route_destination_ips, current_route_dialer_override,
    current_udp_connect, with_dialer_options, with_route_destination_ips,
    with_route_dialer_override, with_udp_connect, RouteDialerOverride,
};
mod udp_batch;
#[allow(unused_imports)]
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use udp_batch::sendmmsg_batch;
#[allow(unused_imports)]
use udp_batch::*;
pub use udp_batch::{send_udp_batch, udp_gso_disabled, udp_gso_groups};
mod sys;
pub use sys::effective_netns_path;
#[allow(unused_imports)]
use sys::*;
#[allow(unused_imports)]
pub(crate) use sys::{
    apply_dialer_options, bind_address, in_netns, protect_path_send, raw_fd, setsockopt_i32,
    with_netns,
};
mod dial;
mod interfaces;
#[allow(unused_imports)]
use dial::*;
#[allow(unused_imports)]
pub(crate) use dial::{connect_mptcp, connect_tcp_with, race_connect, HAPPY_EYEBALLS_DELAY};
pub use dial::{connect_tcp, connect_tcp_any, connect_tcp_resolved, connect_tcp_std};
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unused_imports)]
pub(crate) use dial::{sockaddr_from_storage, sockaddr_storage};
mod listen;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use listen::udp_df_enabled;
#[allow(unused_imports)]
use listen::*;
pub use listen::{
    apply_udp_socket_buffer, apply_udp_socket_buffer_to, bind_peer_udp, bind_tcp_listener,
    bind_tcp_listener_str, bind_tcp_listener_str_with_options, bind_udp, bind_udp_exact,
    bind_udp_exact_std, bind_udp_listener, bind_udp_listener_host,
    bind_udp_listener_host_with_options, bind_udp_std, protect_std_udp, udp_socket_buffers,
    UdpSocketBuffers, UDP_SOCKET_BUFFER_SIZE,
};
mod tproxy;
#[allow(unused_imports)]
use tproxy::*;
pub use tproxy::{
    bind_tproxy_tcp, bind_tproxy_udp, bind_tproxy_writeback, original_destination, recv_tproxy_udp,
};
#[allow(unused_imports)]
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use tproxy::{
    bind_tproxy_tcp_in, bind_tproxy_udp_in, bind_tproxy_writeback_in, set_tproxy_options,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_address_prefix_without_source_errors() {
        // TEST-NET-3 prefix no host interface owns: dial-time
        // error, not a silent unbound socket.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("203.0.113.0/24"),
            ..Default::default()
        };
        let error = bind_address(&options, "198.51.100.1:443".parse().unwrap()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no source address matching 203.0.113.0/24"),
            "{error}"
        );
        // Exact bind and unset bind keep the old behavior.
        let options = DialerOptions {
            inet4_bind_address: BindAddress::parse("192.0.2.5"),
            ..Default::default()
        };
        assert_eq!(
            bind_address(&options, "198.51.100.1:443".parse().unwrap()).unwrap(),
            Some("192.0.2.5:0".parse().unwrap())
        );
        assert_eq!(
            bind_address(
                &DialerOptions::default(),
                "198.51.100.1:443".parse().unwrap()
            )
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn connect_tcp_any_races_past_blackholed_first_address() {
        // Regression: serial per-IP connects burned the full 5s
        // connect timeout on a blackholed first address, so a
        // urltest probe died before reaching a working address.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let blackhole: SocketAddr = "10.255.255.1:65000".parse().unwrap();
        let started = std::time::Instant::now();
        let stream = connect_tcp_any(&[blackhole, good]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        assert!(connect_tcp_any(&[]).await.is_err());
    }

    /// Drop-counting guard proving losing/cancelled attempts
    /// are actually torn down, not left running.
    struct DropGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn race_slow_first_address_is_overtaken_and_cancelled() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let drops = Arc::new(AtomicUsize::new(0));
        let slow: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let fast: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let started = std::time::Instant::now();
        let winner = race_connect(vec![slow, fast], Duration::from_millis(50), {
            let drops = drops.clone();
            move |addr| {
                let guard = DropGuard(drops.clone());
                async move {
                    let _guard = guard;
                    if addr == slow {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, fast);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        // Both attempt futures dropped before the race
        // returned: the loser was cancelled and awaited.
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn race_fast_failure_starts_next_address_immediately() {
        let dead: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let good: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let started = std::time::Instant::now();
        // A 30s stagger must not delay the second address
        // once the first has already failed.
        let winner = race_connect(
            vec![dead, good],
            Duration::from_secs(30),
            move |addr| async move {
                if addr == dead {
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, good);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn race_stagger_holds_next_address_until_delay() {
        use std::sync::{Arc, Mutex};
        let first: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let second: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let starts = Arc::new(Mutex::new(Vec::new()));
        let t0 = std::time::Instant::now();
        let winner = race_connect(vec![first, second], Duration::from_millis(120), {
            let starts = starts.clone();
            move |addr| {
                let starts = starts.clone();
                async move {
                    starts.lock().unwrap().push((addr, t0.elapsed()));
                    if addr == first {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, second);
        let starts = starts.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[0].0, first, "input order must be preserved");
        assert!(
            starts[1].1 >= Duration::from_millis(100),
            "second attempt started after {:?}, before the stagger",
            starts[1].1
        );
    }

    #[tokio::test]
    async fn race_all_failures_aggregate_in_completion_order() {
        let a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let b: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        // b fails first. E.Errors keeps completion order and coalesces
        // equal diagnostics from both attempts at a.
        let error = race_connect(
            vec![a, b, a],
            Duration::from_millis(30),
            move |addr| async move {
                if addr == a {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Err::<SocketAddr, _>(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{addr}: connect timeout"),
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("{addr}: connection refused"),
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert_eq!(
            message,
            format!("({b}: connection refused | {a}: connect timeout)")
        );
        let a_pos = message.find("192.0.2.1:443").expect(&message);
        let b_pos = message.find("[2001:db8::1]:443").expect(&message);
        assert!(b_pos < a_pos, "{message}");
        assert!(message.contains("connect timeout"), "{message}");
        assert!(message.contains("connection refused"), "{message}");
    }

    #[tokio::test]
    async fn race_outer_cancellation_tears_down_attempts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let drops = Arc::new(AtomicUsize::new(0));
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ];
        let task = tokio::spawn(race_connect(addrs, Duration::from_millis(30), {
            let drops = drops.clone();
            move |addr| {
                let guard = DropGuard(drops.clone());
                async move {
                    let _guard = guard;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(addr)
                }
            }
        }));
        // Let both attempts start, then cancel the whole race.
        tokio::time::sleep(Duration::from_millis(150)).await;
        task.abort();
        let _ = task.await;
        for _ in 0..100 {
            if drops.load(Ordering::SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn empty_dialer_options_clear_outer_scope() {
        // A leaf/remote with no dialer fields must not inherit
        // the outer node's bind_interface/network_type.
        let outer = DialerOptions {
            bind_interface: Some("wlan0".into()),
            network_type: vec!["wifi".into()],
            ..Default::default()
        };
        let seen = with_dialer_options(outer, async {
            let inner =
                with_dialer_options(DialerOptions::default(), async { current_dialer_options() })
                    .await;
            (inner, current_dialer_options())
        })
        .await;
        assert!(seen.0.is_empty(), "inner scope leaked: {:?}", seen.0);
        assert_eq!(seen.1.bind_interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn udp_gso_grouping_and_disable_switch() {
        // OUT-22: unset/true keep GSO, false disables
        // (common/udpgso Disabled; env prohibition wins and
        // is not set in the test environment).
        assert!(!udp_gso_disabled(None));
        assert!(!udp_gso_disabled(Some(true)));
        assert!(udp_gso_disabled(Some(false)));
        let a: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:54".parse().unwrap();
        let p4 = [0u8; 4];
        let p2 = [0u8; 2];
        let p8 = [0u8; 8];
        // Equal-size run + shorter tail coalesce; a larger
        // next datagram or a different destination breaks.
        let packets = [(a, &p4[..]), (a, &p4[..]), (a, &p2[..]), (a, &p4[..])];
        assert_eq!(udp_gso_groups(&packets), vec![(0, 3, 4), (3, 4, 4)]);
        let packets = [(a, &p4[..]), (a, &p8[..]), (b, &p8[..]), (b, &p8[..])];
        assert_eq!(
            udp_gso_groups(&packets),
            vec![(0, 1, 4), (1, 2, 8), (2, 4, 8)]
        );
        // 64-segment cap.
        let many: Vec<(SocketAddr, &[u8])> = (0..70).map(|_| (a, &p4[..])).collect();
        assert_eq!(udp_gso_groups(&many), vec![(0, 64, 4), (64, 70, 4)]);
    }

    #[tokio::test]
    async fn send_udp_batch_delivers_datagrams() {
        // OUT-22: batch send (GSO on and off) delivers each
        // datagram intact over loopback.
        for disable_gso in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = receiver.local_addr().unwrap();
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let payloads: Vec<Vec<u8>> = (0..5)
                .map(|i| vec![i as u8; if i == 4 { 3 } else { 64 }])
                .collect();
            let packets: Vec<(SocketAddr, &[u8])> = payloads
                .iter()
                .map(|payload| (destination, payload.as_slice()))
                .collect();
            match send_udp_batch(&sender, &packets, disable_gso).await {
                Ok(()) => {}
                // Sandboxed dev hosts may prohibit UDP sends
                // outright; CI exercises the real path.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
                Err(error) => panic!("send_udp_batch: {error}"),
            }
            let mut received = Vec::new();
            let mut buf = [0u8; 128];
            for _ in 0..payloads.len() {
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                received.push(buf[..n].to_vec());
            }
            assert_eq!(received, payloads, "disable_gso={disable_gso}");
        }
    }

    #[tokio::test]
    async fn udp_factory_sockets_request_8mib_buffers() {
        // Detail batch 5: every factory UDP socket (listener
        // and egress) requests the official 8 MiB per
        // direction, best-effort. The kernel may clamp to
        // rmem_max/wmem_max (unprivileged Linux/Android) or
        // report twice the accounting value, so assert the
        // readback is observable and never below a plain
        // socket's default, not an exact grant.
        let plain = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plain_buffers = udp_socket_buffers(&plain);
        let listener = bind_udp_listener("127.0.0.1:0".parse().unwrap(), &DialerOptions::default())
            .await
            .unwrap();
        let egress = bind_udp("127.0.0.1:0".parse().unwrap()).await.unwrap();
        for (name, socket) in [("listener", &listener), ("egress", &egress)] {
            let buffers = udp_socket_buffers(socket);
            // BSD/darwin request the official maxsockbuf
            // fraction instead of the full 8 MiB.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            assert_eq!(buffers.requested, UDP_SOCKET_BUFFER_SIZE, "{name}");
            assert!(buffers.requested > 0, "{name} requested");
            let recv = buffers.recv.expect("recv readback");
            let send = buffers.send.expect("send readback");
            assert!(recv > 0 && send > 0, "{name}: {buffers:?}");
            if let Some(plain_recv) = plain_buffers.recv {
                assert!(
                    recv >= plain_recv,
                    "{name} recv {recv} < plain {plain_recv}"
                );
            }
            if let Some(plain_send) = plain_buffers.send {
                assert!(
                    send >= plain_send,
                    "{name} send {send} < plain {plain_send}"
                );
            }
        }
        // Loopback datagram still flows factory-to-factory.
        let destination = listener.local_addr().unwrap();
        egress.send_to(b"ping", destination).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, source) =
            tokio::time::timeout(Duration::from_secs(2), listener.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"ping");
        listener.send_to(b"pong", source).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), egress.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"pong");
    }
}
