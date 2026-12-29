//! R5 VPN-lifecycle fail-closed gate: the seven-item test
//! table. One sequential test: the protector/lifecycle
//! registry is process-wide, so items must not run in
//! parallel against each other. Real-device items (Android
//! `VpnService.protect` false under a live TUN, revoke route
//! withdrawal timing) stay device-verification pending; this
//! table proves the kernel gate logic with a mock protector
//! and loopback sockets, including that a blocked TCP dial
//! never reaches the listener (protect runs pre-connect) and
//! a blocked UDP bind cannot send.

use std::io;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn set(lifecycle: platform::VpnLifecycle, routes_withdrawn: bool) {
    platform::set_vpn_lifecycle(platform::VpnProtectState {
        lifecycle,
        routes_withdrawn,
        generation: 0,
    });
}

fn protector(calls: Arc<AtomicI32>, ok: Arc<AtomicBool>) -> platform::SocketProtector {
    Arc::new(move |fd, _dst| {
        assert!(fd >= 0, "protect called with invalid fd");
        calls.fetch_add(1, Ordering::SeqCst);
        if ok.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mock protect returned false",
            ))
        }
    })
}

#[tokio::test]
async fn r5_protect_lifecycle_fail_closed_table() {
    use platform::VpnLifecycle::*;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicI32::new(0));
    let ok = Arc::new(AtomicBool::new(true));
    platform::set_vpn_starting_wait_timeout(Duration::from_millis(300));

    // 1. RUNNING + protect true: dial succeeds, protect ran
    //    exactly once for this socket, before connect (the
    //    listener had nothing to accept at protect time).
    let accepted_at_protect = Arc::new(AtomicBool::new(true));
    {
        let probe = listener.try_clone().unwrap();
        let seen = accepted_at_protect.clone();
        let calls1 = calls.clone();
        let want_dst = addr.ip();
        platform::set_socket_protector(Some(Arc::new(move |fd, dst| {
            assert!(fd >= 0);
            // Destination is forwarded so the host can select
            // the LAN network explicitly (protect alone binds
            // the default network; LAN dst dies on cellular).
            assert_eq!(dst, Some(want_dst));
            calls1.fetch_add(1, Ordering::SeqCst);
            seen.store(probe.accept().is_ok(), Ordering::SeqCst);
            Ok(())
        })));
    }
    set(Running, false);
    let stream = net::connect_tcp(addr).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        !accepted_at_protect.load(Ordering::SeqCst),
        "protect must run before connect"
    );
    let (_accepted, _) = listener.accept().unwrap();
    drop(stream);

    // 2. RUNNING + protect false: TCP dial blocked, listener
    //    sees no connection. Missing protector also blocks.
    ok.store(false, Ordering::SeqCst);
    platform::set_socket_protector(Some(protector(calls.clone(), ok.clone())));
    let error = net::connect_tcp(addr).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(listener.accept().is_err(), "blocked dial reached listener");
    platform::set_socket_protector(None);
    assert!(net::connect_tcp(addr).await.is_err());
    assert!(listener.accept().is_err());

    // 3. RUNNING + protect false: UDP egress blocked at bind,
    //    before any send; receiver gets nothing.
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    platform::set_socket_protector(Some(protector(calls.clone(), ok.clone())));
    assert!(net::bind_udp_std("127.0.0.1:0".parse().unwrap()).is_err());
    let mut buf = [0u8; 8];
    assert!(receiver.recv_from(&mut buf).is_err());

    // 4. STARTING: capture-active waits through transient
    //    protect failure until RUNNING, then dials; persistent
    //    failure errors after the bounded wait; routes
    //    confirmed absent (first start) dials direct without
    //    consulting protect.
    set(Starting, false);
    let flip = {
        let ok = ok.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            ok.store(true, Ordering::SeqCst);
            set(Running, false);
        })
    };
    let started = Instant::now();
    let stream = net::connect_tcp(addr).await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(100));
    flip.join().unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    drop(stream);
    ok.store(false, Ordering::SeqCst);
    set(Starting, false);
    let started = Instant::now();
    assert!(net::connect_tcp(addr).await.is_err());
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(listener.accept().is_err());
    let before = calls.load(Ordering::SeqCst);
    set(Starting, true);
    let stream = net::connect_tcp(addr).await.unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        before,
        "direct start must not protect"
    );
    let (_accepted, _) = listener.accept().unwrap();
    drop(stream);

    // 5. STOPPING: new dials refused even though protect
    //    would succeed; protector not consulted.
    ok.store(true, Ordering::SeqCst);
    set(Stopping, false);
    let before = calls.load(Ordering::SeqCst);
    assert!(net::connect_tcp(addr).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), before);
    assert!(listener.accept().is_err());

    // 6. STOPPED / REVOKED: direct only after routes are
    //    confirmed withdrawn; unconfirmed fails closed.
    for lifecycle in [Stopped, Revoked] {
        set(lifecycle, false);
        let before = calls.load(Ordering::SeqCst);
        assert!(net::connect_tcp(addr).await.is_err(), "{lifecycle:?}");
        assert_eq!(calls.load(Ordering::SeqCst), before);
        assert!(listener.accept().is_err());
        set(lifecycle, true);
        let stream = net::connect_tcp(addr).await.unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            before,
            "withdrawn direct must not protect"
        );
        let (_accepted, _) = listener.accept().unwrap();
        drop(stream);
    }

    // 7. Concurrency: every socket is checked independently;
    //    no cached verdict. Protector fails every other call,
    //    so exactly half of 16 parallel dials succeed and the
    //    protector saw all 16 sockets.
    let gate_calls = Arc::new(AtomicI32::new(0));
    {
        let gate_calls = gate_calls.clone();
        platform::set_socket_protector(Some(Arc::new(move |_fd, _dst| {
            let n = gate_calls.fetch_add(1, Ordering::SeqCst);
            if n % 2 == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mock protect returned false",
                ))
            }
        })));
    }
    // Restart after Revoked passes through Stopped (host
    // teardown confirmation), then a new claimed
    // generation. (A newer claimed generation may also
    // self-heal Stopping/Revoked directly; see below.)
    set(Stopped, true);
    let generation = platform::claim_vpn_generation();
    platform::set_vpn_lifecycle(platform::VpnProtectState {
        lifecycle: Running,
        routes_withdrawn: false,
        generation,
    });
    let mut set_tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        set_tasks.spawn(async move { net::connect_tcp(addr).await.map(|_| ()) });
    }
    let mut succeeded = 0;
    let mut failed = 0;
    while let Some(joined) = set_tasks.join_next().await {
        match joined.unwrap() {
            Ok(()) => succeeded += 1,
            Err(_) => failed += 1,
        }
    }
    assert_eq!(gate_calls.load(Ordering::SeqCst), 16);
    assert_eq!((succeeded, failed), (8, 8));
    let mut accepted = 0;
    while listener.accept().is_ok() {
        accepted += 1;
    }
    assert_eq!(accepted, 8);

    // Wire codes shared with ffi/JNI host surface.
    assert_eq!(platform::VpnLifecycle::from_code(1), Some(Starting));
    assert_eq!(platform::VpnLifecycle::from_code(2), Some(Running));
    assert_eq!(platform::VpnLifecycle::from_code(3), Some(Stopping));
    assert_eq!(platform::VpnLifecycle::from_code(4), Some(Stopped));
    assert_eq!(platform::VpnLifecycle::from_code(5), Some(Revoked));
    assert_eq!(platform::VpnLifecycle::from_code(99), None);

    // An unclaimed future report must not exclude the actual
    // owner's terminal, change the watermark, or consume a
    // generation. But a fresh start intent captured after the
    // stop self-heals Stopping/Revoked (lost Stopped report):
    // claim succeeds, publishes Starting, and forces
    // routes_withdrawn=false (no inherited direct egress).
    use platform::host::{vpn_teardown, VpnStartIntent};
    for condemned in [Stopping, Revoked] {
        let current = platform::vpn_generation();
        // An untagged terminal report must not flip the live
        // claimed generation (stale teardown settle from a
        // superseded host generation, device .70); the owning
        // generation's stop is tagged.
        let live = platform::vpn_lifecycle();
        assert!(!platform::set_vpn_lifecycle(platform::VpnProtectState {
            lifecycle: condemned,
            generation: 0,
            routes_withdrawn: true,
        }));
        assert_eq!(platform::vpn_lifecycle(), live);
        assert!(platform::set_vpn_lifecycle(platform::VpnProtectState {
            lifecycle: condemned,
            generation: current,
            routes_withdrawn: true,
        }));
        let before = platform::vpn_lifecycle();
        assert_eq!(before.lifecycle, condemned);
        for late in [Starting, Running] {
            assert!(!platform::set_vpn_lifecycle(platform::VpnProtectState {
                lifecycle: late,
                generation: current + 50,
                routes_withdrawn: true,
            }));
            assert_eq!(platform::vpn_generation(), current);
            assert_eq!(platform::vpn_lifecycle(), before);
        }
        assert_eq!(VpnStartIntent::capture().claim(), Ok(current + 1));
        let healed = platform::vpn_lifecycle();
        assert_eq!(healed.lifecycle, Starting);
        assert_eq!(healed.generation, current + 1);
        assert!(!healed.routes_withdrawn);
    }

    // A future-generation report of any lifecycle is
    // rejected and never poisons the watermark: the real
    // owner's tagged terminal still lands afterwards.
    let current = platform::vpn_generation();
    let before = platform::vpn_lifecycle();
    for future in [Starting, Running, Stopping, Stopped, Revoked, Unmanaged] {
        assert!(!platform::set_vpn_lifecycle(platform::VpnProtectState {
            lifecycle: future,
            generation: current + 50,
            routes_withdrawn: true,
        }));
        assert_eq!(platform::vpn_generation(), current);
        assert_eq!(platform::vpn_lifecycle(), before);
    }

    // Duplicate terminal reports are idempotent: only a
    // real transition into Stopping/Stopped/Revoked counts
    // as a host stop. A duplicate Stopped broadcast (or
    // reload's confirmation after the kernel teardown
    // already wrote Stopped) must not cancel a start whose
    // intent was captured before the duplicate arrived.
    let intent = VpnStartIntent::capture();
    let current = platform::vpn_generation();
    assert!(vpn_teardown(current, Stopping, Some(intent)));
    let stopping = platform::vpn_lifecycle();
    set(Stopping, false);
    assert_eq!(platform::vpn_lifecycle(), stopping);
    assert!(vpn_teardown(current, Stopped, Some(intent)));
    set(Stopped, true);
    set(Stopped, true);
    assert_eq!(intent.claim(), Ok(current + 1));
    // A real transition into a terminal state still
    // cancels a pending start captured before it.
    let intent = VpnStartIntent::capture();
    assert!(platform::set_vpn_lifecycle(platform::VpnProtectState {
        lifecycle: Stopping,
        generation: current + 1,
        routes_withdrawn: false,
    }));
    assert!(intent.claim().is_err());
    set(Stopped, true);
    assert!(intent.claim().is_err());
    assert_eq!(VpnStartIntent::capture().claim(), Ok(current + 2));

    // Restore process-wide defaults.
    set(Unmanaged, false);
    platform::set_socket_protector(None);
    platform::set_vpn_starting_wait_timeout(Duration::from_secs(3));
}
