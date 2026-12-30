use std::{
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
#[test]
fn batch112_protect_propagates_callback_failure_once() {
    let n = Arc::new(AtomicUsize::new(0));
    let calls = n.clone();
    platform::set_socket_protector(Some(Arc::new(move |fd, ip| {
        assert_eq!(fd, 42);
        assert_eq!(ip, Some("192.0.2.1".parse().unwrap()));
        calls.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "synthetic protect rejected",
        ))
    })));
    assert!(platform::set_vpn_lifecycle(platform::VpnProtectState {
        generation: platform::claim_vpn_generation(),
        lifecycle: platform::VpnLifecycle::Running,
        routes_withdrawn: false
    }));
    let err = platform::protect_fd_for(42, Some("192.0.2.1".parse().unwrap())).unwrap_err();
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert!(err.to_string().contains("synthetic protect rejected"));
    platform::set_socket_protector(None);
    assert_eq!(
        platform::protect_fd(42).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}
