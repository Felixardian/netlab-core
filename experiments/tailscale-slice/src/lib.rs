//! Shared offline probe. No auth or control-plane entry point is exported over JNI.
#[cfg(unix)]
pub mod android;
pub mod cleanup;
#[cfg(unix)]
pub mod identity;
pub mod node;
pub mod probe;
pub use netmon::{NetworkEvent, NetworkEventSource, ProtectHook, Underlay};
pub use slice_underlay as netmon;
pub use tailscale::Device;

use std::net::Ipv4Addr;
use tokio::time::{Duration, timeout};
use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};

pub type Result<T = ()> = std::result::Result<T, &'static str>;

pub async fn offline() -> Result {
    // Only the link and address assignment are simulated. Sockets are the same
    // types returned by Device. No OS network interfaces are opened.
    let (a, b) = piped_pair(Default::default());
    let (client, server) = (a.command_channel(), b.command_channel());
    let tasks = [a.spawn_tokio(), b.spawn_tokio()];
    let (src, dst) = probe::addresses(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2))?;
    let result = timeout(Duration::from_secs(5), async {
        client.set_ips([src.ip()]).await.map_err(|_| "client IP")?;
        server.set_ips([dst.ip()]).await.map_err(|_| "server IP")?;
        let listener = server.tcp_listen(dst).await.map_err(|_| "TCP listen")?;
        probe::tcp(listener, client.tcp_connect(src, dst), src.ip(), dst).await?;
        let tx = client.udp_bind(src).await.map_err(|_| "client UDP bind")?;
        let rx = server.udp_bind(dst).await.map_err(|_| "server UDP bind")?;
        probe::udp(tx, rx, src, dst).await
    })
    .await;
    let mut worker_failed = false;
    for task in tasks {
        task.abort();
        if let Err(e) = task.await {
            worker_failed |= e.is_panic();
        }
    }
    result.map_err(|_| "offline timeout")??;
    if worker_failed {
        return Err("offline worker panic");
    }
    Ok(())
}

/// Identical JNI entry on the host JVM and on Android. No Java references are retained.
/// Run on a worker thread. No enrollment material, storage access, permissions or OS sockets.
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_SliceProbe_run(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> i32 {
    // Never let Rust unwind across the JNI boundary.
    std::panic::catch_unwind(run_offline).unwrap_or(4)
}

fn run_offline() -> i32 {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    else {
        return 1;
    };
    match runtime.block_on(offline()) {
        Ok(()) => 0,
        Err("offline timeout") => 2,
        Err(_) => 3,
    }
}
