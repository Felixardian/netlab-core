//! Isolated probe. No endpoint configuration, disk state, host echo server or tracing sink.
mod live;
mod probe;

use std::{env, net::Ipv4Addr, process::ExitCode};
use tokio::time::{Duration, timeout};
use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};

type Result<T = ()> = std::result::Result<T, &'static str>;

async fn offline() -> Result {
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
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    result.map_err(|_| "offline timeout")?
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let mode = args.next();
    let live = match (mode.as_deref(), args.next()) {
        (None, None) => false,
        (Some(s), None) if s == "--mock" => false,
        (Some(s), None) if s == "--live" => true,
        _ => {
            eprintln!("usage: tailscale-slice [--mock|--live]");
            return ExitCode::from(2);
        }
    };
    let result = if live {
        // Do not include upstream errors, auth URLs, addresses or panic payloads in logs.
        std::panic::set_hook(Box::new(|_| eprintln!("live probe panic")));
        live::run().await
    } else {
        offline().await
    };
    match result {
        Ok(()) => {
            if live {
                println!("LIVE Device registration + IPv4 + TCP + UDP + shutdown passed");
            } else {
                println!(
                    "MOCK in-memory TCP + UDP passed; Device registration and tailnet skipped"
                );
            }
            ExitCode::SUCCESS
        }
        Err(stage) => {
            eprintln!("probe failed: {stage}");
            ExitCode::FAILURE
        }
    }
}
