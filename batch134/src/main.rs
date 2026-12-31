// Built as the only CLI entry in a disposable sing-box-box example.
// No logger, no config paths on argv, no subprocess with an enrollment environment.
use endpoint::tailscale::{self as ts, TailscaleEndpoint as Endpoint, lab134 as lab};
use singbox::Engine;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::FromRawFd;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

type R<T = ()> = Result<T, ()>;
const A: &str = include_str!("a.json");
const B: &str = include_str!("b.json");
const PORT: u16 = 37134;
const TAGS: [&str; 2] = ["ts-a", "ts-b"];
static PIPE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();
fn event(field: &str, state: &str) {
    use std::io::Write;
    if let Some(pipe) = PIPE.get() {
        if let Ok(mut writer) = pipe.lock() {
            let _ = writeln!(writer, "{field} {state}");
        }
    }
}
fn record(field: &str, result: bool) -> bool {
    event(field, if result { "pass" } else { "fail" });
    result
}
fn require(b: bool) -> R {
    if b { Ok(()) } else { Err(()) }
}
fn random<const N: usize>() -> R<[u8; N]> {
    let mut buf = [0; N];
    getrandom::fill(&mut buf).map_err(|_| ())?;
    Ok(buf)
}
fn var(k: &str) -> R<String> {
    std::env::var(k).map_err(|_| ())
}
fn clean_name(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.parse::<IpAddr>().is_err()
        && s.split('.').all(|v| {
            !v.is_empty()
                && v.len() <= 63
                && !v.starts_with('-')
                && !v.ends_with('-')
                && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
fn usable(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && (b == 18 || b == 19))
        && !(a == 192 && (b == 0 && c == 0 || b == 88 && c == 99))
}

struct Plan {
    keys: [String; 2],
    names: [String; 2],
    gateway: Ipv4Addr,
    exit: String,
    host: String,
    probe: Ipv4Addr,
    expected: Ipv4Addr,
}
impl Plan {
    fn from_env() -> R<Self> {
        require(
            cfg!(target_os = "macos") && var("TS134_APPROVE")? == "REGISTER_PAIR_EXIT_AND_MAP",
        )?;
        let keys = [var("TS_AUTH_KEY_A")?, var("TS_AUTH_KEY_B")?];
        require(
            keys[0] != keys[1]
                && keys.iter().all(|k| {
                    (20..=512).contains(&k.len())
                        && k.starts_with("tskey-auth-")
                        && k.bytes().all(|c| c.is_ascii_graphic())
                }),
        )?;
        let gateway: Ipv4Addr = var("TS134_GATEWAY")?.parse().map_err(|_| ())?;
        let host = var("TS134_PROBE_HOST")?;
        let exit = var("TS134_EXIT_ID")?;
        let probe = var("TS134_PROBE_IPV4")?.parse().map_err(|_| ())?;
        let expected = var("TS134_EXPECT_IPV4")?.parse().map_err(|_| ())?;
        require(
            gateway.is_private()
                && usable(probe)
                && usable(expected)
                && clean_name(&host)
                && !exit.is_empty()
                && exit.len() <= 128
                && !exit.eq_ignore_ascii_case("auto")
                && exit
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        )?;
        let id = u64::from_ne_bytes(random()?);
        let names = ["a", "b"].map(|r| format!("ts134-{r}-{id:016x}"));
        event("run", &format!("{id:016x}"));
        Ok(Self {
            keys,
            names,
            gateway,
            exit,
            host,
            probe,
            expected,
        })
    }
}
fn prepare(mut plan: Option<&mut Plan>) -> R<[Arc<Engine>; 2]> {
    require(ts::select_native(std::env::var_os(ts::BACKEND_ENV).as_deref()).map_err(|_| ())?)?;
    let mut pair = Vec::new();
    for (i, raw) in [A, B].into_iter().enumerate() {
        let mut opts = option::parse(raw).map_err(|_| ())?;
        require(opts.endpoints.len() == 1)?;
        let ep = &mut opts.endpoints[0];
        let common::EndpointKind::Tailscale(o) = &mut ep.kind else {
            return Err(());
        };
        require(
            ep.tag == TAGS[i]
                && o.ephemeral
                && o.auth_key.is_empty()
                && o.listen_port == 45134 + i as u16
                && o.control_url.is_empty()
                && !o.accept_routes
                && !o.advertise_exit_node
                && !o.exit_node_allow_lan_access
                && o.exit_node
                    == if i == 0 {
                        "batch134-exit-placeholder"
                    } else {
                        ""
                    },
        )?;
        event(["parse_a", "parse_b"][i], "pass");
        require(ts::preflight(o, &ep.dialer).is_err())?;
        if let Some(p) = plan.as_deref_mut() {
            o.hostname = p.names[i].clone();
            if i == 0 {
                o.exit_node = p.exit.clone();
            }
            o.auth_key = std::mem::take(&mut p.keys[i]);
        } else {
            // This sentinel only reaches pure validation. No device can be constructed here.
            o.auth_key = "preflight-only".into();
        }
        let json = ts::preflight(o, &ep.dialer).map_err(|_| ())?;
        require(!json.contains(&o.auth_key))?;
        let engine = Engine::new(opts);
        engine.validate_dns_startup().map_err(|_| ())?;
        event(["capability_a", "capability_b"][i], "pass");
        pair.push(engine);
    }
    pair.try_into().map_err(|_| ())
}

async fn wait_for(limit: u64, mut predicate: impl FnMut() -> bool) -> bool {
    timeout(Duration::from_secs(limit), async {
        while !predicate() {
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .is_ok()
}
async fn join(engine: &Arc<Engine>, i: usize) -> R<Arc<Endpoint>> {
    engine.start_endpoints().await.map_err(|_| ())?;
    let endpoint = engine.tailscale_node(TAGS[i]).await.map_err(|_| ())?;
    let view = endpoint.lab134_node().ok_or(())?.snapshot().ok_or(())?;
    require(
        !view.me.id.is_empty()
            && view.me.key != [0; 32]
            && view.me.ips[0].is_ipv4()
            && !view.me.ips[0].is_unspecified()
            && view.me.ips[1].is_ipv6()
            && !view.me.ips[1].is_unspecified(),
    )?;
    Ok(endpoint)
}
fn peer(a: &Endpoint, b: &Endpoint) -> R<([IpAddr; 2], [IpAddr; 2], String)> {
    let local = a.lab134_node().ok_or(())?;
    let left = local.snapshot().ok_or(())?;
    let right = b.lab134_node().ok_or(())?.snapshot().ok_or(())?.me;
    require(
        left.me.key != right.key
            && left.me.id != right.id
            && left.me.ips[0] != right.ips[0]
            && left.me.ips[1] != right.ips[1]
            && !right.name.is_empty()
            && left.peers.iter().any(|p| {
                p.key == right.key && p.id == right.id && p.ips == right.ips && p.name == right.name
            })
            && local.route(right.ips[0]).as_deref() == Some(right.id.as_str()),
    )?;
    Ok((left.me.ips, right.ips, right.name))
}
async fn tcp(a: &Endpoint, b: &Endpoint) -> R {
    let (src, dst, _) = peer(a, b)?;
    let remote = SocketAddr::new(dst[0], PORT);
    let listener = b
        .lab134_node()
        .ok_or(())?
        .tcp_listen(remote)
        .await
        .map_err(|_| ())?;
    let (mut client, mut server) =
        tokio::try_join!(async { a.dial_tcp(remote).await.map_err(|_| ()) }, async {
            listener.accept().await.map_err(|_| ())
        })?;
    require(server.remote_addr().ip() == src[0] && server.local_addr() == remote)?;
    transfer(&mut client, &mut server).await
}
async fn transfer(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    server: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> R {
    let data = random::<1024>()?;
    let mut echo = [0u8; 1024];
    tokio::try_join!(client.write_all(&data), server.read_exact(&mut echo)).map_err(|_| ())?;
    require(echo == data)?;
    let mut reply = [0u8; 1024];
    tokio::try_join!(server.write_all(&echo), client.read_exact(&mut reply)).map_err(|_| ())?;
    require(reply == data)
}
async fn udp(a: &Endpoint, b: &Endpoint) -> R {
    let (src, dst, _) = peer(a, b)?;
    let remote = SocketAddr::new(dst[0], PORT);
    let listener = b
        .lab134_node()
        .ok_or(())?
        .udp_bind(remote)
        .await
        .map_err(|_| ())?;
    let sock = a.listen_packet().await.map_err(|_| ())?;
    let dest = common::UdpAddr::from(remote);
    for size in [32, 257, 1024] {
        let data = random::<1024>()?;
        let bytes = &data[..size];
        sock.send_to(bytes, &dest).await.map_err(|_| ())?;
        let (from, req) = listener.recv_from_bytes().await.map_err(|_| ())?;
        require(from.ip() == src[0] && from.port() != 0 && req.as_ref() == bytes)?;
        listener.send_to(from, &req).await.map_err(|_| ())?;
        let (who, resp) = sock.recv_from().await.map_err(|_| ())?;
        check_datagram(&who, remote, &resp, bytes)?;
    }
    Ok(())
}
fn check_datagram(who: &common::UdpAddr, remote: SocketAddr, resp: &[u8], expected: &[u8]) -> R {
    require(who.ip() == Some(remote.ip()) && who.port == remote.port() && resp == expected)
}
async fn dns_checks(engine: &Arc<Engine>, a: &Endpoint, b: &Endpoint) -> R {
    let (_, dst, name) = peer(a, b)?;
    let local = a.lab134_node().ok_or(())?;
    let view = local.snapshot().ok_or(())?;
    let suffix = view.suffix.trim_matches('.').to_ascii_lowercase();
    let fqdn = name.trim_end_matches('.').to_ascii_lowercase();
    require(!suffix.is_empty() && fqdn.ends_with(&format!(".{suffix}")))?;
    require(
        local
            .resolve(&fqdn)
            .is_some_and(|items| dst.iter().all(|ip| items.contains(ip))),
    )?;
    for (kind, ip) in [(1, dst[0]), (28, dst[1])] {
        let id = u16::from_ne_bytes(random()?);
        let query = dns::Message::query(id, &fqdn, kind);
        let mut ctx = dns::QueryCtx::basic("batch134");
        ctx.disable_cache = true;
        let reply = engine
            .exchange_via(&query, "magic", &ctx)
            .await
            .map_err(|_| ())?;
        verify_dns(&reply, id, kind, ip, &fqdn)?;
    }
    Ok(())
}
fn verify_dns(reply: &dns::Message, id: u16, kind: u16, ip: IpAddr, fqdn: &str) -> R {
    require(
        reply.id == id
            && reply.flags & 0x8200 == 0x8000
            && reply.rcode() == 0
            && reply.questions.len() == 1
            && reply.questions[0].qtype == kind
            && reply.questions[0].qclass == 1
            && reply.questions[0]
                .name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(fqdn)
            && reply.answers.len() == 1
            && reply.answers[0].class == 1
            && reply.answers[0].ip() == Some(ip)
            && reply.answers[0]
                .name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(fqdn),
    )
}
fn exit_route(a: &Endpoint, b: &Endpoint, p: &Plan) -> R {
    let n = a.lab134_node().ok_or(())?;
    let baseline = b.lab134_node().ok_or(())?;
    let view = n.snapshot().ok_or(())?;
    let id = Some(p.exit.as_str());
    require(
        view.exit.as_deref() == id
            && n.exit().active.as_deref() == id
            && view
                .peers
                .iter()
                .any(|v| v.id == p.exit && v.online && v.offers_exit)
            && n.route(p.probe.into()).as_deref() == id
            && baseline.exit().active.is_none()
            && baseline.route(p.probe.into()).is_none(),
    )
}

fn body_size(header: &[u8]) -> R<usize> {
    let mut fields = std::str::from_utf8(header).map_err(|_| ())?.split("\r\n");
    let status = fields.next().ok_or(())?;
    require(status.starts_with("HTTP/1.1 200 ") || status.starts_with("HTTP/1.0 200 "))?;
    let mut size = None;
    for line in fields.filter(|s| !s.is_empty()) {
        let (key, val) = line.split_once(':').ok_or(())?;
        require(
            key.trim() == key
                && !key.eq_ignore_ascii_case("transfer-encoding")
                && !key.eq_ignore_ascii_case("content-encoding"),
        )?;
        if key.eq_ignore_ascii_case("content-length") {
            let n = val.trim().parse::<usize>().map_err(|_| ())?;
            require((7..=32).contains(&n) && size.is_none())?;
            size = Some(n);
        }
    }
    size.ok_or(())
}

// The user supplies one approved HTTPS IPv4 echo service. No redirect, proxy,
// general URL, direct client fallback, authorization header or OS route change.
async fn exit_proof(a: &Endpoint, b: &Endpoint, p: &Plan) -> R {
    require(wait_for(30, || exit_route(a, b, p).is_ok()).await)?;
    event("exit_route", "pass");
    let dst = SocketAddr::new(p.probe.into(), 443);
    let stream = a.dial_tcp_exit(dst, Some(&p.exit)).await.map_err(|_| ())?;
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let sni = rustls::pki_types::ServerName::try_from(p.host.clone()).map_err(|_| ())?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(sni, stream)
        .await
        .map_err(|_| ())?;
    require(
        tls.get_ref()
            .1
            .alpn_protocol()
            .is_none_or(|s| s == b"http/1.1"),
    )?;
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        p.host
    );
    tls.write_all(req.as_bytes()).await.map_err(|_| ())?;
    tls.flush().await.map_err(|_| ())?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        require(header.len() < 8192)?;
        header.push(tls.read_u8().await.map_err(|_| ())?);
    }
    let mut body = vec![0; body_size(&header)?];
    tls.read_exact(&mut body).await.map_err(|_| ())?;
    let seen = std::str::from_utf8(&body)
        .map_err(|_| ())?
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| ())?;
    require(seen == p.expected)?;
    exit_route(a, b, p)
}

async fn measured(name: &str, secs: u64, fut: impl std::future::Future<Output = R>) -> bool {
    record(
        name,
        matches!(timeout(Duration::from_secs(secs), fut).await, Ok(Ok(()))),
    )
}
async fn run(pair: &[Arc<Engine>; 2], p: &Plan) -> R {
    // The ephemeral status and cleanup ticket must exist before testing data.
    let (ra, rb) = tokio::join!(join(&pair[0], 0), join(&pair[1], 1));
    record("register_a", ra.is_ok());
    record("register_b", rb.is_ok());
    let (a, b) = (ra?, rb?);
    require(record(
        "peers",
        wait_for(35, || peer(&a, &b).is_ok() && peer(&b, &a).is_ok()).await,
    ))?;
    let mut ok = true;
    for (left, right, engine, t, u, d) in [
        (&a, &b, &pair[0], "tcp_ab", "udp_ab", "dns_ab"),
        (&b, &a, &pair[1], "tcp_ba", "udp_ba", "dns_ba"),
    ] {
        ok &= measured(t, 25, tcp(left, right)).await;
        ok &= measured(u, 20, udp(left, right)).await;
        ok &= measured(d, 12, dns_checks(engine, left, right)).await;
    }
    ok &= measured("exit_https", 60, exit_proof(&a, &b, p)).await;
    let _ = wait_for(30, || lab::state(0).0 && lab::state(1).0).await;
    for i in 0..2 {
        let (active, _, proto) = lab::state(i);
        event(["protocol_a", "protocol_b"][i], proto);
        ok &= record(["lease_a", "lease_b"][i], active);
    }
    ok &= record("distinct", lab::distinct());
    if !ok {
        return Err(());
    }
    // Nominal TTL 600 s. Wait for the actual reply to the scheduled refresh.
    let _ = wait_for(340, || lab::state(0).1 && lab::state(1).1).await;
    let renewed = record("renew_a", lab::state(0).1) & record("renew_b", lab::state(1).1);
    require(renewed && lab::distinct() && peer(&a, &b).is_ok() && peer(&b, &a).is_ok())?;
    exit_route(&a, &b, p)
}
async fn finish(pair: &[Arc<Engine>; 2]) -> bool {
    lab::halt();
    let mut ok = record("workers", wait_for(14, lab::drained).await);
    for i in 0..2 {
        ok &= record(
            ["delete_a", "delete_b"][i],
            lab::release_ack(i) == Some(true),
        );
    }
    let close = async {
        tokio::join!(pair[0].close_endpoints(), pair[1].close_endpoints());
    };
    ok &= record(
        "close",
        timeout(Duration::from_secs(12), close).await.is_ok(),
    );
    let _ = wait_for(8, || (0..2).all(|i| lab::close_ack(i).is_some())).await;
    for (i, name) in ["close_a", "close_b"].into_iter().enumerate() {
        ok &= record(name, lab::close_ack(i) == Some(true));
    }
    let (ea, eb) = tokio::join!(lab::expire(0), lab::expire(1));
    for (name, ack) in [("expire_a", ea), ("expire_b", eb)] {
        ok &= record(name, ack == Some(true));
    }
    for engine in pair {
        engine.close_tasks();
    }
    ok
}
async fn live(mut p: Plan) -> R {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| ())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| ())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|_| ())?;
    let pair = prepare(Some(&mut p))?;
    require(lab::init(p.gateway, p.names.clone()))?;
    require(record("gateway", lab::gateway_matches()))?;
    event("enrollment", "begin");
    let mut job = tokio::spawn({
        let pair = pair.clone();
        async move { run(&pair, &p).await }
    });
    let completed = tokio::select! {
        r=&mut job => Some(matches!(r,Ok(Ok(())))),
        _=interrupt.recv()=>None,
        _=terminate.recv()=>None,
        _=hangup.recv()=>None,
        _=sleep(Duration::from_secs(700))=>None
    };
    if completed.is_none() {
        event("interrupted", "fail");
        job.abort();
        let _ = job.await;
    }
    let clean = finish(&pair).await;
    require(completed == Some(true) && clean)
}

fn entry() -> R {
    let mode = std::env::args().nth(1).ok_or(())?;
    require(std::env::args().count() == 2 && matches!(mode.as_str(), "--check" | "--live"))?;
    let fd = var("TS134_RESULT_FD")?.parse::<i32>().map_err(|_| ())?;
    require(fd >= 3)?;
    // The launcher passes precisely one private pipe. Suppress broken pipes on shutdown.
    PIPE.set(Mutex::new(unsafe { std::fs::File::from_raw_fd(fd) }))
        .map_err(|_| ())?;
    let plan = if mode == "--live" {
        Some(Plan::from_env()?)
    } else {
        require(std::env::vars_os().all(|(k, _)| !k.to_string_lossy().starts_with("TS_AUTH_KEY")))?;
        None
    };
    // Single-threaded before Tokio starts. Do not pass inputs to any child process.
    for key in std::env::vars_os().map(|(k, _)| k).collect::<Vec<_>>() {
        if key.to_string_lossy().starts_with("TS") {
            unsafe {
                std::env::remove_var(key);
            }
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let outcome = rt.block_on(async {
        if let Some(p) = plan {
            live(p).await
        } else {
            let pair = prepare(None)?;
            for e in pair {
                e.close_tasks();
            }
            Ok(())
        }
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    outcome
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let ok = std::panic::catch_unwind(entry).is_ok_and(|r| r.is_ok());
    record("complete", ok);
    if !ok {
        std::process::exit(1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_hostname_injection_and_no_private_probe() {
        assert!(clean_name("echo.example.org"));
        for s in [
            "192.0.2.19",
            "x\r\n.example",
            "-a.example",
            "q./b",
            "a..b",
            "x:3",
            "a.b#p",
        ] {
            assert!(!clean_name(s));
        }
        for s in [
            "192.0.2.19",
            "127.0.0.1",
            "100.64.0.4",
            "172.31.12.9",
            "169.254.66.2",
            "192.168.1.1",
            "224.0.0.1",
            "0.0.0.0",
        ] {
            assert!(!usable(s.parse().unwrap()));
        }
    }
    #[test]
    fn no_redirect_smuggling_or_unbounded_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(body_size(raw), Ok(12));
        for r in [
            "HTTP/1.1 302 Found\r\nContent-Length: 10",
            "HTTP/1.1 200 OK\r\nContent-Length: 1048576",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 10",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nTransfer-Encoding: chunked",
        ] {
            assert!(body_size(r.as_bytes()).is_err());
        }
    }

    #[tokio::test]
    async fn exact_tcp_transfer_and_no_false_success_on_close() {
        let (mut a, mut b) = tokio::io::duplex(31);
        assert!(
            timeout(Duration::from_secs(2), transfer(&mut a, &mut b))
                .await
                .unwrap()
                .is_ok()
        );
        let (mut a, closed) = tokio::io::duplex(31);
        drop(closed);
        assert!(
            timeout(Duration::from_secs(2), transfer(&mut a, &mut b))
                .await
                .unwrap()
                .is_err()
        );
    }
    #[test]
    fn reject_wrong_udp_source_port_and_bytes() {
        let addr = "192.0.2.7:37134".parse::<SocketAddr>().unwrap();
        let who = common::UdpAddr::from(addr);
        assert!(check_datagram(&who, addr, b"expected", b"expected").is_ok());
        for wrong in ["192.0.2.8:37134", "192.0.2.7:37135"] {
            assert!(check_datagram(&who, wrong.parse().unwrap(), b"x", b"x").is_err());
        }
        assert!(check_datagram(&who, addr, b"x", b"xy").is_err());
    }
    #[test]
    fn dns_rejects_unrelated_truncated_and_wrong_address_answers() {
        let name = "b.lab.invalid";
        let query = dns::Message::query(41, name, 1);
        let mut reply = query.response_to(0);
        let ip = "192.0.2.8".parse::<Ipv4Addr>().unwrap();
        reply
            .answers
            .push(common::dns_message::Record::a(name, 20, ip));
        assert!(verify_dns(&reply, 41, 1, ip.into(), name).is_ok());
        assert!(verify_dns(&reply, 42, 1, ip.into(), name).is_err());
        assert!(verify_dns(&reply, 41, 28, ip.into(), name).is_err());
        assert!(verify_dns(&reply, 41, 1, Ipv4Addr::LOCALHOST.into(), name).is_err());
        assert!(verify_dns(&reply, 41, 1, ip.into(), "c.lab.invalid").is_err());
        reply.flags |= 0x0200;
        assert!(verify_dns(&reply, 41, 1, ip.into(), name).is_err());
    }
}
