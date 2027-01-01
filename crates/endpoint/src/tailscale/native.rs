//! Glue between the engine contracts and the node. No sidecar or global
//! resolver is consulted by this backend.
use super::*;
use common::dns_message::{Message, Record, TYPE_A, TYPE_AAAA};
use native_ts::node::{self as sdk, AuthStatus, LocalPolicy, Node, Peer, Underlay};
use std::{io, sync::Weak, time::Instant};
use tokio::{sync::oneshot, time::timeout};

#[cfg(unix)]
mod files;
#[cfg(unix)]
mod services;
#[cfg(unix)]
mod ssh_client;
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
mod ssh_server;
#[cfg(unix)]
mod taildrop;

mod ingress;
mod relay;
mod udp;

use tokio_util::sync::CancellationToken;
const UDP_IDLE: Duration = Duration::from_secs(300);

struct Host {
    engine: Weak<dyn DialContext>,
    tag: String,
    resolver: Option<common::DomainResolver>,
}

impl sdk::Resolver for Host {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _: u64,
    ) -> adapter::BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            engine
                .resolve_server(host, self.resolver.as_ref(), &self.tag)
                .await
                .map_err(|_| io::Error::other("Tailscale kernel DNS lookup failed"))
        })
    }
}

impl sdk::ProtectHook for Host {
    fn protect(&self, socket: sdk::SocketHandle<'_>, _: sdk::SocketKind, _: u64) -> bool {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            #[cfg(target_os = "android")]
            if platform::host::socket_protector().is_none() {
                return false;
            }
            platform::protect_fd(socket.as_raw_fd()).is_ok()
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            false
        }
    }
}

// The control packet filter and source ownership check are mandatory. The
// optional extra local ACL must not swallow all replies to outbound flows.
fn prefixes(entries: &[platform::EgressPrefix]) -> Vec<sdk::IpNet> {
    let mut nets = entries
        .iter()
        .filter_map(|entry| {
            let bits = u8::try_from(entry.bits).ok()?;
            if bits == 0 || !platform::is_global_unicast(entry.network) {
                return None;
            }
            Some(sdk::IpNet::new(entry.network, bits).ok()?.trunc())
        })
        .collect::<Vec<_>>();
    nets.sort_unstable();
    nets.dedup();
    nets
}

fn local_policy(lan: Vec<sdk::IpNet>) -> LocalPolicy {
    LocalPolicy {
        lan,
        rules: vec![sdk::AclRule {
            action: sdk::AclAction::Accept,
            src: vec!["*".into()],
            dst: vec!["*:*".into()],
        }],
        ..Default::default()
    }
}

/// Host storage crypto (Android keystore via the ffi
/// callbacks) adapted to the node's provider trait. Errors
/// carry no platform strings or input bytes: a stopped
/// service / missing provider is `Unavailable`, a failed
/// seal is `Unavailable`, and a failed open (wrong key or
/// damaged record) is `Rejected`.
struct HostCrypto(platform::HostStorageCrypto);

impl sdk::StorageCrypto for HostCrypto {
    fn seal(&self, aad: &[u8], clear: &[u8]) -> sdk::CryptoResult<Vec<u8>> {
        (self.0)(true, aad, clear).map_err(|error| host_crypto_error(&error, true))
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> sdk::CryptoResult<sdk::Zeroizing<Vec<u8>>> {
        (self.0)(false, aad, sealed)
            .map(sdk::Zeroizing::new)
            .map_err(|error| host_crypto_error(&error, false))
    }
}

fn host_crypto_error(error: &io::Error, seal: bool) -> sdk::CryptoError {
    if seal || error.kind() == io::ErrorKind::PermissionDenied {
        sdk::CryptoError::Unavailable
    } else {
        sdk::CryptoError::Rejected
    }
}

fn host_crypto() -> Option<Box<dyn sdk::StorageCrypto>> {
    platform::host_storage_crypto()
        .map(|crypto| Box::new(HostCrypto(crypto)) as Box<dyn sdk::StorageCrypto>)
}

fn preflight(
    options: &TailscaleOptions,
    dialer: &common::DialerOptions,
    has_crypto: bool,
) -> Result<(String, Vec<sdk::IpNet>), CoreError> {
    let lan = if options.exit_node_allow_lan_access || options.advertise_exit_node {
        prefixes(&platform::egress_prefixes(true))
    } else {
        Vec::new()
    };
    let mut errors = capability_problems(options, true);
    errors.extend(dialer_problems(dialer));
    relay::validate(options, &mut errors);
    if options.ssh_server_enabled
        && !cfg!(all(
            unix,
            not(any(target_os = "android", target_os = "ios"))
        ))
    {
        errors.push("ssh_server requires a desktop Unix host with local accounts".into());
    }
    if !cfg!(unix) && !options.taildrop_directory.is_empty() {
        errors.push("taildrop_directory requires Unix directory handles".into());
    }
    for (set, name) in [
        (!cfg!(unix), "host socket protection on this platform"),
        (options.detour.is_some(), "detour"),
        (options.on_demand, "on_demand"),
        (
            options.ephemeral && options.auth_key.trim().is_empty(),
            "ephemeral requires auth_key",
        ),
        (dialer.reuse_addr, "reuse_addr"),
        (dialer.bind_address_no_port, "bind_address_no_port"),
        (dialer.tcp_fast_open, "tcp_fast_open"),
        (dialer.tcp_multi_path, "tcp_multi_path"),
        (dialer.disable_tcp_keep_alive, "disable_tcp_keep_alive"),
        (dialer.tcp_keep_alive.is_some(), "tcp_keep_alive"),
        (
            dialer.tcp_keep_alive_interval.is_some(),
            "tcp_keep_alive_interval",
        ),
        (
            dialer.tcp_keep_alive_count.is_some(),
            "tcp_keep_alive_count",
        ),
        (dialer.udp_gso.is_some(), "udp_gso"),
        (dialer.udp_fragment.is_some(), "udp_fragment"),
        (
            dialer.fallback_delay.is_some() || dialer.fallback_immediate,
            "fallback_delay",
        ),
        (dialer.connect_timeout_expired, "expired connect_timeout"),
    ] {
        if set {
            errors.push(name.into());
        }
    }
    let state = expand_env(&options.state_directory);
    if !options.ephemeral && !options.state_directory.is_empty() && state.trim().is_empty() {
        errors.push("empty expanded state_directory".into());
    }
    // Project only typed fields understood by the node. Never serialize auth_key.
    let json = json!({
        "type":"tailscale","state_directory":state, "hostname":options.hostname,
        "control_url":options.control_url, "ephemeral":options.ephemeral,
        "accept_routes":options.accept_routes, "exit_node":options.exit_node,
        "exit_node_allow_lan_access":options.exit_node_allow_lan_access,
        "advertise_routes":options.advertise_routes,"advertise_exit_node":options.advertise_exit_node,
        "advertise_tags":options.advertise_tags, "listen_port":options.listen_port,
    }).to_string();
    if let Err(problems) = sdk::validate_with_crypto(&json, local_policy(lan.clone()), has_crypto) {
        errors.extend(
            problems
                .into_iter()
                .map(|p| format!("{}: {}", p.field, p.message)),
        );
    }
    if !errors.is_empty() {
        return Err(msg(format!(
            "native Tailscale: unsupported or invalid configuration: {}",
            errors.join(", ")
        )));
    }
    Ok((json, lan))
}

pub(super) struct Native {
    pub tag: String,
    node: Arc<Node>,
    engine: Weak<dyn DialContext>,
    listeners: udp::Listeners,
    stop: CancellationToken,
    refresh_lan: bool,
    dial_timeout: Duration,
    idle: Option<Duration>,
    // Closing this sender also works if the endpoint drops outside a Tokio context.
    _stop: oneshot::Sender<()>,
    #[cfg(unix)]
    services: services::Owner,
}

impl Native {
    pub async fn start(
        engine: Arc<dyn DialContext>,
        tag: String,
        options: TailscaleOptions,
        dialer: common::DialerOptions,
    ) -> Result<Self, CoreError> {
        // Capture the provider once so preflight and start
        // agree; on Android a persistent identity without
        // one fails preflight explicitly.
        let crypto = host_crypto();
        engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("endpoint", "tailscale", &tag),
            format!(
                "native Tailscale storage crypto provider: {}",
                if crypto.is_some() {
                    "registered"
                } else {
                    "not registered"
                }
            ),
        );
        let (config, lan) = preflight(&options, &dialer, crypto.is_some())?;
        #[cfg(unix)]
        let prepared = services::Prepared::new(&options)?;
        let policy = local_policy(lan);
        #[cfg(unix)]
        let policy = LocalPolicy {
            advertisement: prepared.advertisement(),
            ..policy
        };
        let host = Arc::new(Host {
            engine: Arc::downgrade(&engine),
            tag: tag.clone(),
            resolver: options.domain_resolver.clone(),
        });
        #[cfg(target_os = "android")]
        if platform::host::socket_protector().is_none() {
            return Err(msg("native Tailscale requires Android socket protection"));
        }
        let network = Underlay::new(host.clone(), host);
        network.publish(1, sdk::NetworkEvent::Up)?;
        let relay = relay::Prepared::new(&options, network.clone())?;
        let ingress = Arc::new(ingress::Ingress::default());
        let reserved = policy
            .advertisement
            .peer_api
            .into_iter()
            .chain(options.ssh_server_enabled.then_some(22))
            .collect::<Vec<_>>();
        let policy = LocalPolicy {
            ingress: Some(ingress.clone()),
            relay: relay
                .as_ref()
                .map(|r| r.server.clone() as Arc<dyn sdk::Relay>),
            ..policy
        };
        let node = Arc::new(
            Node::start_with_crypto(&config, policy, options.auth_key, network, crypto)
                .await
                .map_err(|e| msg(format!("native Tailscale start failed: {e}")))?,
        );
        let idle = options
            .udp_timeout
            .as_deref()
            .and_then(common::parse_duration);
        let stop = CancellationToken::new();
        #[cfg(unix)]
        let services = services::Owner { stop: stop.clone() };
        let engine_ref = Arc::downgrade(&engine);
        let setup = {
            let session = node.clone();
            let shutdown = stop.clone();
            let ingress = ingress.clone();
            let engine = engine_ref.clone();
            let tag = tag.clone();
            async move {
                let local = session
                    .snapshot()
                    .ok_or_else(|| msg("native service map unavailable"))?
                    .me
                    .ips;
                #[cfg(unix)]
                prepared.start(session, shutdown.clone()).await?;
                ingress.start(engine, tag, local, reserved, idle.unwrap_or(UDP_IDLE))?;
                if let Some(relay) = relay {
                    relay.start(shutdown)
                }
                Ok::<_, CoreError>(())
            }
        };
        // Browser login can return before a self map exists. Bind services
        // only after identity validation, and stop the node on setup failure.
        let setup = if matches!(node.auth_status(), AuthStatus::Ready) {
            if let Err(e) = setup.await {
                stop.cancel();
                node.close().await;
                return Err(e);
            }
            None
        } else {
            Some(setup)
        };
        let (drop_tx, rx) = oneshot::channel();
        let session = node.clone();
        let shutdown = stop.clone();
        let log_engine = engine_ref.clone();
        let log_tag = tag.clone();
        runtime::spawn_scoped(async move {
            let deferred = async {
                if let Some(setup) = setup {
                    while !matches!(session.auth_status(), AuthStatus::Ready) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    if let Err(error) = setup.await {
                        if let Some(engine) = log_engine.upgrade() {
                            engine.log_tagged(
                                LogLevel::Error,
                                &common::instance_log_tag("endpoint", "tailscale", &log_tag),
                                format!("native listener setup failed: {error}"),
                            );
                        }
                        return;
                    }
                }
                std::future::pending().await
            };
            let close = tokio::select! {
                _=rx=>true,
                _=shutdown.cancelled()=>true,
                _=deferred=>true,
                _=session.supervise()=>false,
            };
            shutdown.cancel();
            ingress.stop();
            if close {
                session.close().await;
            }
        });
        // Interactive login: surface the wait in the log when
        // the URL first appears (it may arrive after start
        // returns Starting), mirroring the Go backend. The
        // URL itself is reported through status, not the log.
        if !matches!(node.auth_status(), AuthStatus::Ready) {
            let weak_node = Arc::downgrade(&node);
            let weak_engine = Arc::downgrade(&engine);
            let tag = tag.clone();
            runtime::spawn_scoped(async move {
                let mut announced = false;
                loop {
                    let (Some(node), Some(engine)) = (weak_node.upgrade(), weak_engine.upgrade())
                    else {
                        return;
                    };
                    match node.auth_status() {
                        AuthStatus::NeedsLogin { .. } if !announced => {
                            announced = true;
                            engine.log_tagged(
                                LogLevel::Info,
                                &common::instance_log_tag("endpoint", "tailscale", &tag),
                                "waiting for Tailscale authentication".to_string(),
                            );
                        }
                        AuthStatus::Ready => {
                            if announced {
                                engine.log_tagged(
                                    LogLevel::Info,
                                    &common::instance_log_tag("endpoint", "tailscale", &tag),
                                    "Tailscale authentication complete".to_string(),
                                );
                            }
                            return;
                        }
                        AuthStatus::Stopped => return,
                        _ => {}
                    }
                    drop(node);
                    drop(engine);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
        }
        Ok(Self {
            tag,
            node,
            _stop: drop_tx,
            engine: engine_ref,
            listeners: Default::default(),
            stop,
            refresh_lan: options.exit_node_allow_lan_access || options.advertise_exit_node,
            #[cfg(unix)]
            services,
            dial_timeout: dialer.connect_timeout.unwrap_or(DEFAULT_DIAL_TIMEOUT),
            idle,
        })
    }

    pub fn rebind(&self) -> Result<(), CoreError> {
        if self.refresh_lan {
            self.node
                .replace_lan(prefixes(&platform::egress_prefixes(true)))
                .map_err(msg)?;
        }
        self.node.rebind().map_err(msg)
    }
    pub fn status(&self) -> TailscaleStatus {
        let auth = self.node.auth_status();
        let Some(view) = self.node.snapshot() else {
            // Pending interactive login (or first map): report
            // the login URL like the Go backend instead of a
            // bare Stopped, so the client can open the browser.
            return TailscaleStatus {
                state: auth.state_name().into(),
                auth_url: auth.auth_url().into(),
                ..Default::default()
            };
        };
        let mut routes = view.dns.routes;
        for (name, _) in view.dns.extra {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if !routes.iter().any(|(s, _)| s == &name) {
                routes.push((name, vec![]));
            }
        }
        routes.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        TailscaleStatus {
            state: "Running".into(),
            ips: view.me.ips.to_vec(),
            dns_name: view.me.name,
            magic_dns_suffix: view.suffix.trim_end_matches('.').to_ascii_lowercase(),
            dns_resolvers: view.dns.resolvers,
            search_domains: view.dns.search,
            dns_routes: routes,
            exit_node_applied: view.exit.is_some(),
            ..Default::default()
        }
    }
    pub fn peers(&self) -> Result<TailscalePeers, CoreError> {
        let Some(view) = self.node.snapshot() else {
            // Not authorized yet: an empty peer list with the
            // login state, not an error blanking the page.
            return Ok(TailscalePeers {
                state: self.node.auth_status().state_name().into(),
                ..Default::default()
            });
        };
        let convert = |p: Peer| TailscalePeer {
            exit_node: view.exit.as_ref() == Some(&p.id),
            exit_node_option: p.offers_exit,
            stable_id: p.id,
            os: p.services.os,
            user_id: p.services.user,
            ssh_host_keys: p.services.keys,
            peer_api_urls: p
                .services
                .api
                .iter()
                .map(|a| format!("http://{a}"))
                .collect(),
            can_receive_files: p.services.send_to,
            hostname: p.hostname,
            dns_name: p.name,
            ips: p.ips.to_vec(),
            node_key: p.key.iter().map(|b| format!("{b:02x}")).collect(),
            online: p.online,
        };
        Ok(TailscalePeers {
            state: "Running".into(),
            can_share_files: view.me.services.file_sharing && view.me.services.valid,
            self_peer: Some(convert(view.me)),
            peers: view.peers.into_iter().map(convert).collect(),
        })
    }
    pub fn keys(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        let Some(s) = self.node.snapshot() else {
            return Ok(Vec::new());
        };
        Ok(std::iter::once(s.me.key)
            .chain(s.peers.iter().map(|p| p.key))
            .collect())
    }
    pub async fn dial(&self, dst: SocketAddr, exit: Option<&str>) -> Result<BoxStream, CoreError> {
        check_exit(&self.node, exit)?;
        let stream = timeout(self.dial_timeout, self.node.tcp_connect(dst))
            .await
            .map_err(|_| msg("native Tailscale TCP timeout"))?
            .map_err(msg)?;
        Ok(Box::pin(stream))
    }
    pub async fn listen_udp(&self, address: &str) -> Result<i64, CoreError> {
        self.listeners.listen(self, address).await
    }
    pub async fn close_listener(&self, id: i64) -> Result<(), CoreError> {
        self.listeners.close(id).await
    }
    pub async fn packet(&self, exit: Option<&str>) -> Result<PacketConn, CoreError> {
        check_exit(&self.node, exit)?;
        let ips = self
            .node
            .snapshot()
            .ok_or_else(|| msg("native Tailscale offline"))?
            .me
            .ips;
        let v4 = self.listeners.ephemeral(&self.node, ips[0]).await?;
        let v6 = self.listeners.ephemeral(&self.node, ips[1]).await?;
        Ok(Arc::new(Packet {
            node: self.node.clone(),
            exit: exit.map(str::to_owned),
            sockets: DualUdp::new(v4, v6),
            idle: self.idle,
            last: Mutex::new(Instant::now()),
        }))
    }
    pub fn magic(&self, raw: &[u8]) -> Result<Vec<u8>, CoreError> {
        magic_response(raw, |name| self.node.resolve(name))
    }
}

fn check_exit(node: &Node, exit: Option<&str>) -> Result<(), CoreError> {
    if let Some(wanted) = exit.filter(|s| !s.is_empty()) {
        if node.exit().active.as_deref() != Some(wanted) {
            return Err(msg(
                "native Tailscale: per-flow exit differs from active exit",
            ));
        }
    }
    Ok(())
}

fn magic_response(
    raw: &[u8],
    lookup: impl FnOnce(&str) -> Option<Vec<IpAddr>>,
) -> Result<Vec<u8>, CoreError> {
    let query = Message::decode(raw)?;
    if query.questions.len() != 1 || query.flags & 0xf800 != 0 || query.questions[0].qclass != 1 {
        return Err(msg("invalid native MagicDNS question"));
    }
    let q = &query.questions[0];
    let Some(ips) = lookup(&q.name) else {
        return Ok(query.response_to(3).encode());
    };
    let mut reply = query.response_to(0);
    for ip in ips {
        match (ip, q.qtype) {
            (IpAddr::V4(ip), TYPE_A) => reply.answers.push(Record::a(&q.name, 30, ip)),
            (IpAddr::V6(ip), TYPE_AAAA) => reply.answers.push(Record::aaaa(&q.name, 30, ip)),
            _ => {}
        }
    }
    Ok(reply.encode())
}

// A cancelled SDK receive can discard an already completed response.
// Keep exactly one reader per family and race only the bounded queue.
type Datagram = (SocketAddr, bytes::Bytes);
struct DualUdp {
    sockets: [Arc<sdk::Datagram>; 2],
    incoming: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Option<Datagram>>>,
    readers: [tokio::task::AbortHandle; 2],
}
impl DualUdp {
    fn new(v4: impl Into<Arc<sdk::Datagram>>, v6: impl Into<Arc<sdk::Datagram>>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let sockets = [v4.into(), v6.into()];
        let readers = sockets.clone().map(|s| {
            let tx = tx.clone();
            runtime::spawn_scoped(async move {
                loop {
                    let data = s.recv_from_bytes().await.ok();
                    let failed = data.is_none();
                    if tx.send(data).await.is_err() || failed {
                        break;
                    }
                }
            })
            .abort_handle()
        });
        Self {
            sockets,
            incoming: tokio::sync::Mutex::new(rx),
            readers,
        }
    }
    async fn send(&self, dst: SocketAddr, data: &[u8]) -> Result<(), CoreError> {
        self.sockets[usize::from(dst.is_ipv6())]
            .send_to(dst, data)
            .await
            .map_err(|_| msg("native UDP send failed"))
    }
    async fn recv(&self) -> Result<Datagram, CoreError> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .flatten()
            .ok_or_else(|| msg("native UDP receive failed"))
    }
}
impl Drop for DualUdp {
    fn drop(&mut self) {
        for reader in &self.readers {
            reader.abort();
        }
    }
}

struct Packet {
    node: Arc<Node>,
    exit: Option<String>,
    sockets: DualUdp,
    idle: Option<Duration>,
    last: Mutex<Instant>,
}

impl adapter::PacketConnection for Packet {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            check_exit(&self.node, self.exit.as_deref())?;
            let ip = dst
                .ip()
                .ok_or_else(|| msg("native Tailscale UDP expects resolved destination"))?;
            self.node
                .route(ip)
                .ok_or_else(|| msg("native Tailscale UDP: no route"))?;
            self.sockets.send((ip, dst.port).into(), data).await?;
            *self.last.lock().unwrap() = Instant::now();
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            loop {
                let receive = self.sockets.recv();
                let result = if let Some(idle) = self.idle {
                    let remaining = idle
                        .checked_sub(self.last.lock().unwrap().elapsed())
                        .ok_or_else(|| msg("native UDP idle timeout"))?;
                    match timeout(remaining, receive).await {
                        Ok(r) => r,
                        Err(_) => continue,
                    }
                } else {
                    receive.await
                };
                let (from, data) = result?;
                check_exit(&self.node, self.exit.as_deref())?;
                *self.last.lock().unwrap() = Instant::now();
                return Ok((from.into(), data.to_vec()));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn simultaneous_dual_stack_udp_survives_cancelled_waiters() {
        use ts_netstack_smoltcp::{netcore::NetstackControl, piped_pair, CreateSocket, HasChannel};
        let (a, b) = piped_pair(Default::default());
        let (ca, cb) = (a.command_channel(), b.command_channel());
        let tasks = [a.spawn_tokio(), b.spawn_tokio()];
        let parse = |s: &str| s.parse::<SocketAddr>().unwrap();
        let a4 = parse("100.64.0.1:31301");
        let a6 = parse("[fd7a:115c:a1e0::1]:31302");
        let b4 = parse("100.64.0.2:31303");
        let b6 = parse("[fd7a:115c:a1e0::2]:31304");
        timeout(Duration::from_secs(4), async {
            ca.set_ips([a4.ip(), a6.ip()]).await.unwrap();
            cb.set_ips([b4.ip(), b6.ip()]).await.unwrap();
            let sockets = DualUdp::new(
                ca.udp_bind(a4).await.unwrap(),
                ca.udp_bind(a6).await.unwrap(),
            );
            let (v4, v6) = (
                cb.udp_bind(b4).await.unwrap(),
                cb.udp_bind(b6).await.unwrap(),
            );
            assert!(timeout(Duration::from_millis(1), sockets.recv())
                .await
                .is_err());
            for i in 0..8u8 {
                sockets.send(b4, &[i, 4]).await.unwrap();
                sockets.send(b6, &[i, 6]).await.unwrap();
                let (src4, x) = v4.recv_from_bytes().await.unwrap();
                let (src6, y) = v6.recv_from_bytes().await.unwrap();
                assert_eq!((src4, src6), (a4, a6));
                v4.send_to(src4, &x).await.unwrap();
                v6.send_to(src6, &y).await.unwrap();
                let mut pair = [sockets.recv().await.unwrap(), sockets.recv().await.unwrap()];
                pair.sort_by_key(|(addr, _)| addr.is_ipv6());
                assert_eq!((pair[0].0, pair[0].1.as_ref()), (b4, &[i, 4][..]));
                assert_eq!((pair[1].0, pair[1].1.as_ref()), (b6, &[i, 6][..]));
            }
        })
        .await
        .unwrap();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
    }

    #[test]
    fn route_and_relay_json_preserve_zero_and_reject_conflicts() {
        let mut opts = parse(
            r#"{"endpoints":[{"type":"tailscale","ephemeral":true,"advertise_routes":"10.4.5.0/24","advertise_exit_node":true,"relay_server_port":0,"relay_server_static_endpoints":["192.0.2.7:41000"]}]}"#,
        );
        assert_eq!(opts.relay_server_port, Some(0));
        opts.auth_key = "synthetic-only".into();
        let (json, _) = preflight(&opts, &Default::default(), false).unwrap();
        assert!(json.contains("10.4.5.0/24") && !json.contains("synthetic-only"));
        opts.relay_server_port = None;
        assert!(preflight(&opts, &Default::default(), false)
            .unwrap_err()
            .to_string()
            .contains("relay_server_port"));
        opts.relay_server_port = Some(8888);
        opts.listen_port = 8888;
        assert!(preflight(&opts, &Default::default(), false).is_err());
        opts.listen_port = 0;
        opts.advertise_routes = vec!["::/0".into()];
        assert!(preflight(&opts, &Default::default(), false).is_err());
    }

    #[test]
    fn host_lan_is_masked_deduplicated_and_never_default() {
        let entry = |ip: &str, bits| platform::EgressPrefix {
            network: ip.parse().unwrap(),
            bits,
            interface_index: 1,
        };
        let nets = prefixes(&[
            entry("10.2.3.5", 24),
            entry("10.2.3.0", 24),
            entry("fd12::3", 64),
            entry("0.0.0.0", 0),
            entry("::1", 128),
            entry("198.51.100.1", 33),
        ]);
        assert_eq!(
            nets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["10.2.3.0/24", "fd12::/64"]
        );
        let json = r#"{"type":"tailscale","ephemeral":true,"exit_node":"auto","exit_node_allow_lan_access":true}"#;
        sdk::validate(json, local_policy(nets)).unwrap();
        assert!(sdk::validate(json, local_policy(Vec::new())).is_err());
    }

    fn parse(json: &str) -> TailscaleOptions {
        let opts = option::parse(json).unwrap();
        let common::EndpointKind::Tailscale(ts) = &opts.endpoints[0].kind else {
            panic!("endpoint kind")
        };
        (**ts).clone()
    }
    #[test]
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn native_services_pass_preflight_without_relaxing_go_checks() {
        let opts = parse(
            r#"{"endpoints":[{"tag":"ts","type":"tailscale","ssh_server":true,"taildrop_directory":"inbox"}]}"#,
        );
        preflight(&opts, &Default::default(), false).unwrap();
        let opts = parse(
            r#"{"endpoints":[{"tag":"ts","type":"tailscale","ssh_server":{"enabled":true,"disable_pty":true,"disable_sftp":true,"disable_forwarding":true},"taildrop_directory":"inbox"}]}"#,
        );
        preflight(&opts, &Default::default(), false).unwrap();
        let err = sidecar_config(&opts, None).unwrap_err().to_string();
        for field in ["disable_pty", "disable_sftp", "disable_forwarding"] {
            assert!(err.contains(field));
        }
    }

    #[test]
    fn ref1nd_json_defaults_lists_and_inner_resolver() {
        let json = r#"{"endpoints":[{"tag":"ts","type":"tailscale","hostname":"lab",
            "advertise_tags":"tag:lab","listen_port":41641,
            "inner_domain_resolver":{"server":"inner","strategy":"ipv4_only"}}],
            "dns":{"servers":[{"type":"local","tag":"inner"}]}}"#;
        let opts = option::parse(json).unwrap();
        assert_eq!(
            opts.endpoints[0]
                .inner_domain_resolver()
                .unwrap()
                .server_tag(),
            Some("inner")
        );
        let mut ts = parse(json);
        assert!(!ts.accept_routes && !ts.ephemeral);
        assert_eq!(ts.advertise_tags, ["tag:lab"]);
        assert_eq!(
            sidecar_config(&ts, None).unwrap()["state_directory"],
            "tailscale"
        );
        ts.ephemeral = true;
        ts.auth_key = "synthetic-only".to_owned();
        let (wire, _) = preflight(&ts, &Default::default(), false).unwrap();
        assert!(!wire.contains("synthetic-only"));
        assert!(wire.contains("41641"));
    }

    #[test]
    fn ref1nd_congestion_is_parsed_but_unsupported_stacks_reject_it() {
        for value in ["reno", "cubic", "bbr"] {
            let opts = parse(
                &json!({"endpoints":[{"type":"tailscale","tcp_congestion_control":value}]})
                    .to_string(),
            );
            assert_eq!(opts.tcp_congestion_control, value);
            assert!(sidecar_config(&opts, None).is_err());
            assert!(preflight(&opts, &Default::default(), false).is_err());
        }
        for value in [json!(""), json!("other"), json!(true), Value::Null] {
            assert!(option::parse(
                &json!({"endpoints":[{"type":"tailscale","tcp_congestion_control":value}]})
                    .to_string()
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn preflight_aggregates_before_any_io() {
        let opts = parse(
            r#"{"endpoints":[{"type":"tailscale","ephemeral":true,
          "exit_node":"auto","advertise_exit_node":true,"on_demand":true,"system_interface":true,
          "derp_region":1,"disable_control_derp_servers":true,"relay_server_port":41641,"listen_port":41641}]}"#,
        );
        let e = Native::start(
            Arc::new(super::super::tests::StubEngine {}),
            "ts".into(),
            opts,
            Default::default(),
        )
        .await
        .err()
        .unwrap()
        .to_string();
        for problem in [
            "auth_key",
            "exit node",
            "on_demand",
            "system_interface",
            "derp_region",
            "disable_control_derp_servers",
            "relay_server_port",
        ] {
            assert!(e.contains(problem), "missing {problem}");
        }
    }

    #[test]
    fn host_crypto_adapter_maps_errors_without_platform_strings() {
        use sdk::StorageCrypto as _;
        let ok = HostCrypto(Arc::new(|seal, aad, input| {
            let mut out = input.to_vec();
            out.extend_from_slice(aad);
            if seal {
                out.push(1);
            }
            Ok(out)
        }));
        assert_eq!(ok.seal(b"aad", b"in").unwrap(), b"inaad\x01");
        assert_eq!(&*ok.open(b"aad", b"in").unwrap(), b"inaad");
        let failing = HostCrypto(Arc::new(|_, _, _| Err(io::Error::other("host detail"))));
        assert_eq!(
            failing.seal(b"aad", b"in"),
            Err(sdk::CryptoError::Unavailable)
        );
        assert_eq!(
            failing.open(b"aad", b"in").map(|v| v.len()),
            Err(sdk::CryptoError::Rejected)
        );
        let stopped = HostCrypto(Arc::new(|_, _, _| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "stopped"))
        }));
        assert_eq!(
            stopped.open(b"aad", b"in").map(|v| v.len()),
            Err(sdk::CryptoError::Unavailable)
        );
    }

    #[test]
    fn local_dns_keeps_id_question_family_and_negative_answers() {
        for kind in [TYPE_A, TYPE_AAAA, 16] {
            let q = Message::query(17, "HoSt.lab.test", kind);
            let reply = magic_response(&q.encode(), |_| {
                Some(vec![
                    "100.64.0.2".parse().unwrap(),
                    "fd00::a".parse().unwrap(),
                ])
            })
            .unwrap();
            let r = Message::decode(&reply).unwrap();
            assert_eq!((r.id, r.rcode()), (17, 0));
            assert_eq!(r.questions[0].name, q.questions[0].name);
            assert_eq!(r.answers.len(), usize::from(kind != 16));
            assert!(r.answers.iter().all(|a| a.rtype == kind));
            let miss = magic_response(&q.encode(), |_| None).unwrap();
            assert_eq!(Message::decode(&miss).unwrap().rcode(), 3);
        }
        assert!(magic_response(&[], |_| None).is_err());
    }
}

#[cfg(all(test, unix))]
mod service_tests;
