// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- ssm-api (`service/ssmapi`) ----

#[derive(Default)]
pub(crate) struct SsmCounters {
    pub uplink_bytes: AtomicU64,
    pub downlink_bytes: AtomicU64,
    pub uplink_packets: AtomicU64,
    pub downlink_packets: AtomicU64,
    pub tcp_sessions: AtomicU64,
    pub udp_sessions: AtomicU64,
}

impl SsmCounters {
    pub(crate) fn add_up(&self, bytes: u64, packets: u64) {
        self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.uplink_packets.fetch_add(packets, Ordering::Relaxed);
    }
    pub(crate) fn add_down(&self, bytes: u64, packets: u64) {
        self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.downlink_packets.fetch_add(packets, Ordering::Relaxed);
    }
    pub(crate) fn snapshot(&self) -> [u64; 6] {
        [
            self.uplink_bytes.load(Ordering::Relaxed),
            self.downlink_bytes.load(Ordering::Relaxed),
            self.uplink_packets.load(Ordering::Relaxed),
            self.downlink_packets.load(Ordering::Relaxed),
            self.tcp_sessions.load(Ordering::Relaxed),
            self.udp_sessions.load(Ordering::Relaxed),
        ]
    }
    pub(crate) fn clear(&self) {
        for counter in [
            &self.uplink_bytes,
            &self.downlink_bytes,
            &self.uplink_packets,
            &self.downlink_packets,
            &self.tcp_sessions,
            &self.udp_sessions,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }
    pub(crate) fn restore(&self, values: [u64; 6]) {
        self.uplink_bytes.store(values[0], Ordering::Relaxed);
        self.downlink_bytes.store(values[1], Ordering::Relaxed);
        self.uplink_packets.store(values[2], Ordering::Relaxed);
        self.downlink_packets.store(values[3], Ordering::Relaxed);
        self.tcp_sessions.store(values[4], Ordering::Relaxed);
        self.udp_sessions.store(values[5], Ordering::Relaxed);
    }
}

/// State of one managed shadowsocks inbound
/// (`service/ssmapi` UserManager + TrafficManager).
pub struct SsmState {
    pub(crate) users: Mutex<Vec<option::NamedUser>>,
    pub(crate) global: SsmCounters,
    pub(crate) per_user: Mutex<HashMap<String, Arc<SsmCounters>>>,
}

impl SsmState {
    pub fn new(initial: Vec<option::NamedUser>) -> Self {
        let per_user = initial
            .iter()
            .map(|u| (u.name.clone(), Arc::new(SsmCounters::default())))
            .collect();
        Self {
            users: Mutex::new(initial),
            global: SsmCounters::default(),
            per_user: Mutex::new(per_user),
        }
    }

    pub fn current_users(&self) -> Vec<option::NamedUser> {
        self.users.lock().unwrap().clone()
    }

    pub(crate) fn counters_for(&self, user: &str) -> Arc<SsmCounters> {
        self.per_user
            .lock()
            .unwrap()
            .entry(user.to_string())
            .or_default()
            .clone()
    }

    /// UserManager.UpdateUsers: swap the user set, keep counters
    /// of surviving users, drop removed ones.
    pub(crate) fn set_users(&self, users: Vec<option::NamedUser>) {
        {
            let mut per_user = self.per_user.lock().unwrap();
            per_user.retain(|name, _| users.iter().any(|u| &u.name == name));
            for user in &users {
                per_user.entry(user.name.clone()).or_default();
            }
        }
        *self.users.lock().unwrap() = users;
    }
}

pub(crate) struct SsmTracker {
    pub(crate) state: Arc<SsmState>,
}

pub(crate) struct SsmStream {
    pub(crate) inner: BoxStream,
    pub(crate) user: Arc<SsmCounters>,
    pub(crate) state: Arc<SsmState>,
}

impl tokio::io::AsyncRead for SsmStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.user.add_up(n, 1);
                self.state.global.add_up(n, 1);
            }
        }
        result
    }
}

impl tokio::io::AsyncWrite for SsmStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            if *n > 0 {
                self.user.add_down(*n as u64, 1);
                self.state.global.add_down(*n as u64, 1);
            }
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl adapter::TrafficTracker for SsmTracker {
    fn wrap_tcp(&self, user: &str, stream: BoxStream) -> BoxStream {
        let counters = self.state.counters_for(user);
        counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
        self.state
            .global
            .tcp_sessions
            .fetch_add(1, Ordering::Relaxed);
        Box::pin(SsmStream {
            inner: stream,
            user: counters,
            state: self.state.clone(),
        })
    }
    fn count_udp(&self, user: &str, up: bool, bytes: usize) {
        let counters = self.state.counters_for(user);
        if up {
            counters.add_up(bytes as u64, 1);
            self.state.global.add_up(bytes as u64, 1);
        } else {
            counters.add_down(bytes as u64, 1);
            self.state.global.add_down(bytes as u64, 1);
        }
    }
    fn udp_session(&self, user: &str) {
        self.state
            .counters_for(user)
            .udp_sessions
            .fetch_add(1, Ordering::Relaxed);
        self.state
            .global
            .udp_sessions
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl Engine {
    /// Managed shadowsocks state for an inbound tag, when an
    /// ssm-api service owns it.
    pub(crate) fn ssm_state(&self, inbound_tag: &str) -> Option<Arc<SsmState>> {
        self.service
            .ssm_states
            .lock()
            .unwrap()
            .get(inbound_tag)
            .cloned()
    }

    pub(crate) fn ssm_tracker(
        &self,
        inbound_tag: &str,
    ) -> Option<Arc<dyn adapter::TrafficTracker>> {
        self.ssm_state(inbound_tag)
            .map(|state| Arc::new(SsmTracker { state }) as Arc<dyn adapter::TrafficTracker>)
    }

    /// Bound address of a started service (tests/host).
    pub fn service_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.service.service_addrs.lock().unwrap().get(tag).copied()
    }
}

pub(crate) fn ssm_user_object(
    state: &SsmState,
    user: &option::NamedUser,
    with_psk: bool,
) -> serde_json::Value {
    let counters = state.counters_for(&user.name).snapshot();
    // service/ssmapi/api.go UserObject JSON fields
    // (uPSK is omitempty).
    let mut object = serde_json::json!({
        "username": user.name,
        "downlinkBytes": counters[1],
        "uplinkBytes": counters[0],
        "downlinkPackets": counters[3],
        "uplinkPackets": counters[2],
        "tcpSessions": counters[4],
        "udpSessions": counters[5],
    });
    if with_psk && !user.password.is_empty() {
        object["uPSK"] = serde_json::json!(user.password);
    }
    object
}

pub(crate) async fn handle_ssm_api(
    _engine: Arc<Engine>,
    mut stream: BoxStream,
    routes: Arc<Vec<(String, Arc<SsmState>)>>,
    cache_path: Option<String>,
) {
    let Some((request, _)) = read_http_request(&mut stream, 1024 * 1024).await else {
        return;
    };
    // service/ssmapi/server.go: routes mount under each servers
    // key, then /server/v1/...
    let mut matched: Option<(&str, &Arc<SsmState>, &str)> = None;
    for (prefix, state) in routes.iter() {
        if let Some(rest) = request.path.strip_prefix(prefix.trim_end_matches('/')) {
            if rest.starts_with("/server/v1") {
                matched = Some((prefix, state, rest));
                break;
            }
        }
    }
    let Some((_, state, rest)) = matched else {
        write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[]).await;
        return;
    };
    let rest = rest.strip_prefix("/server/v1").unwrap_or(rest);
    let mut save = false;
    match (request.method.as_str(), rest) {
        ("GET", "/" | "") => {
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "server": format!("sing-box {}", env!("CARGO_PKG_VERSION")),
                    "apiVersion": "v1",
                }),
                &[],
            )
            .await;
        }
        ("GET", "/users") => {
            let users: Vec<_> = state
                .current_users()
                .iter()
                .map(|u| ssm_user_object(state, u, true))
                .collect();
            write_json(
                &mut stream,
                200,
                &serde_json::json!({ "users": users }),
                &[],
            )
            .await;
        }
        ("POST", "/users") => {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let username = body["username"].as_str().unwrap_or_default().to_string();
            let upsk = body["uPSK"].as_str().unwrap_or_default().to_string();
            let mut users = state.current_users();
            if users.iter().any(|u| u.name == username) {
                // service/ssmapi/api.go error text.
                write_http_response(
                    &mut stream,
                    400,
                    "text/plain",
                    format!("user {username} already exists\n").as_bytes(),
                    &[],
                )
                .await;
                return;
            }
            users.push(option::NamedUser {
                name: username,
                password: upsk,
                ..Default::default()
            });
            state.set_users(users);
            save = true;
            write_http_response(&mut stream, 201, "text/plain", b"", &[]).await;
        }
        ("GET", "/stats") => {
            let clear = request.query.get("clear").is_some_and(|v| v == "true");
            let global = state.global.snapshot();
            let users: Vec<_> = state
                .current_users()
                .iter()
                .map(|u| ssm_user_object(state, u, false))
                .collect();
            if clear {
                state.global.clear();
                for counters in state.per_user.lock().unwrap().values() {
                    counters.clear();
                }
            }
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "downlinkBytes": global[1],
                    "uplinkBytes": global[0],
                    "downlinkPackets": global[3],
                    "uplinkPackets": global[2],
                    "tcpSessions": global[4],
                    "udpSessions": global[5],
                    "users": users,
                }),
                &[],
            )
            .await;
        }
        _ => {
            if let Some(username) = rest.strip_prefix("/users/") {
                let username = url_decode(username);
                let mut users = state.current_users();
                let index = users.iter().position(|u| u.name == username);
                match (request.method.as_str(), index) {
                    ("GET", Some(i)) => {
                        let object = ssm_user_object(state, &users[i], true);
                        write_json(&mut stream, 200, &object, &[]).await;
                    }
                    ("PUT", Some(i)) => {
                        let body: serde_json::Value =
                            serde_json::from_slice(&request.body).unwrap_or_default();
                        users[i].password = body["uPSK"].as_str().unwrap_or_default().to_string();
                        state.set_users(users);
                        save = true;
                        write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                    }
                    ("DELETE", Some(i)) => {
                        users.remove(i);
                        state.set_users(users);
                        save = true;
                        write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                    }
                    _ => {
                        // chi router: known path pattern, wrong
                        // method is 405; unknown user is 404.
                        if matches!(request.method.as_str(), "GET" | "PUT" | "DELETE") {
                            write_http_response(
                                &mut stream,
                                404,
                                "text/plain",
                                b"404 page not found\n",
                                &[],
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut stream,
                                405,
                                "text/plain",
                                b"Method Not Allowed\n",
                                &[],
                            )
                            .await;
                        }
                    }
                }
            } else if matches!(rest, "/" | "" | "/users" | "/stats") {
                // chi router: known path, wrong method.
                write_http_response(&mut stream, 405, "text/plain", b"Method Not Allowed\n", &[])
                    .await;
            } else {
                write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[])
                    .await;
            }
        }
    }
    if save {
        if let Some(path) = &cache_path {
            ssm_save_cache(&routes, path);
        }
    }
}

/// service/ssmapi/cache.go Cache JSON: endpoints keyed by the
/// servers map key (route prefix), 2-space indent, sorted
/// maps, zero per-user counters and empty user entries
/// omitted (encodeCache).
pub(crate) fn ssm_save_cache(routes: &[(String, Arc<SsmState>)], path: &str) {
    let mut endpoints = serde_json::Map::new();
    let mut sorted_routes: Vec<&(String, Arc<SsmState>)> = routes.iter().collect();
    sorted_routes.sort_by(|a, b| a.0.cmp(&b.0));
    for (prefix, state) in sorted_routes {
        let global = state.global.snapshot();
        let mut users = serde_json::Map::new();
        for user in state.current_users() {
            if !user.name.is_empty() && !user.password.is_empty() {
                users.insert(user.name.clone(), serde_json::json!(user.password));
            }
        }
        let per_user = state.per_user.lock().unwrap();
        let field = |index: usize| {
            let mut entries: Vec<(&String, u64)> = per_user
                .iter()
                .map(|(name, counters)| (name, counters.snapshot()[index]))
                .filter(|(_, value)| *value > 0)
                .collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut map = serde_json::Map::new();
            for (name, value) in entries {
                map.insert(name.clone(), serde_json::json!(value));
            }
            serde_json::Value::Object(map)
        };
        endpoints.insert(
            prefix.clone(),
            serde_json::json!({
                "global_uplink": global[0],
                "global_downlink": global[1],
                "global_uplink_packets": global[2],
                "global_downlink_packets": global[3],
                "global_tcp_sessions": global[4],
                "global_udp_sessions": global[5],
                "user_uplink": field(0),
                "user_downlink": field(1),
                "user_uplink_packets": field(2),
                "user_downlink_packets": field(3),
                "user_tcp_sessions": field(4),
                "user_udp_sessions": field(5),
                "users": users,
            }),
        );
    }
    let cache = serde_json::json!({ "endpoints": endpoints });
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    // saveCache skips the write when unchanged; the periodic
    // saver relies on that to avoid churn.
    let encoded = serde_json::to_vec_pretty(&cache).unwrap_or_default();
    if std::fs::read(path).is_ok_and(|existing| existing == encoded) {
        return;
    }
    let _ = std::fs::write(path, encoded);
}

pub(crate) fn ssm_load_cache(
    engine: &Engine,
    service_tag: &str,
    routes: &[(String, Arc<SsmState>)],
    path: &str,
) {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            engine.log_tagged(
                LogLevel::Error,
                &common::instance_log_tag("service", "ssm-api", service_tag),
                format!("load cache: {e}, saving disabled"),
            );
            return;
        }
    };
    if raw.is_empty() {
        return;
    }
    let cache = match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(cache) => cache,
        Err(e) => {
            // loadCache removes a corrupt cache file.
            let _ = std::fs::remove_file(path);
            engine.log_tagged(
                LogLevel::Error,
                &common::instance_log_tag("service", "ssm-api", service_tag),
                format!("load cache: {e}, saving disabled"),
            );
            return;
        }
    };
    for (prefix, state) in routes {
        let Some(endpoint) = cache["endpoints"].get(prefix) else {
            continue;
        };
        let get = |key: &str| endpoint[key].as_u64().unwrap_or(0);
        state.global.restore([
            get("global_uplink"),
            get("global_downlink"),
            get("global_uplink_packets"),
            get("global_downlink_packets"),
            get("global_tcp_sessions"),
            get("global_udp_sessions"),
        ]);
        if let Some(users) = endpoint["users"].as_object() {
            let restored: Vec<option::NamedUser> = users
                .iter()
                .map(|(name, psk)| option::NamedUser {
                    name: name.clone(),
                    password: psk.as_str().unwrap_or_default().to_string(),
                    ..Default::default()
                })
                .collect();
            state.set_users(restored);
        }
        // Per-user counters restore for every cached user, not
        // only currently listed ones (typedAtomicInt64Map).
        let mut names: Vec<String> = state
            .current_users()
            .iter()
            .map(|u| u.name.clone())
            .collect();
        for key in [
            "user_uplink",
            "user_downlink",
            "user_uplink_packets",
            "user_downlink_packets",
            "user_tcp_sessions",
            "user_udp_sessions",
        ] {
            if let Some(map) = endpoint[key].as_object() {
                for name in map.keys() {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
            }
        }
        for name in names {
            let counters = state.counters_for(&name);
            let get_user = |key: &str| {
                endpoint[key]
                    .get(&name)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            };
            counters.restore([
                get_user("user_uplink"),
                get_user("user_downlink"),
                get_user("user_uplink_packets"),
                get_user("user_downlink_packets"),
                get_user("user_tcp_sessions"),
                get_user("user_udp_sessions"),
            ]);
        }
    }
}

pub(crate) async fn start_ssm_api(
    engine: &Arc<Engine>,
    service: &option::Service,
) -> Result<(), CoreError> {
    // service/ssmapi/server.go NewService validation.
    let mut routes: Vec<(String, Arc<SsmState>)> = Vec::new();
    for (index, (prefix, inbound_tag)) in service.ssm_servers.iter().enumerate() {
        let inbound = engine
            .options
            .inbounds
            .iter()
            .find(|i| &i.tag == inbound_tag)
            .ok_or_else(|| {
                msg(format!(
                    "parse SSM server[{index}]: inbound {inbound_tag} not found"
                ))
            })?;
        match &inbound.kind {
            option::InboundKind::Shadowsocks { managed, users, .. } if *managed => {
                let state = engine
                    .service
                    .ssm_states
                    .lock()
                    .unwrap()
                    .entry(inbound_tag.clone())
                    .or_insert_with(|| Arc::new(SsmState::new(users.clone())))
                    .clone();
                routes.push((prefix.clone(), state));
            }
            other => {
                return Err(msg(format!(
                    "parse SSM server[{index}]: inbound/{}[{inbound_tag}] is not a SSM server",
                    other.type_name()
                )));
            }
        }
    }
    let routes = Arc::new(routes);
    if let Some(path) = &service.cache_path {
        ssm_load_cache(engine, &service.tag, &routes, path);
        // service/ssmapi/server.go saves every minute.
        let routes = routes.clone();
        let path = path.clone();
        runtime::spawn_scoped(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                ssm_save_cache(&routes, &path);
            }
        });
    }
    let cache_path = service.cache_path.clone();
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let routes = routes.clone();
            let cache_path = cache_path.clone();
            async move {
                handle_ssm_api(engine, stream, routes, cache_path).await;
            }
        },
    )
    .await?;
    Ok(())
}
