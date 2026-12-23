// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- hysteria-realm (`protocol/hysteria2/realm_server.go`) ----

pub(crate) struct RealmSession {
    pub(crate) id: String,
    pub(crate) realm_id: String,
    pub(crate) username: String,
    pub(crate) addresses: Mutex<Vec<String>>,
    pub(crate) expires: Mutex<Instant>,
    pub(crate) events: tokio::sync::mpsc::Sender<(String, serde_json::Value)>,
    pub(crate) closed: AtomicBool,
}

pub(crate) struct RealmState {
    // token -> (name, max_realms)
    pub(crate) token_map: HashMap<String, (String, i64)>,
    pub(crate) sessions: Mutex<HashMap<String, Arc<RealmSession>>>,
    pub(crate) realms: Mutex<HashMap<String, Arc<RealmSession>>>,
    pub(crate) user_counts: Mutex<HashMap<String, i64>>,
    pub(crate) pending: Mutex<HashMap<String, tokio::sync::oneshot::Sender<Vec<String>>>>,
}

pub(crate) const REALM_SESSION_TTL: Duration = Duration::from_secs(60);
pub(crate) const REALM_MAX_ADDRESSES: usize = 8;
pub(crate) const REALM_MAX_PENDING: usize = 16;

pub(crate) fn realm_error(status: u16, error: &str, message: &str) -> (u16, serde_json::Value) {
    (
        status,
        serde_json::json!({ "error": error, "message": message }),
    )
}

pub(crate) fn realm_name_valid(id: &str) -> bool {
    // realmPattern ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    id.len() <= 64 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub(crate) fn validate_addresses(
    value: &serde_json::Value,
) -> Result<Vec<String>, (u16, serde_json::Value)> {
    let addresses: Vec<String> = value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        return Err(realm_error(
            400,
            "bad_request",
            "at least one address required",
        ));
    }
    if addresses.len() > REALM_MAX_ADDRESSES {
        return Err(realm_error(
            400,
            "bad_request",
            "too many addresses (max 8)",
        ));
    }
    for address in &addresses {
        if address.parse::<SocketAddr>().is_err() {
            return Err(realm_error(
                400,
                "bad_request",
                &format!("invalid address: {address}"),
            ));
        }
    }
    Ok(addresses)
}

pub(crate) fn validate_hex_field(
    body: &serde_json::Value,
    name: &str,
    len: usize,
) -> Result<String, (u16, serde_json::Value)> {
    let value = body[name].as_str().unwrap_or_default();
    if value.len() != len {
        return Err(realm_error(
            400,
            "bad_request",
            &format!("{name} must be {len} hex characters"),
        ));
    }
    if hex_decode(value).is_none() {
        return Err(realm_error(
            400,
            "bad_request",
            &format!("{name} must be valid hex"),
        ));
    }
    Ok(value.to_string())
}

impl RealmState {
    pub(crate) fn remove_session(&self, session: &Arc<RealmSession>) {
        if session.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let mut realms = self.realms.lock().unwrap();
        if realms
            .get(&session.realm_id)
            .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            realms.remove(&session.realm_id);
        }
        drop(realms);
        if self.sessions.lock().unwrap().remove(&session.id).is_some() {
            let mut counts = self.user_counts.lock().unwrap();
            if let Some(count) = counts.get_mut(&session.username) {
                *count -= 1;
                if *count <= 0 {
                    counts.remove(&session.username);
                }
            }
        }
    }

    pub(crate) fn session_by_token(
        &self,
        token: &str,
        realm_id: &str,
    ) -> Option<Arc<RealmSession>> {
        let session = self.sessions.lock().unwrap().get(token).cloned()?;
        if session.realm_id != realm_id
            || session.closed.load(Ordering::Relaxed)
            || Instant::now() > *session.expires.lock().unwrap()
        {
            return None;
        }
        Some(session)
    }
}

pub(crate) async fn handle_realm(
    _engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    state: Arc<RealmState>,
) {
    // realm_server.go middleware.RequestSize(4096).
    let Some((request, _)) = read_http_request(&mut stream, 4096).await else {
        return;
    };
    let segments: Vec<&str> = request.path.trim_matches('/').split('/').collect();
    let route = if segments.len() >= 2 && segments[0] == "v1" {
        Some((segments[1].to_string(), segments[2..].join("/")))
    } else {
        None
    };
    let Some((realm_id, action)) = route else {
        let (status, body) = realm_error(404, "not_found", "unknown path");
        write_json(&mut stream, status, &body, &[]).await;
        return;
    };
    if !realm_name_valid(&realm_id) {
        let (status, body) = realm_error(400, "bad_request", "invalid realm name");
        write_json(&mut stream, status, &body, &[]).await;
        return;
    }
    let bearer = request
        .header("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::to_string);
    let method = request.method.as_str();
    let body_json: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let json_invalid = !request.body.is_empty() && body_json.is_null();

    let auth_user = |state: &RealmState| -> Option<(String, i64)> {
        bearer
            .as_ref()
            .and_then(|token| state.token_map.get(token).cloned())
    };
    let auth_session = |state: &RealmState| -> Option<Arc<RealmSession>> {
        bearer
            .as_ref()
            .and_then(|token| state.session_by_token(token, &realm_id))
    };

    match (method, action.as_str()) {
        // POST /v1/{id}/ register (authUser)
        ("POST", "") => {
            let Some((username, max_realms)) = auth_user(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid realm token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            if json_invalid {
                let (status, body) = realm_error(400, "bad_request", "invalid json");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let addresses = match validate_addresses(&body_json["addresses"]) {
                Ok(a) => a,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let taken = {
                let realms = state.realms.lock().unwrap();
                realms.get(&realm_id).is_some_and(|existing| {
                    !existing.closed.load(Ordering::Relaxed)
                        && Instant::now() <= *existing.expires.lock().unwrap()
                })
            };
            if taken {
                let (status, body) = realm_error(409, "realm_taken", "realm already registered");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            if max_realms > 0
                && state
                    .user_counts
                    .lock()
                    .unwrap()
                    .get(&username)
                    .copied()
                    .unwrap_or(0)
                    >= max_realms
            {
                let (status, body) =
                    realm_error(429, "realm_limit_reached", "per-user realm limit reached");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let session_id = hex_encode(&random_bytes::<16>());
            let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
            let session = Arc::new(RealmSession {
                id: session_id.clone(),
                realm_id: realm_id.clone(),
                username: username.clone(),
                addresses: Mutex::new(addresses),
                expires: Mutex::new(Instant::now() + REALM_SESSION_TTL),
                events: event_tx,
                closed: AtomicBool::new(false),
            });
            // The events receiver lives with the session until an
            // SSE subscriber takes it; store it in a side map.
            realm_store_event_rx(&session_id, _event_rx);
            state
                .sessions
                .lock()
                .unwrap()
                .insert(session_id.clone(), session.clone());
            state
                .realms
                .lock()
                .unwrap()
                .insert(realm_id.clone(), session.clone());
            *state
                .user_counts
                .lock()
                .unwrap()
                .entry(username)
                .or_insert(0) += 1;
            // Session expiry timer (realm_server.go sessionTTL).
            {
                let state = state.clone();
                let session = session.clone();
                runtime::spawn_scoped(async move {
                    loop {
                        let expires = *session.expires.lock().unwrap();
                        let wait = expires.saturating_duration_since(Instant::now());
                        if wait.is_zero() {
                            state.remove_session(&session);
                            return;
                        }
                        tokio::time::sleep(wait).await;
                        if session.closed.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                });
            }
            write_json(
                &mut stream,
                200,
                &serde_json::json!({ "session_id": session_id, "ttl": 60 }),
                &[],
            )
            .await;
        }
        // DELETE /v1/{id}/ deregister (authSession)
        ("DELETE", "") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            state.remove_session(&session);
            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
        }
        // GET /v1/{id}/events SSE (authSession)
        ("GET", "events") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let Some(mut rx) = realm_take_event_rx(&session.id) else {
                let (status, body) = realm_error(503, "rate_limited", "events already subscribed");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            while let Some((kind, data)) = rx.recv().await {
                let frame = format!("event: {kind}\ndata: {data}\n\n");
                if stream.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
                if stream.flush().await.is_err() {
                    break;
                }
                if session.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
        // POST /v1/{id}/heartbeat (authSession)
        ("POST", "heartbeat") => {
            let Some(session) = auth_session(&state) else {
                let (status, body) = realm_error(401, "invalid_token", "invalid session token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            if !body_json["addresses"].is_null() {
                match validate_addresses(&body_json["addresses"]) {
                    Ok(addresses) => *session.addresses.lock().unwrap() = addresses,
                    Err((status, body)) => {
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                }
            }
            *session.expires.lock().unwrap() = Instant::now() + REALM_SESSION_TTL;
            let _ = session
                .events
                .try_send(("heartbeat_ack".into(), serde_json::json!({ "ttl": 60 })));
            write_json(&mut stream, 200, &serde_json::json!({ "ttl": 60 }), &[]).await;
        }
        // POST /v1/{id}/connect (authUser)
        ("POST", "connect") => {
            if auth_user(&state).is_none() {
                let (status, body) = realm_error(401, "invalid_token", "invalid realm token");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            if json_invalid {
                let (status, body) = realm_error(400, "bad_request", "invalid json");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let addresses = match validate_addresses(&body_json["addresses"]) {
                Ok(a) => a,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let nonce = match validate_hex_field(&body_json, "nonce", 32) {
                Ok(v) => v,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let obfs = match validate_hex_field(&body_json, "obfs", 64) {
                Ok(v) => v,
                Err((status, body)) => {
                    write_json(&mut stream, status, &body, &[]).await;
                    return;
                }
            };
            let session = state.realms.lock().unwrap().get(&realm_id).cloned();
            let Some(session) = session.filter(|s| {
                !s.closed.load(Ordering::Relaxed) && Instant::now() <= *s.expires.lock().unwrap()
            }) else {
                let (status, body) = realm_error(404, "realm_not_found", "realm not registered");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            };
            let (tx, rx) = tokio::sync::oneshot::channel::<Vec<String>>();
            let pending_full = {
                let mut pending = state.pending.lock().unwrap();
                if pending.len() >= REALM_MAX_PENDING {
                    true
                } else {
                    pending.insert(nonce.clone(), tx);
                    false
                }
            };
            if pending_full {
                let (status, body) =
                    realm_error(503, "rate_limited", "too many in-flight connect attempts");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            let event = serde_json::json!({
                "addresses": addresses,
                "nonce": nonce,
                "obfs": obfs,
            });
            if session.events.try_send(("punch".into(), event)).is_err() {
                state.pending.lock().unwrap().remove(&nonce);
                let (status, body) = realm_error(503, "rate_limited", "server event buffer full");
                write_json(&mut stream, status, &body, &[]).await;
                return;
            }
            // connectResponseTimeout 10s; on timeout the
            // registered addresses are returned.
            let response_addresses = match tokio::time::timeout(Duration::from_secs(10), rx).await {
                Ok(Ok(addresses)) => addresses,
                _ => session.addresses.lock().unwrap().clone(),
            };
            state.pending.lock().unwrap().remove(&nonce);
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "addresses": response_addresses,
                    "nonce": nonce,
                    "obfs": obfs,
                }),
                &[],
            )
            .await;
        }
        _ => {
            if method == "POST" {
                if let Some(nonce) = action.strip_prefix("connects/") {
                    // POST /v1/{id}/connects/{nonce} (authSession)
                    if auth_session(&state).is_none() {
                        let (status, body) =
                            realm_error(401, "invalid_token", "invalid session token");
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                    if nonce.len() != 32 || hex_decode(nonce).is_none() {
                        let (status, body) =
                            realm_error(400, "bad_request", "nonce must be 32 hex characters");
                        write_json(&mut stream, status, &body, &[]).await;
                        return;
                    }
                    let addresses = match validate_addresses(&body_json["addresses"]) {
                        Ok(a) => a,
                        Err((status, body)) => {
                            write_json(&mut stream, status, &body, &[]).await;
                            return;
                        }
                    };
                    let sender = state.pending.lock().unwrap().remove(nonce);
                    match sender {
                        Some(sender) => {
                            let _ = sender.send(addresses);
                            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
                        }
                        None => {
                            let (status, body) = realm_error(
                                404,
                                "attempt_not_found",
                                "no pending attempt for nonce",
                            );
                            write_json(&mut stream, status, &body, &[]).await;
                        }
                    }
                    return;
                }
            }
            if ["", "events", "heartbeat", "connect"].contains(&action.as_str())
                || action.starts_with("connects/")
            {
                let (status, body) = realm_error(405, "bad_request", "method not allowed");
                write_json(&mut stream, status, &body, &[]).await;
            } else {
                let (status, body) = realm_error(404, "not_found", "unknown path");
                write_json(&mut stream, status, &body, &[]).await;
            }
        }
    }
}

// SSE receivers are single-subscriber; parked here between
// register and the events subscription.
pub(crate) type RealmEventRx = tokio::sync::mpsc::Receiver<(String, serde_json::Value)>;
pub(crate) static REALM_EVENT_RX: std::sync::OnceLock<Mutex<HashMap<String, RealmEventRx>>> =
    std::sync::OnceLock::new();

pub(crate) fn realm_event_rx_map() -> &'static Mutex<HashMap<String, RealmEventRx>> {
    REALM_EVENT_RX.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn realm_store_event_rx(session_id: &str, rx: RealmEventRx) {
    realm_event_rx_map()
        .lock()
        .unwrap()
        .insert(session_id.to_string(), rx);
}

pub(crate) fn realm_take_event_rx(session_id: &str) -> Option<RealmEventRx> {
    realm_event_rx_map().lock().unwrap().remove(session_id)
}

pub(crate) async fn start_hysteria_realm(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    let state = Arc::new(RealmState {
        token_map: service
            .realm_users
            .iter()
            .map(|(name, token, max)| (token.clone(), (name.clone(), *max)))
            .collect(),
        sessions: Mutex::new(HashMap::new()),
        realms: Mutex::new(HashMap::new()),
        user_counts: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
    });
    serve_tcp_http(
        engine,
        service,
        &["h2", "http/1.1"],
        move |engine, stream, _| {
            let state = state.clone();
            async move {
                handle_realm(engine, stream, state).await;
            }
        },
    )
    .await?;
    Ok(())
}
