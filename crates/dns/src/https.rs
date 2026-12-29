// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// One acquired DoH connection for an exchange attempt.
enum DohAcquired {
    H1 {
        stream: Box<DohStream>,
        from_pool: bool,
    },
    H2 {
        session: DohInFlight,
        from_pool: bool,
    },
}

impl DohAcquired {
    fn is_from_pool(&self) -> bool {
        match self {
            DohAcquired::H1 { from_pool, .. } | DohAcquired::H2 { from_pool, .. } => *from_pool,
        }
    }
}

impl DnsRouter {
    pub async fn https_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // dns/transport/https.go: empty path/method are unset,
        // defaulting to /dns-query and POST.
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        let method = method.filter(|m| !m.is_empty()).unwrap_or("POST");
        // https.go NewHTTPS / http3.go NewHTTP3: a Host
        // header wins over the TLS server name and is not
        // forwarded as a regular header.
        // Official b4ea548: an explicit Host header is used
        // verbatim; the SNI/server fallback is
        // FormatHostPort(host, server_port, 443) — a
        // non-default port is kept and IPv6 is bracketed.
        let host = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| {
                common::format_host_port(
                    remote.tls_server_name().unwrap_or(&remote.server),
                    remote.server_port.unwrap_or(0),
                    443,
                )
            });
        let headers: Vec<(String, String)> = headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("host"))
            .cloned()
            .collect();
        let headers = &headers[..];
        // https.go: the wire query is rebuilt (Id 0 for cache
        // friendliness, RD only, no client EDNS/additional
        // records). Forwarding the hijacked client message
        // verbatim (EDNS options, extra sections) drew HTTP 400
        // from Cloudflare on every lookup (prism.13 log).
        let mut wire = query.clone();
        wire.id = 0;
        wire.flags = 0x0100;
        wire.answers.clear();
        wire.authority.clear();
        wire.additional.clear();
        // Keep only ECS installed by DNS policy, never arbitrary client
        // EDNS or an ECS supplied by the hijacked client.
        wire.edns = None;
        if !ctx.remove_client_subnet {
            if let Some(subnet) =
                ctx.client_subnet
                    .as_deref()
                    .or(self.options.dns.client_subnet.as_deref())
            {
                let normalized = normalize_client_subnet(subnet);
                if let Some(ecs) = ecs_option(normalized.as_deref().unwrap_or(subnet)) {
                    wire.edns = Some(Edns {
                        udp_size: 1232,
                        options: vec![(8, ecs)],
                        ..Default::default()
                    });
                }
            }
        }
        let body = wire.encode();
        let mut req = String::new();
        if method == "GET" {
            req.push_str(&format!(
                "GET {path}?dns={} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\n",
                base64url(&body)
            ));
        } else {
            req.push_str(&format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        // Keep-alive + pool (see DnsState::doh_pool): a fresh
        // TCP+TLS per query, often through a detour node, was a
        // serial handshake pair (A + AAAA) before every cold
        // node dial in a speed test.
        req.push_str("Connection: keep-alive\r\n\r\n");
        let mut request = req.into_bytes();
        if method != "GET" {
            request.extend_from_slice(&body);
        }
        // Pool key includes the resolved leaf: a selector
        // switch must not reuse the previous leaf's connection.
        // Pin the selected leaf once. A rotating selector must not dial a
        // different leaf from the one used to identify the pooled session.
        let mut dial = remote.clone();
        if let Some(detour) = &remote.detour {
            dial.detour = Some(self.ctx().resolve_group(detour)?);
        }
        let pool_key = format!(
            "doh:{:x}",
            pool_key_hash(&(
                &remote.server,
                remote.server_port.filter(|p| *p != 0).unwrap_or(443),
                &remote.detour,
                &dial.detour,
                &host,
                &remote.dialer,
                &remote.domain_resolver,
                net::current_dialer_options(),
                remote.effective_tls(&["h2", "http/1.1"], false),
                ctx.server_log_tag(),
            ))
        );
        // One retry on a fresh connection when a pooled
        // connection turns out stale (server closed it while
        // idle): the failure must not surface as a DNS error.
        // HTTP/2 sessions are shared, not checked out: they
        // stay in the pool while in use and concurrent queries
        // multiplex streams over one session (Go
        // http.Transport); only HTTP/1.1 keeps exclusive
        // checkout. Establishment is single-flighted per pool
        // key so a cold burst dials once.
        let mut exclude_h2: Option<u64> = None;
        for attempt in 0..2 {
            let acquired = self
                .acquire_doh(&pool_key, &dial, ctx, attempt > 0, exclude_h2)
                .await?;
            let from_pool = acquired.is_from_pool();
            // Reserve one fresh dial for a half-open pooled connection
            // (pre-9ce28c0). A healthy but slow h2 stream must not be
            // replayed on a very short budget. Allow at least 350ms per
            // leg for h2. Never cut the replacement attempt short.
            let remaining = self.ctx_remaining(ctx);
            let window = pooled_window(remaining, matches!(acquired, DohAcquired::H2 { .. }));
            let pooled_deadline = (from_pool && attempt == 0)
                .then_some(window)
                .flatten()
                .map(|window| tokio::time::Instant::now() + window);
            let attempt_ctx;
            let attempt_ctx = match pooled_deadline {
                Some(deadline) => {
                    attempt_ctx = ctx.with_deadline(deadline);
                    &attempt_ctx
                }
                None => ctx,
            };
            let mut acquired = acquired;
            let round_trip = async {
                match &mut acquired {
                    DohAcquired::H1 { stream, .. } => {
                        self.https_round_trip(stream, &request, attempt_ctx).await
                    }
                    DohAcquired::H2 { session, .. } => self
                        .https_h2_round_trip(
                            session.0.send.clone(),
                            method,
                            path,
                            &host,
                            headers,
                            &body,
                            attempt_ctx,
                        )
                        .await
                        .map(|message| (message, true)),
                }
            };
            let result = match pooled_deadline {
                // Also bounds the h1 write, which has no
                // internal timeout.
                Some(deadline) => tokio::time::timeout_at(deadline, round_trip)
                    .await
                    .map_err(|_| msg("dns: https pooled connection timeout"))
                    .and_then(|result| result),
                None => round_trip.await,
            };
            match result {
                Ok((message, reusable)) => {
                    // A pooled connection with a leftover response
                    // would otherwise answer this query with
                    // another name's (often empty) result.
                    let question_matches =
                        message.id == wire.id
                            && message.flags & 0x8000 != 0
                            && message.questions.len() == wire.questions.len()
                            && message.questions.iter().zip(&wire.questions).all(
                                |(q, expected)| {
                                    q.qtype == expected.qtype
                                        && q.qclass == expected.qclass
                                        && q.name.trim_end_matches('.').eq_ignore_ascii_case(
                                            expected.name.trim_end_matches('.'),
                                        )
                                },
                            );
                    if !question_matches {
                        if let DohAcquired::H2 { session, .. } = &acquired {
                            self.evict_doh_h2(&pool_key, session.0.id);
                        }
                        return Err(msg("dns: https response does not match query"));
                    }
                    if reusable {
                        if let DohAcquired::H1 { stream, .. } = acquired {
                            let mut pool = self.dns_state.doh_pool.lock().unwrap();
                            // Capped keys (batch 2): at the
                            // cap the oldest idle key is
                            // evicted; idle streams are
                            // always evictable.
                            if !pool.contains_key(&pool_key) {
                                insert_capped(
                                    &mut pool,
                                    pool_key.clone(),
                                    Vec::new(),
                                    DNS_DOH_POOL_CAP,
                                    |_| true,
                                    |idle: &DohH1Idle| {
                                        idle.iter()
                                            .map(|(since, _)| *since)
                                            .max()
                                            .unwrap_or_else(Instant::now)
                                    },
                                );
                            }
                            if let Some(idle) = pool.get_mut(&pool_key) {
                                if idle.len() < 4 {
                                    idle.push((Instant::now(), stream));
                                }
                            }
                        }
                        // H2: already pooled at establishment.
                    }
                    return Ok(message);
                }
                Err(error) => {
                    let is_timeout = error_class(&error.to_string()) == "timeout";
                    // Remove just this generation, even if several streams
                    // stalled. Existing streams hold their own Arc and can
                    // finish. Late failures cannot unpool the replacement.
                    if let DohAcquired::H2 { session, .. } = &acquired {
                        exclude_h2 = Some(session.0.id);
                        // Grade eviction: an HTTP status / oversize
                        // body proves the session is alive; only
                        // connection-level failures poison it for
                        // every other multiplexed query.
                        if h2_error_evicts(&error.to_string()) {
                            self.evict_doh_h2(&pool_key, session.0.id);
                        }
                    }
                    if from_pool
                        && attempt == 0
                        && (!is_timeout || pooled_deadline.is_some())
                        && !self.ctx_remaining(ctx).is_zero()
                    {
                        // A pooled h1 connection that stalls
                        // (not a clean idle close) means the
                        // detour path died: drain the rest of
                        // the pool so each query does not burn
                        // one; the fresh retry dials again.
                        if is_timeout && matches!(acquired, DohAcquired::H1 { .. }) {
                            self.dns_state.doh_pool.lock().unwrap().remove(&pool_key);
                        }
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Err(msg("dns: https exchange failed"))
    }

    /// Check out a DoH connection: shared h2 session clone
    /// first, then an idle h1 stream (unless `skip_h1`, the
    /// fresh-retry path), else single-flight establishment
    /// under the per-key gate (followers re-check the pools
    /// after the leader dials and reuse its h2 session).
    /// `exclude_h2` keeps a retry off the session it just
    /// evicted if a concurrent query reinserted it.
    async fn acquire_doh(
        self: &Arc<Self>,
        pool_key: &str,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
        skip_h1: bool,
        exclude_h2: Option<u64>,
    ) -> Result<DohAcquired, CoreError> {
        if let Some(session) = self.doh_h2_checkout(pool_key, exclude_h2) {
            return Ok(DohAcquired::H2 {
                session: DohInFlight::new(session),
                from_pool: true,
            });
        }
        if !skip_h1 {
            if let Some(stream) = self.doh_h1_checkout(pool_key) {
                return Ok(DohAcquired::H1 {
                    stream,
                    from_pool: true,
                });
            }
        }
        // Capped + idle-pruned gate map (batch 2).
        let gate = gate_for(&self.dns_state.doh_gates, pool_key);
        // Preserve single establishment on a healthy cold burst. If the
        // owner stalls in CONNECT/TLS, allow one additional establishment
        // per key, under the same exchange budget and exchange permits.
        // All waiters still recheck both pools before sending any bytes.
        let remaining = self.ctx_remaining(ctx);
        // Hedge only when the budget can pay for two dials and
        // the leader has had a real chance to publish; a 1s
        // spare on a detour path double-dialed routinely and
        // discarded the loser's handshake.
        let _guard = tokio::time::timeout(remaining, async {
            match spare_delay(remaining) {
                None => gate.lock_owned().await,
                Some(delay) => tokio::select! {
                    biased;
                    guard = gate.lock_owned() => guard,
                    guard = async {
                        tokio::time::sleep(delay).await;
                        gate_for(&self.dns_state.doh_gates, &format!("spare:{pool_key}")).lock_owned().await
                    } => guard,
                },
            }
        }).await.map_err(|_| msg("dns: https timeout"))?;
        if let Some(session) = self.doh_h2_checkout(pool_key, exclude_h2) {
            return Ok(DohAcquired::H2 {
                session: DohInFlight::new(session),
                from_pool: true,
            });
        }
        if !skip_h1 {
            if let Some(stream) = self.doh_h1_checkout(pool_key) {
                return Ok(DohAcquired::H1 {
                    stream,
                    from_pool: true,
                });
            }
        }
        let stream = self.dial_remote(remote, 443, ctx).await?;
        // https.go NewHTTPS: ALPN h2 + http/1.1 only when the
        // user configured none (D5).
        let (tls, alpn) = tokio::time::timeout(
            self.ctx_remaining(ctx)
                .saturating_sub(Duration::from_millis(50)),
            self.dns_tls_connect(stream, remote, &["h2", "http/1.1"]),
        )
        .await
        .map_err(|_| msg("dns: tls handshake timeout"))??;
        if alpn.as_deref() == Some("h2") {
            let (send, connection) =
                tokio::time::timeout(self.ctx_remaining(ctx), h2::client::handshake(tls))
                    .await
                    .map_err(|_| msg("dns: https h2 handshake timeout"))?
                    .map_err(|e| msg(format!("dns: https h2 handshake: {e}")))?;
            // Registered with the engine TaskTracker (102
            // pattern): the pooled driver outlives this
            // exchange, so stop must abort it instead of
            // relying on runtime shutdown. DohH2Session::drop
            // still aborts it when evicted/expired.
            let task = runtime::spawn_scoped(async move {
                let _ = connection.await;
            })
            .abort_handle();
            let session = DohH2Session::new(send, task);
            // A concurrent establishment may already have published a
            // healthy session. Do not replace it with a late handshake.
            let mut pool = self.dns_state.doh_h2_pool.lock().unwrap();
            if let Some(current) = pool
                .get(pool_key)
                .filter(|s| Some(s.id) != exclude_h2 && !s.idle_expired())
            {
                return Ok(DohAcquired::H2 {
                    session: DohInFlight::new(current.clone()),
                    from_pool: true,
                });
            }
            // Insert before releasing the gate so followers
            // multiplex over this session. Capped keys
            // (batch 2): at the cap the oldest idle session
            // is evicted; when every session is in flight
            // this one stays unpooled (still used below).
            insert_capped(
                &mut pool,
                pool_key.to_string(),
                session.clone(),
                DNS_DOH_POOL_CAP,
                |session: &Arc<DohH2Session>| {
                    session.in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0
                },
                |session: &Arc<DohH2Session>| *session.last_used.lock().unwrap(),
            );
            Ok(DohAcquired::H2 {
                session: DohInFlight::new(session),
                from_pool: false,
            })
        } else {
            Ok(DohAcquired::H1 {
                stream: Box::new(tls),
                from_pool: false,
            })
        }
    }

    fn doh_h2_checkout(
        &self,
        pool_key: &str,
        exclude_h2: Option<u64>,
    ) -> Option<Arc<DohH2Session>> {
        let mut pool = self.dns_state.doh_h2_pool.lock().unwrap();
        match pool.get(pool_key) {
            Some(session) if Some(session.id) != exclude_h2 && !session.idle_expired() => {
                Some(session.clone())
            }
            Some(session) if session.idle_expired() => {
                pool.remove(pool_key);
                None
            }
            _ => None,
        }
    }

    fn doh_h1_checkout(&self, pool_key: &str) -> Option<Box<DohStream>> {
        let mut pool = self.dns_state.doh_pool.lock().unwrap();
        let found = pool.get_mut(pool_key).and_then(|idle| {
            while let Some((since, stream)) = idle.pop() {
                if since.elapsed() < Duration::from_secs(60) {
                    return Some(stream);
                }
            }
            None
        });
        // Empty/expired entries do not linger as keys
        // (batch 2 pool-map bound).
        if pool.get(pool_key).is_some_and(|idle| idle.is_empty()) {
            pool.remove(pool_key);
        }
        found
    }

    fn evict_doh_h2(&self, pool_key: &str, id: u64) {
        let mut pool = self.dns_state.doh_h2_pool.lock().unwrap();
        if pool.get(pool_key).is_some_and(|session| session.id == id) {
            pool.remove(pool_key);
        }
    }

    /// One HTTP/2 request/response on a DoH session
    /// (https.go over the Go transport's h2 path).
    #[allow(clippy::too_many_arguments)]
    pub async fn https_h2_round_trip(
        self: &Arc<Self>,
        send: h2::client::SendRequest<bytes::Bytes>,
        method: &str,
        path: &str,
        host: &str,
        headers: &[(String, String)],
        body: &[u8],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let uri = if method == "GET" {
            format!("https://{host}{path}?dns={}", base64url(body))
        } else {
            format!("https://{host}{path}")
        };
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("accept", "application/dns-message");
        if method != "GET" {
            builder = builder
                .header("content-type", "application/dns-message")
                .header("content-length", body.len().to_string());
        }
        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder
            .body(())
            .map_err(|e| msg(format!("dns: https request: {e}")))?;
        let exchange = async {
            let mut ready = send
                .ready()
                .await
                .map_err(|e| msg(format!("dns: https h2 ready: {e}")))?;
            let (response, mut send_stream) = ready
                .send_request(request, method == "GET")
                .map_err(|e| msg(format!("dns: https h2 send: {e}")))?;
            if method != "GET" {
                send_stream
                    .send_data(bytes::Bytes::copy_from_slice(body), true)
                    .map_err(|e| msg(format!("dns: https h2 body: {e}")))?;
            }
            let response = response
                .await
                .map_err(|e| msg(format!("dns: https h2 response: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(msg(format!(
                    "dns: https status: {}",
                    response.status().as_u16()
                )));
            }
            let mut body_stream = response.into_body();
            let mut raw = Vec::new();
            while let Some(chunk) = body_stream.data().await {
                let chunk = chunk.map_err(|e| msg(format!("dns: https h2 data: {e}")))?;
                let _ = body_stream.flow_control().release_capacity(chunk.len());
                raw.extend_from_slice(&chunk);
                if raw.len() > 1024 * 1024 {
                    return Err(msg("dns: https response too large"));
                }
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(self.ctx_remaining(ctx), exchange)
            .await
            .map_err(|_| msg("dns: https timeout"))?
    }

    /// One HTTP/1.1 request/response on a DoH connection.
    /// Returns the message and whether the connection may be
    /// pooled (framed response fully consumed, server did not
    /// ask to close).
    pub async fn https_round_trip(
        self: &Arc<Self>,
        tls: &mut DohStream,
        request: &[u8],
        ctx: &QueryCtx<'_>,
    ) -> Result<(Message, bool), CoreError> {
        tls.write_all(request).await?;
        // Read the HTTP response by framing, not to EOF: DoH
        // servers (e.g. Tencent 1.12.12.12) close without TLS
        // close_notify, and rustls read_to_end then errors with
        // UnexpectedEof discarding a complete response (Go
        // http.Transport tolerates this). Stop once headers +
        // Content-Length / terminal chunk are in; an EOF error
        // with a parseable response is success.
        let mut raw = Vec::new();
        let read_deadline = ctx
            .deadline
            .unwrap_or_else(|| tokio::time::Instant::now() + self.ctx_remaining(ctx));
        let mut eof = false;
        loop {
            if http_response_complete(&raw) {
                break;
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout_at(read_deadline, tls.read(&mut chunk)).await {
                Err(_) => return Err(msg("dns: https timeout")),
                Ok(Ok(0)) => {
                    eof = true;
                    break;
                }
                Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => {
                    if raw.is_empty() {
                        return Err(e.into());
                    }
                    eof = true;
                    break;
                }
            }
            if raw.len() > 1024 * 1024 {
                return Err(msg("dns: https response too large"));
            }
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| msg("dns: bad https response"))?;
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let mut status = head.lines().next().unwrap_or("").split_ascii_whitespace();
        let version = status.next();
        if !matches!(version, Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
            return Err(msg(format!(
                "dns: https status: {}",
                head.lines().next().unwrap_or("")
            )));
        }
        let mut length = None;
        let mut chunked = false;
        let mut close = false;
        let mut keep_alive = false;
        for line in head.lines().skip(1) {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| msg("dns: invalid https header"))?;
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = value
                    .parse::<usize>()
                    .map_err(|_| msg("dns: invalid https content length"))?;
                if length.replace(len).is_some_and(|old| old != len) {
                    return Err(msg("dns: conflicting https content lengths"));
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(msg("dns: unsupported https transfer encoding"));
                }
                chunked = true;
            } else if name.eq_ignore_ascii_case("connection") {
                for token in value.split(',').map(str::trim) {
                    close |= token.eq_ignore_ascii_case("close");
                    keep_alive |= token.eq_ignore_ascii_case("keep-alive");
                }
            }
        }
        let body = &raw[split + 4..];
        if chunked && length.is_some() {
            return Err(msg("dns: ambiguous https framing"));
        }
        let framed = chunked || length.is_some();
        if framed && http_response_consumed(&raw) != Some(raw.len()) {
            return Err(msg("dns: incomplete or overlong https response"));
        }
        let reusable = framed && !eof && !close && (version == Some("HTTP/1.1") || keep_alive);
        if chunked {
            return Ok((Message::decode(&decode_chunked(body))?, reusable));
        }
        Ok((Message::decode(body)?, reusable))
    }
}

/// 140b: chunk-size line with optional chunk extensions
/// (RFC 7230 §4.1): `size *( ";" ext-name [ "=" ext-val ] )`,
/// ext-val is token or quoted-string. Invalid extension
/// syntax rejects the line.
pub fn parse_chunk_size_line(line: &[u8]) -> Option<usize> {
    fn is_tchar(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }
    fn trim_ows(mut v: &[u8]) -> &[u8] {
        while v.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            v = &v[1..];
        }
        while v.last().is_some_and(|b| *b == b' ' || *b == b'\t') {
            v = &v[..v.len() - 1];
        }
        v
    }
    let mut parts = line.split(|b| *b == b';');
    let size_part = trim_ows(parts.next()?);
    if size_part.is_empty() || !size_part.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let size = usize::from_str_radix(std::str::from_utf8(size_part).ok()?, 16).ok()?;
    // Re-join remainder: quoted-string may contain ';'.
    let rest_start = line.iter().position(|b| *b == b';');
    let Some(mut rest) = rest_start.map(|i| &line[i..]) else {
        return Some(size);
    };
    while !rest.is_empty() {
        // rest starts with ';'
        rest = trim_ows(&rest[1..]);
        let name_len = rest.iter().take_while(|b| is_tchar(**b)).count();
        if name_len == 0 {
            return None;
        }
        rest = trim_ows(&rest[name_len..]);
        if rest.first() == Some(&b'=') {
            rest = trim_ows(&rest[1..]);
            if rest.first() == Some(&b'"') {
                // quoted-string with quoted-pair escapes
                let mut i = 1;
                loop {
                    match rest.get(i) {
                        None => return None,
                        Some(b'\\') => {
                            rest.get(i + 1)?;
                            i += 2;
                        }
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(b) if *b < 0x20 && *b != b'\t' => return None,
                        Some(_) => i += 1,
                    }
                }
                rest = trim_ows(&rest[i..]);
            } else {
                let val_len = rest.iter().take_while(|b| is_tchar(**b)).count();
                if val_len == 0 {
                    return None;
                }
                rest = trim_ows(&rest[val_len..]);
            }
        }
        if rest.is_empty() {
            break;
        }
        if rest.first() != Some(&b';') {
            return None;
        }
    }
    Some(size)
}

/// True once `raw` holds a full HTTP response head plus a body
/// satisfying Content-Length, or a terminal chunk. No framing
/// header means read-to-EOF semantics (not complete).
pub fn http_response_complete(raw: &[u8]) -> bool {
    http_response_consumed(raw).is_some()
}

/// Bytes consumed by one framed response, or None if
/// incomplete/unframed. Chunked includes the trailer section.
pub fn http_response_consumed(raw: &[u8]) -> Option<usize> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let body = &raw[split + 4..];
    if head.lines().any(|line| {
        line.strip_prefix("transfer-encoding:")
            .is_some_and(|v| v.trim() == "chunked")
    }) {
        // Terminal 0-chunk + trailers (134).
        let mut pos = 0;
        loop {
            let nl = body[pos..].windows(2).position(|w| w == b"\r\n")?;
            let size = parse_chunk_size_line(&body[pos..pos + nl])?;
            pos += nl + 2;
            if size == 0 {
                // 134: consume trailer section up to the
                // terminating empty line before the response
                // counts complete / connection reusable.
                loop {
                    let tnl = body[pos..].windows(2).position(|w| w == b"\r\n")?;
                    if tnl == 0 {
                        return Some(split + 4 + pos + 2);
                    }
                    pos += tnl + 2;
                }
            }
            let end = pos.checked_add(size)?;
            if body.get(end..end.checked_add(2)?)? != b"\r\n" {
                return None;
            }
            pos = end + 2;
        }
    }
    match head.lines().find_map(|l| {
        l.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    }) {
        Some(len) if body.len() >= len => Some(split + 4 + len),
        _ => None,
    }
}

pub fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(nl) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let Some(size) = parse_chunk_size_line(&body[pos..pos + nl]) else {
            break;
        };
        pos += nl + 2;
        if size == 0 || size > body.len().saturating_sub(pos) {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    out
}

/// Early deadline for a pooled attempt, reserving budget for
/// one fresh dial if the pooled connection is half-open.
/// H1 is exclusive and often stale: half budget, capped 2s.
/// H2 is shared and usually healthy: cutting it at half
/// budget false-killed slow-but-live streams and evicted the
/// session for everyone, so reserve only a dial-sized slice
/// (1-2s) and skip the cut entirely under 3s remaining.
fn pooled_window(remaining: Duration, is_h2: bool) -> Option<Duration> {
    if is_h2 {
        if remaining < Duration::from_secs(3) {
            return None;
        }
        let reserve = (remaining / 3).clamp(Duration::from_secs(1), Duration::from_secs(2));
        Some(remaining - reserve)
    } else {
        Some((remaining / 2).min(Duration::from_secs(2)))
    }
}

/// Delay before a waiter may hedge with a spare establishment.
/// None when the budget cannot pay for two dials.
fn spare_delay(remaining: Duration) -> Option<Duration> {
    if remaining < Duration::from_secs(3) {
        return None;
    }
    Some(
        (remaining / 2)
            .max(Duration::from_secs(2))
            .min(remaining - Duration::from_secs(1)),
    )
}

/// Whether an h2 round-trip error proves the shared session is
/// dead. HTTP status and oversize bodies are application
/// answers over a live session and must not evict it.
fn h2_error_evicts(error: &str) -> bool {
    !error.contains("https status") && !error.contains("response too large")
}

#[cfg(test)]
mod https_budget_tests {
    use super::*;

    #[test]
    fn h2_window_reserves_dial_not_half_budget() {
        assert_eq!(
            pooled_window(Duration::from_secs(10), true),
            Some(Duration::from_secs(8))
        );
        assert_eq!(
            pooled_window(Duration::from_secs(3), true),
            Some(Duration::from_secs(2))
        );
        assert_eq!(pooled_window(Duration::from_millis(2900), true), None);
        assert_eq!(
            pooled_window(Duration::from_secs(10), false),
            Some(Duration::from_secs(2))
        );
    }

    #[test]
    fn spare_hedge_needs_budget_and_patience() {
        assert_eq!(spare_delay(Duration::from_secs(2)), None);
        assert_eq!(
            spare_delay(Duration::from_secs(3)),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            spare_delay(Duration::from_secs(10)),
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn eviction_grading() {
        assert!(h2_error_evicts("dns: https timeout"));
        assert!(h2_error_evicts("dns: https h2 response: reset"));
        assert!(!h2_error_evicts("dns: https status: 400"));
        assert!(!h2_error_evicts("dns: https response too large"));
    }
}
