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
        wire.edns = None;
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
        let pool_leaf = remote
            .detour
            .as_deref()
            .and_then(|detour| self.ctx().resolve_group(detour).ok())
            .unwrap_or_default();
        // Full TLS identity in the pool key (D5): two
        // servers differing only in tls sub-fields (alpn,
        // certificate, client cert, ...) must not share a
        // pooled connection. Hashed so key material from
        // the Debug form is not retained verbatim.
        let tls_identity = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            format!("{:?}", remote.effective_tls(&["h2", "http/1.1"], false)).hash(&mut hasher);
            hasher.finish()
        };
        let pool_key = format!(
            "{}:{}:{}:{}:{}:{:x}",
            remote.server,
            remote.server_port.filter(|port| *port != 0).unwrap_or(443),
            remote.detour.as_deref().unwrap_or(""),
            pool_leaf,
            host,
            tls_identity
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
                .acquire_doh(&pool_key, remote, ctx, attempt > 0, exclude_h2)
                .await?;
            let from_pool = acquired.is_from_pool();
            // A pooled connection may be silently dead (detour
            // session rotated / NAT rebinding / network switch
            // while idle): the write is buffered and the read
            // stalls. Bound the pooled attempt well inside the
            // exchange deadline so the fresh-connection retry
            // below still has time to dial; without the cap the
            // pooled attempt consumed the whole deadline and
            // the retry never ran, so a group member with a
            // working detour still lost to a dead sibling.
            // A healthy pooled response is one round trip, far
            // under the cap; a slower one is abandoned for a
            // fresh dial, which the remaining budget covers.
            let pooled_deadline = if from_pool {
                let remaining = self.ctx_remaining(ctx);
                Some(tokio::time::Instant::now() + (remaining / 2).min(Duration::from_secs(2)))
            } else {
                None
            };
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
                    let question_matches = message.questions.first().is_some_and(|q| {
                        q.qtype == query.questions[0].qtype
                            && q.name
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case(query.questions[0].name.trim_end_matches('.'))
                    });
                    if !question_matches {
                        if from_pool && attempt == 0 {
                            if let DohAcquired::H2 { session, .. } = &acquired {
                                exclude_h2 = Some(session.0.id);
                                self.evict_doh_h2(&pool_key, session.0.id);
                            }
                            continue;
                        }
                        return Err(msg("dns: https response question does not match query"));
                    }
                    if reusable {
                        if let DohAcquired::H1 { stream, .. } = acquired {
                            let mut pool = self.dns_state.doh_pool.lock().unwrap();
                            // Capped keys (batch 2): at the
                            // cap the oldest idle key is
                            // evicted; idle streams are
                            // always evictable.
                            if !pool.contains_key(&pool_key) && pool.len() >= DNS_DOH_POOL_CAP {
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
                    // Decide whether the shared h2 session is
                    // evicted: a fresh session that failed, or a
                    // clean transport error (GOAWAY/reset), is
                    // dead for everyone; a mere stall only
                    // evicts when this query is the sole user,
                    // so one slow query cannot tear down a
                    // session serving others.
                    let mut evicted = false;
                    if let DohAcquired::H2 { session, .. } = &acquired {
                        let sole_user = session
                            .0
                            .in_flight
                            .load(std::sync::atomic::Ordering::SeqCst)
                            <= 1;
                        if !from_pool || !is_timeout || sole_user {
                            exclude_h2 = Some(session.0.id);
                            self.evict_doh_h2(&pool_key, session.0.id);
                            evicted = true;
                        }
                    }
                    if from_pool
                        && attempt == 0
                        && (evicted || matches!(acquired, DohAcquired::H1 { .. }))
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
        let _guard = tokio::time::timeout(self.ctx_remaining(ctx), gate.lock())
            .await
            .map_err(|_| msg("dns: https timeout"))?;
        // Leader may have established a shared h2 session (or
        // returned an h1 stream) while we waited.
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
            // Insert before releasing the gate so followers
            // multiplex over this session. Capped keys
            // (batch 2): at the cap the oldest idle session
            // is evicted; when every session is in flight
            // this one stays unpooled (still used below).
            insert_capped(
                &mut self.dns_state.doh_h2_pool.lock().unwrap(),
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
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(msg(format!(
                "dns: https status: {}",
                head.lines().next().unwrap_or("")
            )));
        }
        let lower = head.to_ascii_lowercase();
        // Pool only when the framed body was consumed exactly:
        // trailing bytes would corrupt the next response.
        // 134: exact framed consumption (incl. chunked
        // trailers); any residual byte blocks pooling.
        let exact = http_response_consumed(&raw) == Some(raw.len());
        let reusable =
            !eof && exact && http_response_complete(&raw) && !lower.contains("connection: close");
        let mut body = &raw[split + 4..];
        if lower.contains("transfer-encoding: chunked") {
            let decoded = decode_chunked(body);
            return Ok((Message::decode(&decoded)?, reusable));
        }
        if let Some(len) = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse::<usize>().ok())
            })
            .flatten()
        {
            body = &body[..len.min(body.len())];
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
    if head.contains("transfer-encoding: chunked") {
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
            if pos + size + 2 > body.len() {
                return None;
            }
            pos += size + 2;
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
        if size == 0 || pos + size > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    out
}
