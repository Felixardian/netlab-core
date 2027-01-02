// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::{timeout_at, Instant as Deadline};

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

// Preserve the failure's scope until the pool decision has been made.
// CoreError's display string is for callers, not a transport classifier.
enum H2Failure {
    Connection(CoreError),
    Reset(CoreError),
    Stream(CoreError),
    Timeout,
}

impl H2Failure {
    fn transport(stage: &str, error: h2::Error) -> Self {
        let detail = msg(format!("dns: https h2 {stage}: {error}"));
        if error.is_go_away() || error.is_io() {
            Self::Connection(detail)
        } else if error.is_reset()
            && error.is_remote()
            && matches!(
                error.reason(),
                Some(h2::Reason::REFUSED_STREAM | h2::Reason::CANCEL)
            )
        {
            Self::Reset(detail)
        } else {
            Self::Stream(detail)
        }
    }

    fn into_core(self) -> CoreError {
        match self {
            Self::Connection(e) | Self::Reset(e) | Self::Stream(e) => e,
            Self::Timeout => msg("dns: https timeout"),
        }
    }
}

// CANCEL/REFUSED_STREAM are scoped to one stream. Preserve the existing
// one-shot fresh retry without evicting an otherwise reusable generation.
#[derive(Clone, Copy)]
enum DohRetry {
    Initial,
    Fresh,
    Bypass(u64),
    Recover(u64),
}

impl DohRetry {
    fn excluded(self) -> Option<u64> {
        match self {
            Self::Bypass(id) | Self::Recover(id) => Some(id),
            _ => None,
        }
    }
}

struct DohRequest<'a> {
    method: &'a str,
    path: &'a str,
    host: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
}

impl DohRequest<'_> {
    async fn h2(
        &self,
        send: h2::client::SendRequest<bytes::Bytes>,
        deadline: Deadline,
        headers_received: &AtomicBool,
        strict_media: bool,
    ) -> Result<Message, H2Failure> {
        let Self {
            method,
            path,
            host,
            headers,
            body,
        } = *self;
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
            .map_err(|e| H2Failure::Stream(msg(format!("dns: https request: {e}"))))?;
        let exchange = async {
            let mut ready = send
                .ready()
                .await
                .map_err(|e| H2Failure::Connection(msg(format!("dns: https h2 ready: {e}"))))?;
            let (response, mut send_stream) = ready
                .send_request(request, method == "GET")
                .map_err(|e| H2Failure::transport("send", e))?;
            if method != "GET" {
                send_stream
                    .send_data(bytes::Bytes::copy_from_slice(body), true)
                    .map_err(|e| H2Failure::transport("body", e))?;
            }
            common::power::DNS_HTTPS.inc();
            let response = response
                .await
                .map_err(|e| H2Failure::transport("response", e))?;
            headers_received.store(true, Ordering::Relaxed);
            if response.status() != http::StatusCode::OK {
                return Err(H2Failure::Stream(msg(format!(
                    "dns: https status: {}",
                    response.status().as_u16()
                ))));
            }
            if strict_media
                && !response
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(dns_media)
            {
                return Err(H2Failure::Stream(msg("dns: unexpected DoH media type")));
            }
            let mut body_stream = response.into_body();
            let mut raw = Vec::new();
            while let Some(chunk) = body_stream.data().await {
                let chunk = chunk.map_err(|e| H2Failure::transport("data", e))?;
                let _ = body_stream.flow_control().release_capacity(chunk.len());
                raw.extend_from_slice(&chunk);
                if raw.len() > 1024 * 1024 {
                    return Err(H2Failure::Stream(msg("dns: https response too large")));
                }
            }
            Message::decode(&raw).map_err(H2Failure::Stream)
        };
        timeout_at(deadline, exchange)
            .await
            .map_err(|_| H2Failure::Timeout)?
    }
}

// A failed recovery must never cancel a healthy late reply. Conversely,
// a definitive response error on the original request must still surface.
// Both futures borrow the same exchange and are dropped on cancellation.
async fn race_silent_stream(
    original: impl std::future::Future<Output = Result<Message, H2Failure>>,
    rescue: impl std::future::Future<Output = Result<Message, CoreError>>,
) -> Result<Message, CoreError> {
    tokio::pin!(original, rescue);
    tokio::select! {
        biased;
        result = &mut original => match result {
            Err(H2Failure::Connection(_) | H2Failure::Reset(_)) => rescue.await,
            other => other.map_err(H2Failure::into_core),
        },
        result = &mut rescue => match result {
            Ok(reply) => Ok(reply),
            Err(_) => original.await.map_err(H2Failure::into_core),
        },
    }
}

fn check_doh_response(wire: &Message, message: Message) -> Result<Message, CoreError> {
    let matches = message.id == wire.id
        && message.flags & 0x8000 != 0
        && message.questions.len() == wire.questions.len()
        && message
            .questions
            .iter()
            .zip(&wire.questions)
            .all(|(q, expected)| {
                q.qtype == expected.qtype
                    && q.qclass == expected.qclass
                    && q.name
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(expected.name.trim_end_matches('.'))
            });
    if !matches {
        return Err(msg("dns: https response does not match query"));
    }
    Ok(message)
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
        let deadline = ctx
            .deadline
            .unwrap_or_else(|| Deadline::now() + self.ctx_remaining(ctx));
        let ctx = &ctx.with_deadline(deadline);
        let h2_request = DohRequest {
            method,
            path,
            host: &host,
            headers,
            body: &body,
        };
        let mut policy = DohRetry::Initial;
        for attempt in 0..2 {
            let mut acquired = self.acquire_doh(&pool_key, &dial, ctx, policy).await?;
            let retry = attempt == 0 && acquired.is_from_pool();
            let result = match &mut acquired {
                DohAcquired::H1 { stream, .. } => {
                    // Keep the exclusive H1 stale-connection policy, including
                    // the bound on a write which doesn't have its own timeout.
                    let end = if retry {
                        Deadline::now() + (self.ctx_remaining(ctx) / 2).min(Duration::from_secs(2))
                    } else {
                        deadline
                    };
                    let leg = ctx.with_deadline(end);
                    let result = timeout_at(end, self.https_round_trip(stream, &request, &leg))
                        .await
                        .map_err(|_| msg("dns: https pooled connection timeout"))
                        .and_then(|result| result);
                    if let Err(error) = &result {
                        if retry && !self.ctx_remaining(ctx).is_zero() {
                            if error_class(&error.to_string()) == "timeout" {
                                self.dns_state.doh_pool.lock().unwrap().remove(&pool_key);
                            }
                            policy = DohRetry::Fresh;
                            continue;
                        }
                    }
                    result
                }
                DohAcquired::H2 { session, .. } => {
                    let id = session.0.id;
                    let received = AtomicBool::new(false);
                    let original =
                        self.doh_h2_attempt(&pool_key, session, &h2_request, deadline, &received);
                    tokio::pin!(original);
                    let remaining = self.ctx_remaining(ctx);
                    let outcome = if retry && remaining >= Duration::from_millis(700) {
                        // Reserve a small tail for a silent stream, never a
                        // hard timeout on the original request. No 2s cap.
                        let reserve = (remaining / 6).min(Duration::from_millis(300));
                        match timeout_at(deadline - reserve, &mut original).await {
                            Ok(result) => result,
                            Err(_) if received.load(Ordering::Relaxed) => original.await,
                            Err(_) => {
                                let rescue = async {
                                    let mut fresh = self
                                        .acquire_doh(&pool_key, &dial, ctx, DohRetry::Recover(id))
                                        .await?;
                                    let answer = match &mut fresh {
                                        DohAcquired::H1 { stream, .. } => self
                                            .https_round_trip(stream, &request, ctx)
                                            .await
                                            .map(|(msg, _)| msg),
                                        DohAcquired::H2 { session, .. } => self
                                            .doh_h2_attempt(
                                                &pool_key,
                                                session,
                                                &h2_request,
                                                deadline,
                                                &AtomicBool::new(false),
                                            )
                                            .await
                                            .map_err(H2Failure::into_core),
                                    }?;
                                    check_doh_response(&wire, answer)
                                };
                                let answer = race_silent_stream(original, rescue).await?;
                                return check_doh_response(&wire, answer);
                            }
                        }
                    } else {
                        original.await
                    };
                    match outcome {
                        Ok(message) => Ok((message, true)),
                        Err(failure) if retry && !self.ctx_remaining(ctx).is_zero() => {
                            policy = match failure {
                                H2Failure::Connection(_) => DohRetry::Fresh,
                                H2Failure::Reset(_) => DohRetry::Bypass(id),
                                other => return Err(other.into_core()),
                            };
                            continue;
                        }
                        Err(failure) => return Err(failure.into_core()),
                    }
                }
            };
            match result {
                Ok((message, reusable)) => {
                    let message = check_doh_response(&wire, message)?;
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
                Err(error) => return Err(error),
            }
        }
        Err(msg("dns: https exchange failed"))
    }

    async fn doh_h2_attempt(
        &self,
        key: &str,
        session: &DohInFlight,
        request: &DohRequest<'_>,
        deadline: Deadline,
        received: &AtomicBool,
    ) -> Result<Message, H2Failure> {
        let result = request
            .h2(session.0.send.clone(), deadline, received, false)
            .await;
        // A local request, HTTP status, malformed DNS message or RST_STREAM
        // says nothing about other streams. Only evict the failed generation.
        if matches!(result, Err(H2Failure::Connection(_)))
            || (matches!(result, Err(H2Failure::Timeout)) && !received.load(Ordering::Relaxed))
            || session.0.task.is_finished()
        {
            self.evict_doh_h2(key, session.0.id);
        }
        result
    }

    /// Check both pools before and after waiting for the per-key gate.
    /// A retry skips idle H1 and may reuse a newer H2 generation.
    async fn acquire_doh(
        self: &Arc<Self>,
        pool_key: &str,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
        policy: DohRetry,
    ) -> Result<DohAcquired, CoreError> {
        let exclude_h2 = policy.excluded();
        let skip_h1 = !matches!(policy, DohRetry::Initial);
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
        // A rescue waiting behind another dial may consume its result,
        // but must not start a cascade of near-deadline replacement dials
        // if that dial fails. Normal cold waiters can still take over.
        let (guard, waited) = match gate.clone().try_lock_owned() {
            Ok(guard) => {
                drop(gate);
                (guard, false)
            }
            Err(_) => {
                let guard = tokio::time::timeout(self.ctx_remaining(ctx), gate.lock_owned())
                    .await
                    .map_err(|_| msg("dns: https timeout"))?;
                (guard, true)
            }
        };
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
        if waited && matches!(policy, DohRetry::Recover(_)) {
            return Err(msg("dns: https recovery unavailable"));
        }
        let (stream, _guard) = if remote.detour.is_some() {
            self.doh_detour_connect(remote, ctx, guard).await?
        } else {
            (self.dial_remote(remote, 443, ctx).await?, guard)
        };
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
                .filter(|s| Some(s.id) != exclude_h2 && !s.idle_expired() && !s.task.is_finished())
            {
                return Ok(DohAcquired::H2 {
                    session: DohInFlight::new(current.clone()),
                    from_pool: true,
                });
            }
            if let DohRetry::Bypass(id) = policy {
                if pool
                    .get(pool_key)
                    .is_some_and(|s| s.id == id && !s.idle_expired())
                {
                    return Ok(DohAcquired::H2 {
                        session: DohInFlight::new(session),
                        from_pool: false,
                    });
                }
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
                |session: &Arc<DohH2Session>| session.in_flight.load(Ordering::SeqCst) == 0,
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

    // Only an unresponsive detour CONNECT may yield to a queued
    // exchange. Drop that dial *before* releasing the same gate. TLS,
    // H2 and direct dials never race a timer-triggered second dial.
    async fn doh_detour_connect(
        self: &Arc<Self>,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
        guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(DohStream, tokio::sync::OwnedMutexGuard<()>), CoreError> {
        let owned = OwnedQueryCtx::from_ctx(ctx);
        let router = self.clone();
        let remote = remote.clone();
        let dial =
            Box::pin(async move { router.dial_remote(&remote, 443, &owned.query_ctx()).await });
        // Poll on the caller's task to inherit the DNS recursion path,
        // dialer and engine scopes. A suspended owner need not be polled
        // for its queued peers to make progress.
        let slot = Arc::new(Mutex::new(Some((dial, guard))));
        let weak = Arc::downgrade(&slot);
        // A fixed 1.5s turn consumes the entire budget on short timeouts.
        // Share the remaining CONNECT time with already queued callers.
        // Never interrupt a lone proxy or a TLS handshake.
        let remaining = self.ctx_remaining(ctx);
        let mut watch = runtime::spawn_scoped(async move {
            let peers = weak
                .upgrade()
                .and_then(|slot| {
                    let state = slot.lock().unwrap();
                    let (_, guard) = state.as_ref()?;
                    Some(
                        Arc::strong_count(tokio::sync::OwnedMutexGuard::mutex(guard))
                            .saturating_sub(1),
                    )
                })
                .unwrap_or(1);
            let turn = (remaining / (peers.max(2) as u32)).min(Duration::from_millis(1500));
            tokio::time::sleep(turn).await;
            loop {
                let Some(slot) = weak.upgrade() else {
                    return;
                };
                let yielded = {
                    let mut state = slot.lock().unwrap();
                    let Some((_, guard)) = state.as_ref() else {
                        return;
                    };
                    // The gate map and the owner hold one reference each.
                    if Arc::strong_count(tokio::sync::OwnedMutexGuard::mutex(guard)) > 2 {
                        state.take()
                    } else {
                        None
                    }
                };
                // Drop the CONNECT future outside the slot lock and
                // before waking anyone blocked on the gate.
                if let Some((dial, guard)) = yielded {
                    drop(dial);
                    drop(guard);
                    return;
                }
                drop(slot);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _abort = AbortOnDrop(watch.abort_handle());
        let poll = std::future::poll_fn(|cx| {
            let mut state = slot.lock().unwrap();
            let Some((dial, _)) = state.as_mut() else {
                return std::task::Poll::Ready(Err(msg("dns: detour connect timeout")));
            };
            let result = std::task::ready!(std::future::Future::poll(dial.as_mut(), cx));
            let (_, guard) = state.take().unwrap();
            std::task::Poll::Ready(result.map(|stream| (stream, guard)))
        });
        tokio::select! {
            biased;
            result = poll => result,
            _ = &mut watch => Err(msg("dns: detour connect timeout")),
        }
    }

    fn doh_h2_checkout(
        &self,
        pool_key: &str,
        exclude_h2: Option<u64>,
    ) -> Option<Arc<DohH2Session>> {
        let mut pool = self.dns_state.doh_h2_pool.lock().unwrap();
        match pool.get(pool_key) {
            Some(session)
                if Some(session.id) != exclude_h2
                    && !session.idle_expired()
                    && !session.task.is_finished() =>
            {
                Some(session.clone())
            }
            Some(session) if session.idle_expired() || session.task.is_finished() => {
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
        let received = AtomicBool::new(false);
        let deadline = ctx
            .deadline
            .unwrap_or_else(|| Deadline::now() + self.ctx_remaining(ctx));
        DohRequest {
            method,
            path,
            host,
            headers,
            body,
        }
        .h2(send, deadline, &received, false)
        .await
        .map_err(H2Failure::into_core)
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
        self.https_h1_exchange(tls, request, ctx, false).await
    }

    async fn https_h1_exchange(
        self: &Arc<Self>,
        tls: &mut DohStream,
        request: &[u8],
        ctx: &QueryCtx<'_>,
        strict_media: bool,
    ) -> Result<(Message, bool), CoreError> {
        tls.write_all(request).await?;
        common::power::DNS_HTTPS.inc();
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
            .unwrap_or_else(|| Deadline::now() + self.ctx_remaining(ctx));
        let mut eof = false;
        loop {
            if http_response_complete(&raw) {
                break;
            }
            let mut chunk = [0u8; 8192];
            match timeout_at(read_deadline, tls.read(&mut chunk)).await {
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
        if strict_media
            && !head
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .any(|(key, value)| key.eq_ignore_ascii_case("content-type") && dns_media(value))
        {
            return Err(msg("dns: unexpected DoH media type"));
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

fn dns_media(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/dns-message"))
}

impl DnsRouter {
    /// One authenticated connection per query. Never put a netmap stream in a
    /// global pool or retain it across endpoint and route changes.
    pub(super) async fn tailscale_doh(
        self: &Arc<Self>,
        mut stream: DohStream,
        alpn: Option<&str>,
        host: &str,
        path: &str,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let mut wire = query.clone();
        wire.id = 0;
        let body = wire.try_encode()?;
        let reply = match alpn {
            Some("h2") => {
                let (send, connection) = h2::client::handshake(stream)
                    .await
                    .map_err(|_| msg("tailscale DNS: h2 handshake"))?;
                let request = DohRequest {
                    method: "POST",
                    path,
                    host,
                    headers: &[],
                    body: &body,
                };
                let deadline = ctx
                    .deadline
                    .unwrap_or_else(|| Deadline::now() + self.ctx_remaining(ctx));
                let received = AtomicBool::new(false);
                // Dropping the exchange cancels both the driver and the stream.
                tokio::select! {
                    biased;
                    result=request.h2(send,deadline,&received,true)=>result.map_err(H2Failure::into_core)?,
                    _=connection=>return Err(msg("tailscale DNS: h2 connection closed")),
                }
            }
            Some("http/1.1") | None => {
                let mut request=format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
                request.extend_from_slice(&body);
                self.https_h1_exchange(&mut stream, &request, ctx, true)
                    .await?
                    .0
            }
            _ => return Err(msg("tailscale DNS: unsupported DoH ALPN")),
        };
        let mut reply = check_doh_response(&wire, reply)?;
        reply.id = query.id;
        Ok(reply)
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
