// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) async fn https_exchange(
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
        let host = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
            .or_else(|| remote.tls_server_name().map(str::to_string))
            .unwrap_or_else(|| remote.server.clone());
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
            .and_then(|detour| self.resolve_group(detour, 0).ok())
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
        for attempt in 0..2 {
            let pooled = if attempt == 0 {
                let mut pool = self.dns.dns_state.doh_pool.lock().unwrap();
                pool.get_mut(&pool_key).and_then(|idle| {
                    while let Some((since, stream)) = idle.pop() {
                        if since.elapsed() < Duration::from_secs(60) {
                            return Some(stream);
                        }
                    }
                    None
                })
            } else {
                None
            };
            let from_pool = pooled.is_some();
            let mut conn = match pooled {
                Some(conn) => conn,
                None => {
                    let stream = self.dial_remote(remote, 443, ctx).await?;
                    // https.go NewHTTPS: ALPN h2 + http/1.1
                    // only when the user configured none (D5).
                    let (tls, alpn) = tokio::time::timeout(
                        self.ctx_remaining(ctx)
                            .saturating_sub(Duration::from_millis(50)),
                        self.dns_tls_connect(stream, remote, &["h2", "http/1.1"]),
                    )
                    .await
                    .map_err(|_| msg("dns: tls handshake timeout"))??;
                    if alpn.as_deref() == Some("h2") {
                        let (send, connection) = tokio::time::timeout(
                            self.ctx_remaining(ctx),
                            h2::client::handshake(tls),
                        )
                        .await
                        .map_err(|_| msg("dns: https h2 handshake timeout"))?
                        .map_err(|e| msg(format!("dns: https h2 handshake: {e}")))?;
                        // Registered with the engine
                        // TaskTracker (102 pattern): the pooled
                        // driver outlives this exchange, so stop
                        // must abort it instead of relying on
                        // runtime shutdown. DohConn::drop still
                        // aborts it when the pooled connection
                        // is discarded or expires.
                        let task = runtime::spawn_scoped(async move {
                            let _ = connection.await;
                        })
                        .abort_handle();
                        DohConn::H2 { send, task }
                    } else {
                        DohConn::H1(Box::new(tls))
                    }
                }
            };
            let result = match &mut conn {
                DohConn::H1(tls) => self.https_round_trip(tls, &request, ctx).await,
                DohConn::H2 { send, .. } => self
                    .https_h2_round_trip(send, method, path, &host, headers, &body, ctx)
                    .await
                    .map(|message| (message, true)),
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
                            continue;
                        }
                        return Err(msg("dns: https response question does not match query"));
                    }
                    if reusable {
                        let mut pool = self.dns.dns_state.doh_pool.lock().unwrap();
                        let idle = pool.entry(pool_key).or_default();
                        if idle.len() < 4 {
                            idle.push((Instant::now(), conn));
                        }
                    }
                    return Ok(message);
                }
                Err(error) => {
                    if from_pool && attempt == 0 {
                        // A pooled connection that stalls (not a
                        // clean idle close) means the detour
                        // path died: drain the rest of the pool
                        // so each query does not burn one; the
                        // fresh retry dials again.
                        if error_class(&error.to_string()) == "timeout" {
                            self.dns
                                .dns_state
                                .doh_pool
                                .lock()
                                .unwrap()
                                .remove(&pool_key);
                        }
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Err(msg("dns: https exchange failed"))
    }

    /// One HTTP/2 request/response on a DoH session
    /// (https.go over the Go transport's h2 path).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn https_h2_round_trip(
        self: &Arc<Self>,
        send: &mut h2::client::SendRequest<bytes::Bytes>,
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
                .clone()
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
    pub(crate) async fn https_round_trip(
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
