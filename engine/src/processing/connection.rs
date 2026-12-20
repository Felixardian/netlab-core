// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= connection handling =================

/// ClientHello SNI/ALPN extraction (`mitm.go` SelectTLS probe;
/// hand-parsed here instead of a throwaway TLS server).
pub fn parse_client_hello(record: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    // TLS record: type(1) version(2) length(2), handshake:
    // type(1) length(3) version(2) random(32) session_id(1+..)
    // cipher_suites(2+..) compression(1+..) extensions(2+..)
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }
    let mut pos = 5;
    if record.len() < pos + 4 || record[pos] != 0x01 {
        return None;
    }
    pos += 4 + 2 + 32;
    let session_len = *record.get(pos)? as usize;
    pos += 1 + session_len;
    let ciphers_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2 + ciphers_len;
    let compression_len = *record.get(pos)? as usize;
    pos += 1 + compression_len;
    if pos + 2 > record.len() {
        return Some((None, Vec::new()));
    }
    let extensions_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = (pos + extensions_len).min(record.len());
    let mut sni = None;
    let mut alpn = Vec::new();
    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        let ext = record.get(pos..(pos + ext_len).min(record.len()))?;
        match ext_type {
            0x0000 => {
                // server_name list: len(2) type(1) len(2) name
                if ext.len() >= 5 {
                    let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
                    if let Some(name) = ext.get(5..5 + name_len) {
                        sni = Some(String::from_utf8_lossy(name).into_owned());
                    }
                }
            }
            0x0010 => {
                // ALPN: list len(2), then len(1)+proto entries
                let mut offset = 2;
                while offset < ext.len() {
                    let len = ext[offset] as usize;
                    offset += 1;
                    if let Some(proto) = ext.get(offset..offset + len) {
                        alpn.push(String::from_utf8_lossy(proto).into_owned());
                    }
                    offset += len;
                }
            }
            _ => {}
        }
        pos += ext_len;
    }
    Some((sni, alpn))
}

pub(crate) struct ReplayStream {
    pub(crate) prefix: std::io::Cursor<Vec<u8>>,
    pub(crate) inner: common::BoxStream,
}

impl tokio::io::AsyncRead for ReplayStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let remaining = &self.prefix.get_ref()[self.prefix.position() as usize..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            let position = self.prefix.position() + count as u64;
            self.prefix.set_position(position);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ReplayStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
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

impl Processing {
    /// Route-layer entry (`route/sbr_httpdebug.go` +
    /// `proxy.go` HandleRouted): None when the connection was
    /// consumed (processed or passed through with replay), or
    /// the stream + buffered prefix back for caller dial/copy.
    pub async fn handle_tcp(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        mut stream: common::BoxStream,
        target: &Target,
        prefix: Vec<u8>,
    ) -> adapter::HandleTcpResult {
        if !self.active() {
            return Ok(Some((stream, prefix)));
        }
        let mut buffered = prefix;
        if buffered.is_empty() {
            // Peek the first record/request line with a bound
            // (mitm.go probe timeout 10s).
            let mut chunk = [0u8; 16384];
            match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Ok(None),
                Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
                _ => return Ok(Some((stream, buffered))),
            }
            // Complete a fragmented ClientHello record.
            if buffered.first() == Some(&0x16) && buffered.len() >= 5 {
                let record_len = u16::from_be_bytes([buffered[3], buffered[4]]) as usize + 5;
                while buffered.len() < record_len.min(256 * 1024) {
                    let mut more = vec![0u8; record_len - buffered.len()];
                    match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut more))
                        .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => buffered.extend_from_slice(&more[..n]),
                        Ok(Err(_)) => break,
                    }
                }
            }
        }
        let is_tls = buffered.first() == Some(&0x16);
        if is_tls {
            if !self.mitm_candidate(target) {
                return Ok(Some((stream, buffered)));
            }
            let Some((sni, alpn)) = parse_client_hello(&buffered) else {
                self.skipped.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    "TLS passed through: ClientHello could not be inspected",
                );
                return self.passthrough(engine, stream, target, buffered).await;
            };
            let host = match &sni {
                Some(name) => option::normalize_host(name),
                None if target.host.parse::<std::net::IpAddr>().is_ok() => target.host.clone(),
                None => {
                    return self.passthrough(engine, stream, target, buffered).await;
                }
            };
            let mitm = self.mitm.clone().unwrap();
            let http_alpn = alpn.is_empty()
                || alpn.iter().any(|p| p == "http/1.1")
                || (mitm.h2 && alpn.iter().any(|p| p == "h2"));
            // mitm_tcp.go: non-HTTP ALPN decrypts into the raw
            // TCP stream-script pump when mitm.tcp is on.
            if (!http_alpn && !mitm.tcp) || !self.mitm_matches(&host, target.port, sni.is_some()) {
                return self.passthrough(engine, stream, target, buffered).await;
            }
            let Some(authority) = self.ca() else {
                return Err(msg(
                    "MITM needs a generated CA: set one via the host interface first",
                ));
            };
            self.serve_mitm(engine, stream, target, buffered, &host, &alpn, authority)
                .await?;
            return Ok(None);
        }
        // Plaintext non-HTTP TCP stream scripts.
        let looks_http_prefix = buffered
            .windows(1)
            .next()
            .is_some_and(|b| b[0].is_ascii_uppercase());
        if !looks_http_prefix
            && self.http_candidate(target)
            && self.stream_rules_match("tcp", &format!("tcp://{}:{}", target.host, target.port))
        {
            self.serve_tcp_stream(engine, stream, target, buffered)
                .await?;
            return Ok(None);
        }
        // Plaintext HTTP processing (proxy.go serve, scheme http).
        let looks_http = buffered
            .windows(1)
            .next()
            .is_some_and(|b| b[0].is_ascii_uppercase());
        if looks_http && self.http_candidate(target) {
            let replay = ReplayStream {
                prefix: std::io::Cursor::new(buffered),
                inner: stream,
            };
            self.serve_http1(engine, replay, target, "http").await?;
            return Ok(None);
        }
        Ok(Some((stream, buffered)))
    }

    pub(crate) async fn passthrough(
        &self,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        target: &Target,
        buffered: Vec<u8>,
    ) -> adapter::HandleTcpResult {
        let mut upstream = engine.dial(target).await?;
        upstream.write_all(&buffered).await?;
        let mut replay = ReplayStream {
            prefix: std::io::Cursor::new(Vec::new()),
            inner: stream,
        };
        tokio::io::copy_bidirectional(&mut replay, &mut upstream).await?;
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_mitm(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: common::BoxStream,
        target: &Target,
        buffered: Vec<u8>,
        host: &str,
        client_alpn: &[String],
        authority: Arc<Authority>,
    ) -> Result<(), CoreError> {
        self.tls_opened.fetch_add(1, Ordering::Relaxed);
        let mitm = self.mitm.clone().unwrap();
        let leaf = authority.leaf(host)?;
        let resolver = Arc::new(SingleCertResolver(leaf));
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        let raw_tcp = mitm.tcp
            && !client_alpn.is_empty()
            && !client_alpn.iter().any(|p| p == "http/1.1" || p == "h2");
        config.alpn_protocols = if raw_tcp {
            client_alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
        } else if mitm.h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let replay = ReplayStream {
            prefix: std::io::Cursor::new(buffered),
            inner: stream,
        };
        let tls = match acceptor.accept(replay).await {
            Ok(tls) => tls,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    format!("Client TLS for {host}: {e} (possible certificate pinning)"),
                );
                return Ok(());
            }
        };
        let negotiated = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        engine.log(
            LogLevel::Info,
            format!("MITM connected: {host}; ALPN={negotiated}"),
        );
        let mut mitm_target = target.clone();
        mitm_target.host = host.to_string();
        if raw_tcp {
            // Decrypted non-HTTP stream: dial origin, TLS with
            // the negotiated ALPN, pump through stream scripts
            // (mitm_tcp.go serveTCP, scheme tls).
            let upstream = engine.dial(&mitm_target).await?;
            let skip_verify = mitm.skip_server_cert_verify;
            let alpn_refs: Vec<&str> = if negotiated.is_empty() {
                Vec::new()
            } else {
                vec![negotiated.as_str()]
            };
            let config = tls_client_config(skip_verify, &alpn_refs);
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| msg(format!("invalid server name: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let upstream_tls = connector
                .connect(server_name, upstream)
                .await
                .map_err(|e| msg(format!("upstream TLS: {e}")))?;
            let address = format!("tls://{}:{}", host, target.port);
            return self
                .serve_tcp_stream_upstream(
                    engine,
                    Box::pin(tls),
                    Box::pin(upstream_tls),
                    &address,
                    Vec::new(),
                )
                .await;
        }
        if negotiated == "h2" {
            self.serve_http2(engine, tls, &mitm_target).await
        } else {
            let _ = client_alpn;
            self.serve_http1(engine, tls, &mitm_target, "https").await
        }
    }

    pub(crate) async fn serve_http1<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: S,
        target: &Target,
        scheme: &str,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let authority = format!("{}:{}", target.host, target.port);
        let mut buffered = BufferedStream {
            inner: stream,
            buf: Vec::new(),
        };
        loop {
            let Some(request) = read_request(&mut buffered, scheme, &authority).await? else {
                return Ok(());
            };
            // WebSocket upgrade with matching stream rules goes
            // to the frame relay; without stream rules it stays
            // on the buffered HTTP path (existing limitation).
            let is_websocket = request
                .header("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
            if is_websocket && self.stream_rules_match("websocket", &request.url) {
                let leftover = std::mem::take(&mut buffered.buf);
                return self
                    .serve_websocket(engine, buffered.inner, request, target, scheme, leftover)
                    .await;
            }
            let close = request
                .header("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case("close"));
            let engine_dial = engine.clone();
            let response = self
                .exchange(engine, request, target, |upstream_target| {
                    let engine = engine_dial.clone();
                    async move { engine.dial(&upstream_target).await }
                })
                .await;
            let response = match response {
                Ok(response) => response,
                Err(e) => local_response(
                    502,
                    vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                    format!("{e}\n").into_bytes(),
                ),
            };
            let mut out = write_message_head(&response, false);
            out.extend_from_slice(&response.body);
            buffered.inner.write_all(&out).await?;
            buffered.inner.flush().await?;
            if close {
                return Ok(());
            }
        }
    }

    /// WebSocket handshake (header rewrite only, permessage-
    /// deflate offer stripped rather than decoded) + frame
    /// relay through stream scripts.
    pub(crate) async fn serve_websocket<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        client: S,
        mut request: HttpMessage,
        target: &Target,
        scheme: &str,
        leftover: Vec<u8>,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut notes: Vec<String> = Vec::new();
        let mut note = |text: &str| notes.push(text.to_string());
        let snapshot = request.clone();
        self.rewrite_headers("request", &mut request, &snapshot, &mut note);
        request
            .headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case("sec-websocket-extensions"));
        let parsed = parse_url(&request.url)?;
        let mut upstream_target = target.clone();
        upstream_target.host = parsed.host.clone();
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        upstream_target.port = if parsed.port == default_port
            && target.port != default_port
            && parsed.host.eq_ignore_ascii_case(&target.host)
        {
            target.port
        } else {
            parsed.port
        };
        let stream = engine.dial(&upstream_target).await?;
        let mut upstream: common::BoxStream = if scheme == "https" {
            let skip_verify = self
                .mitm
                .as_ref()
                .is_some_and(|m| m.skip_server_cert_verify);
            let config = tls_client_config(skip_verify, &["http/1.1"]);
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|e| msg(format!("invalid server name: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let tls = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| msg(format!("upstream TLS: {e}")))?;
            Box::pin(tls)
        } else {
            stream
        };
        // Handshake request, keeping upgrade framing headers.
        let mut head = format!(
            "{} {} HTTP/1.1\r\n",
            request.method,
            url_path_query(&request.url)
        );
        for (name, value) in &request.headers {
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "content-length" | "transfer-encoding" | "trailer"
            ) {
                continue;
            }
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        upstream.write_all(head.as_bytes()).await?;
        upstream.flush().await?;
        // Handshake response head.
        let mut buffered = BufferedStream {
            inner: upstream,
            buf: Vec::new(),
        };
        let Some(head_end) = buffered.fill_until(b"\r\n\r\n", 1024 * 1024).await? else {
            return Err(msg("websocket upstream closed during handshake"));
        };
        let head_bytes: Vec<u8> = buffered.buf.drain(..head_end).collect();
        let (first, _headers) = parse_head(&String::from_utf8_lossy(&head_bytes));
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut client = client;
        client.write_all(&head_bytes).await?;
        client.flush().await?;
        if status != 101 {
            // Not an upgrade: raw bidirectional relay.
            let mut replay = ReplayStream {
                prefix: std::io::Cursor::new(leftover),
                inner: Box::pin(client),
            };
            let mut upstream_replay = ReplayStream {
                prefix: std::io::Cursor::new(std::mem::take(&mut buffered.buf)),
                inner: buffered.inner,
            };
            tokio::io::copy_bidirectional(&mut replay, &mut upstream_replay).await?;
            return Ok(());
        }
        let url = request.url.clone();
        let stream_id = format!("{:x}", unix_now());
        let (client_read, client_write) = tokio::io::split(client);
        let (server_read, server_write) = tokio::io::split(buffered.inner);
        let client_write = Arc::new(tokio::sync::Mutex::new(client_write));
        let server_write = Arc::new(tokio::sync::Mutex::new(server_write));
        let to_server = self.pump_websocket(
            engine.clone(),
            client_read,
            server_write.clone(),
            client_write.clone(),
            "client",
            url.clone(),
            stream_id.clone(),
            leftover,
            true,
        );
        let to_client = self.pump_websocket(
            engine.clone(),
            server_read,
            client_write,
            server_write,
            "server",
            url,
            stream_id,
            std::mem::take(&mut buffered.buf),
            false,
        );
        let (a, b) = tokio::join!(to_server, to_client);
        a.and(b)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn pump_websocket<R, W, X>(
        self: &Arc<Self>,
        engine: Arc<crate::Engine>,
        mut reader: R,
        writer: Arc<tokio::sync::Mutex<W>>,
        inject_writer: Arc<tokio::sync::Mutex<X>>,
        direction: &'static str,
        url: String,
        stream_id: String,
        mut buffered: Vec<u8>,
        from_client: bool,
    ) -> Result<(), CoreError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
        X: tokio::io::AsyncWrite + Unpin,
    {
        // Frames toward the server are masked, toward the
        // client unmasked.
        let mask_out = from_client;
        let mut fragmented: Option<(u8, Vec<u8>)> = None;
        loop {
            let Some(frame) = read_ws_frame(&mut reader, &mut buffered, from_client).await? else {
                let _ = writer.lock().await.shutdown().await;
                return Ok(());
            };
            if frame.opcode >= 8 {
                // Control frames pass through untouched.
                let mut writer = writer.lock().await;
                writer
                    .write_all(&encode_ws_frame(frame.opcode, &frame.payload, mask_out))
                    .await?;
                writer.flush().await?;
                if frame.opcode == 8 {
                    return Ok(());
                }
                continue;
            }
            let (opcode, payload) = match (frame.opcode, fragmented.take()) {
                (0, Some((opcode, mut acc))) => {
                    acc.extend_from_slice(&frame.payload);
                    if acc.len() > DECODE_LIMIT {
                        return Err(msg("websocket message too large"));
                    }
                    (opcode, acc)
                }
                (0, None) => return Err(msg("websocket continuation without start")),
                (opcode, _) => (opcode, frame.payload),
            };
            if !frame.fin {
                fragmented = Some((opcode, payload));
                continue;
            }
            let processing = self.clone();
            let engine_task = engine.clone();
            let url_task = url.clone();
            let stream_task = stream_id.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                processing.process_stream_message(
                    &engine_task,
                    "websocket",
                    direction,
                    &url_task,
                    &url_task,
                    opcode,
                    payload,
                    &stream_task,
                )
            })
            .await
            .map_err(|e| msg(e.to_string()))??;
            if let Some(body) = outcome.body {
                let mut writer = writer.lock().await;
                writer
                    .write_all(&encode_ws_frame(opcode, &body, mask_out))
                    .await?;
                writer.flush().await?;
            }
            for (inject_direction, inject_opcode, inject_body) in outcome.injects {
                if inject_direction == direction {
                    let mut writer = writer.lock().await;
                    writer
                        .write_all(&encode_ws_frame(inject_opcode, &inject_body, mask_out))
                        .await?;
                    writer.flush().await?;
                } else {
                    let mut writer = inject_writer.lock().await;
                    writer
                        .write_all(&encode_ws_frame(inject_opcode, &inject_body, !mask_out))
                        .await?;
                    writer.flush().await?;
                }
            }
        }
    }

    pub(crate) async fn serve_http2<S>(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        stream: S,
        target: &Target,
    ) -> Result<(), CoreError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut connection = h2::server::handshake(stream)
            .await
            .map_err(|e| msg(format!("h2 handshake: {e}")))?;
        while let Some(accepted) = connection.accept().await {
            let (request, mut respond) = accepted.map_err(|e| msg(format!("h2 accept: {e}")))?;
            let processing = self.clone();
            let engine = engine.clone();
            let target = target.clone();
            tokio::spawn(async move {
                let (parts, mut body) = request.into_parts();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    match chunk {
                        Ok(chunk) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        Err(_) => break,
                    }
                }
                let uri = parts.uri.clone();
                let host = uri
                    .authority()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!("{}:{}", target.host, target.port));
                let path = uri
                    .path_and_query()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "/".into());
                let mut headers: Vec<(String, String)> = parts
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            canonical_header(name.as_str()),
                            value.to_str().unwrap_or_default().to_string(),
                        )
                    })
                    .collect();
                headers.push(("Host".into(), host.clone()));
                let message = HttpMessage {
                    method: parts.method.to_string(),
                    url: format!("https://{host}{path}"),
                    status: 0,
                    headers,
                    body: data,
                };
                let engine_dial = engine.clone();
                let response = processing
                    .exchange(&engine, message, &target, |upstream_target| {
                        let engine = engine_dial.clone();
                        async move { engine.dial(&upstream_target).await }
                    })
                    .await
                    .unwrap_or_else(|e| {
                        local_response(502, Vec::new(), format!("{e}\n").into_bytes())
                    });
                let mut builder = http::Response::builder().status(response.status);
                for (name, value) in &response.headers {
                    if option::protected_rewrite_header(name) || name.eq_ignore_ascii_case("host") {
                        continue;
                    }
                    builder = builder.header(name, value);
                }
                if let Ok(head) = builder.body(()) {
                    if let Ok(mut send) = respond.send_response(head, response.body.is_empty()) {
                        if !response.body.is_empty() {
                            let _ = send.send_data(bytes::Bytes::from(response.body), true);
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct SingleCertResolver(pub(crate) Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}
