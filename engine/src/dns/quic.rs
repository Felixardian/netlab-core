// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// DNS over QUIC (dns/transport/quic/quic.go): ALPN "doq",
    /// port 853, length-prefixed message on a bi stream.
    pub(crate) async fn quic_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 853, "doq", ctx).await?;
        let exchange = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| msg(format!("dns quic open stream: {e}")))?;
            let payload = query.encode();
            let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&payload);
            send.write_all(&framed)
                .await
                .map_err(|e| msg(format!("dns quic write: {e}")))?;
            let _ = send.finish();
            let mut len = [0u8; 2];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            Message::decode(&buf)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: quic timeout"))?
    }

    /// DNS over HTTP/3 (dns/transport/quic/http3.go): ALPN
    /// "h3", port 443, same path/method/headers as https.
    pub(crate) async fn h3_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 443, "h3", ctx).await?;
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        let method = method.filter(|m| !m.is_empty()).unwrap_or("POST");
        let host = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let body = query.encode();
        let exchange = async {
            let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let uri = if method == "GET" {
                format!("https://{host}{path}?dns={}", base64url(&body))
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
            for (k, v) in transport::stream::sanitize_h2_headers(headers) {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let request = builder
                .body(())
                .map_err(|e| msg(format!("dns h3 request: {e}")))?;
            let mut stream = send_request
                .send_request(request)
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if method != "GET" {
                stream
                    .send_data(bytes::Bytes::from(body))
                    .await
                    .map_err(|e| msg(format!("dns h3: {e}")))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(msg(format!("dns: h3 status: {}", response.status())));
            }
            let mut raw = Vec::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?
            {
                use bytes::Buf;
                raw.extend_from_slice(chunk.chunk());
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: h3 timeout"))?
    }

    pub(crate) async fn quic_connect(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        alpn: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<quinn::Connection, CoreError> {
        if let Some(detour) = &remote.detour {
            // QUIC cannot ride a TCP detour stream; only direct
            // leaves work (same deviation as UDP detour).
            let leaf = self.resolve_group(detour, 0)?;
            let kind = self.kind_clone(&leaf);
            if !matches!(kind, Some(option::OutboundKind::Direct { .. })) {
                return Err(msg(format!(
                    "dns quic/h3 detour {detour}: only direct detour supported"
                )));
            }
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = if remote.tls_insecure {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
                .with_no_client_auth()
        } else {
            // Top-level certificate store pool (official
            // RootPoolFromContext), not Mozilla roots.
            let roots =
                transport::cert_store::root_cert_store(&transport::cert_store::default_roots()?);
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("dns quic tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65_536));
        client_config.transport_config(Arc::new(transport));
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        // Self-built socket so fd protection (Android
        // VpnService.protect) and the server's dialer options
        // apply before any packet leaves; Endpoint::client
        // would create an unprotected socket that loops into
        // the tun.
        let socket = common::with_dialer_options(remote.dialer.clone(), async move {
            common::bind_udp_std(bind)
        })
        .await
        .map_err(|e| msg(format!("dns quic socket: {e}")))?;
        let runtime = quinn::default_runtime().ok_or_else(|| msg("dns quic: no async runtime"))?;
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                .map_err(|e| msg(format!("dns quic endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);
        let server_name = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let connecting = endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("dns quic connect: {e}")))?;
        let conn = tokio::time::timeout(self.ctx_remaining(ctx), connecting)
            .await
            .map_err(|_| msg("dns: quic connect timeout"))?
            .map_err(|e| msg(format!("dns quic: {e}")))?;
        // Keep the endpoint alive for the connection lifetime by
        // leaking it into a background task tied to conn close.
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            let _ = endpoint;
            conn_clone.closed().await;
        });
        Ok(conn)
    }
}
