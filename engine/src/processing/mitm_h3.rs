// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= MitM h3 / block_quic =================
// SBR `http3.go` HandleQUIC + `proxy.go` WantsQUIC/RejectQUIC:
// a QUIC Initial whose sniffed SNI matches the MitM host list is
// either intercepted (mitm.h3: quinn server endpoint with the
// leaf cert, h3 requests through the exchange pipeline) or
// dropped (block_quic, the default, when h3 is off) so clients
// fall back to TCP where MitM applies. Deviation: the upstream
// leg reuses the HTTP exchange pipeline (h2/h1 upstream) rather
// than SBR's h3 upstream dial.

pub enum UdpHandle {
    Consumed,
    Pass(adapter::ReplySink),
}

/// QUIC server socket over one UDP session: client datagrams
/// arrive on a channel, server datagrams go back through the
/// session reply sink addressed from the original destination.
pub(crate) struct QuicSessionSocket {
    pub(crate) send_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub(crate) recv_rx: Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    pub(crate) client: std::net::SocketAddr,
    pub(crate) local: std::net::SocketAddr,
}

impl std::fmt::Debug for QuicSessionSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSessionSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for QuicSessionSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller;
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        Box::pin(Poller)
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.send_tx
            .send(transmit.contents.to_vec())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut rx = self.recv_rx.lock().unwrap();
        match rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(data)) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.client,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "quic mitm session closed",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        Ok(self.local)
    }
}

impl Processing {
    /// UDP hook from the NAT layer: intercept or block QUIC
    /// sessions whose Initial SNI matches MitM; everything else
    /// passes to normal UDP forwarding.
    pub async fn handle_udp(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        inbound: &str,
        src: (std::net::IpAddr, u16),
        dst: &common::UdpAddr,
        payload: &[u8],
        reply: adapter::ReplySink,
    ) -> UdpHandle {
        let key = (
            inbound.to_string(),
            src.0,
            src.1,
            dst.host.clone(),
            dst.port,
        );
        if let Some(tx) = self.quic_sessions.lock().unwrap().get(&key).cloned() {
            let _ = tx.send(payload.to_vec());
            return UdpHandle::Consumed;
        }
        let Some(mitm) = &self.mitm else {
            return UdpHandle::Pass(reply);
        };
        if !mitm.ports.is_empty() && !mitm.ports.contains(&dst.port) {
            return UdpHandle::Pass(reply);
        }
        if !mitm.h3 && !mitm.block_quic {
            return UdpHandle::Pass(reply);
        }
        let sniff = proto::inbound::server::sniff_packet(payload, &["quic".to_string()]);
        // SNI from the QUIC Initial when decryptable; otherwise
        // the destination domain (socks header / fakeip reverse
        // mapping upstream) is the host candidate.
        let host = match sniff.domain {
            Some(domain) => domain,
            None if dst.host.parse::<std::net::IpAddr>().is_err() => dst.host.clone(),
            None => return UdpHandle::Pass(reply),
        };
        let host = option::normalize_host(&host);
        if !self.mitm_matches(&host, dst.port, true) {
            return UdpHandle::Pass(reply);
        }
        if mitm.h3 {
            if let Some(authority) = self.ca() {
                let (client_tx, client_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let _ = client_tx.send(payload.to_vec());
                self.quic_sessions
                    .lock()
                    .unwrap()
                    .insert(key.clone(), client_tx);
                let processing = self.clone();
                let engine = engine.clone();
                let dst = dst.clone();
                tokio::spawn(async move {
                    processing
                        .serve_quic_mitm(&engine, &host, src, &dst, client_rx, reply, authority)
                        .await;
                    processing.quic_sessions.lock().unwrap().remove(&key);
                });
                return UdpHandle::Consumed;
            }
            engine.log(
                LogLevel::Warn,
                "MITM h3 needs a generated CA: QUIC passed through",
            );
            return UdpHandle::Pass(reply);
        }
        // RejectQUIC: drop the session's packets (no NAT entry
        // is created, so retries keep hitting this hook).
        self.blocked_quic.fetch_add(1, Ordering::Relaxed);
        engine.log(
            LogLevel::Info,
            format!("blocked QUIC to {host}:{} (mitm.block_quic)", dst.port),
        );
        UdpHandle::Consumed
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_quic_mitm(
        self: &Arc<Self>,
        engine: &Arc<crate::Engine>,
        host: &str,
        src: (std::net::IpAddr, u16),
        dst: &common::UdpAddr,
        client_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        reply: adapter::ReplySink,
        authority: Arc<Authority>,
    ) {
        self.tls_opened.fetch_add(1, Ordering::Relaxed);
        let leaf = match authority.leaf(host) {
            Ok(leaf) => leaf,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(LogLevel::Warn, format!("MITM h3 leaf for {host}: {e}"));
                return;
            }
        };
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(leaf)));
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        tls_config.max_early_data_size = u32::MAX;
        let crypto = match quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_config)) {
            Ok(crypto) => crypto,
            Err(e) => {
                engine.log(LogLevel::Warn, format!("MITM h3 tls config: {e}"));
                return;
            }
        };
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let (send_tx, mut send_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let dst_addr = common::UdpAddr::new(dst.host.clone(), dst.port);
        tokio::spawn(async move {
            while let Some(data) = send_rx.recv().await {
                reply.deliver(&dst_addr, &data).await;
            }
        });
        let local: std::net::SocketAddr = if src.0.is_ipv6() {
            "[::1]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        let socket = Arc::new(QuicSessionSocket {
            send_tx,
            recv_rx: Mutex::new(client_rx),
            client: std::net::SocketAddr::new(src.0, src.1),
            local,
        });
        let runtime = match quinn::default_runtime() {
            Some(runtime) => runtime,
            None => return,
        };
        let endpoint = match quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        ) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                engine.log(LogLevel::Warn, format!("MITM h3 endpoint: {e}"));
                return;
            }
        };
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let conn = match incoming.await {
            Ok(conn) => conn,
            Err(e) => {
                self.tls_failed.fetch_add(1, Ordering::Relaxed);
                engine.log(
                    LogLevel::Warn,
                    format!("Client QUIC TLS for {host}: {e} (possible certificate pinning)"),
                );
                return;
            }
        };
        engine.log(LogLevel::Info, format!("MITM h3 connected: {host}"));
        let mut h3_conn =
            match h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                .await
            {
                Ok(conn) => conn,
                Err(e) => {
                    engine.log(LogLevel::Warn, format!("MITM h3 handshake: {e}"));
                    return;
                }
            };
        let target = Target {
            host: host.to_string(),
            port: dst.port,
            network: "tcp".into(),
            inbound: String::new(),
            meta: Default::default(),
        };
        while let Ok(Some(resolver)) = h3_conn.accept().await {
            let processing = self.clone();
            let engine = engine.clone();
            let target = target.clone();
            tokio::spawn(async move {
                let Ok((request, mut stream)) = resolver.resolve_request().await else {
                    return;
                };
                let (parts, ()) = request.into_parts();
                let mut data = Vec::new();
                while let Ok(Some(chunk)) = stream.recv_data().await {
                    use bytes::Buf;
                    data.extend_from_slice(chunk.chunk());
                }
                let uri = parts.uri.clone();
                let authority = uri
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
                headers.push(("Host".into(), authority.clone()));
                let message = HttpMessage {
                    method: parts.method.to_string(),
                    url: format!("https://{authority}{path}"),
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
                    if stream.send_response(head).await.is_ok() && !response.body.is_empty() {
                        let _ = stream.send_data(bytes::Bytes::from(response.body)).await;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    }
}
