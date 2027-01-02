// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

fn unspecified_bind(ip: IpAddr) -> SocketAddr {
    let ip = if ip.is_ipv6() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, 0)
}

/// One-shot DNS QUIC connection: close on drop so exchange
/// end, timeout, and outer cancellation all terminate the
/// connection (and with it the endpoint keepalive and h3
/// driver tasks) instead of waiting for idle timeout.
struct CloseConnOnDrop(quinn::Connection);

impl Drop for CloseConnOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"dns exchange done");
    }
}

impl DnsRouter {
    /// DNS over QUIC (dns/transport/quic/quic.go): ALPN "doq",
    /// port 853, length-prefixed message on a bi stream.
    pub async fn quic_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 853, &["doq"], false, ctx).await?;
        let _close = CloseConnOnDrop(conn.clone());
        let exchange = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| msg(format!("dns quic open stream: {e}")))?;
            let framed = frame_dns_message(&query.try_encode()?)?;
            send.write_all(&framed)
                .await
                .map_err(|e| msg(format!("dns quic write: {e}")))?;
            common::power::DNS_QUIC.inc();
            let _ = send.finish();
            let mut len = [0u8; 2];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            let response = Message::decode(&buf)?;
            validate_remote_response(query, &response)?;
            Ok(response)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: quic timeout"))?
    }

    /// DNS over HTTP/3 (dns/transport/quic/http3.go): ALPN
    /// "h3", port 443, same path/method/headers as https.
    pub async fn h3_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = self.ctx_remaining(ctx);
        let conn = self.quic_connect(remote, 443, &["h3"], true, ctx).await?;
        let _close = CloseConnOnDrop(conn.clone());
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
        let body = query.encode();
        let exchange = async {
            let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            runtime::spawn_scoped(async move {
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
            for (k, v) in common::sanitize_h2_headers(headers) {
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
            common::power::DNS_HTTPS.inc();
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
                // 141b: abort as soon as cumulative body
                // would exceed the 65535 DNS message cap.
                if raw.len() + chunk.chunk().len() > 65535 {
                    return Err(msg("dns: h3 response too large"));
                }
                raw.extend_from_slice(chunk.chunk());
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: h3 timeout"))?
    }

    /// `default_alpn`/`force_alpn` follow quic/quic.go
    /// NewQUIC (doq only when user ALPN empty) and
    /// quic/http3.go NewHTTP3 (h3 forced) (D5).
    pub async fn quic_connect(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        default_alpn: &[&str],
        force_alpn: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<quinn::Connection, CoreError> {
        // D5: full OutboundTLSOptions through the shared
        // rustls client config (certificate*/client cert/
        // pin/ech/cipher/curve/disable_sni/insecure).
        // Fields with no QUIC form error explicitly, listing
        // all of them: uTLS/reality/system engines have no
        // STDConfig upstream either (common/tls
        // UTLSClientConfig/RealityClientConfig STDConfig,
        // quic.go/http3.go call it at construction);
        // fragment/spoof/kernel_* are TCP ClientHello/kTLS
        // options upstream silently ignores over QUIC.
        let tls = remote.effective_tls(default_alpn, force_alpn);
        let mut bad: Vec<String> = Vec::new();
        if !tls.engine.is_empty() && tls.engine != "go" {
            bad.push(format!("engine={} (platform TLS)", tls.engine));
        }
        if tls.utls.as_ref().is_some_and(|u| u.enabled) {
            bad.push("utls (unsupported usage for uTLS over QUIC)".into());
        }
        if tls.reality.as_ref().is_some_and(|r| r.enabled) {
            bad.push("reality (unsupported usage for reality over QUIC)".into());
        }
        if tls.fragment || tls.record_fragment || tls.disorder_fragment {
            bad.push("fragment/record_fragment (TCP ClientHello only)".into());
        }
        if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() {
            bad.push("spoof/spoof_method (raw-socket fake ClientHello)".into());
        }
        if tls.kernel_tx {
            bad.push("kernel_tx (kTLS)".into());
        }
        if tls.kernel_rx {
            bad.push("kernel_rx (kTLS)".into());
        }
        if tls.disable_sni && tls.ech.as_ref().is_some_and(|e| e.enabled) {
            bad.push("disable_sni with ech over QUIC".into());
        }
        if matches!(tls.max_version.as_str(), "1.0" | "1.1" | "1.2") {
            bad.push(format!(
                "max_version={} (QUIC requires TLS 1.3)",
                tls.max_version
            ));
        }
        if !bad.is_empty() {
            return Err(msg(format!(
                "dns quic/h3 tls: unimplemented fields: {}",
                bad.join(", ")
            )));
        }
        // Query-only ECH fetched through this server's
        // domain_resolver (common/tls/ech.go), like the TCP
        // transports.
        let resolved_ech = tls::tls::with_ech_config_query(
            self.dns_ech_query_handler(remote),
            Box::pin(tls::tls::resolve_ech_query(&tls, &remote.server)),
        )
        .await?;
        let tls = resolved_ech.as_ref().unwrap_or(&tls);
        let mut config =
            tls::tls::tls_client_config(tls, &remote.server, Some(&[&rustls::version::TLS13]))
                .map_err(|e| msg(format!("dns quic tls: {e}")))?;
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("dns quic tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        ::quic::apply_bounded_windows(&mut transport);
        transport.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(::quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
        );
        transport.max_concurrent_uni_streams(
            quinn::VarInt::from_u64(::quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
        );
        transport.datagram_receive_buffer_size(Some(65_536));
        transport.datagram_send_buffer_size(65_536);
        client_config.transport_config(Arc::new(transport));
        // dns/transport/quic/{quic,http3}.go: a detour is a packet
        // dial, never a reason to bind an independent direct socket.
        let dst = self
            .remote_packet_destination(remote, default_port, ctx)
            .await?;
        let runtime = quinn::default_runtime().ok_or_else(|| msg("dns quic: no async runtime"))?;
        let (mut endpoint, addr) = if let Some(tag) = &remote.detour {
            let leaf = self.ctx().resolve_group_network(tag, "udp")?;
            let packet = self
                .ctx()
                .listen_packet_leaf(&leaf, &dst, ctx.inbound)
                .await?;
            // The documentation address exists only inside Quinn. The fixed
            // socket always transmits to the original domain or chosen IP.
            let ip = dst
                .host
                .parse::<IpAddr>()
                .unwrap_or_else(|_| std::net::Ipv4Addr::new(192, 0, 2, 1).into());
            let addr = SocketAddr::new(ip, dst.port);
            let socket = ::quic::quic::PacketConnSocket::new_fixed_destination(
                packet,
                unspecified_bind(ip),
                dst,
                addr,
            );
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                Arc::new(socket),
                runtime,
            )
            .map_err(|e| msg(format!("dns quic endpoint: {e}")))?;
            (endpoint, addr)
        } else {
            let ip = dst
                .host
                .parse::<IpAddr>()
                .map_err(|_| msg("dns quic: expected a resolved direct destination"))?;
            let socket = net::with_dialer_options(remote.dialer.clone(), async move {
                net::bind_udp_std(unspecified_bind(ip))
            })
            .await
            .map_err(|e| msg(format!("dns quic socket: {e}")))?;
            let endpoint =
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                    .map_err(|e| msg(format!("dns quic endpoint: {e}")))?;
            (endpoint, SocketAddr::new(ip, dst.port))
        };
        endpoint.set_default_client_config(client_config);
        let server_name = remote
            .tls_server_name()
            .map(str::to_string)
            .unwrap_or_else(|| remote.server.clone());
        let connecting = endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("dns quic connect: {e}")))?;
        let conn = tokio::time::timeout(self.ctx_remaining(ctx), connecting)
            .await
            .map_err(|_| msg("dns: quic connect timeout"))?
            .map_err(|e| msg(format!("dns quic: {e}")))?;
        // Keep the endpoint alive for the connection lifetime:
        // registered with the engine TaskTracker so stop can
        // abort it; normally ends when the exchange closes
        // the connection (CloseConnOnDrop).
        let conn_clone = conn.clone();
        runtime::spawn_scoped(async move {
            let _ = endpoint;
            conn_clone.closed().await;
        });
        Ok(conn)
    }
}

#[cfg(test)]
mod tests {
    use super::CloseConnOnDrop;
    use std::sync::Arc;

    /// Guard drop (exchange end / timeout / cancellation)
    /// closes the QUIC connection promptly instead of
    /// waiting for idle timeout.
    #[tokio::test]
    async fn close_conn_on_drop_closes_connection() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"doq".to_vec()];
        let server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(server_crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            conn.closed().await
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"doq".to_vec()];
        let client_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        assert!(conn.close_reason().is_none());
        drop(CloseConnOnDrop(conn.clone()));
        tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed())
            .await
            .expect("connection closes on guard drop");
        assert!(conn.close_reason().is_some());
        tokio::time::timeout(std::time::Duration::from_secs(5), accept)
            .await
            .expect("server sees close")
            .unwrap();
    }
}
