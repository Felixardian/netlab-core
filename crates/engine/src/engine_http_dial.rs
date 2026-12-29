// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn vless_encryption_client(
        &self,
        tag: &str,
        encryption: Option<&str>,
    ) -> Result<Option<Arc<proto::outbound::encryption::VlessEncryption>>, CoreError> {
        let mut cache = self.proto_cache.vless_encryption.lock().unwrap();
        if let Some(client) = cache.get(tag) {
            return Ok(client.clone());
        }
        let client = match encryption {
            Some(value) => {
                proto::outbound::encryption::VlessEncryption::parse(value)?.map(Arc::new)
            }
            None => None,
        };
        cache.insert(tag.to_string(), client.clone());
        Ok(client)
    }

    pub(crate) fn vless_decryption_server(
        &self,
        tag: &str,
        decryption: &str,
    ) -> Result<Option<Arc<proto::outbound::encryption::VlessDecryption>>, CoreError> {
        // Keyed by tag + value so a config reload with a new
        // decryption string does not reuse the old instance.
        let key = format!("{tag}\0{decryption}");
        let mut cache = self.proto_cache.vless_decryption.lock().unwrap();
        if let Some(server) = cache.get(&key) {
            return Ok(server.clone());
        }
        let server = proto::outbound::encryption::VlessDecryption::parse(decryption)?.map(Arc::new);
        cache.insert(key, server.clone());
        Ok(server)
    }

    /// Per-tag HTTP outbound client + dial parts
    /// (protocol/http/outbound.go keeps one transport/http
    /// client per outbound).
    pub(crate) fn http_client(
        &self,
        tag: &str,
        kind: &OutboundKind,
    ) -> (Arc<protocol::HttpClient>, HttpParts) {
        let OutboundKind::Http {
            server,
            server_port,
            username,
            password,
            path,
            headers,
            version,
            disable_version_fallback,
            udp_fast_open,
            del_host,
            connection_rotation_interval,
            h3_congestion_control,
            quic: quic_options,
            tls,
            detour,
            domain_resolver,
        } = kind
        else {
            unreachable!("http_client on non-http outbound")
        };
        // transport/http/client.go (official b4ea548): the
        // proxy authority falls back to the TLS server name
        // when TLS is enabled, else the server address, with
        // the scheme-default port (443/80) omitted.
        let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
        let authority_host = tls
            .as_ref()
            .filter(|t| t.enabled)
            .and_then(|t| t.server_name.as_deref())
            .filter(|name| !name.is_empty())
            .unwrap_or(server.as_str());
        let authority = common::format_host_port(
            authority_host,
            *server_port,
            if tls_enabled { 443 } else { 80 },
        );
        // A TLS client explicitly restricted to HTTP/1.1 cannot open h2.
        // Skip the h2 preface in auto mode, including after ECH retry.
        // An explicit version or disabled fallback retains its own contract.
        let version = if *version == 0
            && !disable_version_fallback
            && tls
                .as_ref()
                .is_some_and(|t| t.enabled && t.alpn == ["http/1.1"])
        {
            1
        } else {
            *version
        };
        let params = protocol::HttpClientParams {
            username: username.clone(),
            password: password.clone(),
            path: path.clone(),
            headers: headers.clone(),
            version,
            disable_version_fallback: *disable_version_fallback,
            udp_fast_open: *udp_fast_open,
            del_host: *del_host,
            connection_rotation_interval: connection_rotation_interval
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero()),
            authority,
            tls_enabled: tls.as_ref().is_some_and(|t| t.enabled),
            quic: quic_options.clone(),
        };
        let client = self
            .http_client
            .http_clients
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(protocol::HttpClient::new(params)))
            .clone();
        let parts = HttpParts {
            server: server.clone(),
            server_port: *server_port,
            tls: tls.clone(),
            detour: detour.clone(),
            domain_resolver: domain_resolver.clone(),
            quic: quic_options.clone(),
            h3_congestion_control: h3_congestion_control.clone(),
            connection_rotation_interval: connection_rotation_interval
                .as_deref()
                .and_then(option::parse_duration)
                .filter(|d| !d.is_zero()),
        };
        (client, parts)
    }

    // Boxed futures: the connect closure recurses into
    // dial_leaf (detour), so an async fn here creates a Send
    // computation cycle.
    pub(crate) fn http_dial(
        self: &Arc<Self>,
        tag: &str,
        kind: &OutboundKind,
        target: &Target,
        depth: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>>
    {
        let (client, parts) = self.http_client(tag, kind);
        let http1 = client.uses_http1();
        let connect = self.http_connect_fn(&parts, target.clone(), depth, http1);
        let http3 = self.http3_fn(tag, &parts, target.inbound.clone());
        let target = target.clone();
        Box::pin(async move { client.dial_tcp(&target, connect, http3).await })
    }

    pub(crate) fn http_listen_packet(
        self: &Arc<Self>,
        tag: &str,
        kind: &OutboundKind,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PacketConn, CoreError>> + Send>>
    {
        let (client, parts) = self.http_client(tag, kind);
        let target = Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: inbound.to_string(),
            meta: Default::default(),
        };
        let connect = self.http_connect_fn(&parts, target, depth, false);
        let http3 = self.http3_fn(tag, &parts, inbound.to_string());
        let dst = dst.clone();
        Box::pin(async move {
            let conn = client.listen_packet(&dst, connect, http3).await?;
            Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                conn,
            )))
        })
    }

    /// TCP dial to the HTTP proxy server with TLS layering.
    /// ALPN follows transport/http/client.go NewClientWithTLS:
    /// default [h2, http/1.1] for the HTTP/2 attempt,
    /// [http/1.1] for HTTP/1 when ALPN is default or already
    /// lists it.
    pub(crate) fn http_connect_fn(
        self: &Arc<Self>,
        parts: &HttpParts,
        target: Target,
        depth: usize,
        http1_tcp: bool,
    ) -> impl Fn(
        protocol::HttpAlpn,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>,
    > {
        let engine = self.clone();
        let parts = parts.clone();
        move |alpn| {
            let engine = engine.clone();
            let parts = parts.clone();
            let target = target.clone();
            let fut: std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>,
            > = Box::pin(async move {
                let connect = || {
                    engine.connect_server(
                        &parts.server,
                        parts.server_port,
                        parts.detour.as_deref(),
                        parts.domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                };
                let stream = connect().await?;
                match parts.tls.as_ref().filter(|t| t.enabled) {
                    Some(tls) => {
                        let mut tls = tls.clone();
                        match alpn {
                            protocol::HttpAlpn::H2OrH1 => {
                                if tls.alpn.is_empty() {
                                    tls.alpn = vec!["h2".into(), "http/1.1".into()];
                                }
                            }
                            protocol::HttpAlpn::H1Only => {
                                if tls.alpn.is_empty() || tls.alpn.iter().any(|a| a == "http/1.1") {
                                    tls.alpn = vec!["http/1.1".into()];
                                }
                            }
                        }
                        // transport/http/client_h2.go dials TLS before any h2
                        // preface or CONNECT. Only retry that dial, never a stream
                        // on the pooled connection. Static replacements stay local
                        // to this dial, even when another socket opens later.
                        let retry_ech = match alpn {
                            protocol::HttpAlpn::H1Only => http1_tcp,
                            protocol::HttpAlpn::H2OrH1 => target.network == "tcp",
                        };
                        if !retry_ech {
                            return tls::tls::tls_wrap(stream, &tls, &parts.server).await;
                        }
                        tls::client::tls_wrap_http_tcp(stream, &tls, &parts.server, true, connect)
                            .await
                    }
                    None => Ok(stream),
                }
            });
            fut
        }
    }

    /// HTTP/3 opener (transport/http/client_h3.go). A detour
    /// rides the detour outbound's UDP relay as the QUIC socket.
    #[allow(clippy::type_complexity)]
    pub(crate) fn http3_fn(
        self: &Arc<Self>,
        tag: &str,
        parts: &HttpParts,
        inbound: String,
    ) -> impl Fn(
        http::Request<()>,
        bool,
        bool,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, quic::Http3OpenError>> + Send>,
    > {
        let engine = self.clone();
        let cache = self.quic_cache(tag);
        let parts = parts.clone();
        move |request, extended_connect, fast_open| {
            let engine = engine.clone();
            let cache = cache.clone();
            let parts = parts.clone();
            let inbound = inbound.clone();
            let fut: std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<BoxStream, quic::Http3OpenError>>
                        + Send,
                >,
            > = Box::pin(async move {
                let tls = parts.tls.as_ref().expect("config requires tls");
                let ctx: Arc<dyn DialContext> = engine.clone();
                quic::http3_open(
                    &ctx,
                    &cache,
                    &quic::Http3Params {
                        detour: parts.detour.as_deref(),
                        server: &parts.server,
                        server_port: parts.server_port,
                        tls,
                        quic: &parts.quic,
                        domain_resolver: parts.domain_resolver.as_ref(),
                        congestion: &parts.h3_congestion_control,
                        connection_rotation_interval: parts.connection_rotation_interval,
                    },
                    &inbound,
                    request,
                    extended_connect,
                    fast_open,
                )
                .await
            });
            fut
        }
    }

    pub(crate) fn quic_cache(&self, tag: &str) -> Arc<quic::QuicCache> {
        self.proto_cache
            .quic_clients
            .lock()
            .unwrap()
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(quic::QuicCache::new()))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls::ech_query::{take_ech_retry_sender, with_ech_config_query, EchConfigQuery};

    #[tokio::test]
    async fn batch100_http1_only_alpn_and_fallback_policy() {
        for (version, strict, alpn, h1) in [
            (0, false, vec!["http/1.1"], true),
            (0, true, vec!["http/1.1"], false),
            (0, false, vec!["h2", "http/1.1"], false),
            (0, false, vec![], false),
            (2, false, vec!["http/1.1"], false),
        ] {
            let config = serde_json::json!({"outbounds":[{
                "type":"http","tag":"local","server":"127.0.0.1","server_port":443,
                "version":version,"disable_version_fallback":strict,
                "tls":{"enabled":true,"server_name":"inside.test","alpn":alpn}
            }]});
            let engine = Engine::new(option::parse(&config.to_string()).unwrap());
            let (client, _) = engine.http_client("local", &engine.options.outbounds[0].kind);
            assert_eq!(client.uses_http1(), h1);
        }
    }

    #[tokio::test]
    async fn http_ech_retry_scope() {
        use protocol::HttpAlpn::{H1Only, H2OrH1};
        // Stop at DNS, before any handshake. A retry sender permits a
        // later authenticated rejection to update this lookup's entry.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for (network, alpn, http1, insecure, retry) in [
            ("tcp", H2OrH1, false, false, true),
            ("udp", H2OrH1, false, false, false),
            ("tcp", H2OrH1, false, true, false),
            ("tcp", H1Only, false, false, false),
            ("tcp", H1Only, true, false, true),
        ] {
            let config = serde_json::json!({"outbounds":[{
                "type":"http", "tag":"local", "server":"127.0.0.1", "server_port":port,
                "version":if http1 { 1 } else { 2 },
                "tls":{"enabled":true, "server_name":"inner.test", "insecure":insecure,
                       "ech":{"enabled":true, "query_server_name":"cache.test"}}
            }]});
            let engine = Engine::new(option::parse(&config.to_string()).unwrap());
            assert!(engine.construction_error().is_none());
            let (_, parts) = engine.http_client("local", &engine.options.outbounds[0].kind);
            let target = Target {
                host: "127.0.0.1".into(),
                port: 17000,
                network: network.into(),
                inbound: "in".into(),
                meta: Default::default(),
            };
            let connect = engine.http_connect_fn(&parts, target, 0, http1);
            let query: EchConfigQuery = Arc::new(move |name| {
                assert_eq!(name, "cache.test");
                assert_eq!(
                    take_ech_retry_sender().is_some(),
                    retry,
                    "{network} {alpn:?} http1={http1} insecure={insecure}"
                );
                Box::pin(async { Err(common::msg("stop at ECH lookup")) })
            });
            let result = with_ech_config_query(query, connect(alpn)).await;
            let err = result.err().expect("DNS failure must abort TLS");
            assert!(err.to_string().contains("stop at ECH lookup"), "{err}");
        }
    }
}
