// Phase 3b assembly:
// the http-client domain lives in crates/http-client; the
// engine is the composition root. It injects the domain
// state, the configured clients/default tag, and itself
// as the adapter HttpClientContext (dial/detour/DNS/log
// narrow contract). The wrappers keep the existing
// engine-internal call signatures unchanged; all HTTP/1/2/3,
// pooling, window and error semantics live in the crate.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// route/router.go ResetNetwork on interface switch
    /// (Wi-Fi <-> cellular): connection.CloseAll (tracked
    /// connections die instead of riding the old network),
    /// InterfaceUpdated (idle pooled http transports close,
    /// DNS transports reset — DoH pool and cached
    /// network-environment hash, and every pooled outbound
    /// session pool resets), then
    /// outbound.CheckOutbounds(true) (urltest groups
    /// force-recheck on the new network). Driven by host
    /// interface-update callbacks.
    ///
    /// The outbound session pools (anytls/mux/v2ray/ssh/
    /// snell/naive/quic) are drained from the cache map
    /// and reset: draining orphans each client, so a
    /// session released late by a dying stream pools into
    /// a client no new dial can reach, and the next dial
    /// builds a fresh client/session on the new network
    /// instead of reusing one pinned to the old network
    /// (the blackhole this fixes). Tailcat clients keep
    /// their identity and only close their node.
    /// Only active base endpoints own transport sockets. A derived
    /// peer or exit-node view must not rebind the same transport twice.
    /// Tor clients and VLESS encryption/decryption state
    /// are not network-pinned sockets and stay.
    pub fn reset_network(&self) {
        self.dial_gate.clear();
        self.group.reset_probe_backoff();
        self.invalidate_owner_cache();
        self.log_tagged(
            common::LogLevel::Info,
            "route",
            "reset network: closing connections and pooled sessions".to_string(),
        );
        self.close_all_connections();
        http_client::close_idle_transports(&self.http_client);
        self.dns.dns_state.reset_network();
        self.reset_proto_pools();
        if self.scope.tasks_closed() {
            return;
        }
        let paused = self.group.network_paused();
        for node in self.proto_cache.wg_nodes.lock().unwrap().values() {
            node.interface_updated(paused);
        }
        if paused {
            return;
        }
        self.rebind_endpoints();
        self.group.check_outbounds_force();
    }

    /// An explicitly missing default interface is different from a host
    /// that does not publish interface information at all.
    pub fn set_network_paused(&self, paused: bool) {
        self.group.set_network_paused(paused);
    }

    fn rebind_endpoints(&self) {
        let nodes: Vec<_> = self
            .proto_cache
            .tailscale_nodes
            .lock()
            .unwrap()
            .values()
            .map(Arc::downgrade)
            .collect();
        for node in nodes {
            let logger = self.logger.clone();
            let group = self.group.clone();
            let _task = self.scope.spawn_scoped(async move {
                let result = tokio::task::spawn_blocking(move || {
                    if group.network_paused() {
                        return Ok(());
                    }
                    let Some(node) = node.upgrade() else {
                        return Ok(());
                    };
                    node.interface_updated()
                })
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    logger.log_tagged(
                        common::LogLevel::Warn,
                        "endpoint/tailscale",
                        format!("interface rebind failed: {result:?}"),
                    );
                }
            });
        }
    }

    pub(crate) fn invalidate_owner_cache(&self) {
        let mut cache = self.platform.owner_cache.lock().unwrap();
        self.platform
            .owner_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        cache.clear();
    }

    fn reset_proto_pools(&self) {
        let cache = &self.proto_cache;
        for client in cache
            .anytls_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for client in cache
            .mux_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for pool in cache
            .v2ray_pools
            .lock()
            .unwrap()
            .drain()
            .map(|(_, pool)| pool)
            .collect::<Vec<_>>()
        {
            pool.reset_network();
        }
        for client in cache
            .ssh_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for client in cache
            .snell_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for client in cache
            .naive_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for client in cache
            .quic_clients
            .lock()
            .unwrap()
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
        for client in cache
            .tailcat_clients
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>()
        {
            client.reset_network();
        }
    }

    pub(crate) fn resolve_http_client(
        &self,
        reference: &Option<option::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError> {
        http_client::resolve_http_client(
            &self.http_client,
            self,
            &self.options.http_clients,
            self.options.route.default_http_client.as_deref(),
            reference,
            download_detour,
        )
    }

    pub(crate) fn resolve_http_client_direct(
        &self,
        reference: &Option<option::HttpClientRef>,
    ) -> Result<http_client::HttpTransport, CoreError> {
        http_client::resolve_http_client_direct(
            &self.http_client,
            self,
            &self.options.http_clients,
            reference,
        )
    }

    pub(crate) fn start_http_client_manager(&self) -> Result<(), CoreError> {
        http_client::start_http_client_manager(
            &self.http_client,
            self,
            &self.options.http_clients,
            self.options.route.default_http_client.as_deref(),
        )
    }

    pub(crate) async fn http_get(
        self: &Arc<Self>,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &http_client::HttpTransport,
    ) -> Result<http_client::HttpResponse, CoreError> {
        let ctx: Arc<dyn adapter::HttpClientContext> = self.clone();
        http_client::http_get(&ctx, url, user_agent, etag, transport).await
    }

    pub(crate) async fn http_post_json(
        self: &Arc<Self>,
        url: &str,
        transport: &http_client::HttpTransport,
        body: &[u8],
    ) -> Result<http_client::HttpResponse, CoreError> {
        let ctx: Arc<dyn adapter::HttpClientContext> = self.clone();
        http_client::http_post_json(&ctx, url, transport, body).await
    }

    pub(crate) async fn http_request_raw(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        transport: &http_client::HttpTransport,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
    ) -> Result<http_client::HttpResponse, CoreError> {
        let ctx: Arc<dyn adapter::HttpClientContext> = self.clone();
        http_client::http_request_raw(&ctx, method, url, transport, headers, body).await
    }
}

impl adapter::HttpClientContext for Engine {
    fn default_outbound_tag(&self) -> String {
        Engine::default_outbound_tag(self)
    }

    fn resolve_group(&self, tag: &str) -> Result<String, CoreError> {
        Engine::resolve_group(self, tag, 0)
    }

    fn outbound_or_endpoint_exists(&self, tag: &str) -> bool {
        self.kind_clone(tag).is_some() || self.is_endpoint(tag)
    }

    fn http_detour_is_empty_direct(&self, tag: &str) -> bool {
        // detour.go Dialer(): the empty-direct check applies
        // to the detour outbound itself, not the group leaf it
        // currently resolves to — a selector/urltest detour
        // whose selected member is an empty direct is allowed
        // upstream (only a direct detour target errors).
        if let Some(OutboundKind::Direct {
            detour,
            domain_resolver,
            proxy_protocol,
        }) = self.kind_clone(tag)
        {
            // protocol/direct IsEmpty: no proxy protocol, no
            // direct domain strategy, empty dialer options.
            let dialer_empty = self
                .options
                .outbounds
                .iter()
                .find(|o| o.tag == tag)
                .is_some_and(|o| o.dialer.is_empty() && o.network.is_empty());
            let resolver_empty = domain_resolver
                .as_ref()
                .is_none_or(|r| r.server.is_none() && r.strategy.is_none());
            if detour.is_none() && proxy_protocol == 0 && resolver_empty && dialer_empty {
                return true;
            }
        }
        false
    }

    fn http_detour_known(&self, detour: &str) -> bool {
        // Mirror option validate check_ref: outbound and
        // endpoint tags share one namespace, provider
        // nodes are dynamic, Compatible exists with
        // providers, and an empty outbound list gets an
        // implicit direct outbound.
        let provider_node = detour.split_once('/').is_some_and(|(provider, node)| {
            !node.is_empty() && self.options.providers.iter().any(|p| p.tag == provider)
        });
        self.options.outbounds.iter().any(|o| o.tag == detour)
            || self.options.endpoints.iter().any(|e| e.tag == detour)
            || provider_node
            || (detour == "Compatible" && !self.options.providers.is_empty())
            || (detour == "direct" && self.options.outbounds.is_empty())
    }

    fn dns_server_known(&self, tag: &str) -> bool {
        self.options.dns.servers.iter().any(|s| s.tag == tag)
    }

    fn default_domain_resolver(&self) -> Option<common::DomainResolver> {
        self.options.route.default_domain_resolver.clone()
    }

    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }

    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }

    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain(host, server, strategy, inbound, tcp)
                .await
        })
    }

    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.dial_leaf(tag, target, 0).await
        })
    }

    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine.listen_packet_leaf(tag, dst, "", 0).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_network_drains_proto_session_pools() {
        // Network switch: every pooled outbound session
        // client is orphaned (map drained) so the next
        // dial rebuilds on the new network instead of
        // reusing a session pinned to the old one.
        let engine = crate::Engine::new(
            option::parse(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#).unwrap(),
        );
        let cache = &engine.proto_cache;
        cache.anytls_clients.lock().unwrap().insert(
            "a".into(),
            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                password: "x".into(),
                client_metadata: String::new(),
                idle_check_interval: std::time::Duration::ZERO,
                idle_timeout: std::time::Duration::ZERO,
                min_idle_session: 0,
                disable_reuse: false,
            })),
        );
        cache.mux_clients.lock().unwrap().insert(
            "m".into(),
            Arc::new(transport::mux::MuxClient::new(
                common::MultiplexOptions::default(),
            )),
        );
        cache
            .v2ray_pools
            .lock()
            .unwrap()
            .insert("v".into(), Arc::new(transport::stream::V2rayPool::new()));
        cache.ssh_clients.lock().unwrap().insert(
            "s".into(),
            Arc::new(ssh::SshClient::new(ssh::SshParams {
                user: String::new(),
                password: String::new(),
                private_key: Vec::new(),
                private_key_path: String::new(),
                private_key_passphrase: String::new(),
                host_key: Vec::new(),
                host_key_algorithms: Vec::new(),
                client_version: String::new(),
                cipher: Vec::new(),
                mac: Vec::new(),
                kex_algorithm: Vec::new(),
            })),
        );
        cache.snell_clients.lock().unwrap().insert(
            "n".into(),
            Arc::new(snell::SnellClient::new(snell::SnellParams {
                version: 4,
                psk: "x".into(),
                userkey: String::new(),
                reuse: true,
                obfs_mode: String::new(),
                obfs_host: String::new(),
                mode: String::new(),
                quic_proxy_mode: false,
                server_port: 443,
            })),
        );
        cache.naive_clients.lock().unwrap().insert(
            "nv".into(),
            Arc::new(naive::NaiveClient::new(naive::NaiveParams {
                username: String::new(),
                password: String::new(),
                insecure_concurrency: 0,
                extra_headers: Vec::new(),
                stream_receive_window: None,
                connection_receive_window: None,
                connection_rotation_interval: None,
                udp_over_tcp_version: 0,
            })),
        );
        cache
            .quic_clients
            .lock()
            .unwrap()
            .insert("q".into(), Arc::new(quic::QuicCache::new()));

        engine.reset_network();

        assert!(cache.anytls_clients.lock().unwrap().is_empty());
        assert!(cache.mux_clients.lock().unwrap().is_empty());
        assert!(cache.v2ray_pools.lock().unwrap().is_empty());
        assert!(cache.ssh_clients.lock().unwrap().is_empty());
        assert!(cache.snell_clients.lock().unwrap().is_empty());
        assert!(cache.naive_clients.lock().unwrap().is_empty());
        assert!(cache.quic_clients.lock().unwrap().is_empty());
    }

    #[test]
    fn referenced_http_client_validation_is_lazy() {
        // H5: a broken non-default client (dangling detour,
        // unknown engine) parses and does not block manager
        // Start; resolving the reference fails then. A missing
        // referenced tag likewise fails only at resolve, while
        // a missing default tag fails at Start.
        let engine = crate::Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "http_clients":[{"tag":"good"},
                        {"tag":"bad","detour":"nope","engine":"bogus"},
                        {"tag":"bad-resolver","domain_resolver":"nope"}],
                    "route":{"default_http_client":"good","final":"d"}}"#,
            )
            .unwrap(),
        );
        engine.start_http_client_manager().unwrap();
        let tag = |t: &str| Some(option::HttpClientRef::Tag(t.to_string()));
        let err = engine
            .resolve_http_client(&tag("bad"), None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("unknown HTTP engine: bogus"), "{err}");
        let err = engine
            .resolve_http_client(&tag("bad-resolver"), None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("domain_resolver references unknown dns server: nope"),
            "{err}"
        );
        let err = engine
            .resolve_http_client(&tag("missing"), None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("http_client not found: missing"), "{err}");
        // Inline clients validate at resolve too.
        let inline = option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "providers":[{"type":"remote","tag":"p",
                    "url":"https://example.com",
                    "http_client":{"detour":"nope"}}]}"#,
        )
        .unwrap();
        let reference = match &inline.providers[0].kind {
            option::ProviderKind::Remote { http_client, .. } => http_client.clone(),
            other => panic!("unexpected provider {other:?}"),
        };
        let engine = crate::Engine::new(inline);
        let err = engine
            .resolve_http_client(&reference, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("detour references unknown outbound: nope"),
            "{err}"
        );
        // Default client: validated at manager Start.
        let engine = crate::Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"default_http_client":"missing","final":"d"}}"#,
            )
            .unwrap(),
        );
        let err = engine.start_http_client_manager().unwrap_err().to_string();
        assert!(err.contains("http_client not found: missing"), "{err}");
        let engine = crate::Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "http_clients":[{"tag":"first","detour":"nope"}],
                    "route":{"final":"d"}}"#,
            )
            .unwrap(),
        );
        let err = engine.start_http_client_manager().unwrap_err().to_string();
        assert!(
            err.contains("detour references unknown outbound: nope"),
            "{err}"
        );
    }
}
