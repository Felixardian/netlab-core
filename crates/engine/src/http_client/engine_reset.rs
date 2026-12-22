// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// route/router.go ResetNetwork: close idle pooled
    /// connections in every http client transport and reset
    /// DNS transports (here: the DoH pool and the cached
    /// network-environment hash). Driven by host
    /// interface-update callbacks.
    pub fn reset_network(&self) {
        let transports: Vec<Arc<SharedHttpTransport>> = self
            .http_client
            .http_transports
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for transport in transports {
            transport.close_idle();
        }
        self.dns.dns_state.reset_network();
    }

    pub(crate) fn shared_http_transport(&self, key: &str) -> Arc<SharedHttpTransport> {
        self.http_client
            .http_transports
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(SharedHttpTransport::new()))
            .clone()
    }

    /// Construction validation at reference time
    /// (manager.go ResolveTransport -> NewTransport; the
    /// default client reaches this from manager Start).
    /// Parse deliberately does not check any of this (H5):
    /// an unreferenced broken client never blocks startup,
    /// a referenced one fails here, when first resolved.
    pub(crate) fn check_http_client_usable(&self, client: &HttpClient) -> Result<(), CoreError> {
        if let Some(engine) = client.engine.as_deref() {
            if !matches!(engine, "go" | "apple") {
                // common/httpclient NewTransport.
                return Err(msg(format!("unknown HTTP engine: {engine}")));
            }
        }
        if let Some(detour) = &client.detour {
            // Mirror option validate check_ref: outbound and
            // endpoint tags share one namespace, provider
            // nodes are dynamic, Compatible exists with
            // providers, and an empty outbound list gets an
            // implicit direct outbound.
            let provider_node = detour.split_once('/').is_some_and(|(provider, node)| {
                !node.is_empty() && self.options.providers.iter().any(|p| p.tag == provider)
            });
            let known = self.options.outbounds.iter().any(|o| &o.tag == detour)
                || self.options.endpoints.iter().any(|e| &e.tag == detour)
                || provider_node
                || (detour == "Compatible" && !self.options.providers.is_empty())
                || (detour == "direct" && self.options.outbounds.is_empty());
            if !known {
                return Err(msg(format!(
                    "http_client{} detour references unknown outbound: {detour}",
                    tag_suffix(client)
                )));
            }
        }
        if let Some(tag) = client.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
            if !self.options.dns.servers.iter().any(|s| s.tag == tag) {
                return Err(msg(format!(
                    "http_client{} domain_resolver references unknown dns server: {tag}",
                    tag_suffix(client)
                )));
            }
        }
        if client.engine.as_deref() == Some("apple") {
            // apple_transport_darwin.go newAppleSessionConfig
            // validation runs at resolve on every platform;
            // the transport itself errors with the official
            // stub text on non-Apple platforms (apple.rs).
            validate_apple_client(client)?;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos"
            )))]
            return Err(msg(
                "Apple HTTP engine is not available on non-Apple platforms",
            ));
        }
        if client.quic.max_concurrent_streams < 0 {
            return Err(msg(format!(
                "http_client{}: invalid max_concurrent_streams: {}",
                tag_suffix(client),
                client.quic.max_concurrent_streams
            )));
        }
        if client.quic.initial_packet_size < 0 || client.quic.initial_packet_size > 65535 {
            return Err(msg(format!(
                "http_client{}: invalid initial_packet_size: {}",
                tag_suffix(client),
                client.quic.initial_packet_size
            )));
        }
        Ok(())
    }

    /// Resolve an explicit reference/inline client
    /// (manager.go ResolveTransport). An empty inline client
    /// resolves to a fresh direct transport, as upstream.
    pub(crate) fn resolve_http_transport(
        &self,
        reference: &Option<HttpClientRef>,
    ) -> Result<HttpTransport, CoreError> {
        let (client, shared) = match reference {
            Some(HttpClientRef::Tag(tag)) => {
                let client = self
                    .options
                    .http_clients
                    .iter()
                    .find(|c| &c.tag == tag)
                    .cloned()
                    .ok_or_else(|| msg(format!("http_client not found: {tag}")))?;
                let shared = self.shared_http_transport(&format!("tag:{tag}"));
                (client, shared)
            }
            Some(HttpClientRef::Inline(client)) => {
                ((**client).clone(), Arc::new(SharedHttpTransport::new()))
            }
            None => (HttpClient::default(), Arc::new(SharedHttpTransport::new())),
        };
        self.check_http_client_usable(&client)?;
        Ok(HttpTransport::new(client, shared))
    }

    /// The default transport (manager.go DefaultTransport):
    /// route.default_http_client, else the first http_clients
    /// entry, else the implicit client through the default
    /// outbound (box.go). A configured-but-missing default tag
    /// errors, never falls back.
    pub(crate) fn default_http_transport(&self) -> Result<HttpTransport, CoreError> {
        let tag = self
            .options
            .route
            .default_http_client
            .clone()
            .or_else(|| self.options.http_clients.first().map(|c| c.tag.clone()));
        match tag {
            Some(tag) => self
                .resolve_http_transport(&Some(HttpClientRef::Tag(tag)))
                .map_err(|e| msg(format!("resolve default http client: {e}"))),
            None => {
                let client = HttpClient {
                    default_outbound: true,
                    ..Default::default()
                };
                Ok(HttpTransport::new(
                    client,
                    self.shared_http_transport("\0implicit-default"),
                ))
            }
        }
    }

    /// Provider/rule-set/external-ui resolution
    /// (provider/remote/remote.go resolveTransport and twins):
    /// explicit non-empty http_client wins, then legacy
    /// download_detour (empty-direct check disabled), else the
    /// default transport.
    pub(crate) fn resolve_http_client(
        &self,
        reference: &Option<HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<HttpTransport, CoreError> {
        if reference.as_ref().is_some_and(|r| !r.is_empty()) {
            if download_detour.is_some() {
                return Err(msg(
                    "http_client conflicts with deprecated download_detour field",
                ));
            }
            return self.resolve_http_transport(reference);
        }
        if let Some(detour) = download_detour {
            let client = HttpClient {
                detour: Some(detour.to_string()),
                disable_empty_direct_check: true,
                ..Default::default()
            };
            return Ok(HttpTransport::new(
                client,
                Arc::new(SharedHttpTransport::new()),
            ));
        }
        self.default_http_transport()
    }

    /// Dashboard/derp-verify/realm resolution: ResolveTransport
    /// directly, so an empty client is a fresh direct transport
    /// and the route default does not apply.
    pub(crate) fn resolve_http_client_direct(
        &self,
        reference: &Option<HttpClientRef>,
    ) -> Result<HttpTransport, CoreError> {
        self.resolve_http_transport(reference)
    }

    /// manager.go Start: the default client is resolved (and
    /// thereby validated) at startup when one is configured.
    pub(crate) fn start_http_client_manager(&self) -> Result<(), CoreError> {
        if self.options.route.default_http_client.is_some() || !self.options.http_clients.is_empty()
        {
            let _transport = self.default_http_transport()?;
        }
        Ok(())
    }
}
