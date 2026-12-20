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
            .http_transports
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for transport in transports {
            transport.close_idle();
        }
        self.dns_state.reset_network();
    }

    pub(crate) fn shared_http_transport(&self, key: &str) -> Arc<SharedHttpTransport> {
        self.http_transports
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(SharedHttpTransport::new()))
            .clone()
    }

    pub(crate) fn check_http_client_usable(client: &HttpClient) -> Result<(), CoreError> {
        if client.engine.as_deref() == Some("apple") {
            // apple_transport_stub.go; the Darwin URLSession
            // transport is not ported, so this errors on every
            // platform instead of silently using the Go engine.
            return Err(msg(
                "Apple HTTP engine is not available on non-Apple platforms \
                 (engine \"apple\" unimplemented in this kernel)",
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
        Self::check_http_client_usable(&client)?;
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
