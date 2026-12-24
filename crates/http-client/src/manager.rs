//! Manager resolution (common/httpclient/manager.go):
//! moved from the engine in Phase 3b; the engine injects
//! its state, the adapter HttpClientContext and the
//! configured clients/default tag (common stable types,
//! Builder B3).

#[allow(unused_imports)]
use super::*;

/// route/router.go ResetNetwork, http-client half: close
/// idle pooled connections in every http client transport.
/// The engine wrapper also resets DNS transports and is
/// driven by host interface-update callbacks.
/// Returns (transports reset, idle connections dropped,
/// busy sessions retired to drain) for
/// `service.clearMemoryCaches` reporting; ResetNetwork
/// ignores the counts.
pub fn close_idle_transports<C>(state: &HttpClientState<C>) -> (usize, usize, usize) {
    // manager.go ResetNetwork resets every managed
    // transport, inline ones included (B-H4: they were
    // never tracked, so their pools/fallback memory
    // survived a network switch).
    let mut transports: Vec<Arc<SharedHttpTransport>> = state
        .http_transports
        .lock()
        .unwrap()
        .values()
        .cloned()
        .collect();
    {
        let mut managed = state.managed_transports.lock().unwrap();
        managed.retain(|weak| weak.strong_count() > 0);
        for weak in managed.iter() {
            if let Some(transport) = weak.upgrade() {
                if !transports.iter().any(|t| Arc::ptr_eq(t, &transport)) {
                    transports.push(transport);
                }
            }
        }
    }
    let mut dropped = 0;
    let mut retired = 0;
    for transport in &transports {
        let (d, r) = transport.close_idle();
        dropped += d;
        retired += r;
    }
    (transports.len(), dropped, retired)
}

/// manager.go trackTransport: remember a fresh (inline /
/// legacy-detour) transport for ResetNetwork.
pub(crate) fn track_transport<C>(state: &HttpClientState<C>, transport: &Arc<SharedHttpTransport>) {
    state
        .managed_transports
        .lock()
        .unwrap()
        .push(Arc::downgrade(transport));
}

pub(crate) fn shared_http_transport<C>(
    state: &HttpClientState<C>,
    key: &str,
) -> Arc<SharedHttpTransport> {
    state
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
pub(crate) fn check_http_client_usable(
    ctx: &dyn HttpClientContext,
    client: &HttpClient,
) -> Result<(), CoreError> {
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
        // implicit direct outbound (adapter narrow query;
        // the engine reads the config).
        if !ctx.http_detour_known(detour) {
            return Err(msg(format!(
                "http_client{} detour references unknown outbound: {detour}",
                tag_suffix(client)
            )));
        }
    }
    if let Some(tag) = client.domain_resolver.as_ref().and_then(|r| r.server_tag()) {
        if !ctx.dns_server_known(tag) {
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
pub(crate) fn resolve_http_transport<C>(
    state: &HttpClientState<C>,
    ctx: &dyn HttpClientContext,
    clients: &[HttpClient],
    reference: &Option<HttpClientRef>,
) -> Result<HttpTransport, CoreError> {
    let (client, shared) = match reference {
        Some(HttpClientRef::Tag(tag)) => {
            let client = clients
                .iter()
                .find(|c| &c.tag == tag)
                .cloned()
                .ok_or_else(|| msg(format!("http_client not found: {tag}")))?;
            let shared = shared_http_transport(state, &format!("tag:{tag}"));
            (client, shared)
        }
        Some(HttpClientRef::Inline(client)) => {
            let shared = Arc::new(SharedHttpTransport::new());
            track_transport(state, &shared);
            ((**client).clone(), shared)
        }
        None => {
            let shared = Arc::new(SharedHttpTransport::new());
            track_transport(state, &shared);
            (HttpClient::default(), shared)
        }
    };
    check_http_client_usable(ctx, &client)?;
    Ok(HttpTransport::new(client, shared))
}

/// The default transport (manager.go DefaultTransport):
/// route.default_http_client, else the first http_clients
/// entry, else the implicit client through the default
/// outbound (box.go). A configured-but-missing default tag
/// errors, never falls back.
pub(crate) fn default_http_transport<C>(
    state: &HttpClientState<C>,
    ctx: &dyn HttpClientContext,
    clients: &[HttpClient],
    default_client: Option<&str>,
) -> Result<HttpTransport, CoreError> {
    let tag = default_client
        .map(str::to_string)
        .or_else(|| clients.first().map(|c| c.tag.clone()));
    match tag {
        Some(tag) => resolve_http_transport(state, ctx, clients, &Some(HttpClientRef::Tag(tag)))
            .map_err(|e| msg(format!("resolve default http client: {e}"))),
        None => {
            let client = HttpClient {
                default_outbound: true,
                ..Default::default()
            };
            Ok(HttpTransport::new(
                client,
                shared_http_transport(state, "\0implicit-default"),
            ))
        }
    }
}

/// Provider/rule-set/external-ui resolution
/// (provider/remote/remote.go resolveTransport and twins):
/// explicit non-empty http_client wins, then legacy
/// download_detour (empty-direct check disabled), else the
/// default transport.
pub fn resolve_http_client<C>(
    state: &HttpClientState<C>,
    ctx: &dyn HttpClientContext,
    clients: &[HttpClient],
    default_client: Option<&str>,
    reference: &Option<HttpClientRef>,
    download_detour: Option<&str>,
) -> Result<HttpTransport, CoreError> {
    if reference.as_ref().is_some_and(|r| !r.is_empty()) {
        if download_detour.is_some() {
            return Err(msg(
                "http_client conflicts with deprecated download_detour field",
            ));
        }
        return resolve_http_transport(state, ctx, clients, reference);
    }
    if let Some(detour) = download_detour {
        let client = HttpClient {
            detour: Some(detour.to_string()),
            disable_empty_direct_check: true,
            ..Default::default()
        };
        let shared = Arc::new(SharedHttpTransport::new());
        track_transport(state, &shared);
        return Ok(HttpTransport::new(client, shared));
    }
    default_http_transport(state, ctx, clients, default_client)
}

/// Dashboard/derp-verify/realm resolution: ResolveTransport
/// directly, so an empty client is a fresh direct transport
/// and the route default does not apply.
pub fn resolve_http_client_direct<C>(
    state: &HttpClientState<C>,
    ctx: &dyn HttpClientContext,
    clients: &[HttpClient],
    reference: &Option<HttpClientRef>,
) -> Result<HttpTransport, CoreError> {
    resolve_http_transport(state, ctx, clients, reference)
}

/// manager.go Start: the default client is resolved (and
/// thereby validated) at startup when one is configured.
pub fn start_http_client_manager<C>(
    state: &HttpClientState<C>,
    ctx: &dyn HttpClientContext,
    clients: &[HttpClient],
    default_client: Option<&str>,
) -> Result<(), CoreError> {
    if default_client.is_some() || !clients.is_empty() {
        let _transport = default_http_transport(state, ctx, clients, default_client)?;
    }
    Ok(())
}
