//! HTTP client runtime for downloads and control-plane HTTP
//! (provider/rule-set/external-ui/dashboard/geo/derp verify).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/http.go`: HTTPClient fields, version enum,
//!   HTTP2/QUIC tuning accepted per version, IsEmpty.
//! - `common/httpclient/manager.go`: default client is
//!   `route.default_http_client`, else the first `http_clients`
//!   entry, else the implicit default transport; tag references
//!   share one transport (pool + fallback memory), inline
//!   clients get a fresh transport per resolve; a missing tag
//!   never falls back.
//! - `box.go`: the implicit default transport dials through the
//!   default outbound (`DefaultOutbound`), not directly.
//! - `common/httpclient/client.go`: TLS is forced enabled with
//!   the configured fields retained, ALPN is overwritten per
//!   version (helpers.go prepareTLSConfig), version 1 = HTTP/1,
//!   0/2 = HTTP/2 with fallback, 3 = HTTP/3 racing HTTP/2.
//! - `common/httpclient/http2_transport.go`: ALPN mismatch
//!   falls back to HTTP/1.1 and the authority is remembered.
//! - `common/httpclient/http3_transport.go`: cached-conn fast
//!   path, fallback_delay race (default 300ms), broken
//!   authority backoff 5m doubling to 48h.
//! - `common/httpclient/managed_transport.go`: headers replace
//!   request headers (Host special), loopback tag check,
//!   resource downloads use a separate pool, shared refs close
//!   idle connections only when the last ref goes idle.
//! - `common/dialer/dialer.go` + `detour.go`: detour with a
//!   domain_resolver resolves first, then dials the IP through
//!   the detour; detour to an empty direct outbound errors
//!   (legacy download_detour is exempt).
//! - Go `net/http` Client: redirect policy (stopped after 10
//!   redirects), method/body rewriting, sensitive-header
//!   stripping cross-host, Referer; Transport: connection
//!   pooling (max 2 idle per host), transparent gzip.
//!
//! Deviations (explicit): engine "apple" (Darwin URLSession)
//! is not ported and errors at resolve; ResetNetwork is
//! driven by the host interface-update callbacks (no OS
//! interface monitor in this engine), and pooled connections
//! are additionally validated by a single retry on reuse
//! failure;
//! HTTP/2 idle_timeout/keep_alive_period map to the h2 crate
//! keep-alive ping interval/timeout (Go HTTP2Config
//! SendPingTimeout/PingTimeout equivalents).

use crate::provider::{parse_subscription_info, SubscriptionInfo};
use crate::Engine;
use common::{msg, split_host_port, BoxStream, CoreError, Target, UdpAddr};
use option::{HttpClient, HttpClientRef, OutboundKind};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) etag: String,
    pub(crate) location: Option<String>,
    pub(crate) subscription: Option<SubscriptionInfo>,
    pub(crate) body: Vec<u8>,
    /// Raw Content-Encoding, consumed by finish_response.
    content_encoding: String,
}

struct PooledH1 {
    stream: BoxStream,
    buf: Vec<u8>,
}

#[derive(Clone)]
struct H3Session {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    _endpoint: Arc<quinn::Endpoint>,
    _conn: quinn::Connection,
}

struct H2Session {
    send: h2::client::SendRequest<bytes::Bytes>,
    task: tokio::task::AbortHandle,
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct Pool {
    h1: HashMap<String, Vec<PooledH1>>,
    h2: HashMap<String, H2Session>,
    h3: HashMap<String, H3Session>,
}

#[derive(Default)]
struct SharedState {
    /// [ordinary, resource-download] pools
    /// (managed_transport.go epoch/downloadEpoch).
    pools: [Pool; 2],
    h2_fallback: HashSet<String>,
    h3_broken: HashMap<String, (Instant, Duration)>,
}

/// One shared transport (manager.go sharedManagedTransport):
/// pooled connections plus version-fallback memory, shared by
/// every resolve of the same tag / the implicit default.
pub struct SharedHttpTransport {
    state: Mutex<SharedState>,
    active_refs: AtomicI32,
}

impl SharedHttpTransport {
    fn new() -> Self {
        Self {
            state: Mutex::new(SharedState::default()),
            active_refs: AtomicI32::new(0),
        }
    }

    fn close_idle(&self) {
        let mut state = self.state.lock().unwrap();
        state.pools = [Pool::default(), Pool::default()];
    }
}

/// A resolved transport handle (manager.go sharedRef for tag /
/// default clients, a fresh ManagedTransport for inline and
/// legacy download_detour clients). Dropping the handle (or
/// calling `close_idle`) releases the shared ref; the pool is
/// closed only when the last active ref goes idle, mirroring
/// sharedRef.CloseIdleConnections.
pub(crate) struct HttpTransport {
    client: HttpClient,
    shared: Arc<SharedHttpTransport>,
    idle: AtomicBool,
}

impl Clone for HttpTransport {
    fn clone(&self) -> Self {
        self.shared.active_refs.fetch_add(1, Ordering::SeqCst);
        Self {
            client: self.client.clone(),
            shared: self.shared.clone(),
            idle: AtomicBool::new(false),
        }
    }
}

impl HttpTransport {
    fn new(client: HttpClient, shared: Arc<SharedHttpTransport>) -> Self {
        shared.active_refs.fetch_add(1, Ordering::SeqCst);
        Self {
            client,
            shared,
            idle: AtomicBool::new(false),
        }
    }

    pub(crate) fn close_idle(&self) {
        if !self.idle.swap(true, Ordering::SeqCst)
            && self.shared.active_refs.fetch_sub(1, Ordering::SeqCst) == 1
        {
            self.shared.close_idle();
        }
    }

    fn reactivate(&self) {
        if self.idle.swap(false, Ordering::SeqCst) {
            self.shared.active_refs.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for HttpTransport {
    fn drop(&mut self) {
        self.close_idle();
    }
}

tokio::task_local! {
    /// Transport tags on the current request stack
    /// (common/httpclient/context.go loopback check).
    static TRANSPORT_TAGS: Vec<String>;
}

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

    fn shared_http_transport(&self, key: &str) -> Arc<SharedHttpTransport> {
        self.http_transports
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(SharedHttpTransport::new()))
            .clone()
    }

    fn check_http_client_usable(client: &HttpClient) -> Result<(), CoreError> {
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
    fn resolve_http_transport(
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
    fn default_http_transport(&self) -> Result<HttpTransport, CoreError> {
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

fn tag_suffix(client: &HttpClient) -> String {
    if client.tag.is_empty() {
        String::new()
    } else {
        format!("[{}]", client.tag)
    }
}

#[derive(Clone)]
struct UrlParts {
    scheme: String,
    host: String,
    port: u16,
    default_port: u16,
    /// origin-form path?query (never empty)
    path: String,
    userinfo: Option<String>,
    /// URL as given, fragment stripped (for Referer)
    raw: String,
}

impl UrlParts {
    fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// helpers.go requestAuthority: host:port with the scheme
    /// default filled in, lowercased; the host is already
    /// IDNA/punycode from parse_url.
    fn pool_authority(&self) -> String {
        format!(
            "{}://{}:{}",
            self.scheme,
            self.host.to_ascii_lowercase(),
            self.port
        )
    }
}

/// Go url unescape (userinfo mode): %XX decoding, '+' is
/// literal outside the query.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_url(url: &str) -> Result<UrlParts, CoreError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| msg(format!("invalid url: {url}")))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        other => return Err(msg(format!("unsupported protocol scheme \"{other}\""))),
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], &rest[i..]),
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    let (authority, userinfo) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (host_port, Some(userinfo.to_string())),
        None => (authority, None),
    };
    if authority.is_empty() {
        return Err(msg(format!("invalid url: {url}")));
    }
    // Go url.Parse: userinfo is percent-decoded into
    // username/password; Basic auth sends "user:password"
    // (empty password when no colon was present).
    let userinfo = match userinfo {
        Some(raw) => {
            let (user, password) = match raw.split_once(':') {
                Some((user, password)) => (user, password),
                None => (raw.as_str(), ""),
            };
            let user = percent_decode(user).ok_or_else(|| msg(format!("invalid url: {url}")))?;
            let password =
                percent_decode(password).ok_or_else(|| msg(format!("invalid url: {url}")))?;
            Some(format!("{user}:{password}"))
        }
        None => None,
    };
    let (host, port) = split_host_port(authority, default_port);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host)
        .to_string();
    // helpers.go requestAuthority idna.Lookup.ToASCII; the
    // ASCII form is also what dialing/TLS need, so the host
    // is converted once here. IP literals pass through.
    let host = if host.is_ascii() || host.parse::<std::net::IpAddr>().is_ok() {
        host
    } else {
        idna::domain_to_ascii(&host).unwrap_or(host)
    };
    Ok(UrlParts {
        raw: format!("{scheme}://{authority}{path}"),
        scheme,
        host,
        port,
        default_port,
        path: escape_path(&path),
        userinfo,
    })
}

/// Percent-encode bytes Go's url.URL EscapedPath would encode
/// in a request target (space and controls); existing escapes
/// are kept.
fn escape_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b' ' | 0x00..=0x1f | 0x7f => out.push_str(&format!("%{b:02X}")),
            _ => out.push(b as char),
        }
    }
    out
}

/// Go url.URL ResolveReference for the Location shapes
/// downloads actually meet: absolute, scheme-relative,
/// absolute-path, query-only and relative-path.
fn resolve_redirect(current: &UrlParts, location: &str) -> Result<UrlParts, CoreError> {
    let location = location.trim();
    if location.contains("://") {
        return parse_url(location);
    }
    if let Some(rest) = location.strip_prefix("//") {
        return parse_url(&format!("{}://{rest}", current.scheme));
    }
    let authority = {
        let a = current.authority();
        match &current.userinfo {
            Some(userinfo) => format!("{userinfo}@{a}"),
            None => a,
        }
    };
    if location.starts_with('/') {
        return parse_url(&format!("{}://{authority}{location}", current.scheme));
    }
    if location.starts_with('?') {
        let base_path = current.path.split('?').next().unwrap_or("/");
        return parse_url(&format!(
            "{}://{authority}{base_path}{location}",
            current.scheme
        ));
    }
    if location.is_empty() || location.starts_with('#') {
        return Ok(current.clone());
    }
    let base = current.path.split('?').next().unwrap_or("/");
    let dir = match base.rfind('/') {
        Some(i) => &base[..=i],
        None => "/",
    };
    parse_url(&format!("{}://{authority}{dir}{location}", current.scheme))
}

/// Go net/http isDomainOrSubdomain for sensitive-header
/// stripping (compared against the initial request host).
fn is_domain_or_subdomain(host: &str, parent: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let parent = parent.to_ascii_lowercase();
    host == parent
        || host
            .strip_suffix(&parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Go textproto CanonicalMIMEHeaderKey.
fn canonical_header(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn validate_header(name: &str, value: &str) -> Result<(), CoreError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(msg(format!("invalid header field name \"{name}\"")));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t'))
    {
        return Err(msg(format!("invalid header field value for \"{name}\"")));
    }
    Ok(())
}

#[derive(Clone)]
struct RequestSpec {
    method: String,
    url: UrlParts,
    /// Request-level headers (canonical name, values), before
    /// client headers replace them (applyHeaders).
    headers: Vec<(String, Vec<String>)>,
    body: Option<Vec<u8>>,
}

impl RequestSpec {
    fn set_header(&mut self, name: &str, value: String) {
        let name = canonical_header(name);
        self.headers.retain(|(n, _)| *n != name);
        self.headers.push((name, vec![value]));
    }

    fn remove_header(&mut self, name: &str) {
        let name = canonical_header(name);
        self.headers.retain(|(n, _)| *n != name);
    }
}

/// Effective headers for one round trip: request headers with
/// client headers replacing by canonical name, Host extracted
/// (managed_transport.go applyHeaders + client.go header
/// split). Returns (headers, host override, client set
/// Accept-Encoding).
type EffectiveHeaders = (Vec<(String, Vec<String>)>, Option<String>, bool);

fn effective_headers(
    client: &HttpClient,
    spec: &RequestSpec,
) -> Result<EffectiveHeaders, CoreError> {
    let mut headers = spec.headers.clone();
    let mut host = None;
    let mut client_accept_encoding = false;
    // Group client headers by canonical name, preserving order.
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for (name, value) in &client.headers {
        validate_header(name, value)?;
        let canonical = canonical_header(name.trim());
        let value = value.trim_matches([' ', '\t']).to_string();
        if let Some((_, values)) = grouped.iter_mut().find(|(n, _)| *n == canonical) {
            values.push(value);
        } else {
            grouped.push((canonical, vec![value]));
        }
    }
    for (name, values) in grouped {
        if name == "Host" {
            host = values.into_iter().next().filter(|v| !v.is_empty());
            continue;
        }
        if name == "Accept-Encoding" {
            client_accept_encoding = true;
        }
        headers.retain(|(n, _)| *n != name);
        headers.push((name, values));
    }
    Ok((headers, host, client_accept_encoding))
}

fn header_value<'a>(headers: &'a [(String, Vec<String>)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map(String::as_str)
}

impl Engine {
    pub(crate) async fn http_get(
        self: &Arc<Self>,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
    ) -> Result<HttpResponse, CoreError> {
        self.http_request("GET", url, user_agent, etag, transport, None, true)
            .await
    }

    /// POST JSON (derp verify_client_url); Go http.Client
    /// redirect semantics apply, as upstream.
    pub(crate) async fn http_post_json(
        self: &Arc<Self>,
        url: &str,
        transport: &HttpTransport,
        body: &[u8],
    ) -> Result<HttpResponse, CoreError> {
        self.http_request("POST", url, None, "", transport, Some(body.to_vec()), false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn http_request(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
        body: Option<Vec<u8>>,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        transport.reactivate();
        let tag = transport.client.tag.clone();
        if !tag.is_empty() {
            let loopback = TRANSPORT_TAGS
                .try_with(|tags| tags.iter().any(|t| t == &tag))
                .unwrap_or(false);
            if loopback {
                return Err(msg(format!("HTTP request loopback in transport[{tag}]")));
            }
            let mut tags = TRANSPORT_TAGS.try_with(|t| t.clone()).unwrap_or_default();
            tags.push(tag);
            return TRANSPORT_TAGS
                .scope(
                    tags,
                    self.http_request_inner(
                        method,
                        url,
                        user_agent,
                        etag,
                        transport,
                        body,
                        resource_download,
                    ),
                )
                .await;
        }
        self.http_request_inner(
            method,
            url,
            user_agent,
            etag,
            transport,
            body,
            resource_download,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn http_request_inner(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        user_agent: Option<&str>,
        etag: &str,
        transport: &HttpTransport,
        body: Option<Vec<u8>>,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let initial = parse_url(url)?;
        let mut spec = RequestSpec {
            method: method.to_string(),
            url: initial.clone(),
            headers: Vec::new(),
            body,
        };
        if let Some(user_agent) = user_agent {
            spec.set_header("User-Agent", user_agent.to_string());
        }
        if !etag.is_empty() {
            spec.set_header("If-None-Match", etag.to_string());
        }
        if spec.body.is_some() {
            spec.set_header("Content-Type", "application/json".to_string());
        }
        // Go http.Client.Do redirect loop.
        let mut via = 1usize;
        loop {
            let response = self
                .http_round_trip(transport, &spec, resource_download)
                .await?;
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308)
                && response.location.is_some();
            if !redirect {
                return Ok(response);
            }
            if via >= 10 {
                return Err(msg("stopped after 10 redirects"));
            }
            let location = response.location.clone().unwrap();
            let next_url = resolve_redirect(&spec.url, &location)?;
            let mut next = spec.clone();
            // redirectBehavior: 301/302/303 turn non-GET/HEAD
            // into GET without a body; 307/308 preserve both
            // (our bodies are replayable byte buffers).
            if matches!(response.status, 301..=303)
                && !matches!(spec.method.as_str(), "GET" | "HEAD")
            {
                next.method = "GET".to_string();
                next.body = None;
                next.remove_header("Content-Type");
                next.remove_header("Content-Length");
            }
            if !is_domain_or_subdomain(&next_url.host, &initial.host) {
                for name in ["Authorization", "Www-Authenticate", "Cookie", "Cookie2"] {
                    next.remove_header(name);
                }
            }
            // Referer from the previous URL, unless downgrading.
            if !(spec.url.scheme == "https" && next_url.scheme == "http") {
                next.set_header("Referer", spec.url.raw.clone());
            } else {
                next.remove_header("Referer");
            }
            next.url = next_url;
            spec = next;
            via += 1;
        }
    }
}

impl Engine {
    /// The outbound tag a detour/default client dials through,
    /// if any (common/dialer/dialer.go NewWithOptions).
    fn http_detour_tag(&self, client: &HttpClient) -> Option<String> {
        if let Some(detour) = &client.detour {
            return Some(detour.clone());
        }
        if client.default_outbound {
            // adapter/outbound manager Default(): route.final,
            // else the first outbound; with neither, an implicit
            // direct outbound (dial directly here).
            return Some(self.default_outbound_tag());
        }
        None
    }

    /// detour.go Dialer(): resolve the detour leaf and reject
    /// an empty direct outbound unless exempt.
    fn http_detour_leaf(&self, client: &HttpClient, detour_tag: &str) -> Result<String, CoreError> {
        if self.kind_clone(detour_tag).is_none() && !self.is_endpoint(detour_tag) {
            return Err(msg(format!("outbound detour not found: {detour_tag}")));
        }
        let leaf = self.resolve_group(detour_tag, 0)?;
        if client.detour.is_some() && !client.disable_empty_direct_check {
            if let Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                proxy_protocol,
            }) = self.kind_clone(&leaf)
            {
                // protocol/direct IsEmpty: no proxy protocol, no
                // direct domain strategy, empty dialer options.
                let dialer_empty = self
                    .options
                    .outbounds
                    .iter()
                    .find(|o| o.tag == leaf)
                    .is_some_and(|o| o.dialer.is_empty() && o.network.is_empty());
                let resolver_empty = domain_resolver
                    .as_ref()
                    .is_none_or(|r| r.server.is_none() && r.strategy.is_none());
                if detour.is_none() && proxy_protocol == 0 && resolver_empty && dialer_empty {
                    return Err(msg("detour to an empty direct outbound makes no sense"));
                }
            }
        }
        Ok(leaf)
    }

    /// Resolve the URL host for a direct dial (or a detour with
    /// an explicit domain_resolver): client resolver first,
    /// then route.default_domain_resolver for direct dials.
    async fn http_resolve(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        detour: bool,
    ) -> Result<Vec<std::net::IpAddr>, CoreError> {
        let resolver = client.domain_resolver.as_ref();
        let default_resolver = if detour {
            None
        } else {
            self.options.route.default_domain_resolver.as_ref()
        };
        let server = resolver
            .and_then(|r| r.server_tag())
            .or_else(|| default_resolver.and_then(|r| r.server_tag()));
        let strategy = resolver
            .and_then(|r| r.strategy.as_deref())
            .or_else(|| default_resolver.and_then(|r| r.strategy.as_deref()));
        self.resolve_domain(host, server, strategy, "", true).await
    }

    /// Dial TCP to host:port through the client's dialer, then
    /// wrap TLS when `alpn` is set (https). ALPN is overwritten
    /// per version and TLS fields are retained with enabled
    /// forced (client.go NewTransport + prepareTLSConfig).
    async fn http_dial_tcp(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        port: u16,
        alpn: Option<&[&str]>,
    ) -> Result<(BoxStream, Option<String>), CoreError> {
        let stream: BoxStream = match self.http_detour_tag(client) {
            Some(detour_tag) => {
                let leaf = self.http_detour_leaf(client, &detour_tag)?;
                let has_resolver = client
                    .domain_resolver
                    .as_ref()
                    .and_then(|r| r.server_tag())
                    .is_some();
                if has_resolver {
                    // ResolveDialer on the detour: resolve with
                    // the client's resolver, dial IPs through it.
                    let ips = self.http_resolve(client, host, true).await?;
                    let mut last_err = msg("http client host did not resolve");
                    let mut connected = None;
                    for ip in ips {
                        let target = Target {
                            host: ip.to_string(),
                            port,
                            network: "tcp".into(),
                            inbound: String::new(),
                            meta: Default::default(),
                        };
                        match self.dial_leaf(&leaf, &target, 0).await {
                            Ok(stream) => {
                                connected = Some(stream);
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    connected.ok_or(last_err)?
                } else {
                    let target = Target {
                        host: host.to_string(),
                        port,
                        network: "tcp".into(),
                        inbound: String::new(),
                        meta: Default::default(),
                    };
                    self.dial_leaf(&leaf, &target, 0).await?
                }
            }
            None => {
                let ips = self.http_resolve(client, host, false).await?;
                let addrs: Vec<SocketAddr> = ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                if addrs.is_empty() {
                    return Err(msg("http client host did not resolve"));
                }
                let stream = common::with_dialer_options(
                    client.dialer.clone(),
                    common::connect_tcp_any(&addrs),
                )
                .await?;
                Box::pin(stream)
            }
        };
        match alpn {
            Some(alpn) => {
                let mut tls = client.tls.clone().unwrap_or_default();
                tls.enabled = true;
                tls.alpn = alpn.iter().map(|a| a.to_string()).collect();
                let (stream, negotiated) =
                    transport::tls::tls_wrap_alpn(stream, &tls, host).await?;
                Ok((stream, negotiated))
            }
            None => Ok((stream, None)),
        }
    }

    async fn http_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        let https = spec.url.scheme == "https";
        // requestRequiresHTTP1: websocket upgrade stays HTTP/1.
        let websocket_upgrade = client.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade")
        }) && client
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
        if !https || client.version == 1 || websocket_upgrade {
            return self
                .http1_round_trip(transport, spec, resource_download)
                .await;
        }
        match client.version {
            0 | 2 => {
                self.http2_round_trip(transport, spec, resource_download)
                    .await
            }
            3 => {
                self.http3_round_trip(transport, spec, resource_download)
                    .await
            }
            other => Err(msg(format!("unknown HTTP version: {other}"))),
        }
    }

    fn pool_index(resource_download: bool) -> usize {
        usize::from(resource_download)
    }

    async fn http1_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        let (headers, host_override, client_accept_encoding) = effective_headers(client, spec)?;
        let key = spec.url.pool_authority();
        // Reuse a pooled connection; a stale one is retried
        // once on a fresh dial (Go Transport retry on reused
        // connections for replayable requests).
        for attempt in 0..2 {
            let pooled = if attempt == 0 {
                let mut state = transport.shared.state.lock().unwrap();
                state.pools[Self::pool_index(resource_download)]
                    .h1
                    .get_mut(&key)
                    .and_then(|conns| conns.pop())
            } else {
                None
            };
            let reused = pooled.is_some();
            let (mut stream, mut buf) = match pooled {
                Some(pooled) => (pooled.stream, pooled.buf),
                None => {
                    let alpn: Option<&[&str]> = if spec.url.scheme == "https" {
                        Some(&["http/1.1"])
                    } else {
                        None
                    };
                    let (stream, _) = self
                        .http_dial_tcp(client, &spec.url.host, spec.url.port, alpn)
                        .await?;
                    (stream, Vec::new())
                }
            };
            let request = build_http1_request(
                spec,
                &headers,
                host_override.as_deref(),
                client_accept_encoding,
            );
            let exchange = async {
                stream.write_all(&request).await?;
                if let Some(body) = &spec.body {
                    stream.write_all(body).await?;
                }
                read_http1_response(&mut stream, &mut buf, &spec.method).await
            };
            match exchange.await {
                Ok((mut response, reusable)) => {
                    finish_response(&mut response, client_accept_encoding)?;
                    if reusable {
                        let mut state = transport.shared.state.lock().unwrap();
                        let conns = state.pools[Self::pool_index(resource_download)]
                            .h1
                            .entry(key.clone())
                            .or_default();
                        // DefaultMaxIdleConnsPerHost.
                        if conns.len() < 2 {
                            conns.push(PooledH1 { stream, buf });
                        }
                    }
                    return Ok(response);
                }
                Err(e) => {
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }
}

fn build_http1_request(
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
) -> Vec<u8> {
    let host = host_override
        .map(str::to_string)
        .unwrap_or_else(|| spec.url.authority());
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        spec.method, spec.url.path
    );
    let mut has_user_agent = false;
    let mut connection_close = false;
    for (name, values) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
        if name.eq_ignore_ascii_case("connection")
            && values.iter().any(|v| v.eq_ignore_ascii_case("close"))
        {
            connection_close = true;
        }
        for value in values {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if !has_user_agent {
        request.push_str("User-Agent: Go-http-client/1.1\r\n");
    }
    if !client_accept_encoding && header_value(headers, "Accept-Encoding").is_none() {
        request.push_str("Accept-Encoding: gzip\r\n");
    }
    if let Some(userinfo) = &spec.url.userinfo {
        if header_value(headers, "Authorization").is_none() {
            request.push_str(&format!(
                "Authorization: Basic {}\r\n",
                base64_encode(userinfo.as_bytes())
            ));
        }
    }
    if let Some(body) = &spec.body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if connection_close {
        request.push_str("Connection: close\r\n");
    }
    request.push_str("\r\n");
    request.into_bytes()
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Read one HTTP/1.1 response from `stream`, with `buf`
/// carrying pooled leftover bytes in and out. Returns the
/// response (body still content-encoded) and whether the
/// connection may be pooled again.
async fn read_http1_response(
    stream: &mut BoxStream,
    buf: &mut Vec<u8>,
    method: &str,
) -> Result<(HttpResponse, bool), CoreError> {
    async fn fill(stream: &mut BoxStream, buf: &mut Vec<u8>) -> Result<usize, CoreError> {
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk).await {
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            // TLS peers closing without close_notify surface as
            // UnexpectedEof in rustls; Go treats that as EOF.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 256 * 1024 {
                return Err(msg("http client: response head too large"));
            }
            if fill(stream, buf).await? == 0 {
                return Err(msg("http client: empty response"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("").to_string();
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| msg(format!("http client: bad status line: {status_line}")))?;
        let reason = parts.next().unwrap_or("").to_string();
        let mut response_headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                response_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        buf.drain(..head_end);
        // Interim responses (100 Continue etc.) are skipped.
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let get = |name: &str| {
            response_headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let connection_close = get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
            || (version == "HTTP/1.0"
                && !get("connection")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive")));
        let no_body = method == "HEAD" || matches!(status, 101 | 204 | 304);
        let chunked =
            get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let content_length: Option<usize> = get("content-length").and_then(|v| v.parse().ok());
        let (body, reusable) = if no_body {
            (Vec::new(), !connection_close)
        } else if chunked {
            loop {
                if let Some((decoded, consumed)) = decode_chunked(buf) {
                    buf.drain(..consumed);
                    break (decoded, !connection_close);
                }
                if fill(stream, buf).await? == 0 {
                    return Err(msg("http client: truncated chunked body"));
                }
            }
        } else if let Some(length) = content_length {
            while buf.len() < length {
                if fill(stream, buf).await? == 0 {
                    break;
                }
            }
            if buf.len() < length {
                return Err(msg("http client: truncated body"));
            }
            let body = buf.drain(..length).collect();
            (body, !connection_close)
        } else {
            // Body delimited by connection close.
            let mut body = std::mem::take(buf);
            loop {
                let mut chunk = [0u8; 8192];
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
            }
            (body, false)
        };
        let response = HttpResponse {
            status,
            reason,
            etag: get("etag").unwrap_or_default(),
            location: get("location"),
            subscription: get("subscription-userinfo")
                .as_deref()
                .and_then(parse_subscription_info),
            body,
            content_encoding: get("content-encoding").unwrap_or_default(),
        };
        return Ok((response, reusable));
    }
}

fn decode_chunked(body: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Trailer headers end with an empty line.
            if rest.starts_with(b"\r\n") {
                return Some((out, body.len() - rest.len() + 2));
            }
            let trailer_end = rest.windows(4).position(|w| w == b"\r\n\r\n")?;
            return Some((out, body.len() - rest.len() + trailer_end + 4));
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Transparent gzip/deflate decoding (Go Transport) applies
/// only when the transport added Accept-Encoding itself; a
/// client-configured encoding is passed through untouched.
fn finish_response(
    response: &mut HttpResponse,
    client_accept_encoding: bool,
) -> Result<(), CoreError> {
    let encoding = std::mem::take(&mut response.content_encoding);
    if client_accept_encoding {
        return Ok(());
    }
    let body = std::mem::take(&mut response.body);
    response.body = match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => body,
        "gzip" | "x-gzip" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .read_to_end(&mut decoded)
                .map_err(|e| msg(format!("http client: gzip decode: {e}")))?;
            decoded
        }
        "deflate" => {
            use std::io::Read as _;
            let mut decoded = Vec::new();
            flate2::read::ZlibDecoder::new(&body[..])
                .read_to_end(&mut decoded)
                .or_else(|_| {
                    decoded.clear();
                    flate2::read::DeflateDecoder::new(&body[..]).read_to_end(&mut decoded)
                })
                .map_err(|e| msg(format!("http client: deflate decode: {e}")))?;
            decoded
        }
        _ => body,
    };
    Ok(())
}

impl Engine {
    /// Version 0/2 (http2_transport.go): HTTP/2 when ALPN
    /// negotiates h2; on mismatch fall back to HTTP/1.1 and
    /// remember the authority (unless fallback is disabled).
    async fn http2_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        let authority = spec.url.pool_authority();
        let fallback = !client.disable_version_fallback;
        if fallback
            && transport
                .shared
                .state
                .lock()
                .unwrap()
                .h2_fallback
                .contains(&authority)
        {
            return self
                .http1_round_trip(transport, spec, resource_download)
                .await;
        }
        match self
            .http2_round_trip_inner(transport, spec, resource_download)
            .await
        {
            Ok(response) => Ok(response),
            Err(H2Error::AlpnMismatch) => {
                if !fallback {
                    return Err(msg("fallback to HTTP/1.1"));
                }
                transport
                    .shared
                    .state
                    .lock()
                    .unwrap()
                    .h2_fallback
                    .insert(authority);
                self.http1_round_trip(transport, spec, resource_download)
                    .await
            }
            Err(H2Error::Other(e)) => Err(e),
        }
    }

    async fn http2_round_trip_inner(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, H2Error> {
        let client = &transport.client;
        let (headers, host_override, client_accept_encoding) =
            effective_headers(client, spec).map_err(H2Error::Other)?;
        let key = spec.url.pool_authority();
        // Pooled session first; a dead pooled session is
        // retried once on a fresh connection.
        for attempt in 0..2 {
            let pooled = if attempt == 0 {
                transport.shared.state.lock().unwrap().pools[Self::pool_index(resource_download)]
                    .h2
                    .get(&key)
                    .map(|session| session.send.clone())
            } else {
                None
            };
            let reused = pooled.is_some();
            let mut send_request = match pooled {
                Some(send_request) => send_request,
                None => {
                    let alpn: &[&str] = if client.disable_version_fallback {
                        &["h2"]
                    } else {
                        &["h2", "http/1.1"]
                    };
                    let (stream, negotiated) = self
                        .http_dial_tcp(client, &spec.url.host, spec.url.port, Some(alpn))
                        .await
                        .map_err(H2Error::Other)?;
                    if negotiated.as_deref() != Some("h2") {
                        return Err(H2Error::AlpnMismatch);
                    }
                    let mut builder = h2::client::Builder::new();
                    // HTTP2Options (http2_config.go): windows and
                    // stream cap; keep-alive ping mapping is in
                    // the module docs. Windows clamp to
                    // 2^31-1, the largest legal HTTP/2 flow
                    // window (Go passes the int through and the
                    // peer rejects larger SETTINGS values).
                    if let Some(window) = client.quic.stream_receive_window {
                        builder.initial_window_size(window.min(i32::MAX as u64) as u32);
                    }
                    if let Some(window) = client.quic.connection_receive_window {
                        builder.initial_connection_window_size(window.min(i32::MAX as u64) as u32);
                    }
                    if client.quic.max_concurrent_streams > 0 {
                        builder.max_concurrent_streams(
                            client.quic.max_concurrent_streams.min(u32::MAX as i64) as u32,
                        );
                    }
                    let (send_request, mut connection) = builder
                        .handshake(stream)
                        .await
                        .map_err(|e| H2Error::Other(msg(format!("http2 handshake: {e}"))))?;
                    // HTTP2Options keep_alive_period /
                    // idle_timeout (Go SendPingTimeout /
                    // PingTimeout): ping on the period, close
                    // the session when no pong arrives within
                    // idle_timeout (default 15s, Go's default).
                    let keep_alive_period = client
                        .quic
                        .keep_alive_period
                        .as_deref()
                        .and_then(option::parse_duration)
                        .filter(|d| !d.is_zero());
                    let ping_pong = keep_alive_period.and_then(|_| connection.ping_pong());
                    let connection_task = tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    let abort_handle = connection_task.abort_handle();
                    if let (Some(period), Some(mut ping_pong)) = (keep_alive_period, ping_pong) {
                        let pong_timeout = client
                            .quic
                            .idle_timeout
                            .as_deref()
                            .and_then(option::parse_duration)
                            .filter(|d| !d.is_zero())
                            .unwrap_or(Duration::from_secs(15));
                        let shared = transport.shared.clone();
                        let pool_key = key.clone();
                        let pool_index = Self::pool_index(resource_download);
                        tokio::spawn(async move {
                            loop {
                                tokio::time::sleep(period).await;
                                let ping = ping_pong.ping(h2::Ping::opaque());
                                match tokio::time::timeout(pong_timeout, ping).await {
                                    Ok(Ok(_)) => {}
                                    _ => {
                                        shared.state.lock().unwrap().pools[pool_index]
                                            .h2
                                            .remove(&pool_key);
                                        connection_task.abort();
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    transport.shared.state.lock().unwrap().pools
                        [Self::pool_index(resource_download)]
                    .h2
                    .insert(
                        key.clone(),
                        H2Session {
                            send: send_request.clone(),
                            task: abort_handle,
                        },
                    );
                    send_request
                }
            };
            match http2_exchange(
                &mut send_request,
                spec,
                &headers,
                host_override.as_deref(),
                client_accept_encoding,
            )
            .await
            {
                Ok(mut response) => {
                    finish_response(&mut response, client_accept_encoding)
                        .map_err(H2Error::Other)?;
                    return Ok(response);
                }
                Err(e) => {
                    if reused && attempt == 0 {
                        transport.shared.state.lock().unwrap().pools
                            [Self::pool_index(resource_download)]
                        .h2
                        .remove(&key);
                        continue;
                    }
                    return Err(H2Error::Other(e));
                }
            }
        }
        unreachable!()
    }

    /// Version 3 (http3_transport.go): HTTP/3 with, unless
    /// fallback is disabled, a cached-conn fast path and a
    /// fallback_delay race against the HTTP/2 transport;
    /// failures mark the authority broken with backoff.
    async fn http3_round_trip(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        if client
            .tls
            .as_ref()
            .and_then(|tls| tls.reality.as_ref())
            .is_some_and(|reality| reality.enabled)
        {
            // client.go: STDConfig() rejects reality for QUIC.
            return Err(msg("unsupported usage for reality"));
        }
        let authority = spec.url.pool_authority();
        if client.disable_version_fallback {
            let session = self
                .http3_session(transport, spec, resource_download, false)
                .await?;
            return self.http3_exchange(transport, &session, spec).await;
        }
        let broken = {
            let mut state = transport.shared.state.lock().unwrap();
            match state.h3_broken.get(&authority) {
                Some((until, _)) if *until > Instant::now() => true,
                Some(_) => {
                    state.h3_broken.remove(&authority);
                    false
                }
                None => false,
            }
        };
        if broken {
            return self
                .http2_round_trip(transport, spec, resource_download)
                .await;
        }
        // Cached connection fast path (OnlyCachedConn).
        let cached = transport.shared.state.lock().unwrap().pools
            [Self::pool_index(resource_download)]
        .h3
        .get(&authority)
        .cloned();
        if let Some(session) = cached {
            match self.http3_exchange(transport, &session, spec).await {
                Ok(response) => {
                    transport
                        .shared
                        .state
                        .lock()
                        .unwrap()
                        .h3_broken
                        .remove(&authority);
                    return Ok(response);
                }
                Err(_) => {
                    self.mark_h3_broken(transport, &authority);
                    transport.shared.state.lock().unwrap().pools
                        [Self::pool_index(resource_download)]
                    .h3
                    .remove(&authority);
                    return self
                        .http2_round_trip(transport, spec, resource_download)
                        .await;
                }
            }
        }
        // Race: HTTP/3 now, HTTP/2 after fallback_delay
        // (dialer fallback_delay, default 300ms).
        let fallback_delay = client
            .dialer
            .fallback_delay
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_millis(300));
        let h3_attempt = async {
            let session = self
                .http3_session(transport, spec, resource_download, true)
                .await?;
            self.http3_exchange(transport, &session, spec).await
        };
        tokio::pin!(h3_attempt);
        let timer = tokio::time::sleep(fallback_delay);
        tokio::pin!(timer);
        let mut h3_error: Option<CoreError> = None;
        type BoxedResponse = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<HttpResponse, CoreError>> + Send>,
        >;
        let mut h2_attempt: Option<BoxedResponse> = None;
        loop {
            tokio::select! {
                result = &mut h3_attempt, if h3_error.is_none() => {
                    match result {
                        Ok(response) => {
                            transport.shared.state.lock().unwrap()
                                .h3_broken.remove(&authority);
                            return Ok(response);
                        }
                        Err(e) => {
                            self.mark_h3_broken(transport, &authority);
                            h3_error = Some(e);
                            if h2_attempt.is_none() {
                                return self.http2_round_trip(
                                    transport, spec, resource_download,
                                ).await;
                            }
                        }
                    }
                }
                _ = &mut timer, if h2_attempt.is_none() && h3_error.is_none() => {
                    let engine = self.clone();
                    let transport = transport.clone();
                    let spec = spec.clone();
                    h2_attempt = Some(Box::pin(async move {
                        engine.http2_round_trip(&transport, &spec, resource_download).await
                    }));
                }
                result = async { h2_attempt.as_mut().unwrap().await },
                    if h2_attempt.is_some() => {
                    match result {
                        Ok(response) => return Ok(response),
                        Err(e) => {
                            if let Some(h3_error) = h3_error {
                                return Err(msg(format!("{h3_error}; {e}")));
                            }
                            // HTTP/2 failed first; HTTP/3 may
                            // still win. Prevent re-arming the
                            // timer branch.
                            timer.as_mut().reset(
                                tokio::time::Instant::now() + Duration::from_secs(86400),
                            );
                            match h3_attempt.await {
                                Ok(response) => {
                                    transport.shared.state.lock().unwrap()
                                        .h3_broken.remove(&authority);
                                    return Ok(response);
                                }
                                Err(h3_error) => {
                                    self.mark_h3_broken(transport, &authority);
                                    return Err(msg(format!("{h3_error}; {e}")));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn mark_h3_broken(&self, transport: &HttpTransport, authority: &str) {
        let mut state = transport.shared.state.lock().unwrap();
        let backoff = state
            .h3_broken
            .get(authority)
            .map(|(_, backoff)| (*backoff * 2).min(Duration::from_secs(48 * 3600)))
            .unwrap_or(Duration::from_secs(5 * 60));
        state
            .h3_broken
            .insert(authority.to_string(), (Instant::now() + backoff, backoff));
        for pool in &mut state.pools {
            pool.h3.remove(authority);
        }
    }

    async fn http3_session(
        self: &Arc<Self>,
        transport: &HttpTransport,
        spec: &RequestSpec,
        resource_download: bool,
        pool: bool,
    ) -> Result<H3Session, CoreError> {
        let client = &transport.client;
        let key = spec.url.pool_authority();
        if let Some(session) = transport.shared.state.lock().unwrap().pools
            [Self::pool_index(resource_download)]
        .h3
        .get(&key)
        .cloned()
        {
            return Ok(session);
        }
        let session = self
            .http3_dial(client, &spec.url.host, spec.url.port)
            .await?;
        if pool {
            transport.shared.state.lock().unwrap().pools[Self::pool_index(resource_download)]
                .h3
                .insert(key, session.clone());
        }
        Ok(session)
    }

    /// QUIC dial for HTTP/3 (http3_transport.go Dial): UDP
    /// through the detour packet connection, or a protected
    /// direct UDP socket with the client's dialer options.
    async fn http3_dial(
        self: &Arc<Self>,
        client: &HttpClient,
        host: &str,
        port: u16,
    ) -> Result<H3Session, CoreError> {
        let mut tls = client.tls.clone().unwrap_or_default();
        tls.enabled = true;
        tls.alpn = vec!["h3".to_string()];
        let mut config =
            transport::tls::tls_client_config(&tls, host, Some(&[&rustls::version::TLS13]))?;
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("http3 tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport_config = quinn::TransportConfig::default();
        // QUICOptions (http3_transport.go NewQUICConfig).
        if let Some(window) = client.quic.stream_receive_window {
            transport_config.stream_receive_window((window.min(u32::MAX as u64) as u32).into());
            transport_config
                .receive_window(quinn::VarInt::from_u64(window).unwrap_or(quinn::VarInt::MAX));
        }
        if let Some(window) = client.quic.connection_receive_window {
            transport_config
                .receive_window(quinn::VarInt::from_u64(window).unwrap_or(quinn::VarInt::MAX));
        }
        if client.quic.max_concurrent_streams > 0 {
            transport_config.max_concurrent_bidi_streams(
                quinn::VarInt::from_u64(client.quic.max_concurrent_streams as u64)
                    .unwrap_or(quinn::VarInt::MAX),
            );
        }
        if let Some(idle) = client
            .quic
            .idle_timeout
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
        {
            transport_config.max_idle_timeout(Some(
                quinn::IdleTimeout::try_from(idle)
                    .map_err(|_| msg("http3: invalid idle_timeout"))?,
            ));
        }
        if let Some(keep_alive) = client
            .quic
            .keep_alive_period
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
        {
            transport_config.keep_alive_interval(Some(keep_alive));
        }
        if client.quic.initial_packet_size > 0 {
            transport_config.initial_mtu(client.quic.initial_packet_size as u16);
        }
        if client.quic.disable_path_mtu_discovery {
            transport_config.mtu_discovery_config(None);
        }
        client_config.transport_config(Arc::new(transport_config));

        let (endpoint, remote) = match self.http_detour_tag(client) {
            Some(detour_tag) => {
                let leaf = self.http_detour_leaf(client, &detour_tag)?;
                let has_resolver = client
                    .domain_resolver
                    .as_ref()
                    .and_then(|r| r.server_tag())
                    .is_some();
                let (dst_host, remote) = if has_resolver {
                    let ips = self.http_resolve(client, host, true).await?;
                    let ip = ips
                        .first()
                        .copied()
                        .ok_or_else(|| msg("http client host did not resolve"))?;
                    (ip.to_string(), SocketAddr::new(ip, port))
                } else {
                    // The packet connection resolves the domain
                    // at the leaf; quinn still needs a concrete
                    // remote for path validation, so resolve
                    // locally for the address only.
                    let ips = self.http_resolve(client, host, true).await?;
                    let ip = ips
                        .first()
                        .copied()
                        .ok_or_else(|| msg("http client host did not resolve"))?;
                    (host.to_string(), SocketAddr::new(ip, port))
                };
                let packet = self
                    .listen_packet_leaf(&leaf, &UdpAddr::new(dst_host, port), "", 0)
                    .await?;
                let local: SocketAddr = if remote.is_ipv6() {
                    "[::1]:0".parse().unwrap()
                } else {
                    "127.0.0.1:0".parse().unwrap()
                };
                let socket: Arc<dyn quinn::AsyncUdpSocket> =
                    Arc::new(transport::quic::PacketConnSocket::new(packet, local));
                let runtime =
                    quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    runtime,
                )
                .map_err(|e| msg(format!("http3 endpoint: {e}")))?;
                (endpoint, remote)
            }
            None => {
                let ips = self.http_resolve(client, host, false).await?;
                let ip = ips
                    .first()
                    .copied()
                    .ok_or_else(|| msg("http client host did not resolve"))?;
                let remote = SocketAddr::new(ip, port);
                let bind: SocketAddr = if remote.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let socket = common::with_dialer_options(client.dialer.clone(), async move {
                    common::bind_udp_std(bind)
                })
                .await
                .map_err(|e| msg(format!("http3 socket: {e}")))?;
                let runtime =
                    quinn::default_runtime().ok_or_else(|| msg("http3: no async runtime"))?;
                let endpoint =
                    quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                        .map_err(|e| msg(format!("http3 endpoint: {e}")))?;
                (endpoint, remote)
            }
        };
        let mut endpoint = endpoint;
        endpoint.set_default_client_config(client_config);
        let server_name = tls.server_name.clone().unwrap_or_else(|| host.to_string());
        let connecting = endpoint
            .connect(remote, &server_name)
            .map_err(|e| msg(format!("http3 connect: {e}")))?;
        // Handshake timeout: tls.handshake_timeout, else the
        // dialer connect timeout (default 5s).
        let handshake_timeout = option::parse_duration(&tls.handshake_timeout)
            .or(client.dialer.connect_timeout)
            .unwrap_or(Duration::from_secs(5));
        let conn = tokio::time::timeout(handshake_timeout, connecting)
            .await
            .map_err(|_| msg("http3: handshake timeout"))?
            .map_err(|e| msg(format!("http3: {e}")))?;
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| msg(format!("http3: {e}")))?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(H3Session {
            send: send_request,
            _endpoint: Arc::new(endpoint),
            _conn: conn,
        })
    }

    async fn http3_exchange(
        self: &Arc<Self>,
        transport: &HttpTransport,
        session: &H3Session,
        spec: &RequestSpec,
    ) -> Result<HttpResponse, CoreError> {
        let client = &transport.client;
        let (headers, host_override, client_accept_encoding) = effective_headers(client, spec)?;
        let mut send_request = session.send.clone();
        let request = build_h2_h3_request(
            spec,
            &headers,
            host_override.as_deref(),
            client_accept_encoding,
            "Go-http-client/3.0",
        )?;
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| msg(format!("http3 send request: {e}")))?;
        if let Some(body) = &spec.body {
            stream
                .send_data(bytes::Bytes::from(body.clone()))
                .await
                .map_err(|e| msg(format!("http3 send body: {e}")))?;
        }
        stream
            .finish()
            .await
            .map_err(|e| msg(format!("http3 finish: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| msg(format!("http3 response: {e}")))?;
        let mut body = Vec::new();
        if spec.method != "HEAD" {
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| msg(format!("http3 body: {e}")))?
            {
                use bytes::Buf;
                body.extend_from_slice(chunk.chunk());
            }
        }
        let mut response =
            response_from_headers(response.status().as_u16(), response.headers(), body);
        finish_response(&mut response, client_accept_encoding)?;
        Ok(response)
    }
}

enum H2Error {
    AlpnMismatch,
    Other(CoreError),
}

fn build_h2_h3_request(
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
    default_user_agent: &str,
) -> Result<http::Request<()>, CoreError> {
    let authority = host_override
        .map(str::to_string)
        .unwrap_or_else(|| spec.url.authority());
    let uri = format!("{}://{}{}", spec.url.scheme, authority, spec.url.path);
    let mut builder = http::Request::builder()
        .method(spec.method.as_str())
        .uri(uri);
    let mut has_user_agent = false;
    for (name, values) in headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) {
            continue;
        }
        if lower == "te"
            && !values
                .iter()
                .all(|v| v.trim().eq_ignore_ascii_case("trailers"))
        {
            continue;
        }
        if lower == "user-agent" {
            has_user_agent = true;
        }
        for value in values {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    if !has_user_agent {
        builder = builder.header("user-agent", default_user_agent);
    }
    if !client_accept_encoding && header_value(headers, "Accept-Encoding").is_none() {
        builder = builder.header("accept-encoding", "gzip");
    }
    if let Some(userinfo) = &spec.url.userinfo {
        if header_value(headers, "Authorization").is_none() {
            builder = builder.header(
                "authorization",
                format!("Basic {}", base64_encode(userinfo.as_bytes())),
            );
        }
    }
    if let Some(body) = &spec.body {
        builder = builder.header("content-length", body.len().to_string());
    }
    builder
        .body(())
        .map_err(|e| msg(format!("http request: {e}")))
}

fn response_from_headers(status: u16, headers: &http::HeaderMap, body: Vec<u8>) -> HttpResponse {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    HttpResponse {
        status,
        reason: http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string(),
        etag: get("etag").unwrap_or_default(),
        location: get("location"),
        subscription: get("subscription-userinfo")
            .as_deref()
            .and_then(parse_subscription_info),
        body,
        content_encoding: get("content-encoding").unwrap_or_default(),
    }
}

async fn http2_exchange(
    send_request: &mut h2::client::SendRequest<bytes::Bytes>,
    spec: &RequestSpec,
    headers: &[(String, Vec<String>)],
    host_override: Option<&str>,
    client_accept_encoding: bool,
) -> Result<HttpResponse, CoreError> {
    let request = build_h2_h3_request(
        spec,
        headers,
        host_override,
        client_accept_encoding,
        "Go-http-client/2.0",
    )?;
    let mut ready = send_request
        .clone()
        .ready()
        .await
        .map_err(|e| msg(format!("http2 ready: {e}")))?;
    let (response, mut send_stream) = ready
        .send_request(request, spec.body.is_none())
        .map_err(|e| msg(format!("http2 send request: {e}")))?;
    if let Some(body) = &spec.body {
        let mut data = bytes::Bytes::from(body.clone());
        while !data.is_empty() {
            send_stream.reserve_capacity(data.len());
            let capacity = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| msg("http2 send body: stream closed"))?
                .map_err(|e| msg(format!("http2 send body: {e}")))?;
            let take = capacity.min(data.len());
            let chunk = data.split_to(take);
            let end = data.is_empty();
            send_stream
                .send_data(chunk, end)
                .map_err(|e| msg(format!("http2 send body: {e}")))?;
        }
    }
    let response = response
        .await
        .map_err(|e| msg(format!("http2 response: {e}")))?;
    let (parts, mut recv_stream) = response.into_parts();
    let mut body = Vec::new();
    if spec.method != "HEAD" {
        while let Some(chunk) = recv_stream.data().await {
            let chunk = chunk.map_err(|e| msg(format!("http2 body: {e}")))?;
            let _ = recv_stream.flow_control().release_capacity(chunk.len());
            body.extend_from_slice(&chunk);
        }
    }
    Ok(response_from_headers(
        parts.status.as_u16(),
        &parts.headers,
        body,
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_url;

    #[test]
    fn userinfo_percent_decoded_and_idna_host() {
        // Go url.Parse decodes userinfo; Basic auth sends
        // "user:password" (empty password without a colon).
        let url = parse_url("https://user%40name:p%3Ass@example.com/path").unwrap();
        assert_eq!(url.userinfo.as_deref(), Some("user@name:p:ss"));
        let url = parse_url("https://onlyuser@example.com/").unwrap();
        assert_eq!(url.userinfo.as_deref(), Some("onlyuser:"));
        assert!(parse_url("https://bad%zz@example.com/").is_err());
        // helpers.go requestAuthority idna.Lookup.ToASCII.
        let url = parse_url("https://münchen.example/path").unwrap();
        assert_eq!(url.host, "xn--mnchen-3ya.example");
        let url = parse_url("https://EXAMPLE.com/").unwrap();
        assert_eq!(url.host, "EXAMPLE.com");
    }
}
