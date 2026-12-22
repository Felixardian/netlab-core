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
//! Deviations (explicit): engine "apple" runs URLSession
//! on Darwin (apple.rs; per-round-trip SOCKS bridge, user
//! anchors / SPKI pins still explicit errors) and errors
//! with the official stub text elsewhere; ResetNetwork is
//! driven by the host interface-update callbacks (no OS
//! interface monitor in this engine), and pooled connections
//! are additionally validated by a single retry on reuse
//! failure;
//! HTTP/2 idle_timeout/keep_alive_period map to the h2 crate
//! keep-alive ping interval/timeout (Go HTTP2Config
//! SendPingTimeout/PingTimeout equivalents).

use adapter::HttpClientContext;
use common::{msg, split_host_port, BoxStream, CoreError, Target, UdpAddr};
use option::{HttpClient, HttpClientRef};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Unified response-body cap for every engine (H1/H2/H3/
/// apple) and for transparent decompression output. Matches
/// the provider fetch cap (32MiB):
/// subscriptions/rule-sets/cert downloads fit, unbounded
/// remote bodies do not exhaust memory.
pub(crate) const MAX_HTTP_RESPONSE_BODY: usize = 32 << 20;

pub(crate) fn extend_body_capped(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), CoreError> {
    if body.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BODY {
        return Err(msg("http client: response body too large"));
    }
    body.extend_from_slice(chunk);
    Ok(())
}

// Phase 3b (docs/architecture-phase3-audit.md): this crate
// is the former engine http_client module plus
// HttpClientState, moved whole. The engine assembles it:
// state + configured clients/default tag are passed in,
// dial/detour/DNS/log go through the adapter
// HttpClientContext narrow contract, and option
// configuration types are a registered transitional
// dependency. No reverse dependency on the engine.
mod apple;
mod exchange;
mod h2_h3_helpers;
mod http1;
mod http2;
mod http3;
mod manager;
mod request;
mod request_spec;
mod state;
mod subscription;
mod transport_types;
mod url;

#[allow(unused_imports)]
pub(crate) use apple::*;
#[allow(unused_imports)]
pub(crate) use exchange::*;
#[allow(unused_imports)]
pub(crate) use h2_h3_helpers::*;
#[allow(unused_imports)]
pub(crate) use http1::*;
#[allow(unused_imports)]
pub(crate) use http2::*;
#[allow(unused_imports)]
pub(crate) use http3::*;
#[allow(unused_imports)]
pub(crate) use manager::*;
pub use manager::{
    close_idle_transports, resolve_http_client, resolve_http_client_direct,
    start_http_client_manager,
};
#[allow(unused_imports)]
pub(crate) use request::*;
pub use request::{http_get, http_post_json, http_request_raw};
#[allow(unused_imports)]
pub(crate) use request_spec::*;
pub use state::HttpClientState;
#[allow(unused_imports)]
pub(crate) use subscription::*;
pub use subscription::{parse_subscription_info, SubscriptionInfo};
#[allow(unused_imports)]
pub(crate) use transport_types::*;
pub use transport_types::{HttpResponse, HttpTransport, SharedHttpTransport};
#[allow(unused_imports)]
pub(crate) use url::*;

#[cfg(test)]
mod tests;
