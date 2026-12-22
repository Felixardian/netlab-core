//! Service boundary (official: `service/` +
//! `daemon/started_service.proto` tailscale methods,
//! `service/derp` admission, certificate-provider
//! tailscale).
//!
//! Phase 3g-1 (docs/architecture-phase3-audit.md
//! §4/§5.3/§6): the service domain (service runtimes,
//! clash_api/cache_file/NTP/v2ray_api/observability,
//! certificate providers) lives in `crates/service`.
//! Everything it needs from the assembled engine that
//! is typed in configuration types or domain snapshot
//! records crosses `service::ServiceHost`, typed in
//! the service crate which already carries the
//! transitional option dependency (adapter sees no
//! option types, Phase 1b; same split as
//! dns/group/route/tunnel). This module carries the
//! one primitive-typed piece: the tailscale endpoint
//! node as seen by the api SSH/taildrop streams, DERP
//! admission and the tailscale certificate provider.
//! The engine implements it over the concrete endpoint
//! (endpoint domain owns the live node); the service
//! domain never depends on engine/endpoint concrete
//! implementations and never holds another domain's
//! mutable state.

use crate::context::BoxFuture;
use common::CoreError;
use std::pin::Pin;

/// Tailscale netmap status snapshot for the
/// certificate provider (cert domains + backend
/// state for the not-ready error text).
#[derive(Debug, Clone, Default)]
pub struct TailscaleServiceStatus {
    pub state: String,
    pub cert_domains: Vec<String>,
}

/// One framed sidecar session (SSH / taildrop send):
/// JSON-line frames over the split halves, exactly
/// the former endpoint SidecarSession wire shape.
pub type TailscaleSessionReader = Pin<Box<dyn tokio::io::AsyncRead + Send>>;
pub type TailscaleSessionWriter = Pin<Box<dyn tokio::io::AsyncWrite + Send>>;
pub type TailscaleSession = (TailscaleSessionReader, TailscaleSessionWriter);

/// Tailscale endpoint node as seen by the service
/// domain. `request_json` is the daemon request
/// object serialized; the engine parses it back for
/// the sidecar call, preserving the former request
/// contents and error strings.
pub trait TailscaleServiceNode: Send + Sync {
    fn status<'a>(&'a self) -> BoxFuture<'a, Result<TailscaleServiceStatus, CoreError>>;
    fn cert_pair<'a>(
        &'a self,
        domain: &'a str,
    ) -> BoxFuture<'a, Result<(String, String), CoreError>>;
    fn node_keys<'a>(&'a self) -> BoxFuture<'a, Result<Vec<[u8; 32]>, CoreError>>;
    fn ssh_session<'a>(
        &'a self,
        request_json: String,
    ) -> BoxFuture<'a, Result<TailscaleSession, CoreError>>;
    fn taildrop_send<'a>(
        &'a self,
        request_json: String,
    ) -> BoxFuture<'a, Result<TailscaleSession, CoreError>>;
}
