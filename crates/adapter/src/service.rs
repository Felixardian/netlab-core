//! Service boundary (official: `service/` +
//! `daemon/started_service.proto` tailscale methods,
//! `service/derp` admission, certificate-provider
//! tailscale).
//!
//! Phase 3g-1: the service domain (service runtimes,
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

/// One framed node session (SSH / taildrop send):
/// JSON-line frames over the split halves.
pub type TailscaleSessionReader = Pin<Box<dyn tokio::io::AsyncRead + Send>>;
pub type TailscaleSessionWriter = Pin<Box<dyn tokio::io::AsyncWrite + Send>>;
pub type TailscaleSession = (TailscaleSessionReader, TailscaleSessionWriter);

/// Tailscale endpoint node as seen by the service
/// domain. `request_json` is the daemon request
/// object serialized; the engine parses it back for
/// the node call, preserving the request contents and
/// error strings.
pub trait TailscaleServiceNode: Send + Sync {
    fn management_status(&self) -> BoxFuture<'_, Result<ManagementStatus, CoreError>>;
    fn select_exit<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), CoreError>>;
    fn change_login(&self, logout: bool) -> BoxFuture<'_, Result<(), CoreError>>;
    fn ping(&self, ip: std::net::IpAddr) -> BoxFuture<'_, Result<std::time::Duration, CoreError>>;
    fn managed_certificate<'a>(
        &'a self,
        domain: &'a str,
        minimum: std::time::Duration,
    ) -> BoxFuture<'a, Result<(String, String), CoreError>>;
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

/// Runtime-only projection for the authenticated management stream.
#[derive(Default)]
pub struct ManagementStatus {
    pub key_auth: bool,
    pub state: String,
    pub login: String,
    pub suffix: String,
    pub domains: Vec<String>,
    pub can_share: bool,
    pub local: Option<ManagementPeer>,
    pub peers: Vec<ManagementPeer>,
}

#[derive(Default)]
pub struct ManagementPeer {
    pub hostname: String,
    pub name: String,
    pub os: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub online: bool,
    pub selected: bool,
    pub offers_exit: bool,
    pub active: bool,
    pub rx: u64,
    pub tx: u64,
    pub expiry: i64,
    pub id: String,
    pub expired: bool,
    pub host_keys: Vec<String>,
    pub shared: bool,
    pub seen: i64,
    pub can_receive: bool,
    pub user: i64,
    pub account: String,
    pub display: String,
    pub avatar: String,
}
