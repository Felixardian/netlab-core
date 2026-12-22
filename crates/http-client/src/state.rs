//! http-client domain state (Phase 3a HttpClientState,
//! moved whole in Phase 3b).

use super::SharedHttpTransport;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// http_client domain state (2 fields).
///
/// `http_clients` caches the HTTP outbound clients by tag
/// (protocol/http/outbound.go keeps one transport/http
/// client per outbound). The concrete client type belongs
/// to proto, so it stays a type parameter supplied by the
/// engine at assembly time; this crate never depends on
/// proto. `http_transports` is the http_client manager's
/// shared-transport table.
pub struct HttpClientState<C> {
    pub http_clients: Mutex<HashMap<String, Arc<C>>>,
    /// Shared http_client transports by tag (common/httpclient
    /// manager sharedTransports + implicit default): connection
    /// pools, HTTP/2 fallback memory, HTTP/3 broken backoff.
    pub http_transports: Mutex<HashMap<String, Arc<SharedHttpTransport>>>,
    /// Every transport the manager created, shared or
    /// inline (manager.go managedTransports +
    /// trackTransport): ResetNetwork resets all of them,
    /// not only the shared table. Weak so dropped inline
    /// transports do not leak; pruned on reset.
    pub managed_transports: Mutex<Vec<std::sync::Weak<SharedHttpTransport>>>,
}

impl<C> HttpClientState<C> {
    pub fn new() -> Self {
        Self {
            http_clients: Mutex::new(HashMap::new()),
            http_transports: Mutex::new(HashMap::new()),
            managed_transports: Mutex::new(Vec::new()),
        }
    }
}

impl<C> Default for HttpClientState<C> {
    fn default() -> Self {
        Self::new()
    }
}
