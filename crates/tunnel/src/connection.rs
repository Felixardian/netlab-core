//! Tracked connection record (official
//! `common/trafficcontrol` TrackerMetadata subset).
//! Phase 3f: moved from the engine service types with
//! the tunnel connection table; service/clash/observability
//! surfaces read it through the tunnel manager's
//! snapshot accessors (audit §2: connection statistics
//! follow the data plane, service only reads).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// One tracked TCP/UDP/flow connection.
pub struct ConnectionInfo {
    pub id: String,
    /// Numeric connection id for log prefixes (log ID).
    pub seq: u32,
    pub created: Instant,
    pub inbound: String,
    pub network: String,
    pub host: String,
    pub destination_port: u16,
    pub source: Option<String>,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub closed: Arc<AtomicBool>,
    /// Wakes pending reads/writes on the tracked stream or
    /// packet connection when the connection is force-closed
    /// (clash_api DELETE /connections, libbox CloseConnection,
    /// interface switch): official trafficcontrol Close closes
    /// the underlying connection, so an idle relay exits
    /// immediately instead of waiting for the next byte (B-T1).
    pub close_notify: Arc<tokio::sync::Notify>,
    // trafficcontrol.TrackerMetadata fields for clash_api
    // /connections and observability.
    pub inbound_type: String,
    pub source_ip: Option<std::net::IpAddr>,
    pub source_port: Option<u16>,
    pub destination_ip: Option<std::net::IpAddr>,
    pub domain: String,
    pub sniff_host: String,
    pub process_path: String,
    pub package_name: String,
    pub user: String,
    pub user_id: Option<i32>,
    pub source_mac: String,
    pub source_hostname: String,
    pub outbound_type: String,
    pub chain: Vec<String>,
    /// `<rule> => <action>` or None for final.
    pub rule: Option<String>,
    pub start_unix_ms: u64,
    /// 0 while open.
    pub closed_unix_ms: AtomicU64,
}

impl ConnectionInfo {
    /// Force-close this connection: set the flag first, then
    /// wake every pending read/write registered on
    /// `close_notify`. Waiters re-check the flag after
    /// registering, so a close racing registration is not lost.
    pub fn request_close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
}
