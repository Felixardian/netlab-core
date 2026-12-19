//! Services / experimental runtime: log wiring, cache_file,
//! clash_api, ntp, and startup rejection of unported sections.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Log construction: `log/log.go` New, levels `log/level.go`.
//! - Cache file: `experimental/cachefile/cache.go` (path default
//!   `cache.db`, cache_id namespacing, LoadMode/StoreMode,
//!   LoadSelected/StoreSelected, fakeip store), `dns_cache.go`
//!   (store_dns), selector restore/store in
//!   `protocol/group/selector.go`, mode restore in
//!   `experimental/clashmode/manager.go` Start/SetMode (unknown
//!   mode is a no-op, DNS cache cleared, mode persisted).
//! - Clash API routes/auth/errors: `experimental/clashapi/
//!   {server,configs,proxies,rules,connections}.go`,
//!   `errors.go`; mode list from rules:
//!   `experimental/clashmode/mode_list.go` CalculateModeList
//!   (default mode "Rule", prepended when absent).
//! - NTP: `option/ntp.go`, wiring in `box.go` (enabled gate,
//!   write_to_system security check, dialer), sing `common/ntp`
//!   service semantics (periodic sync, time service for TLS).
//! - Unported services/experimental sections are modeled in
//!   option::service and rejected here at startup, all listed.
//!
//! Deviations:
//! - Cache file format is JSON, not upstream bbolt; an upstream
//!   cache.db cannot be read (and vice versa). Writes are atomic
//!   tmp+rename on every mutation (flush_interval only adds a
//!   periodic re-save; buffer_size is rejected as unimplemented).
//! - store_rdrc is honored as store_dns (upstream deprecated it
//!   in favor of store_dns); rdrc_timeout is not applied.
//! - Clash API: websocket upgrade for /traffic, /logs,
//!   /connections and /memory (panels connect over ws with
//!   ?token= auth), plain HTTP streaming otherwise; /providers
//!   and /group subsets for panels; /script, /profile, /cache,
//!   /dns extensions are not ported and return 404; rule payloads are
//!   a compact condition summary, not upstream rule String();
//!   connection objects carry the fields we track (no process
//!   info); UDP sessions are connection-tracked like TCP.
//! - External UI (experimental/clashapi/server.go +
//!   option/experimental.go ClashAPIOptions): when
//!   `external_ui` names a missing/empty directory the UI zip
//!   is downloaded in the background (default
//!   MetaCubeX/Yacd-meta gh-pages.zip when
//!   `external_ui_download_url` is empty, through
//!   `external_ui_http_client` or the legacy
//!   `external_ui_download_detour` outbound), extracted with
//!   single-top-directory trim, and served statically at /ui/
//!   without auth (upstream mounts it outside the auth group
//!   too). A non-empty user directory is never overwritten; a
//!   managed directory (`.etag` + `.external-ui-url` markers)
//!   is re-downloaded when the configured URL changes, and
//!   periodically when the SBR `external_ui_update_interval`
//!   is set. Download failure only logs a warning and never
//!   blocks startup (deviation: upstream downloads during
//!   Start; backgrounding keeps a dead download URL from
//!   stalling the VPN, the UI appears once fetched).
//! - NTP (sing `common/ntp` service.go/message.go/ntp.go,
//!   wiring in `box.go`): server defaults to time.apple.com,
//!   port 0 to 123, interval <= 0 to 30m; the first sync blocks
//!   startup (failure only logs, as upstream Start), then a
//!   ticker-grid loop re-syncs; detour dials UDP through the
//!   named outbound (domain passed through unless an explicit
//!   domain_resolver resolves it first, `common/dialer`
//!   NewWithOptions); write_to_system sets the system clock
//!   after each sync on Linux (clock_settime; upstream
//!   settimeofday on linux/darwin, SetSystemTime on windows,
//!   ErrInvalid elsewhere incl. Android — darwin/windows are
//!   not implemented here and log the failure like upstream
//!   logs a SetSystemTime error; no host SecurityPolicy is
//!   modeled, matching upstream's nil-policy allow). The
//!   synced offset is exposed via `ntp_status()` and
//!   `time_now()` (upstream TimeService.TimeFunc), but is NOT
//!   yet fed into the TLS/REALITY/uTLS/vmess/shadowsocks-2022/
//!   IKEv2/MASQUE/urltest time consumers upstream wires via
//!   `ntp.TimeFuncFromContext` — those still read the system
//!   clock. There is no pause manager in this kernel, so the
//!   upstream pause/wake re-sync (service/pause RegisterTicker)
//!   does not happen; the ticker simply resumes after wake.

use crate::{geo, Engine};
use common::{msg, BoxStream, CoreError, LogLevel, Logger, Target};
use option::OutboundKind;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One tracked TCP connection (official
/// `common/trafficcontrol` TrackerMetadata subset).
pub struct ConnectionInfo {
    pub id: String,
    pub inbound: String,
    pub network: String,
    pub host: String,
    pub destination_port: u16,
    pub source: Option<String>,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub(crate) closed: Arc<AtomicBool>,
}

/// NTP sync state (official sing `common/ntp` TimeService).
#[derive(Debug, Clone, Default)]
pub struct NtpStatus {
    pub server: Option<String>,
    pub last_sync_unix: Option<u64>,
    /// Clock offset at last sync, milliseconds (upstream
    /// `clockOffset`; add to local time for corrected time).
    pub offset_ms: Option<i64>,
    /// Same offset at nanosecond precision (upstream
    /// time.Duration); `time_now()` applies this one.
    pub offset_nanos: Option<i64>,
    pub last_error: Option<String>,
}

/// JSON cache file (see module deviation note).
pub struct CacheFile {
    path: String,
    cache_id: String,
    pub store_fakeip: bool,
    pub store_dns: bool,
    state: Mutex<Value>,
    /// Engine logger: persistence failures must reach the host
    /// log, not stderr (invisible on Android).
    logger: Arc<Logger>,
}

impl CacheFile {
    fn open(
        path: String,
        cache_id: String,
        store_fakeip: bool,
        store_dns: bool,
        logger: Arc<Logger>,
    ) -> Result<CacheFile, CoreError> {
        let state = match std::fs::read_to_string(&path) {
            Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text)
                .map_err(|e| msg(format!("cache_file {path}: invalid cache file: {e}")))?,
            _ => json!({"version": 1, "namespaces": {}}),
        };
        Ok(CacheFile {
            path,
            cache_id,
            store_fakeip,
            store_dns,
            state: Mutex::new(state),
            logger,
        })
    }

    fn namespace<'a>(&self, root: &'a mut Value) -> &'a mut Map<String, Value> {
        // A cache file written by another version (or corrupted)
        // must never panic a select/store path: reset non-object
        // levels to empty objects.
        if !root.is_object() {
            *root = json!({});
        }
        let namespaces = root
            .as_object_mut()
            .unwrap()
            .entry("namespaces")
            .or_insert_with(|| json!({}));
        if !namespaces.is_object() {
            *namespaces = json!({});
        }
        let namespace = namespaces
            .as_object_mut()
            .unwrap()
            .entry(self.cache_id.clone())
            .or_insert_with(|| json!({}));
        if !namespace.is_object() {
            *namespace = json!({});
        }
        namespace.as_object_mut().unwrap()
    }

    fn save(&self, root: &Value) -> Result<(), CoreError> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            }
        }
        let tmp = format!("{}.tmp", self.path);
        let text = serde_json::to_string(root).map_err(|e| msg(e.to_string()))?;
        std::fs::write(&tmp, text)
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))
    }

    fn mutate(&self, f: impl FnOnce(&mut Map<String, Value>)) {
        let mut root = self.state.lock().unwrap();
        f(self.namespace(&mut root));
        if let Err(e) = self.save(&root) {
            self.logger
                .log(LogLevel::Warn, format!("cache_file save failed: {e}"));
        }
    }

    fn read<T>(&self, f: impl FnOnce(&Map<String, Value>) -> T) -> T {
        let mut root = self.state.lock().unwrap();
        f(self.namespace(&mut root))
    }

    pub fn load_mode(&self) -> Option<String> {
        self.read(|ns| ns.get("mode").and_then(Value::as_str).map(str::to_string))
    }

    pub fn store_mode(&self, mode: &str) {
        let mode = mode.to_string();
        self.mutate(|ns| {
            ns.insert("mode".into(), json!(mode));
        });
    }

    pub fn load_selected(&self) -> HashMap<String, String> {
        self.read(|ns| {
            ns.get("selected")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    pub fn store_selected(&self, group: &str, member: &str) {
        let (group, member) = (group.to_string(), member.to_string());
        self.mutate(|ns| {
            let selected = ns.entry("selected").or_insert_with(|| json!({}));
            if !selected.is_object() {
                *selected = json!({});
            }
            selected
                .as_object_mut()
                .unwrap()
                .insert(group, json!(member));
        });
    }

    pub fn load_fakeip(&self) -> (HashMap<String, String>, u32, u128) {
        self.read(|ns| {
            let map = ns
                .get("fakeip")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let next4 = ns.get("fakeip_next4").and_then(Value::as_u64).unwrap_or(0) as u32;
            let next6 = ns
                .get("fakeip_next6")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (map, next4, next6)
        })
    }

    pub fn store_fakeip(&self, map: &HashMap<String, String>, next4: u32, next6: u128) {
        // Merge, never replace: exchange_fakeip snapshots and
        // stores on every query from concurrent tasks, so an
        // older snapshot can land after a newer one. Replacing
        // the whole map with that stale snapshot dropped the
        // newest mappings from cache.db; after a restart those
        // fake addresses had no domain mapping ("fakeip ...
        // has no domain mapping") while the OS/app DNS cache
        // still held them. Counters likewise only move forward
        // so a stale store cannot rewind allocation onto an
        // address another domain already owns.
        let entries: Vec<(String, Value)> =
            map.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        self.mutate(|ns| {
            let fakeip = ns.entry("fakeip".to_string()).or_insert_with(|| json!({}));
            if !fakeip.is_object() {
                *fakeip = json!({});
            }
            let fakeip = fakeip.as_object_mut().unwrap();
            for (key, value) in entries {
                // An address reallocated to a new domain must
                // not keep its previous owner in the merged
                // map, or restore would claim one IP for two
                // domains and reverse-map to the wrong one.
                fakeip.retain(|existing_key, existing_value| {
                    existing_key == &key || existing_value != &value
                });
                fakeip.insert(key, value);
            }
            let stored_next4 = ns.get("fakeip_next4").and_then(Value::as_u64).unwrap_or(0) as u32;
            ns.insert("fakeip_next4".into(), json!(stored_next4.max(next4)));
            let stored_next6: u128 = ns
                .get("fakeip_next6")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            ns.insert(
                "fakeip_next6".into(),
                json!(stored_next6.max(next6).to_string()),
            );
        });
    }

    /// clash_api fakeip flush: drop persisted mappings too, or
    /// the merge in store_fakeip would resurrect them on the
    /// next query. Allocation counters keep moving forward so
    /// flushed addresses are not immediately reused.
    pub fn clear_fakeip(&self) {
        self.mutate(|ns| {
            ns.insert("fakeip".into(), json!({}));
        });
    }

    /// (key, expire_unix, raw message hex)
    pub fn load_dns(&self) -> Vec<(String, u64, String)> {
        self.read(|ns| {
            ns.get("dns")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| {
                            Some((
                                k.clone(),
                                v.get("expire")?.as_u64()?,
                                v.get("message")?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    pub fn store_dns_entry(&self, key: &str, expire_unix: u64, message_hex: &str) {
        let (key, message_hex) = (key.to_string(), message_hex.to_string());
        self.mutate(|ns| {
            let dns = ns.entry("dns").or_insert_with(|| json!({}));
            if !dns.is_object() {
                *dns = json!({});
            }
            dns.as_object_mut()
                .unwrap()
                .insert(key, json!({"expire": expire_unix, "message": message_hex}));
        });
    }

    pub fn flush(&self) {
        let root = self.state.lock().unwrap();
        let _ = self.save(&root);
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Counting wrapper for /traffic and /connections totals
/// (official trafficcontrol tracker wrapping the dialed stream).
struct CountingStream {
    inner: BoxStream,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
    extra_up: Vec<Arc<AtomicU64>>,
    extra_down: Vec<Arc<AtomicU64>>,
    closed: Arc<AtomicBool>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed via clash_api",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.upload.fetch_add(*n as u64, Ordering::Relaxed);
            self.total_up.fetch_add(*n as u64, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for CountingStream {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

/// Counting wrapper for UDP packet connections: upload =
/// payload sent to the outbound, download = payload received
/// (trafficcontrol tracker for packet connections).
struct CountingPacket {
    inner: adapter::PacketConn,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
    extra_up: Vec<Arc<AtomicU64>>,
    extra_down: Vec<Arc<AtomicU64>>,
    closed: Arc<AtomicBool>,
    on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Drop for CountingPacket {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.lock().unwrap().take() {
            on_drop();
        }
    }
}

impl adapter::PacketConnection for CountingPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a common::UdpAddr,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            self.inner.send_to(payload, dst).await?;
            let n = payload.len() as u64;
            self.upload.fetch_add(n, Ordering::Relaxed);
            self.total_up.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_up {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok(())
        })
    }
    fn recv_from<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<(common::UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(msg("connection closed via clash_api"));
            }
            let (source, payload) = self.inner.recv_from().await?;
            let n = payload.len() as u64;
            self.download.fetch_add(n, Ordering::Relaxed);
            self.total_down.fetch_add(n, Ordering::Relaxed);
            for counter in &self.extra_down {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            Ok((source, payload))
        })
    }
}

impl Engine {
    pub fn logger(&self) -> &Arc<Logger> {
        &self.logger
    }

    pub(crate) fn log(&self, level: LogLevel, message: impl Into<String>) {
        self.logger.log(level, message);
    }

    /// Current clash mode (experimental/clashmode Manager.Mode).
    pub fn clash_mode(&self) -> String {
        self.clash_mode.lock().unwrap().clone()
    }

    pub fn clash_mode_list(&self) -> Vec<String> {
        self.mode_list.clone()
    }

    /// experimental/clashmode Manager.SetMode: unknown mode is a
    /// no-op, matching is case-insensitive, DNS cache is cleared
    /// and the mode persisted to cache_file when present.
    pub fn set_clash_mode(&self, new_mode: &str) {
        let canonical = self
            .mode_list
            .iter()
            .find(|m| m.eq_ignore_ascii_case(new_mode))
            .cloned();
        let Some(canonical) = canonical else {
            return;
        };
        {
            let mut mode = self.clash_mode.lock().unwrap();
            if *mode == canonical {
                return;
            }
            *mode = canonical.clone();
        }
        self.dns_state.clear_cache();
        if let Some(cache) = self.cache_file() {
            cache.store_mode(&canonical);
        }
        self.log(LogLevel::Info, format!("updated mode: {canonical}"));
        self.fire_clash_mode_hook(&canonical);
    }

    pub(crate) fn cache_file(&self) -> Option<Arc<CacheFile>> {
        self.cache_file.lock().unwrap().clone()
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.traffic_up.load(Ordering::Relaxed),
            self.traffic_down.load(Ordering::Relaxed),
        )
    }

    pub fn ntp_status(&self) -> NtpStatus {
        self.ntp_status.lock().unwrap().clone()
    }

    /// Upstream TimeService.TimeFunc (sing `common/ntp`
    /// service.go): system time plus the last synced clock
    /// offset; plain system time before the first sync or when
    /// NTP is disabled. NOTE: the TLS/REALITY/uTLS/vmess/
    /// shadowsocks-2022/IKEv2/MASQUE/urltest consumers upstream
    /// feeds from this are not wired yet (see module docs).
    pub fn time_now(&self) -> SystemTime {
        let offset_nanos = self.ntp_status.lock().unwrap().offset_nanos.unwrap_or(0);
        apply_offset(SystemTime::now(), offset_nanos)
    }

    /// Last synced clock offset in nanoseconds, if any.
    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.ntp_status.lock().unwrap().offset_nanos
    }

    /// Bound clash_api address once started (external_controller
    /// may use port 0 in tests; upstream requires a real port).
    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        *self.clash_api_addr.lock().unwrap()
    }

    /// Everything configured whose runtime is not ported yet.
    /// Startup fails listing all of it (never silently accepted).
    pub(crate) fn unimplemented_services(&self) -> Vec<String> {
        let options = &self.options;
        let mut bad: Vec<String> = Vec::new();
        for service in &options.services {
            bad.extend(crate::service_runtime::service_unimplemented(
                options, service,
            ));
        }
        for provider in &options.certificate_providers {
            // Deep fields were validated/defaulted in option
            // parsing like the official constructors; the
            // provider runtimes (acme/cloudflare-origin-ca/
            // tailscale) are not ported yet.
            bad.push(provider.summary());
        }
        // http_clients: the default client is resolved at
        // start (start_http_client_manager); other clients are
        // lazy and an unused one never blocks startup
        // (upstream lazy manager).
        // network_namespaces: the manager is constructed in
        // Engine::new and started at the Initialize stage of
        // start_services (common/netns); nothing to reject here.
        // certificate store (system/mozilla/chrome/none +
        // custom roots/directories, hot reload) is
        // implemented in transport::cert_store and installed
        // in start_services; nothing to reject here.
        // ntp: enabled/detour/write_to_system/default server
        // are all implemented in start_ntp (sing common/ntp);
        // nothing to reject here.
        let exp = &options.experimental;
        if let Some(cache) = &exp.cache_file {
            if cache.enabled && cache.buffer_size.is_some_and(|n| n > 0) {
                bad.push("experimental.cache_file.buffer_size unimplemented".into());
            }
        }
        if let Some(api) = &exp.clash_api {
            if api.deprecated_cache_fields {
                // experimental/clashapi/server.go NewServer error text.
                bad.push(
                    "cache_file and related fields in Clash API is deprecated in sing-box 1.8.0, use experimental.cache_file instead."
                        .into(),
                );
            }
            // external_ui download runs in the background at
            // clash_api start and never blocks startup (see
            // module docs); without external_controller the
            // clash API (and its UI) is simply not served,
            // as upstream only constructs the server then.
        }
        if exp.debug_set {
            bad.push("experimental.debug unimplemented".into());
        }
        if exp.observability.as_ref().is_some_and(|o| o.enabled) {
            bad.push("experimental.observability unimplemented".into());
        }
        // SBR deep processing (mitm/http_rewrite/scripts/modules)
        // runs in engine::processing; compile problems and a
        // missing CA fail startup listing all of them.
        if let Some(error) = &self.processing.compile_error {
            bad.push(format!("experimental processing: {error}"));
        }
        if exp.mitm.as_ref().is_some_and(|mitm| mitm.active()) && self.processing.ca().is_none() {
            bad.push("MITM needs a generated CA: set one via the host interface first".into());
        }
        if exp.urltest_unified_delay {
            bad.push("experimental.urltest_unified_delay unimplemented".into());
        }
        bad
    }

    /// Start log/cache_file/clash_api/ntp (official box.go service
    /// stages, simplified). Idempotent.
    pub async fn start_services(self: &Arc<Self>) -> Result<(), CoreError> {
        {
            let mut started = self.services_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        if let Some(error) = self.logger_error.lock().unwrap().clone() {
            return Err(msg(error));
        }
        // log factory Start: open file output, flush pending.
        self.logger.start().map_err(msg)?;
        // Internal services Initialize stage: the netns manager
        // stat-checks default namespaces and creates unshare
        // namespaces before anything dials or listens
        // (box.go startInternalServices(StartStateInitialize)).
        self.start_network_namespaces()?;
        // box.go: certificate store construction (eager load
        // for non-system/custom/Android) fails startup on a
        // bad pool; installed for every TLS client dial.
        let logger = self.logger.clone();
        let cert_store = transport::cert_store::CertificateStore::new(
            self.options.certificate.clone(),
            Some(std::sync::Arc::new(move |message: String| {
                logger.log(common::LogLevel::Error, message);
            })),
        )?;
        transport::cert_store::install_certificate_store(Some(cert_store));
        let bad = self.unimplemented_services();
        if !bad.is_empty() {
            return Err(msg(format!(
                "unimplemented services/experimental: {}",
                bad.join("; ")
            )));
        }
        // common/httpclient manager Start: resolve (validate)
        // the default http client before anything downloads.
        self.start_http_client_manager()?;
        self.start_cache_file()?;
        self.ensure_geo_databases().await?;
        self.start_service_runtimes().await?;
        if self.options.experimental.clash_api.is_some() {
            self.start_clash_api().await?;
        }
        self.start_v2ray_api().await?;
        if self.options.ntp.enabled {
            // box.go start(): ntpService.Start() blocks on the
            // first sync before inbounds start; a sync failure
            // only logs (sing common/ntp Service.Start).
            self.start_ntp().await;
        }
        if self.processing.active() {
            self.processing.clone().start_cron(self.clone());
            self.processing.notify_event(self, "engine-started");
            self.log(
                LogLevel::Info,
                "Profile MITM, HTTP rewrite and script settings applied",
            );
        }
        Ok(())
    }

    /// Legacy geoip/geosite: download missing databases (route
    /// geoip/geosite options) and refuse geo conditions without a
    /// loaded database instead of silently never matching.
    async fn ensure_geo_databases(self: &Arc<Self>) -> Result<(), CoreError> {
        for (kind, options, default_url, default_path) in [
            (
                "geoip",
                &self.options.route.geoip,
                "https://github.com/SagerNet/sing-geoip/releases/latest/download/geoip.db",
                "geoip.db",
            ),
            (
                "geosite",
                &self.options.route.geosite,
                "https://github.com/SagerNet/sing-geosite/releases/latest/download/geosite.db",
                "geosite.db",
            ),
        ] {
            let Some(options) = options else { continue };
            let path = options.path.as_deref().unwrap_or(default_path);
            if std::path::Path::new(path).exists() {
                continue;
            }
            let url = options.download_url.as_deref().unwrap_or(default_url);
            let client = self.resolve_http_client(&None, options.download_detour.as_deref())?;
            let response = self
                .http_get(url, None, "", &client)
                .await
                .map_err(|e| msg(format!("download {kind} database: {e}")))?;
            if response.status != 200 {
                return Err(msg(format!(
                    "download {kind} database: HTTP {}",
                    response.status
                )));
            }
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| msg(format!("create {kind} database directory: {e}")))?;
                }
            }
            std::fs::write(path, &response.body)
                .map_err(|e| msg(format!("write {kind} database: {e}")))?;
        }
        *self.geo_db.lock().unwrap() = geo::GeoDb::load(
            self.options
                .route
                .geoip
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
            self.options
                .route
                .geosite
                .as_ref()
                .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
        );
        fn rule_uses(rule: &option::Rule, geoip: bool) -> bool {
            match rule {
                option::Rule::Default { conditions, .. } => {
                    if geoip {
                        !conditions.geoip.is_empty() || !conditions.source_geoip.is_empty()
                    } else {
                        !conditions.geosite.is_empty()
                    }
                }
                option::Rule::Logical { rules, .. } => {
                    rules.iter().any(|rule| rule_uses(rule, geoip))
                }
            }
        }
        let uses_geoip = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, true));
        let uses_geosite = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| rule_uses(rule, false));
        let db = self.geo_db.lock().unwrap();
        if uses_geoip && db.geoip.is_none() {
            return Err(msg(
                "geoip condition requires route.geoip database (missing or unreadable)",
            ));
        }
        if uses_geosite && db.geosite.is_empty() {
            return Err(msg(
                "geosite condition requires route.geosite database (missing or unreadable)",
            ));
        }
        Ok(())
    }

    fn start_cache_file(&self) -> Result<(), CoreError> {
        let has_fakeip = self
            .options
            .dns
            .servers
            .iter()
            .any(|s| matches!(s.kind, option::DnsServerKind::FakeIp { .. }));
        let Some(options) = &self.options.experimental.cache_file else {
            if has_fakeip {
                self.log(
                    LogLevel::Warn,
                    "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                );
            }
            return Ok(());
        };
        if !options.enabled {
            if has_fakeip {
                self.log(
                    LogLevel::Warn,
                    "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
                );
            }
            return Ok(());
        }
        if has_fakeip && !options.store_fakeip {
            self.log(
                LogLevel::Warn,
                "fakeip: cache_file store_fakeip not enabled; mappings will be lost on restart (in-flight fake addresses will have no domain mapping)",
            );
        }
        // experimental/cachefile/cache.go New: default path cache.db.
        let path = options.path.clone().unwrap_or_else(|| "cache.db".into());
        let cache = Arc::new(CacheFile::open(
            path,
            options.cache_id.clone().unwrap_or_default(),
            options.store_fakeip,
            options.store_dns || options.store_rdrc,
            self.logger.clone(),
        )?);
        // clashmode Manager.Start: restore mode if still listed.
        if let Some(mode) = cache.load_mode() {
            if self.mode_list.iter().any(|m| m.eq_ignore_ascii_case(&mode)) {
                *self.clash_mode.lock().unwrap() = mode;
            }
        }
        // protocol/group/selector.go: restore selections. Do not
        // validate membership here: providers have not loaded yet
        // at service start, so provider-node selections looked
        // stale and were dropped (selection reset to default on
        // every restart/import). Use sites filter by current
        // membership, so a truly stale entry is inert.
        let mut restored = HashMap::new();
        for (group, member) in cache.load_selected() {
            if matches!(self.kind_clone(&group), Some(OutboundKind::Selector { .. })) {
                restored.insert(group, member);
            }
        }
        if !restored.is_empty() {
            self.log(
                LogLevel::Info,
                format!(
                    "selector: restored {} selection(s) from cache_file",
                    restored.len()
                ),
            );
        }
        if !restored.is_empty() {
            self.selections.lock().unwrap().extend(restored);
        }
        if cache.store_fakeip {
            let (map, next4, next6) = cache.load_fakeip();
            let restored = self.dns_state.restore_fakeip(map, next4, next6);
            self.log(
                LogLevel::Info,
                format!("fakeip: restored {restored} mappings from cache_file"),
            );
        }
        if cache.store_dns {
            let now = unix_now();
            for (key, expire, hex) in cache.load_dns() {
                if expire <= now {
                    continue;
                }
                let Some(raw) = hex_decode(&hex) else {
                    continue;
                };
                let Ok(message) = crate::dns::Message::decode(&raw) else {
                    continue;
                };
                // Key carries transport/name/qtype/qclass/
                // client-subnet/environment (dns/client.go
                // dnsCacheKey); legacy keys restore with
                // defaults, unattributable ones are dropped.
                let Some(key) = crate::dns::parse_persistent_cache_key(&key) else {
                    continue;
                };
                self.dns_state.restore_dns_cache(
                    key,
                    Duration::from_secs(expire - now),
                    message,
                    crate::dns::cache_capacity(self.options.dns.cache_capacity),
                );
            }
        }
        if let Some(interval) = options
            .flush_interval
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero())
        {
            let cache = cache.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                loop {
                    tick.tick().await;
                    cache.flush();
                }
            });
        }
        *self.cache_file.lock().unwrap() = Some(cache);
        Ok(())
    }

    /// Wrap a dialed stream with traffic counting + connection
    /// tracking (official trafficcontrol.Manager tracker).
    pub(crate) fn track_connection(
        self: &Arc<Self>,
        stream: BoxStream,
        target: &Target,
        leaf: &str,
    ) -> BoxStream {
        let id = format!(
            "{:016x}",
            self.connection_seq.fetch_add(1, Ordering::Relaxed) + 1
        );
        let info = Arc::new(ConnectionInfo {
            id: id.clone(),
            inbound: target.inbound.clone(),
            network: target.network.clone(),
            host: target.host.clone(),
            destination_port: target.port,
            source: target
                .meta
                .source_ip
                .map(|ip| match target.meta.source_port {
                    Some(port) => format!("{ip}:{port}"),
                    None => ip.to_string(),
                }),
            outbound: leaf.to_string(),
            start_unix: unix_now(),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        self.connections
            .lock()
            .unwrap()
            .insert(id.clone(), info.clone());
        let weak = Arc::downgrade(self);
        let (extra_up, extra_down) = self.stats_counters_for(target, leaf);
        Box::pin(CountingStream {
            inner: stream,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.traffic_up.clone(),
            total_down: self.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.connections.lock().unwrap().remove(&id);
                }
            })),
        })
    }

    /// v2ray_api counters for one connection, honoring the
    /// stats inbounds/outbounds/users allow-lists (empty list =
    /// all, upstream experimental/v2rayapi stats config).
    fn stats_counters_for(
        &self,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return (Vec::new(), Vec::new());
        };
        if !api.stats_enabled {
            return (Vec::new(), Vec::new());
        }
        let mut names = Vec::new();
        if api.stats_inbounds.is_empty() || api.stats_inbounds.contains(&target.inbound) {
            names.push(format!("inbound>>>{}", target.inbound));
        }
        if api.stats_outbounds.is_empty() || api.stats_outbounds.iter().any(|t| t == leaf) {
            names.push(format!("outbound>>>{leaf}"));
        }
        if let Some(user) = &target.meta.auth_user {
            if api.stats_users.is_empty() || api.stats_users.contains(user) {
                names.push(format!("user>>>{user}"));
            }
        }
        let up = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>uplink")))
            .collect();
        let down = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>downlink")))
            .collect();
        (up, down)
    }

    /// Wrap a routed UDP packet connection with traffic
    /// counting + connection tracking (status/connections
    /// totals include UDP, like upstream trafficcontrol).
    pub(crate) fn track_packet_connection(
        self: &Arc<Self>,
        conn: adapter::PacketConn,
        target: &Target,
        leaf: &str,
    ) -> adapter::PacketConn {
        let id = format!(
            "{:016x}",
            self.connection_seq.fetch_add(1, Ordering::Relaxed) + 1
        );
        let info = Arc::new(ConnectionInfo {
            id: id.clone(),
            inbound: target.inbound.clone(),
            network: "udp".into(),
            host: target.host.clone(),
            destination_port: target.port,
            source: target
                .meta
                .source_ip
                .map(|ip| match target.meta.source_port {
                    Some(port) => format!("{ip}:{port}"),
                    None => ip.to_string(),
                }),
            outbound: leaf.to_string(),
            start_unix: unix_now(),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
        });
        self.connections
            .lock()
            .unwrap()
            .insert(id.clone(), info.clone());
        let weak = Arc::downgrade(self);
        let (extra_up, extra_down) = self.stats_counters_for(target, leaf);
        Arc::new(CountingPacket {
            inner: conn,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.traffic_up.clone(),
            total_down: self.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Mutex::new(Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.connections.lock().unwrap().remove(&id);
                }
            }))),
        })
    }

    /// sing `common/ntp` Service.Start: first sync blocks
    /// (failure only logs "initialize time"), then the ticker
    /// loop re-syncs every interval on a fixed grid.
    async fn start_ntp(self: &Arc<Self>) {
        match self.ntp_update().await {
            Ok(_) => self.log(
                LogLevel::Info,
                format!("updated time: {}", format_ntp_time(self.time_now())),
            ),
            Err(e) => self.log(LogLevel::Error, format!("initialize time: {e}")),
        }
        let interval = self.options.ntp.interval_or_default();
        // Weak: no engine Close hook exists to cancel this loop
        // (upstream Service.Close stops the ticker); holding a
        // Weak lets the engine drop and the loop exit at the
        // next wake check instead of leaking the engine.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let start = Instant::now();
            let mut tick: u128 = 1;
            loop {
                // Wait for the next grid tick (start + tick *
                // interval), waking at least once a minute to
                // notice engine drop. Go time.Ticker grid: a
                // slow sync does not shift later ticks, and
                // ticks missed during a sync collapse into one
                // immediate re-sync (channel buffer 1).
                loop {
                    let target = interval
                        .checked_mul(u32::try_from(tick).unwrap_or(u32::MAX))
                        .unwrap_or(Duration::MAX);
                    let elapsed = start.elapsed();
                    if elapsed >= target {
                        break;
                    }
                    if weak.upgrade().is_none() {
                        return;
                    }
                    tokio::time::sleep((target - elapsed).min(Duration::from_secs(60))).await;
                }
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                match engine.ntp_update().await {
                    Ok(_) => engine.log(
                        LogLevel::Info,
                        format!("updated time: {}", format_ntp_time(engine.time_now())),
                    ),
                    Err(e) => engine.log(LogLevel::Error, format!("update time: {e}")),
                }
                tick = ntp_next_tick(tick, start.elapsed(), interval);
            }
        });
    }

    /// One NTP sync, logged like the periodic update (sing
    /// `common/ntp` updateOnce). Public for host/tests; the
    /// startup sync goes through ntp_update directly so its
    /// failure logs as "initialize time".
    pub async fn ntp_sync_once(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        match self.ntp_update().await {
            Ok(status) => {
                self.log(
                    LogLevel::Info,
                    format!("updated time: {}", format_ntp_time(self.time_now())),
                );
                Ok(status)
            }
            Err(e) => {
                self.log(LogLevel::Error, format!("update time: {e}"));
                Err(e)
            }
        }
    }

    /// sing `common/ntp` Service.update: exchange, store the
    /// clock offset, then write_to_system if configured (a
    /// write failure only logs, upstream behavior). No
    /// response validation: upstream Exchange/update never
    /// call Response.Validate, so kiss-of-death/stratum/mode
    /// are not checked.
    async fn ntp_update(self: &Arc<Self>) -> Result<NtpStatus, CoreError> {
        let server = self.options.ntp.server_or_default().to_string();
        let port = self.options.ntp.server_port_or_default();
        let result = self.ntp_exchange(&server, port).await;
        {
            let mut status = self.ntp_status.lock().unwrap();
            status.server = Some(format!("{server}:{port}"));
            match &result {
                Ok(offset_nanos) => {
                    status.last_sync_unix = Some(unix_now());
                    status.offset_nanos = Some(*offset_nanos);
                    status.offset_ms = Some(offset_nanos / 1_000_000);
                    status.last_error = None;
                }
                Err(e) => {
                    status.last_error = Some(e.to_string());
                }
            }
        }
        let _ = result?;
        if self.options.ntp.write_to_system {
            if let Err(e) = set_system_time(self.time_now()) {
                self.log(LogLevel::Error, format!("write time to system: {e}"));
            }
        }
        Ok(self.ntp_status())
    }

    /// sing `common/ntp` Exchange over the configured dialer:
    /// detour outbound UDP, or direct UDP with dialer socket
    /// options. Returns the clock offset in nanoseconds.
    async fn ntp_exchange(self: &Arc<Self>, server: &str, port: u16) -> Result<i64, CoreError> {
        if let Some(detour) = self.options.ntp.detour.as_deref() {
            // common/dialer NewWithOptions: with a detour, a
            // domain server is resolved locally only when an
            // explicit domain_resolver is set; otherwise the
            // domain is passed to the detour outbound. Other
            // dialer socket options are ignored with a detour
            // upstream too (only udp_gso is carried over).
            let dst =
                if ntp_detour_resolves_locally(server, self.options.ntp.domain_resolver.as_deref())
                {
                    let ip = self.ntp_resolve(server).await?;
                    common::UdpAddr::new(ip.to_string(), port)
                } else {
                    common::UdpAddr::new(server.to_string(), port)
                };
            let leaf = self.resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(self.listen_packet_leaf(&leaf, &dst, "", 0)).await?;
            let request = ntp_request();
            // Exchange sets a 5s deadline covering write+read.
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                conn.send_to(&request, &dst).await?;
                let (_src, payload) = conn.recv_from().await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&payload, sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        } else {
            let ip = self.ntp_resolve(server).await?;
            let socket = common::with_dialer_options(
                self.options.ntp.dialer.clone(),
                common::bind_udp(
                    if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
                        .parse()
                        .unwrap(),
                ),
            )
            .await?;
            socket.connect((ip, port)).await?;
            let request = ntp_request();
            tokio::time::timeout(Duration::from_secs(5), async {
                let sent = SystemTime::now();
                socket.send(&request).await?;
                let mut buf = [0u8; 512];
                let n = socket.recv(&mut buf).await?;
                let received = SystemTime::now();
                ntp_clock_offset_nanos(&buf[..n], sent, received)
            })
            .await
            .map_err(|_| msg("ntp: sync timeout"))?
        }
    }

    async fn ntp_resolve(self: &Arc<Self>, server: &str) -> Result<std::net::IpAddr, CoreError> {
        let ips = self
            .resolve_domain(
                server,
                self.options
                    .ntp
                    .domain_resolver
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                self.options
                    .ntp
                    .domain_strategy
                    .as_deref()
                    .filter(|s| !s.is_empty()),
                "",
                true,
            )
            .await?;
        ips.first()
            .copied()
            .ok_or_else(|| msg("ntp: no server address"))
    }
}

/// Whether a detour NTP exchange resolves the server domain
/// locally before dialing (common/dialer NewWithOptions:
/// detour + explicit domain_resolver server).
pub(crate) fn ntp_detour_resolves_locally(server: &str, domain_resolver: Option<&str>) -> bool {
    server.parse::<std::net::IpAddr>().is_err()
        && domain_resolver.is_some_and(|tag| !tag.is_empty())
}

/// Next ticker grid index after a sync that finished at
/// `elapsed` (Go time.Ticker: missed ticks collapse into one
/// queued tick, so at most one immediate re-sync).
pub(crate) fn ntp_next_tick(tick: u128, elapsed: Duration, interval: Duration) -> u128 {
    let next = tick + 1;
    if interval.is_zero() {
        return next;
    }
    // If at least one whole tick beyond `next` was missed,
    // jump to the last grid point already reached: that tick
    // fires immediately (the one queued tick), the following
    // one is in the future again.
    let reached = elapsed.as_nanos() / interval.as_nanos();
    if reached > next {
        reached
    } else {
        next
    }
}

fn apply_offset(now: SystemTime, offset_nanos: i64) -> SystemTime {
    // Checked: a bogus server can report an offset near the
    // i64-nanosecond range; upstream time.Add saturates
    // instead of panicking.
    if offset_nanos >= 0 {
        now.checked_add(Duration::from_nanos(offset_nanos as u64))
            .unwrap_or(now)
    } else {
        now.checked_sub(Duration::from_nanos(offset_nanos.unsigned_abs()))
            .unwrap_or(now)
    }
}

/// sing `common/ntp` TimeLayout in local time:
/// "2006-01-02 15:04:05 -0700".
fn format_ntp_time(now: SystemTime) -> String {
    let unix_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|e| -(e.duration().as_secs() as i64));
    let Ok(timestamp) = jiff::Timestamp::from_second(unix_secs) else {
        return format!("{unix_secs} (unix)");
    };
    let zoned = timestamp.to_zoned(jiff::tz::TimeZone::system());
    let offset_secs = zoned.offset().seconds();
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let offset_abs = offset_secs.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        zoned.year(),
        zoned.month(),
        zoned.day(),
        zoned.hour(),
        zoned.minute(),
        zoned.second(),
        offset_abs / 3600,
        (offset_abs % 3600) / 60,
    )
}

/// sing `common/ntp` SetSystemTime: settimeofday on
/// linux/darwin, SetSystemTime on windows, ErrInvalid on
/// other platforms (including Android). Implemented here for
/// Linux via clock_settime(CLOCK_REALTIME) (same effect);
/// darwin/windows return an explicit error, which the caller
/// logs like upstream logs a SetSystemTime failure.
fn set_system_time(now: SystemTime) -> Result<(), CoreError> {
    #[cfg(target_os = "linux")]
    {
        let unix = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| msg("set system time: time before unix epoch"))?;
        let timespec = libc::timespec {
            tv_sec: unix.as_secs() as libc::time_t,
            tv_nsec: i64::from(unix.subsec_nanos()) as _,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &timespec) };
        if rc != 0 {
            return Err(msg(format!(
                "set system time: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = now;
        Err(msg(
            "set system time: unsupported on this platform (write_to_system)",
        ))
    }
}

/// sing `common/ntp` Exchange request packet: LI=3
/// (LeapNotInSync), VN=4, Mode=3 (client), transmit timestamp
/// filled with 8 random bytes (upstream anti-spoofing; falls
/// back to the current timestamp if the RNG fails).
pub(crate) fn ntp_request() -> [u8; 48] {
    let mut transmit = [0u8; 8];
    if getrandom::fill(&mut transmit).is_err() {
        let (secs, frac) = ntp_timestamp(SystemTime::now());
        transmit[0..4].copy_from_slice(&secs.to_be_bytes());
        transmit[4..8].copy_from_slice(&frac.to_be_bytes());
    }
    ntp_request_with_transmit(transmit)
}

pub(crate) fn ntp_request_with_transmit(transmit: [u8; 8]) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0b11_100_011;
    packet[40..48].copy_from_slice(&transmit);
    packet
}

fn ntp_timestamp(now: SystemTime) -> (u32, u32) {
    // NTP epoch 1900-01-01; unix offset 2208988800 seconds.
    let unix = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = (unix.as_secs() + 2_208_988_800) as u32;
    let frac = ((unix.subsec_nanos() as u64 * (1u64 << 32)) / 1_000_000_000) as u32;
    (secs, frac)
}

/// Unix nanoseconds for an NTP timestamp field (sing
/// `common/ntp` ntpTime.Time: 1900 epoch plus the fixed-point
/// duration, no era unwrapping).
fn ntp_field_unix_nanos(field: &[u8]) -> i128 {
    let secs = u32::from_be_bytes(field[0..4].try_into().unwrap()) as i128;
    let frac = u32::from_be_bytes(field[4..8].try_into().unwrap()) as i128;
    (secs - 2_208_988_800) * 1_000_000_000 + ((frac * 1_000_000_000) >> 32)
}

fn unix_nanos(now: SystemTime) -> i128 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

/// Clock offset from a server response, sing `common/ntp`
/// message.go offset(): ((receive - origin) + (transmit -
/// destination)) / 2, where origin is the local send time
/// (upstream overwrites the echoed origin timestamp with it)
/// and destination is the local receive time. No validation
/// of mode/stratum/leap/timestamps: upstream Exchange never
/// calls Response.Validate. A short packet is the only error
/// (upstream binary.Read unexpected EOF).
pub(crate) fn ntp_clock_offset_nanos(
    response: &[u8],
    sent: SystemTime,
    received: SystemTime,
) -> Result<i64, CoreError> {
    if response.len() < 48 {
        return Err(msg("unexpected EOF"));
    }
    let org = unix_nanos(sent);
    let rec = ntp_field_unix_nanos(&response[32..40]);
    let xmt = ntp_field_unix_nanos(&response[40..48]);
    let dst = unix_nanos(received);
    let offset = ((rec - org) + (xmt - dst)) / 2;
    Ok(offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

// ---- clash_api (experimental/clashapi) ----

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (
            url_decode(path),
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .map(|(k, v)| (url_decode(k), url_decode(v)))
                .collect(),
        ),
        None => (url_decode(&target), HashMap::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

fn websocket_accept_key(key: &str) -> String {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    crate::service_runtime::base64_encode(&hasher.finalize())
}

fn websocket_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x81u8];
    match payload.len() {
        len if len < 126 => frame.push(len as u8),
        len if len <= 0xffff => {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

impl Engine {
    async fn websocket_upgrade(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) -> bool {
        let is_upgrade = request
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if !is_upgrade {
            return false;
        }
        let Some(key) = request.headers.get("sec-websocket-key") else {
            return false;
        };
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n{}\r\n",
            websocket_accept_key(key),
            self.cors_headers(api)
        );
        stream.write_all(head.as_bytes()).await.is_ok() && stream.flush().await.is_ok()
    }

    /// Background external UI download/update (see module docs).
    /// Never blocks or fails startup: every failure is a warning.
    fn start_external_ui_download(self: &Arc<Self>, api: &option::ClashApiOptions) {
        let Some(dir) = api.external_ui.clone() else {
            return;
        };
        if api.external_ui_http_client.is_some() && api.external_ui_download_detour.is_some() {
            // option/experimental.go: the two cannot be combined
            // upstream; prefer the http client instead of
            // refusing to start.
            self.log(
                LogLevel::Warn,
                "experimental.clash_api: external_ui_http_client and external_ui_download_detour are both set, using external_ui_http_client",
            );
        }
        let interval = api
            .external_ui_update_interval
            .as_deref()
            .and_then(option::parse_duration)
            .filter(|d| !d.is_zero());
        let engine = self.clone();
        let api = api.clone();
        tokio::spawn(async move {
            let url = api
                .external_ui_download_url
                .clone()
                .unwrap_or_else(|| DEFAULT_EXTERNAL_UI_URL.to_string());
            if external_ui_needs_download(&dir, &url) {
                if let Err(error) = engine.fetch_external_ui(&api, &dir, &url).await {
                    engine.log(
                        LogLevel::Warn,
                        format!("external UI download failed: {error}"),
                    );
                }
            }
            if let Some(interval) = interval {
                loop {
                    tokio::time::sleep(interval).await;
                    if let Err(error) = engine.fetch_external_ui(&api, &dir, &url).await {
                        engine.log(
                            LogLevel::Warn,
                            format!("external UI update failed: {error}"),
                        );
                    }
                }
            }
        });
    }

    async fn fetch_external_ui(
        self: &Arc<Self>,
        api: &option::ClashApiOptions,
        dir: &str,
        url: &str,
    ) -> Result<(), CoreError> {
        self.log(
            LogLevel::Info,
            format!("downloading external UI from URL: {url}"),
        );
        let client = self.resolve_http_client(
            &api.external_ui_http_client,
            api.external_ui_download_detour.as_deref(),
        )?;
        // Conditional re-download only when content is present;
        // an empty directory must not accept a 304.
        let etag = if external_ui_has_content(dir) {
            std::fs::read_to_string(std::path::Path::new(dir).join(".etag"))
                .map(|text| text.trim().to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let response = tokio::time::timeout(
            Duration::from_secs(300),
            self.http_get(url, None, &etag, &client),
        )
        .await
        .map_err(|_| msg("external UI download timeout"))??;
        match response.status {
            200 => {}
            304 => {
                self.log(LogLevel::Info, "external UI not modified");
                return Ok(());
            }
            other => {
                return Err(msg(format!(
                    "unexpected status: {other} {}",
                    response.reason
                )))
            }
        }
        crate::service_runtime::extract_zip_dir(
            dir,
            &response.body,
            &response.etag,
            "external UI",
        )?;
        // Managed-directory marker: a later URL change triggers
        // a re-download (cache_file enabled upstream; here the
        // marker lives with the UI itself). User-provided
        // directories have no marker and are never overwritten.
        let _ = std::fs::write(std::path::Path::new(dir).join(".external-ui-url"), url);
        self.log(LogLevel::Info, "external UI downloaded");
        Ok(())
    }

    async fn start_clash_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let api = self
            .options
            .experimental
            .clash_api
            .clone()
            .expect("clash_api present");
        let Some(controller) = api.external_controller.clone() else {
            // Mode manager still runs (default_mode + rules), only
            // the HTTP listener is absent (box.go needClashAPI).
            if api.external_ui.is_some() {
                self.log(
                    LogLevel::Warn,
                    "experimental.clash_api.external_ui ignored: external_controller is not set",
                );
            }
            return Ok(());
        };
        self.start_external_ui_download(&api);
        let listener = common::bind_tcp_listener_str(&controller)
            .await
            .map_err(|e| msg(format!("external controller listen error: {e}")))?;
        let addr = listener.local_addr()?;
        *self.clash_api_addr.lock().unwrap() = Some(addr);
        self.log(LogLevel::Info, format!("restful api listening at {addr}"));
        let engine = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let engine = engine.clone();
                let api = api.clone();
                tokio::spawn(async move {
                    engine.handle_clash_api(stream, &api).await;
                });
            }
        });
        Ok(())
    }

    fn cors_headers(&self, api: &option::ClashApiOptions) -> String {
        // experimental/clashapi/server.go CORS defaults.
        let origin = if api.access_control_allow_origin.is_empty() {
            "*".to_string()
        } else {
            api.access_control_allow_origin.join(", ")
        };
        let mut headers = format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
             Access-Control-Max-Age: 300\r\n"
        );
        if api.access_control_allow_private_network {
            headers.push_str("Access-Control-Allow-Private-Network: true\r\n");
        }
        headers
    }

    async fn respond(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        status: u16,
        content_type: &str,
        body: &[u8],
        extra_headers: &str,
    ) {
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{}{extra_headers}\r\n",
            status_text(status),
            body.len(),
            self.cors_headers(api),
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
    }

    async fn respond_json(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        status: u16,
        value: Value,
    ) {
        let body = serde_json::to_vec(&value).unwrap_or_default();
        self.respond(stream, api, status, "application/json", &body, "")
            .await;
    }

    async fn respond_error(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        status: u16,
        message: &str,
    ) {
        // experimental/clashapi/errors.go HTTPError.
        self.respond_json(stream, api, status, json!({"message": message}))
            .await;
    }

    async fn handle_clash_api(
        self: &Arc<Self>,
        mut stream: TcpStream,
        api: &option::ClashApiOptions,
    ) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        if request.method == "OPTIONS" {
            self.respond(&mut stream, api, 204, "text/plain", b"", "")
                .await;
            return;
        }
        // External UI is mounted outside the auth group upstream.
        if request.path == "/ui" {
            self.respond(
                &mut stream,
                api,
                301,
                "text/plain",
                b"",
                "Location: /ui/\r\n",
            )
            .await;
            return;
        }
        if let Some(rest) = request.path.strip_prefix("/ui/") {
            self.serve_external_ui(&mut stream, api, rest).await;
            return;
        }
        // authentication() in server.go.
        if let Some(secret) = &api.secret {
            let authorized = match request.headers.get("authorization") {
                Some(header) => header
                    .split_once(' ')
                    .is_some_and(|(bearer, token)| bearer == "Bearer" && token == secret),
                None => {
                    request
                        .headers
                        .get("upgrade")
                        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                        && request.query.get("token") == Some(secret)
                }
            };
            if !authorized {
                self.respond_error(&mut stream, api, 401, "Unauthorized")
                    .await;
                return;
            }
        }
        let path = request.path.trim_end_matches('/');
        let path = if path.is_empty() { "/" } else { path };
        match (request.method.as_str(), path) {
            ("GET", "/") => {
                if api.external_ui.is_some()
                    && request
                        .headers
                        .get("content-type")
                        .is_none_or(|v| v != "application/json")
                {
                    self.respond(
                        &mut stream,
                        api,
                        307,
                        "text/plain",
                        b"",
                        "Location: /ui/\r\n",
                    )
                    .await;
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"hello": "clash"}))
                        .await;
                }
            }
            ("GET", "/version") => {
                self.respond_json(
                    &mut stream,
                    api,
                    200,
                    json!({
                        "version": format!("sing-box-rust {}", env!("CARGO_PKG_VERSION")),
                        "premium": true,
                        "meta": true,
                    }),
                )
                .await;
            }
            ("GET", "/configs") => {
                // configs.go getConfigs (ports are not tracked).
                let level = match self.logger.level() {
                    LogLevel::Trace => LogLevel::Debug,
                    level if level < LogLevel::Error => LogLevel::Error,
                    level => level,
                };
                self.respond_json(
                    &mut stream,
                    api,
                    200,
                    json!({
                        "port": 0,
                        "socks-port": 0,
                        "redir-port": 0,
                        "tproxy-port": 0,
                        "mixed-port": self.mixed_port(),
                        "allow-lan": false,
                        "bind-address": "*",
                        "mode": self.clash_mode(),
                        "mode-list": self.mode_list,
                        "log-level": level.name(),
                        "ipv6": false,
                        "authentication": [],
                        "tun": {"enable": self.options.inbounds.iter().any(|i| matches!(i.kind, option::InboundKind::Tun(_)))},
                    }),
                )
                .await;
            }
            ("PATCH", "/configs") => match serde_json::from_slice::<Value>(&request.body) {
                Ok(body) => {
                    if let Some(mode) = body.get("mode").and_then(Value::as_str) {
                        if !mode.is_empty() {
                            self.set_clash_mode(mode);
                        }
                    }
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                }
                Err(_) => {
                    self.respond_error(&mut stream, api, 400, "Body invalid")
                        .await;
                }
            },
            ("PUT", "/configs") => {
                // configs.go updateConfigs is a no-op upstream.
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/proxies") => {
                let value = self.proxies_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/rules") => {
                let value = self.rules_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("PUT", path) if path.starts_with("/rules/") => {
                // experimental/clashapi/rules.go changeRuleStatus:
                // toggle disabled by UUID, 404 when unknown.
                let uuid = path.trim_start_matches("/rules/").trim_end_matches('/');
                if self.toggle_rule_status(uuid) {
                    self.respond(&mut stream, api, 204, "text/plain", b"", "")
                        .await;
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
            ("GET", "/connections") => {
                if self.websocket_upgrade(&mut stream, api, &request).await {
                    loop {
                        let frame = websocket_frame(
                            serde_json::to_string(&self.connections_json())
                                .unwrap_or_default()
                                .as_bytes(),
                        );
                        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                } else {
                    let value = self.connections_json();
                    self.respond_json(&mut stream, api, 200, value).await;
                }
            }
            ("GET", "/memory") => {
                if self.websocket_upgrade(&mut stream, api, &request).await {
                    loop {
                        let frame = websocket_frame(br#"{"inuse":0,"oslimit":0}"#);
                        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                } else {
                    self.respond_json(&mut stream, api, 200, json!({"inuse": 0, "oslimit": 0}))
                        .await;
                }
            }
            ("GET", "/providers/rules") => {
                let value = self.rule_providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/dns/query") => {
                self.handle_dns_query(&mut stream, api, &request).await;
            }
            ("POST", "/cache/fakeip/flush") => {
                self.dns_state.flush_fakeip();
                if let Some(cache_file) = self.cache_file() {
                    if cache_file.store_fakeip {
                        cache_file.clear_fakeip();
                    }
                }
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/providers/proxies") => {
                let value = self.providers_json();
                self.respond_json(&mut stream, api, 200, value).await;
            }
            ("GET", "/group") => {
                let groups: Vec<Value> = self
                    .options
                    .outbounds
                    .iter()
                    .filter(|o| !self.group_members(&o.tag).is_empty())
                    .filter_map(|o| self.proxy_info_json(&o.tag))
                    .collect();
                self.respond_json(&mut stream, api, 200, json!({"groups": groups}))
                    .await;
            }
            ("DELETE", "/connections") => {
                for info in self.connections.lock().unwrap().values() {
                    info.closed.store(true, Ordering::Relaxed);
                }
                self.respond(&mut stream, api, 204, "text/plain", b"", "")
                    .await;
            }
            ("GET", "/traffic") => {
                self.stream_traffic(&mut stream, api, &request).await;
            }
            ("GET", "/logs") => {
                self.stream_logs(&mut stream, api, &request).await;
            }
            _ => {
                if let Some(rest) = path.strip_prefix("/providers/rules/") {
                    self.handle_rule_provider(&mut stream, api, &request, rest)
                        .await;
                } else if let Some(rest) = path.strip_prefix("/providers/proxies/") {
                    self.handle_provider(&mut stream, api, &request, rest).await;
                } else if let Some(rest) = path.strip_prefix("/group/") {
                    // /group/{name} and /group/{name}/delay
                    // (panels). The name is everything before a
                    // trailing /delay, not the first path segment:
                    // group/node tags may contain '/' (arriving
                    // percent-encoded, decoded with the path), and
                    // splitting on it 404'd those groups.
                    if let Some(name) = rest.strip_suffix("/delay") {
                        if self.outbound_type_name(name).is_none() {
                            self.respond_error(&mut stream, api, 404, "Resource not found")
                                .await;
                        } else {
                            self.handle_group_delay(&mut stream, api, &request, name)
                                .await;
                        }
                    } else if self.outbound_type_name(rest).is_none() {
                        self.respond_error(&mut stream, api, 404, "Resource not found")
                            .await;
                    } else {
                        let info = self.proxy_info_json(rest).unwrap_or(Value::Null);
                        self.respond_json(&mut stream, api, 200, info).await;
                    }
                } else if let Some(rest) = path.strip_prefix("/proxies/") {
                    self.handle_proxy(&mut stream, api, &request, rest).await;
                } else if let Some(id) = path.strip_prefix("/connections/") {
                    if request.method == "DELETE" {
                        if let Some(info) = self.connections.lock().unwrap().get(id) {
                            info.closed.store(true, Ordering::Relaxed);
                        }
                        self.respond(&mut stream, api, 204, "text/plain", b"", "")
                            .await;
                    } else {
                        self.respond_error(&mut stream, api, 404, "Resource not found")
                            .await;
                    }
                } else {
                    self.respond_error(&mut stream, api, 404, "Resource not found")
                        .await;
                }
            }
        }
    }

    fn mixed_port(&self) -> u16 {
        self.options
            .inbounds
            .iter()
            .find_map(|inbound| match &inbound.kind {
                option::InboundKind::Mixed { listen, .. } => Some(listen.listen_port),
                _ => None,
            })
            .unwrap_or(0)
    }

    fn outbound_type_name(&self, tag: &str) -> Option<&'static str> {
        if self.is_endpoint(tag) {
            return Some("WireGuard");
        }
        // constant/proxy.go ProxyDisplayName; block -> Reject
        // (proxies.go proxyInfo).
        Some(match self.kind_clone(tag)? {
            OutboundKind::Direct { .. } => "Direct",
            OutboundKind::Block => "Reject",
            OutboundKind::Pass => "Pass",
            OutboundKind::Socks { .. } => "SOCKS",
            OutboundKind::Selector { .. } => "Selector",
            OutboundKind::UrlTest { .. } => "URLTest",
            OutboundKind::LoadBalance { .. } => "LoadBalance",
            OutboundKind::Shadowsocks { .. } => "Shadowsocks",
            OutboundKind::Vless { .. } => "VLESS",
            OutboundKind::Vmess { .. } => "VMess",
            OutboundKind::Trojan { .. } => "Trojan",
            OutboundKind::AnyTls { .. } => "AnyTLS",
            OutboundKind::ShadowTls { .. } => "ShadowTLS",
            OutboundKind::Hysteria2 { .. } => "Hysteria2",
            OutboundKind::Tuic { .. } => "TUIC",
            OutboundKind::Ssh { .. } => "SSH",
            OutboundKind::Http { .. } => "HTTP",
            OutboundKind::Naive { .. } => "Naive",
            OutboundKind::Snell { .. } => "Snell",
            OutboundKind::Hysteria { .. } => "Hysteria",
            OutboundKind::Cns { .. } => "CNS",
            OutboundKind::Tor { .. } => "Tor",
            OutboundKind::Bridge { .. } => "Bridge",
        })
    }

    fn proxy_info_json(&self, tag: &str) -> Option<Value> {
        let type_name = self.outbound_type_name(tag)?;
        // Panels render delay from history[-1].delay; an always
        // empty history made every node look untested in the web
        // UI even after urltest/manual checks completed.
        let history = match self.known_delay(tag) {
            Some(delay) => json!([{
                "time": jiff::Timestamp::now().to_string(),
                "delay": delay,
            }]),
            None => json!([]),
        };
        let mut info = json!({
            "type": type_name,
            "name": tag,
            "udp": self.member_supports_network(tag, "udp"),
            "history": history,
            "alive": true,
            "extra": {},
        });
        let members = self.group_members(tag);
        if !members.is_empty() {
            let now = match self.kind_clone(tag) {
                Some(OutboundKind::UrlTest { .. }) => self
                    .urltest_selected(tag)
                    .unwrap_or_else(|| members[0].clone()),
                Some(OutboundKind::Selector { default, .. }) => self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone()),
                _ => members[0].clone(),
            };
            info["now"] = json!(now);
            info["all"] = json!(members);
        }
        Some(info)
    }

    fn proxies_json(&self) -> Value {
        // proxies.go getProxies: GLOBAL pseudo-group first, default
        // outbound first in its member list, direct/block excluded
        // from GLOBAL (but present as entries).
        let mut tags: Vec<String> = self
            .options
            .outbounds
            .iter()
            .map(|o| o.tag.clone())
            .collect();
        let mut dynamic: Vec<String> = self.dynamic.lock().unwrap().keys().cloned().collect();
        dynamic.sort();
        tags.extend(dynamic);
        tags.extend(self.options.endpoints.iter().map(|e| e.tag.clone()));
        let default_tag = self.default_outbound_tag();
        let mut global_all: Vec<String> = tags
            .iter()
            .filter(|tag| {
                !matches!(
                    self.kind_clone(tag),
                    Some(OutboundKind::Direct { .. } | OutboundKind::Block)
                )
            })
            .cloned()
            .collect();
        global_all.sort_by_key(|tag| tag != &default_tag);
        let mut proxies = Map::new();
        proxies.insert(
            "GLOBAL".into(),
            json!({
                "type": "Fallback",
                "name": "GLOBAL",
                "udp": true,
                "history": [],
                "alive": true,
                "extra": {},
                "all": global_all,
                "now": default_tag,
            }),
        );
        for tag in &tags {
            if let Some(info) = self.proxy_info_json(tag) {
                proxies.insert(tag.clone(), info);
            }
        }
        json!({"proxies": proxies})
    }

    /// proxies.go delay query: `timeout` (ms, required) and
    /// `url` (default the generate_204 link). The panel's url
    /// is used as given — panels commonly configure an http://
    /// test url to skip the TLS handshake, and silently
    /// rewriting it to https made probes slower and fail on
    /// nodes that pass plain HTTP fine.
    fn delay_params(request: &Request) -> Option<(String, u64)> {
        let timeout_ms: u64 = request.query.get("timeout").and_then(|v| v.parse().ok())?;
        let url = request
            .query
            .get("url")
            .filter(|u| !u.is_empty())
            .cloned()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        Some((url, timeout_ms))
    }

    /// proxies.go getGroupDelay: probe every member, respond
    /// with the member -> delay map (reachable members only).
    async fn handle_group_delay(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        name: &str,
    ) {
        let Some((url, timeout_ms)) = Self::delay_params(request) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        match self
            .group_delay_check(name, &url, Duration::from_millis(timeout_ms))
            .await
        {
            Ok(delays) => {
                self.respond_json(stream, api, 200, json!(delays)).await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    async fn handle_proxy(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // Tags may contain '/' (percent-encoded in the request,
        // decoded with the path): prefer a whole-rest known tag,
        // then a known tag before a trailing /delay, over
        // splitting at the first '/'.
        let (name, sub) = if self.outbound_type_name(rest).is_some() {
            (rest, None)
        } else if let Some(name) = rest
            .strip_suffix("/delay")
            .filter(|name| self.outbound_type_name(name).is_some())
        {
            (name, Some("delay"))
        } else {
            match rest.split_once('/') {
                Some((name, sub)) => (name, Some(sub)),
                None => (rest, None),
            }
        };
        if self.outbound_type_name(name).is_none() {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let info = self.proxy_info_json(name).unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, info).await;
            }
            ("PUT", None) => {
                // proxies.go updateProxy.
                let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                if !matches!(self.kind_clone(name), Some(OutboundKind::Selector { .. })) {
                    self.respond_error(stream, api, 400, "Must be a Selector")
                        .await;
                    return;
                }
                let member = body.get("name").and_then(Value::as_str).unwrap_or("");
                match self.select(name, member) {
                    Ok(()) => {
                        self.respond(stream, api, 204, "text/plain", b"", "").await;
                    }
                    Err(_) => {
                        self.respond_error(stream, api, 400, "Selector update error: not found")
                            .await;
                    }
                }
            }
            ("GET", Some("delay")) => {
                // proxies.go getProxyDelay.
                let Some((url, timeout_ms)) = Self::delay_params(request) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                let started = Instant::now();
                match self
                    .probe_timeout(name, &url, Duration::from_millis(timeout_ms))
                    .await
                {
                    Ok(delay) => {
                        self.manual_delays
                            .lock()
                            .unwrap()
                            .entry("__clash__".to_string())
                            .or_default()
                            .insert(name.to_string(), delay);
                        self.respond_json(stream, api, 200, json!({"delay": delay}))
                            .await;
                    }
                    Err(error) => {
                        // A failed probe must not leave a stale
                        // success in history: panels render the
                        // node alive with the old delay.
                        self.log(
                            LogLevel::Warn,
                            format!(
                                "urltest probe failed {} {}",
                                crate::urltest::member_descriptor(self, name),
                                crate::urltest::probe_error_summary(&error.to_string())
                            ),
                        );
                        if let Some(entry) = self.manual_delays.lock().unwrap().get_mut("__clash__")
                        {
                            entry.remove(name);
                        }
                        if started.elapsed() >= Duration::from_millis(timeout_ms) {
                            self.respond_error(stream, api, 504, "Timeout").await;
                        } else {
                            self.respond_error(stream, api, 503, &error.to_string())
                                .await;
                        }
                    }
                }
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    /// Last known delay for a node from any source: manual
    /// checks, urltest/loadbalance groups, provider health.
    fn known_delay(&self, tag: &str) -> Option<u16> {
        if let Some(delay) = self
            .manual_delays
            .lock()
            .unwrap()
            .values()
            .find_map(|group| group.get(tag).copied())
        {
            return Some(delay);
        }
        for outbound in &self.options.outbounds {
            if let Some(delay) = self
                .urltest_latencies(&outbound.tag)
                .get(tag)
                .copied()
                .or_else(|| self.loadbalance_latencies(&outbound.tag).get(tag).copied())
            {
                return Some(delay);
            }
        }
        for provider in &self.options.providers {
            if let Some(delay) = self.provider_health(&provider.tag).get(tag).copied() {
                return Some(delay);
            }
        }
        None
    }

    fn rules_json(&self) -> Value {
        // rules.go getRules shape. Panels key rendering/filtering
        // on clash rule type names; the previous lowercase
        // "default"/"logical" types rendered as a blank rules
        // page. Derive the dominant condition's clash type.
        fn clash_type(c: &option::Conditions) -> (&'static str, String) {
            let join = |v: &[String]| v.join(",");
            if !c.rule_set.is_empty() {
                ("RuleSet", join(&c.rule_set))
            } else if !c.domain_suffix.is_empty() {
                ("DomainSuffix", join(&c.domain_suffix))
            } else if !c.domain.is_empty() {
                ("Domain", join(&c.domain))
            } else if !c.domain_keyword.is_empty() {
                ("DomainKeyword", join(&c.domain_keyword))
            } else if !c.domain_regex.is_empty() {
                ("DomainRegex", join(&c.domain_regex))
            } else if !c.ip_cidr.is_empty() {
                ("IPCIDR", join(&c.ip_cidr))
            } else if !c.source_ip_cidr.is_empty() {
                ("SrcIPCIDR", join(&c.source_ip_cidr))
            } else if !c.port.is_empty() || !c.port_range.is_empty() {
                let mut parts: Vec<String> = c.port.iter().map(u16::to_string).collect();
                parts.extend(c.port_range.iter().cloned());
                ("DstPort", parts.join(","))
            } else if !c.source_port.is_empty() || !c.source_port_range.is_empty() {
                let mut parts: Vec<String> = c.source_port.iter().map(u16::to_string).collect();
                parts.extend(c.source_port_range.iter().cloned());
                ("SrcPort", parts.join(","))
            } else if !c.process_name.is_empty() {
                ("ProcessName", join(&c.process_name))
            } else if !c.package_name.is_empty() {
                ("PackageName", join(&c.package_name))
            } else if !c.protocol.is_empty() {
                ("Protocol", join(&c.protocol))
            } else if !c.network.is_empty() {
                ("Network", join(&c.network))
            } else if !c.inbound.is_empty() {
                ("InName", join(&c.inbound))
            } else if !c.clash_mode.is_empty() {
                ("ClashMode", join(&c.clash_mode))
            } else {
                ("Match", summarize_conditions(c))
            }
        }
        // experimental/clashapi/rules.go getRules: DNS rules
        // first, then route rules.
        let mut rules: Vec<Value> = self
            .options
            .dns
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let (type_name, payload) = match rule {
                    option::DnsRule::Default { conditions, .. } => clash_type(conditions),
                    option::DnsRule::Logical { mode, .. } => (
                        if mode.eq_ignore_ascii_case("or") {
                            "OR"
                        } else {
                            "AND"
                        },
                        String::new(),
                    ),
                };
                let proxy = match rule.action() {
                    option::DnsAction::Route { server, .. } => {
                        server.clone().unwrap_or_else(|| "route".into())
                    }
                    option::DnsAction::Evaluate { server, .. } => {
                        server.clone().unwrap_or_else(|| "evaluate".into())
                    }
                    option::DnsAction::Respond => "respond".into(),
                    option::DnsAction::RouteOptions { .. } => "route-options".into(),
                    option::DnsAction::Reject { .. } => "reject".into(),
                    option::DnsAction::Predefined { .. } => "predefined".into(),
                };
                let disabled = self.dns_rule_disabled(index);
                json!({
                    "type": type_name,
                    "payload": payload,
                    "proxy": proxy,
                    "size": -1,
                    "disabled": disabled,
                    "uuid": self.dns_rule_uuids.get(index).cloned().unwrap_or_default(),
                    "extra": {"disabled": disabled, "hitCount": 0, "hitAt": ""},
                })
            })
            .collect();
        rules.extend(
            self.options
                .route
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| {
                    let (type_name, payload) = match rule {
                        option::Rule::Default { conditions, .. } => clash_type(conditions),
                        option::Rule::Logical { mode, rules, .. } => {
                            let inner = rules
                                .iter()
                                .map(|r| match r {
                                    option::Rule::Default { conditions, .. } => {
                                        let (t, p) = clash_type(conditions);
                                        format!("{t},{p}")
                                    }
                                    option::Rule::Logical { .. } => "logical".to_string(),
                                })
                                .collect::<Vec<_>>()
                                .join("),(");
                            (
                                if mode.eq_ignore_ascii_case("or") {
                                    "OR"
                                } else {
                                    "AND"
                                },
                                format!("(({inner}))"),
                            )
                        }
                    };
                    let proxy = match rule.action() {
                        option::RuleAction::Route { outbound, .. } => outbound.clone(),
                        option::RuleAction::Bypass { outbound, .. } => {
                            outbound.clone().unwrap_or_else(|| "bypass".into())
                        }
                        option::RuleAction::RouteOptions { .. } => "route-options".into(),
                        option::RuleAction::Sniff { .. } => "sniff".into(),
                        option::RuleAction::SniffOverrideDestination => {
                            "sniff-override-destination".into()
                        }
                        option::RuleAction::Reject { .. } => "reject".into(),
                        option::RuleAction::HijackDns => "hijack-dns".into(),
                        option::RuleAction::Resolve { .. } => "resolve".into(),
                    };
                    // experimental/clashapi/rules.go Rule{Disabled,UUID}
                    // plus the panel "extra" shape.
                    let disabled = self.rule_disabled(index);
                    json!({
                        "type": type_name,
                        "payload": payload,
                        "proxy": proxy,
                        "size": -1,
                        "disabled": disabled,
                        "uuid": self.rule_uuids.get(index).cloned().unwrap_or_default(),
                        "extra": {"disabled": disabled, "hitCount": 0, "hitAt": ""},
                    })
                }),
        );
        // Default outbound is always present upstream
        // (adapter/outbound/manager.go Initialize).
        rules.push(json!({
            "type": "Match",
            "payload": "",
            "proxy": self.default_outbound_tag(),
            "size": -1,
            "extra": {"disabled": false, "hitCount": 0, "hitAt": ""},
        }));
        json!({"rules": rules})
    }

    /// /providers/rules: rule-sets as clash rule providers
    /// (panels fetch this on the rules page; a 404 blanked it).
    fn rule_providers_json(&self) -> Value {
        let mut providers = Map::new();
        for set in &self.options.route.rule_sets {
            let (vehicle, behavior, format) = match &set.kind {
                option::RuleSetKind::Remote { format, .. } => {
                    ("HTTP", "classical", format.as_str())
                }
                option::RuleSetKind::Local { format, .. } => ("File", "classical", format.as_str()),
                option::RuleSetKind::Inline { .. } => ("Compatible", "classical", "source"),
            };
            for tag in &set.tags {
                let updated = self
                    .rule_set_last_updated(tag)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                providers.insert(
                    tag.clone(),
                    json!({
                        "name": tag,
                        "type": "Rule",
                        "vehicleType": vehicle,
                        "behavior": behavior,
                        "format": format,
                        "ruleCount": self.rule_set_rule_count(tag),
                        "updatedAt": jiff::Timestamp::from_second(updated)
                            .map(|t| t.to_string())
                            .unwrap_or_default(),
                    }),
                );
            }
        }
        json!({"providers": providers})
    }

    async fn handle_rule_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        let name = rest.split('/').next().unwrap_or_default();
        let exists = self
            .options
            .route
            .rule_sets
            .iter()
            .any(|s| s.tags.iter().any(|t| t == name));
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match request.method.as_str() {
            "GET" => {
                let value = self
                    .rule_providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            "PUT" => match self.refresh_rule_set(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    /// GET /dns/query?name=&type= (clash dns.go shape).
    async fn handle_dns_query(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        let Some(name) = request.query.get("name").filter(|n| !n.is_empty()) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let qtype = match request
            .query
            .get("type")
            .map(|t| t.to_ascii_uppercase())
            .as_deref()
        {
            Some("AAAA") => 28,
            Some("CNAME") => 5,
            Some("MX") => 15,
            Some("TXT") => 16,
            Some("NS") => 2,
            Some("SOA") => 6,
            Some("SRV") => 33,
            Some("HTTPS") => 65,
            Some(other) => other.parse().unwrap_or(1),
            None => 1,
        };
        let query = crate::dns::Message::query(0, name, qtype);
        match self.dns_exchange(&query, "").await {
            Ok(response) => {
                let answers: Vec<Value> = response
                    .answers
                    .iter()
                    .map(|record| {
                        let data = match record.ip() {
                            Some(ip) => ip.to_string(),
                            None => record
                                .rdata
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>(),
                        };
                        json!({
                            "name": record.name,
                            "type": record.rtype,
                            "TTL": record.ttl,
                            "data": data,
                        })
                    })
                    .collect();
                self.respond_json(
                    stream,
                    api,
                    200,
                    json!({
                        "Status": response.flags & 0x000f,
                        "TC": response.flags & 0x0200 != 0,
                        "RD": response.flags & 0x0100 != 0,
                        "RA": response.flags & 0x0080 != 0,
                        "AD": false,
                        "CD": false,
                        "Question": [{"Name": name, "type": qtype}],
                        "Answer": answers,
                    }),
                )
                .await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    fn connections_json(&self) -> Value {
        // connections.go connectionsSnapshot shape (subset fields).
        let (up, down) = self.traffic_totals();
        let connections: Vec<Value> = self
            .connections
            .lock()
            .unwrap()
            .values()
            .map(|info| {
                json!({
                    "id": info.id,
                    "metadata": {
                        "network": info.network,
                        "type": info.inbound,
                        "sourceIP": info.source.as_deref().and_then(|s| s.rsplit_once(':').map(|(ip, _)| ip.to_string())).unwrap_or_default(),
                        "sourcePort": info.source.as_deref().and_then(|s| s.rsplit_once(':').map(|(_, port)| port.to_string())).unwrap_or_default(),
                        "destinationIP": if info.host.parse::<std::net::IpAddr>().is_ok() { info.host.clone() } else { String::new() },
                        "destinationPort": info.destination_port.to_string(),
                        "inboundIP": "",
                        "inboundPort": "",
                        "inboundName": info.inbound,
                        "inboundUser": "",
                        "host": info.host,
                        "dnsMode": "normal",
                        "uid": 0,
                        "process": "",
                        "processPath": "",
                        "remoteDestination": "",
                        "dscp": 0,
                        "sniffHost": "",
                    },
                    "upload": info.upload.load(Ordering::Relaxed),
                    "download": info.download.load(Ordering::Relaxed),
                    "start": jiff::Timestamp::from_second(info.start_unix as i64).map(|t| t.to_string()).unwrap_or_default(),
                    "chains": [info.outbound],
                    "rule": "",
                    "rulePayload": "",
                })
            })
            .collect();
        json!({
            "downloadTotal": down,
            "uploadTotal": up,
            "connections": connections,
            "memory": 0,
        })
    }

    fn providers_json(&self) -> Value {
        // providers.go getProviders shape (panel subset).
        let mut providers = Map::new();
        for provider in &self.options.providers {
            let (vehicle, updated_at) = match &provider.kind {
                option::ProviderKind::Remote { .. } => ("HTTP", 0u64),
                option::ProviderKind::Local { .. } => ("File", 0),
                option::ProviderKind::Inline { .. } => ("Compatible", 0),
            };
            let members = self.group_members(&provider.tag);
            let proxies: Vec<Value> = members
                .iter()
                .filter_map(|tag| self.proxy_info_json(tag))
                .collect();
            providers.insert(
                provider.tag.clone(),
                json!({
                    "name": provider.tag,
                    "type": "Proxy",
                    "vehicleType": vehicle,
                    "updatedAt": jiff::Timestamp::from_second(updated_at as i64).map(|t| t.to_string()).unwrap_or_default(),
                    "proxies": proxies,
                    "testUrl": "",
                    "expectedStatus": "",
                }),
            );
        }
        json!({"providers": providers})
    }

    async fn handle_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        let (name, sub) = match rest.split_once('/') {
            Some((name, sub)) => (name, Some(sub)),
            None => (rest, None),
        };
        let exists = self.options.providers.iter().any(|p| p.tag == name);
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let value = self
                    .providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            ("PUT", None) => match self.refresh_provider(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            ("GET", Some("healthcheck")) => {
                self.respond(stream, api, 204, "text/plain", b"", "").await;
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    async fn stream_traffic(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go traffic(): one {"up":n,"down":n} per second
        // with per-second deltas, websocket when upgraded.
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        let (mut last_up, mut last_down) = self.traffic_totals();
        loop {
            let (up, down) = self.traffic_totals();
            let line = format!(
                "{{\"up\":{},\"down\":{}}}",
                up.saturating_sub(last_up),
                down.saturating_sub(last_down)
            );
            last_up = up;
            last_down = down;
            let payload = if websocket {
                websocket_frame(line.as_bytes())
            } else {
                format!("{line}\n").into_bytes()
            };
            if stream.write_all(&payload).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn stream_logs(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        // server.go getLogs(): ?level= defaults to info, invalid
        // level is 400; lines are {"type":level,"payload":msg}.
        let level_text = request
            .query
            .get("level")
            .map(String::as_str)
            .unwrap_or("info");
        let Some(level) = LogLevel::parse(level_text) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let websocket = self.websocket_upgrade(stream, api, request).await;
        if !websocket {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{}\r\n",
                self.cors_headers(api)
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
        }
        // Observable subscription is live-only upstream: entries
        // from before this subscription are not replayed.
        let mut sent = self.logger.entries_since(level, 0).len();
        loop {
            let entries = self.logger.entries_since(level, 0);
            if entries.len() < sent {
                sent = 0;
            }
            for entry in &entries[sent..] {
                let line =
                    json!({"type": entry.level.name(), "payload": entry.message}).to_string();
                let payload = if websocket {
                    websocket_frame(line.as_bytes())
                } else {
                    format!("{line}\n").into_bytes()
                };
                if stream.write_all(&payload).await.is_err() {
                    return;
                }
            }
            sent = entries.len();
            if stream.flush().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn serve_external_ui(
        &self,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        rest: &str,
    ) {
        let Some(dir) = &api.external_ui else {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        };
        let rel = if rest.is_empty() { "index.html" } else { rest };
        // Path traversal guard: reject parent segments, absolute
        // paths (Path::join would replace the UI root) and
        // backslashes; the canonical check below also stops
        // symlink escapes. The request path is already
        // percent-decoded, so %2e%2e lands here as "..".
        if rel.starts_with('/') || rel.contains('\\') || rel.split('/').any(|part| part == "..") {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        let root = std::path::Path::new(dir);
        let index = root.join("index.html");
        let path = root.join(rel);
        let path = if path.is_dir() {
            path.join("index.html")
        } else {
            path
        };
        let resolved = match (std::fs::canonicalize(root), std::fs::canonicalize(&path)) {
            (Ok(root_real), Ok(path_real)) if path_real.starts_with(&root_real) => Some(path_real),
            _ => None,
        };
        if let Some(path) = resolved {
            if let Ok(body) = std::fs::read(&path) {
                let content_type = match path.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") | Some("mjs") => "text/javascript",
                    Some("css") => "text/css",
                    Some("json") => "application/json",
                    Some("png") => "image/png",
                    Some("jpg") | Some("jpeg") => "image/jpeg",
                    Some("gif") => "image/gif",
                    Some("svg") => "image/svg+xml",
                    Some("ico") => "image/x-icon",
                    Some("webp") => "image/webp",
                    Some("woff") => "font/woff",
                    Some("woff2") => "font/woff2",
                    Some("ttf") => "font/ttf",
                    Some("map") => "application/json",
                    Some("txt") => "text/plain; charset=utf-8",
                    Some("wasm") => "application/wasm",
                    _ => "application/octet-stream",
                };
                // index.html must revalidate so a re-downloaded UI
                // is picked up; hashed assets may cache.
                let extra = if content_type.starts_with("text/html") {
                    "Cache-Control: no-cache\r\n"
                } else {
                    ""
                };
                self.respond(stream, api, 200, content_type, &body, extra)
                    .await;
                return;
            }
        }
        if !index.is_file() {
            // Not downloaded yet (or the download failed): the API
            // keeps serving and startup was never blocked; say so
            // explicitly instead of a bare 404.
            let body = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>external UI</title></head><body><h1>External UI not ready</h1><p>The web UI is still downloading in the background, or its download failed. Check the core log, then reload this page.</p></body></html>";
            self.respond(
                stream,
                api,
                503,
                "text/html; charset=utf-8",
                body,
                "Cache-Control: no-store\r\nRetry-After: 5\r\n",
            )
            .await;
            return;
        }
        // SPA fallback: an extensionless route is a client-side
        // route, serve the app shell. Missing assets (with an
        // extension) stay a real 404.
        let last = rel.rsplit('/').next().unwrap_or(rel);
        if !last.contains('.') {
            if let Ok(body) = std::fs::read(&index) {
                self.respond(
                    stream,
                    api,
                    200,
                    "text/html; charset=utf-8",
                    &body,
                    "Cache-Control: no-cache\r\n",
                )
                .await;
                return;
            }
        }
        self.respond_error(stream, api, 404, "Resource not found")
            .await;
    }
}

/// option/experimental.go default external UI download URL.
const DEFAULT_EXTERNAL_UI_URL: &str = "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip";

fn external_ui_has_content(dir: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.is_ok_and(|entry| {
                !matches!(
                    entry.file_name().to_str(),
                    Some(".etag") | Some(".external-ui-url")
                )
            })
        })
    })
}

/// Download when the directory is missing/empty (upstream), or
/// when a managed directory was fetched from a different URL.
fn external_ui_needs_download(dir: &str, url: &str) -> bool {
    if !external_ui_has_content(dir) {
        return true;
    }
    match std::fs::read_to_string(std::path::Path::new(dir).join(".external-ui-url")) {
        Ok(previous) => previous.trim() != url,
        Err(_) => false,
    }
}

fn summarize_conditions(conditions: &option::Conditions) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut push = |name: &str, values: &[String]| {
        if !values.is_empty() {
            parts.push(format!("{name}={}", values.join(",")));
        }
    };
    push("inbound", &conditions.inbound);
    push("network", &conditions.network);
    push("domain", &conditions.domain);
    push("domain_suffix", &conditions.domain_suffix);
    push("domain_keyword", &conditions.domain_keyword);
    push("domain_regex", &conditions.domain_regex);
    push("ip_cidr", &conditions.ip_cidr);
    push("source_ip_cidr", &conditions.source_ip_cidr);
    push("clash_mode", &conditions.clash_mode);
    push("rule_set", &conditions.rule_set);
    if !conditions.port.is_empty() {
        parts.push(format!(
            "port={}",
            conditions
                .port
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if conditions.invert {
        parts.push("invert".into());
    }
    parts.join(" ")
}

// ---- experimental.v2ray_api StatsService (gRPC h2c) ----
//
// experimental/v2rayapi: v2ray.core.app.stats.command
// StatsService GetStats/QueryStats/GetSysStats. Counter names
// follow v2ray: inbound>>>tag>>>traffic>>>uplink|downlink,
// outbound>>>tag>>>traffic>>>..., user>>>name>>>traffic>>>...

fn proto_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn proto_string(out: &mut Vec<u8>, field: u64, value: &str) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn proto_int64(out: &mut Vec<u8>, field: u64, value: i64) {
    proto_varint(out, field << 3);
    proto_varint(out, value as u64);
}

fn proto_message(out: &mut Vec<u8>, field: u64, body: &[u8]) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Parse a protobuf message into (field, wire, value bytes /
/// varint) tuples; enough for the stats requests.
fn proto_fields(body: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
    fn read_varint(body: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *body.get(*pos)?;
            *pos += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(tag) = read_varint(body, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        match tag & 7 {
            0 => {
                let Some(value) = read_varint(body, &mut pos) else {
                    break;
                };
                out.push((field, 0, value.to_be_bytes().to_vec()));
            }
            2 => {
                let Some(len) = read_varint(body, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > body.len() {
                    break;
                }
                out.push((field, 2, body[pos..pos + len].to_vec()));
                pos += len;
            }
            5 => {
                if pos + 4 > body.len() {
                    break;
                }
                out.push((field, 5, body[pos..pos + 4].to_vec()));
                pos += 4;
            }
            1 => {
                if pos + 8 > body.len() {
                    break;
                }
                out.push((field, 1, body[pos..pos + 8].to_vec()));
                pos += 8;
            }
            _ => break,
        }
    }
    out
}

fn stat_message(name: &str, value: i64) -> Vec<u8> {
    let mut stat = Vec::new();
    proto_string(&mut stat, 1, name);
    proto_int64(&mut stat, 2, value);
    stat
}

impl Engine {
    pub(crate) fn stat_counter(&self, name: &str) -> Arc<AtomicU64> {
        self.stats_counters
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone()
    }

    fn stats_snapshot(&self, reset: bool) -> Vec<(String, i64)> {
        let counters = self.stats_counters.lock().unwrap();
        let mut out: Vec<(String, i64)> = counters
            .iter()
            .map(|(name, counter)| {
                let value = if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                };
                (name.clone(), value as i64)
            })
            .collect();
        out.sort();
        out
    }

    async fn start_v2ray_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return Ok(());
        };
        let Some(listen) = &api.listen else {
            return Ok(());
        };
        let listener = common::bind_tcp_listener_str(listen)
            .await
            .map_err(|e| msg(format!("v2ray_api listen {listen}: {e}")))?;
        self.service_addrs
            .lock()
            .unwrap()
            .insert("v2ray_api".to_string(), listener.local_addr().unwrap());
        let engine = self.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let engine = engine.clone();
                tokio::spawn(async move {
                    let _ = engine.serve_v2ray_api_conn(tcp).await;
                });
            }
        });
        Ok(())
    }

    async fn serve_v2ray_api_conn(self: &Arc<Self>, tcp: TcpStream) -> Result<(), CoreError> {
        let mut connection = h2::server::handshake(tcp)
            .await
            .map_err(|e| msg(format!("v2ray_api h2: {e}")))?;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) =
                request.map_err(|e| msg(format!("v2ray_api accept: {e}")))?;
            let path = request.uri().path().to_string();
            let mut body = request.into_body();
            let mut raw = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| msg(format!("v2ray_api body: {e}")))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                raw.extend_from_slice(&chunk);
            }
            // gRPC frame: compressed flag + length + message.
            let message: &[u8] = if raw.len() >= 5 {
                let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
                &raw[5..(5 + len).min(raw.len())]
            } else {
                &[]
            };
            let (status, payload) = self.v2ray_api_dispatch(&path, message);
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond
                .send_response(response, false)
                .map_err(|e| msg(format!("v2ray_api respond: {e}")))?;
            if let Some(payload) = payload {
                let mut frame = vec![0u8];
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload);
                let _ = send.send_data(bytes::Bytes::from(frame), false);
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", status.to_string().parse().unwrap());
            let _ = send.send_trailers(trailers);
        }
        Ok(())
    }

    fn v2ray_api_dispatch(&self, path: &str, message: &[u8]) -> (u32, Option<Vec<u8>>) {
        let fields = proto_fields(message);
        let get_string = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 2)
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default()
        };
        let get_bool = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 0)
                .is_some_and(|(_, _, v)| v.iter().any(|b| *b != 0))
        };
        match path {
            "/v2ray.core.app.stats.command.StatsService/GetStats" => {
                let name = get_string(1);
                let reset = get_bool(2);
                let counter = self.stat_counter(&name);
                let value = if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                };
                let mut out = Vec::new();
                proto_message(&mut out, 1, &stat_message(&name, value as i64));
                (0, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                let pattern = get_string(1);
                let reset = get_bool(2);
                let regexp = get_bool(3);
                let matcher = if regexp {
                    regex::Regex::new(&pattern).ok()
                } else {
                    None
                };
                let mut out = Vec::new();
                for (name, value) in self.stats_snapshot(reset) {
                    let matched = match &matcher {
                        Some(regex) => regex.is_match(&name),
                        None => pattern.is_empty() || name.contains(&pattern),
                    };
                    if matched {
                        proto_message(&mut out, 1, &stat_message(&name, value));
                    }
                }
                (0, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
                let mut out = Vec::new();
                // NumGoroutine/NumGC/Alloc/... are Go runtime
                // figures; report uptime and zeros elsewhere.
                proto_int64(
                    &mut out,
                    10,
                    unix_now().saturating_sub(self.started_at) as i64,
                );
                (0, Some(out))
            }
            _ => (12, None), // UNIMPLEMENTED
        }
    }
}

#[cfg(test)]
mod ntp_tests {
    use super::*;

    fn response(rec_unix_secs: i64, xmt_unix_secs: i64) -> [u8; 48] {
        let mut packet = [0u8; 48];
        // Deliberately invalid per RFC 5905 (LI=3, mode=3,
        // stratum=0 kiss-of-death): upstream accepts it.
        packet[0] = 0b11_100_011;
        packet[1] = 0;
        for (at, secs) in [(32, rec_unix_secs), (40, xmt_unix_secs)] {
            let ntp_secs = (secs + 2_208_988_800) as u32;
            packet[at..at + 4].copy_from_slice(&ntp_secs.to_be_bytes());
        }
        packet
    }

    #[test]
    fn request_header_and_transmit() {
        let packet = ntp_request_with_transmit([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(packet[0], 0b11_100_011);
        assert_eq!(&packet[40..48], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(packet[1..40].iter().all(|b| *b == 0));
    }

    #[test]
    fn offset_formula_no_validation() {
        // Sent at unix 1000, received at 1002 (2s RTT); server
        // received at 1011 and transmitted at 1011 (server
        // clock 10s ahead, no server processing time):
        // offset = ((1011-1000) + (1011-1002)) / 2 = 10s.
        let sent = UNIX_EPOCH + Duration::from_secs(1000);
        let received = UNIX_EPOCH + Duration::from_secs(1002);
        let offset = ntp_clock_offset_nanos(&response(1011, 1011), sent, received).unwrap();
        assert_eq!(offset, 10_000_000_000);
        // Short packet is the only rejection.
        assert!(ntp_clock_offset_nanos(&[0u8; 47], sent, received).is_err());
    }

    #[test]
    fn detour_resolve_locally_rule() {
        assert!(ntp_detour_resolves_locally("time.apple.com", Some("local")));
        assert!(!ntp_detour_resolves_locally("time.apple.com", None));
        assert!(!ntp_detour_resolves_locally("time.apple.com", Some("")));
        assert!(!ntp_detour_resolves_locally("127.0.0.1", Some("local")));
    }

    #[test]
    fn ticker_grid_collapses_missed_ticks() {
        let interval = Duration::from_secs(10);
        // Sync for tick 1 finished at 15s: next is tick 2 (20s).
        assert_eq!(ntp_next_tick(1, Duration::from_secs(15), interval), 2);
        // Finished at 25s: tick 2 already due, fires now.
        assert_eq!(ntp_next_tick(1, Duration::from_secs(25), interval), 2);
        // Finished at 35s: ticks 2 and 3 missed, collapse to
        // one immediate sync (tick 3), then tick 4 at 40s.
        assert_eq!(ntp_next_tick(1, Duration::from_secs(35), interval), 3);
        assert_eq!(ntp_next_tick(3, Duration::from_secs(35), interval), 4);
    }
}
