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
//! - Cache file is the official bbolt layout (inline
//!   buckets included); a cache.db written by the
//!   official kernel is readable here and vice versa.
//!   Reads are mmap/on-demand snapshot page reads and
//!   commits are copy-on-write write transactions that
//!   load and write only dirty node paths, through the
//!   lifetime-locked handle (flock on unix, LockFileEx on
//!   windows; mmap + msync ordering on unix) — see
//!   crate::bbolt_db for the engine and its stated
//!   deviations (synced freelist, 4096 fresh page size,
//!   existing page size preserved). A pre-bbolt JSON
//!   cache.db from this kernel is migrated into the
//!   bucket shape.
//!   store_rdrc is its own channel (rdrc2 bucket,
//!   rdrc_timeout, deprecated warning); the only upstream
//!   consumer is the DNS response-checker path
//!   (dns/client.go LoadRDRC/SaveRDRCAsync), which this
//!   kernel does not have, so entries are stored/cleaned
//!   but never consulted.
//! - Clash API: websocket upgrade for /traffic, /logs,
//!   /connections and /memory (panels connect over ws with
//!   ?token= auth), plain HTTP streaming otherwise.
//!   /script and /profile/tracing replicate the upstream
//!   stubs (400 not implemented / 204 / 404). PUT /gc and
//!   /debug/pprof are unreachable upstream too
//!   (setupMetaAPI mounts them on a discarded router), so
//!   they 404 here as well. PUT /configs reload
//!   (clashapi/reload.go) mounts only when the host installs
//!   a ConfigChecker (CLI `run`, cmd_run.go create): body
//!   capped at 64KiB, path/payload rejected, check failure
//!   400, success 204 then the run loop reloads like SIGHUP.
//!   Without a checker (libbox embed) it answers 405, as
//!   upstream. Clash shapes follow reF1nd-testing
//!   experimental/clashapi: /group under "proxies" with
//!   non-group 404, provider vehicleType Remote/Local/Inline
//!   (constant/provider.go), single-node provider
//!   healthcheck, inline/local provider and rule-provider
//!   updates 204 with remote rule failure 500, delay http://
//!   url discarded and fixed failure text, /dns/query
//!   dns.go shape. Panel-compat extras reF1nd does not emit
//!   (alive/extra/testUrl) are kept with truthful values.
//! - External UI (experimental/clashapi/server.go +
//!   server_resources.go): checkAndDownload runs
//!   synchronously before the listener binds (download
//!   failure only logs, as upstream), update interval
//!   clamps to >= 1h, etag/lastUpdated/urlHash persist in
//!   cache_file when enabled (`.etag`/`.external-ui-url`
//!   markers remain as the no-cache fallback), and
//!   external_ui_http_client + external_ui_download_detour
//!   together fail startup with the upstream text. The
//!   synchronous startup download has no default timeout,
//!   matching upstream (residual, deliberately not
//!   deviated): a hung UI host stalls clash_api startup
//!   unless the config sets the opt-in
//!   external_ui_download_timeout. The POST /upgrade/ui
//!   handler wait is separately bounded (60s).
//! - experimental.debug: listen serves /debug/gc,
//!   /debug/memory and /debug/pprof. pprof heap/allocs/
//!   goroutine/threadcreate/block/mutex answer
//!   approximations in pprof protobuf (debug=1: legacy
//!   text) built from process figures — no allocation
//!   sites or goroutine stacks exist in this Rust kernel,
//!   and the profile comment says so; CPU profile and
//!   trace answer 501 explicitly. The Go runtime knobs
//!   get stated approximations (memory_limit/gc_percent:
//!   RSS watchdog + malloc_trim; max_threads: watchdog
//!   warning; max_stack: RLIMIT_STACK; panic_on_fault/
//!   trace_back: panic hook + RUST_BACKTRACE), never
//!   claimed equivalent. oom_killer presence fails
//!   startup (upstream text).
//! - experimental.observability: full HTTP surface under
//!   clash_api /observability/v1. Memory/goroutine figures
//!   are process equivalents (RSS, OS thread count), not Go
//!   runtime stats. Closed-connection retention defaults
//!   (1000, no TTL) match trafficcontrol; observability
//!   overrides limit/TTL as upstream.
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
//!   `time_now()` (upstream TimeService.TimeFunc) and fed
//!   into the consumers upstream wires via
//!   `ntp.TimeFuncFromContext` through this engine's
//!   `runtime::EngineScope` (per-box, as upstream; consumers
//!   resolve the scope of the engine whose work is running,
//!   spawned tasks inherit it via `runtime::spawn_scoped`):
//!   TLS certificate
//!   validity (rustls verifier + hand-written tls13 +
//!   BoringSSL verify param), REALITY client/server
//!   timestamps, vmess auth timestamps, shadowsocks-2022
//!   TCP/UDP timestamps, urltest. IKEv2 is PSK-only here (no
//!   cert validity check to feed); MASQUE/naive/ccm/ocm TLS
//!   goes through the same verifier. There is no pause
//!   manager in this kernel, so the
//!   upstream pause/wake re-sync (service/pause RegisterTicker)
//!   does not happen; the ticker simply resumes after wake.

use crate::ServiceManager;
use common::OutboundKind;
use common::{msg, BoxStream, CoreError, LogLevel, Logger, Target};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod cache_dns;
mod cache_fakeip;
mod cache_fakeip_lease;
mod cache_flush;
mod cache_helpers;
mod cache_open;
mod cache_store;
mod cache_types;
mod clash_external_ui;
mod clash_handle;
mod clash_http;
mod clash_obs_handle;
mod clash_obs_metrics;
mod clash_providers_stream;
mod clash_proxies;
mod clash_rules_dns;
mod counting;
mod engine_accessors;
mod engine_connections;
mod engine_ntp;
mod engine_start_services;
mod ntp_helpers;
mod obs_helpers;
mod observability_engine;
mod observability_state;
mod pprof;
mod process_figures;
mod resource_sampler;
mod rule_string;
mod types;
mod v2ray;
mod v2ray_proto;

pub(crate) use adapter::ConnectionInfo;
#[allow(unused_imports)]
pub use cache_dns::*;
#[allow(unused_imports)]
pub use cache_fakeip::*;
#[allow(unused_imports)]
pub use cache_fakeip_lease::*;
#[allow(unused_imports)]
pub use cache_flush::*;
#[allow(unused_imports)]
pub use cache_helpers::*;
#[allow(unused_imports)]
pub use cache_open::*;
#[allow(unused_imports)]
pub use cache_store::*;
#[allow(unused_imports)]
pub use cache_types::*;
#[allow(unused_imports)]
pub use clash_external_ui::*;
#[allow(unused_imports)]
pub use clash_handle::*;
#[allow(unused_imports)]
pub use clash_http::*;
#[allow(unused_imports)]
pub use clash_obs_handle::*;
#[allow(unused_imports)]
pub use clash_obs_metrics::*;
#[allow(unused_imports)]
pub use clash_providers_stream::*;
#[allow(unused_imports)]
pub use clash_proxies::*;
#[allow(unused_imports)]
pub use clash_rules_dns::*;
#[allow(unused_imports)]
pub use counting::*;
#[allow(unused_imports)]
pub use engine_accessors::*;
#[allow(unused_imports)]
pub use engine_connections::*;
#[allow(unused_imports)]
pub use engine_ntp::*;
#[allow(unused_imports)]
pub use engine_start_services::*;
#[allow(unused_imports)]
pub use ntp_helpers::*;
#[allow(unused_imports)]
pub use obs_helpers::*;
#[allow(unused_imports)]
pub use observability_engine::*;
#[allow(unused_imports)]
pub use observability_state::*;
#[allow(unused_imports)]
pub use pprof::*;
#[allow(unused_imports)]
pub use process_figures::*;
#[allow(unused_imports)]
pub use rule_string::*;
#[allow(unused_imports)]
pub use types::*;
#[allow(unused_imports)]
pub use v2ray::*;
#[allow(unused_imports)]
pub use v2ray_proto::*;

#[cfg(test)]
mod experimental_tests;
#[cfg(test)]
mod ntp_tests;
