//! SBR deep processing runtime: MitM TLS interception, HTTP
//! rewrite and Surge-style scripts.
//!
//! Reference (Felixardian/sing-box branch SBR):
//! - `experimental/httpdebug/authority.go` (CA generation: ECDSA
//!   P-256, CN `SBR Root CA <sha256(spki)[:6] hex>`, 3 years,
//!   pathlen 0, certSign+cRLSign; leaf: 12h, single SAN, serverAuth;
//!   platform signer never exports the key — here rcgen's
//!   `RemoteKeyPair` is the equivalent seam, see `MitmSigner`),
//!   `experimental/libbox/ui_capture_signer.go` (Android Keystore
//!   NONEwithECDSA over a SHA-256 digest),
//!   `experimental/libbox/ui_processing.go` (host supplies CA cert
//!   + signer via overrides; `NeedsUIMITMCA`).
//! - `experimental/httpdebug/mitm.go` (SelectTLS: read ClientHello
//!   only, replay unmatched bytes untouched; ALPN gating; upstream
//!   handshake first), `mitm_config.go`/`mitm_hosts.go` (host
//!   allowlist semantics), `proxy.go` (h1/h2 serving, plaintext
//!   HTTP processing), `config.go` (scope: ports default
//!   80/443/8080/8443 for rewrite/scripts, package allowlist).
//! - `experimental/httpdebug/rewrite.go` (request pipeline order:
//!   header rewrite, url rewrite/reject/redirect, map_remote,
//!   body rewrite, request scripts, map_local; response pipeline:
//!   header rewrite, body rewrite, response scripts),
//!   `rewrite_config.go`, `rewrite_match.go`, `rewrite_body.go`,
//!   `rewrite_json.go` (jq body rewrite via pure-Rust jaq),
//!   `content_encoding.go` (gzip/deflate/brotli/zstd decode;
//!   ported), `processing_resources.go` (file/URL resources,
//!   remote script_path, disk cache + update intervals),
//!   `grpc_body.go` (gRPC unary script mode).
//! - `experimental/httpdebug/script.go` (goja runtime, $request/
//!   $response/$done result decoding, $environment/$network/
//!   $notification/$script/console; $network filled from the
//!   engine host environment), `script_http.go` (async
//!   $httpClient: worker threads do IO, callbacks return to the
//!   script thread event loop shared with timers),
//!   `script_storage.go` ($persistentStore), `script_utils.go`
//!   ($utils.ungzip), `script_timers.go`
//!   (setTimeout/setInterval), `script_cron.go` (IANA timezones
//!   via jiff with bundled tzdb + fixed-offset extension),
//!   `script_tasks.go` (event/generic tasks), `script_stream.go`,
//!   `stream.go`/`websocket.go` (TCP chunk and WebSocket
//!   message stream scripts), `processing_manager.go`
//!   (prepare/activate, script storage outlives activation).
//! - `route/sbr_httpdebug.go` (route layer hands routed TCP
//!   connections to the processing engine with a dial closure).
//!
//! JS engine choice: rquickjs (QuickJS) through its synchronous
//! API only (`std` feature; no futures/loader/macro/parallel).
//! Each invocation owns a fresh Runtime+Context on its dedicated
//! script thread, mirroring goja's per-invocation runtime in
//! `script.go`; $httpClient IO still runs on worker threads and
//! callbacks/timers/microtask jobs are drained on the script
//! thread's event loop. QuickJS is a C engine, so building needs
//! a C compiler for the target (the NDK/zig toolchain already
//! used for Android builds) where boa needed rustc alone; in
//! return execution is much faster and the language surface is
//! closer to goja. The QuickJS interrupt handler enforces the
//! script timeout during JS execution, like goja's Interrupt.
//!
//! MitM h3/QUIC interception (`mitm.h3`: quinn server endpoint
//! over the UDP session, h3 requests through the same exchange
//! pipeline; upstream leg reuses the HTTP pipeline h2/h1 rather
//! than SBR's h3 upstream dial), block_quic enforcement (QUIC
//! Initial SNI sniff, matching sessions dropped when h3 is off),
//! and raw-TCP MitM (`mitm.tcp`: non-HTTP ALPN decrypted and
//! pumped through TCP stream scripts) are ported.
//! Deviations / not yet ported (explicit, listed at startup when
//! configured):
//! Surge profile-line rule syntax. Script timeout interrupts
//! JS execution at the deadline (QuickJS interrupt handler,
//! like goja); a script blocked in one native call, or still
//! waiting on timers/$httpClient past the deadline, is
//! abandoned by the caller thread instead.
//! Long-tail deviations: jq runs on jaq, not gojq (no module/
//! import loaders, `input`/`inputs`/`$ENV` get no data, regex
//! functions use the Rust regex engine, float formatting and
//! some date functions may differ at the edges); resources use
//! the single processing directory as profile root (cache under
//! `resource-cache/`, own JSON cache format, in-memory only when
//! no directory is set) with fixed size caps (15 MiB data /
//! 4 MiB script) where SBR relies on its global body budget;
//! cron fixed offsets (`+08:00`) are an extension Go's
//! LoadLocation rejects, and the jiff bundled tzdb adds roughly
//! half a megabyte to the binary (needed on Android, where a
//! native library has no reliable system zoneinfo path; SBR
//! embeds Go `time/tzdata` the same way); $network has no
//! router/DNS/interface-name source in the host environment
//! (null/empty there); $httpClient `policy` is an explicit
//! error (the dial closure carries no named outbound), its
//! cookie jar is per-invocation, and timeout -1 maps to 3600s;
//! WebSocket handshakes get header rewrite + stream scripts
//! only (not the full HTTP pipeline) and permessage-deflate is
//! stripped from the offer instead of decoded; the h2 server
//! path does not forward HTTP/2 trailers (e.g. grpc-status).

use common::{msg, BoxStream, CoreError, LogLevel, Target};
use option::{
    parse_mitm_host, BodyRewrite, GenericScript, HeaderRewrite, HttpMatch, HttpScript, MapLocal,
    MapRemote, MitmHost, MitmOptions, RewriteMatch, RewriteOptions, RewriteResource,
    ScriptHttpOptions, ScriptsOptions, UrlRewrite,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod authority;
mod blocking_http;
mod compile;
mod connection;
mod cron;
mod exchange;
mod grpc;
mod message;
mod mitm_h3;
mod program;
mod resources;
mod rewrite;
mod script_host;
mod script_http;
mod script_run;
mod stream;

#[allow(unused_imports)]
pub use authority::*;
#[allow(unused_imports)]
pub use blocking_http::*;
#[allow(unused_imports)]
pub use compile::*;
#[allow(unused_imports)]
pub use connection::*;
#[allow(unused_imports)]
pub use cron::*;
#[allow(unused_imports)]
pub use exchange::*;
#[allow(unused_imports)]
pub use grpc::*;
#[allow(unused_imports)]
pub use message::*;
#[allow(unused_imports)]
pub use mitm_h3::*;
#[allow(unused_imports)]
pub use program::*;
#[allow(unused_imports)]
pub use resources::*;
#[allow(unused_imports)]
pub use rewrite::*;
#[allow(unused_imports)]
pub use script_host::*;
#[allow(unused_imports)]
pub use script_http::*;
#[allow(unused_imports)]
pub use script_run::*;
#[allow(unused_imports)]
pub use stream::*;

#[cfg(test)]
mod content_encoding_tests;
#[cfg(test)]
mod script_engine_tests;
