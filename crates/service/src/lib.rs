#![allow(deprecated)]
//! Service domain: service runtimes (api/resolved/
//! ssm-api/derp/hysteria-realm/oom-killer/usbip/
//! ccm/ocm), experimental services (clash_api,
//! cache_file, clash mode, NTP, v2ray_api,
//! observability/debug) and certificate providers
//! (ACME, Cloudflare Origin CA, tailscale; issuance,
//! renewal, challenge validation, storage, provider
//! lifecycle).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `service/` + `include/registry.go` (see
//!   `service_runtime/mod.rs` for the per-service
//!   official files and stated deviations).
//! - `experimental/clashapi`, `experimental/cachefile`,
//!   `experimental/clashmode`, `common/ntp`,
//!   `experimental/v2rayapi` (see `services/mod.rs`).
//! - `common/certificate` + `common/acme` provider
//!   lifecycle (see `cert_provider.rs`); the bbolt
//!   cache file layout lives in `bbolt.rs`
//!   (experimental/cachefile, audit §3 service
//!   inventory).
//!
//! Phase 3g-1/3g-2 assembly (docs/architecture-phase3-
//! audit.md §4/§5.3/§6, Phase 0 freeze §3):
//! service_runtime, services, cert_provider and bbolt
//! plus the ServiceState fields moved whole into this
//! crate as [`ServiceManager`] (3g-1); the UI
//! config-document transforms ([`ui`], no runtime
//! state), the CommandServer ui_* runtime diagnostics
//! ([`ui_runtime`]) and the CommandServer snapshot
//! implementation (`command`) followed in 3g-2, with
//! the host contract records/callbacks in
//! `adapter::host`. The engine is the
//! composition root: it injects the configuration
//! snapshot, shared logger/scope handles and initial
//! clash mode at construction, then itself weakly as
//! the host contract — [`ServiceHost`] (narrow
//! queries/snapshots and explicit commands for
//! tunnel/group/route/dns state, dial/DNS/HTTP
//! exchange, host hooks, startup stages owned by
//! other domains, service listener TLS) plus
//! `adapter::TailscaleServiceNode`. This crate never
//! depends on the engine and never holds another
//! domain's mutable state; dns/tunnel dependencies
//! are the stateless DNS codec/record types and the
//! tunnel connection snapshot record only. Service
//! start/stop/restart, host callbacks, clash API,
//! cache_file, NTP, DERP and certificate renewal
//! error semantics are unchanged from the former
//! `impl Engine` code.

pub mod bbolt;
pub mod bbolt_db;
pub mod cert_provider;
mod command;
pub mod host;
pub mod manager;
pub mod remote_client;
pub mod service_runtime;
pub mod services;
pub mod ui;
pub mod ui_runtime;

pub use host::ServiceHost;
pub use manager::ServiceManager;
