//! Host interface for the SBR client (official:
//! `experimental/libbox` — `platform.go` `PlatformInterface`,
//! `command_server.go` `CommandServer`, `command_client.go`
//! `CommandClient`, `config.go` `CheckConfig`, `tun.go`
//! `TunOptions`, `setup.go`; SBR branch `Felixardian/sing-box`
//! adds `ui_*.go` provider/rule-set/module commands — see
//! `crates/ffi/README.md` for the full inventory and method table).
//!
//! # Hub interface
//!
//! Hosts talk to the kernel through a hub session, organized
//! like the Concord ffi crate (abi/callback/dart/hub): a
//! handful of C entry points plus JSON message dispatch.
//!
//! - `sbffi_hub_set_platform_host` registers the reverse
//!   platform callbacks ([`SbPlatformCallbacks`]: protect,
//!   openTun, interfaces, wifi, owner, notifications, local
//!   DNS) once per process.
//! - `sbffi_hub_open` (Dart `ReceivePort`, after
//!   `sbffi_hub_init_dart_api`) or `sbffi_hub_open_callback`
//!   (C deliver/release pair) opens a session;
//!   `sbffi_hub_send` sends one JSON message
//!   (`{"id":…,"method":"service.status","params":{…}}`),
//!   responses and subscribed events
//!   (`events.log`/`clash_mode`/`select`/`status`) come back
//!   through the receiver; `sbffi_hub_close` ends it.
//!   `sbffi_hub_adopt_fd` hands over a TUN descriptor named
//!   later by the `tun.adoptFd` method.
//! - Every former `sbffi_*` function is a hub method
//!   (`hub_methods/`); the C names remain only as a
//!   deprecated shim (`shim.rs`) forwarding through the same
//!   dispatch. Header: `crates/ffi/include/singbox_ffi.h`.
//! - Android: a thin JNI layer (`src/jni/`,
//!   `#[cfg(target_os = "android")]` only) exposing the same
//!   hub entries to the SBR Kotlin client, whose
//!   `SingBoxNative` API is implemented over hub messages.
//!
//! # Conventions (binding for hosts)
//!
//! - One running service per process is the supported shape
//!   (libbox registers one platform interface per process; the
//!   socket protector registry is process-wide). Creating
//!   several service objects is allowed, but only one should
//!   be started.
//! - Lifecycle mirrors libbox `StartOrReloadService` /
//!   `CloseService`: stop destroys the engine and its runtime
//!   (listeners close, tasks abort); start builds a fresh
//!   engine from the stored config. Selector state survives
//!   only via `experimental.cache_file`, exactly like
//!   upstream. Start/stop/reload/destroy are globally
//!   serialized (official `daemon.StartedService`
//!   lifecycleAccess): a start issued while a stop drains
//!   waits for it; reload's stop+start share one guard; a
//!   reentrant lifecycle call from a host callback on the
//!   holding thread is an explicit error, not a deadlock.
//!   Each start claims a monotonic generation (returned by
//!   `service.start`/`reload`/`stop` and `service.status`);
//!   hosts tag `service.setVpnLifecycle` reports with it
//!   and late reports from older generations are ignored.
//!   The hub returns `accepted` for a well-formed report.
//!   The legacy C result code still reports call success.
//!   Untagged reports from old hosts still apply.
//! - Platform callbacks may run on kernel worker threads.
//!   They must not synchronously call hub methods that need
//!   the same service's lock (start/stop/reload and most
//!   snapshots hold it); queue work to a host thread instead.
//!   `service.setVpnLifecycle` takes no service lock and is
//!   safe inside `open_tun`.
//! - Buffer callbacks (`get_interfaces`,
//!   `find_connection_owner`): snprintf-style — the host
//!   writes NUL-terminated UTF-8 JSON into the supplied
//!   buffer and returns the byte count needed including the
//!   NUL; the kernel retries once with a larger buffer.
//!   Negative return = error/unavailable, `0` = no result
//!   (owner lookup only).
//! - No Rust panic crosses the boundary; panics are caught
//!   and reported as errors.
//! - Stop waits (bounded) for in-flight running-engine
//!   operations (urltest/refresh/DNS query/probes) and for
//!   provider loops, endpoint/TUN teardown, registered
//!   tasks, and listen ports. These cooperative waits share
//!   30s. Lock acquisition, callbacks, and retirement of live
//!   references are separate. On timeout, stop reports the
//!   stages, reload leaves the old config stopped without a
//!   new claim, and destroy reports an error after consuming
//!   the handle. Residual work past those waits
//!   (spawn_blocking, detached threads — TaskTracker zero
//!   is not silence) cannot call host callbacks, the event
//!   sink/session, the socket protector, or `open_tun`
//!   once stop begins: each engine generation's host gate
//!   closes and its protector is cleared at stop entry.
//!   Egress itself is gated by the serialized lifecycle
//!   state (fail-closed while stopping/stopped), not by
//!   a task's birth generation: work that outlives a
//!   restart adopts the new generation.
//! - Hub delivery runs on a per-session thread owning the
//!   receiver, serially and in order, with no kernel lock
//!   held across the host callback. The receiver may
//!   reenter hub send/close (enqueue only) but must not
//!   block waiting for another message on its own session;
//!   a slow receiver delays only its own bounded queue
//!   (events drop past the bound, a response past the bound
//!   ends the session), never the engine or other sessions.

#![allow(clippy::missing_safety_doc)]

/// Memory governance: mimalloc on Android returns freed
/// pages to the OS promptly (scudo quarantine/fragmentation
/// made the native heap only grow over long runs).
#[cfg(target_os = "android")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(any(target_os = "android", sbffi_jni_check))]
mod jni;

use adapter::{ConnectionOwner, PacketChannel, TunPlatform};
use common::{CoreError, HostEnvironment, LogLevel};
use engine::Engine;
use option::TunOptions;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Hub layer (abi/callback/dart/hub + method dispatch + the
// deprecated C shim), then the implementation modules the
// dispatch calls. Glob re-exports keep `crate::...` paths
// stable across the split.
mod abi;
mod callback;
mod convert;
mod dart;
mod exports;
mod guard;
mod helpers;
mod hub;
mod hub_methods;
mod platform;
mod service;
mod shim;

#[allow(unused_imports)]
pub use abi::*;
#[allow(unused_imports)]
pub use callback::*;
#[allow(unused_imports)]
pub use convert::*;
#[allow(unused_imports)]
pub use exports::*;
#[allow(unused_imports)]
pub use guard::*;
#[allow(unused_imports)]
pub use helpers::*;
#[cfg(unix)]
pub use hub::adopt_fd;
pub use hub::{hub, set_platform_host, Hub, Receiver};
#[allow(unused_imports)]
pub use platform::*;
#[allow(unused_imports)]
pub use service::*;
#[allow(unused_imports)]
pub use shim::*;

#[cfg(test)]
mod tun_dns_tests;
