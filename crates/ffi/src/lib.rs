//! Host interface for the SBR client (official:
//! `experimental/libbox` — `platform.go` `PlatformInterface`,
//! `command_server.go` `CommandServer`, `command_client.go`
//! `CommandClient`, `config.go` `CheckConfig`, `tun.go`
//! `TunOptions`, `setup.go`; SBR branch `Felixardian/sing-box`
//! adds `ui_*.go` provider/rule-set/module commands, of which the
//! provider/rule-set runtime commands and the batch-1 node
//! document transforms (`sbffi_ui_*`) are covered here — see
//! `crates/ffi/README.md` for the full inventory).
//!
//! The Go kernel reaches the Android host through gomobile libbox;
//! this crate is the Rust equivalent: a C-ABI surface (`sbffi_*`,
//! header in `crates/ffi/include/singbox_ffi.h`) plus a thin Android JNI
//! layer (`src/jni.rs`, `#[cfg(target_os = "android")]` only).
//! The SBR client keeps its Kotlin UI and swaps gomobile calls for
//! JNI calls into the `.so` built from this crate.
//!
//! # Conventions (binding for hosts)
//!
//! - Strings in: NUL-terminated UTF-8 `const char*`, borrowed for
//!   the duration of the call only. Invalid UTF-8 / NULL where a
//!   value is required is an error, never a crash.
//! - Strings out: `char**` out-parameters receive a heap string
//!   owned by the caller, released with [`sbffi_free_string`]
//!   (never `free()`). JSON payloads are UTF-8 JSON text.
//! - Errors: functions return `0` on success, `1` on failure,
//!   `2` on invalid argument. On failure, if the `err_out`
//!   parameter is non-NULL it receives the message (same ownership
//!   rule). No Rust panic crosses the boundary; panics are caught
//!   and reported as errors.
//! - Host callbacks ([`SbPlatformCallbacks`]): function pointers +
//!   `user_data`, copied at service creation; the host keeps
//!   `user_data` alive until `sbffi_service_destroy`. Callbacks may
//!   run on kernel worker threads. They must not call back into
//!   the same service synchronously (the service lock is held
//!   during most calls; queue work to a host thread instead).
//! - Buffer callbacks (`get_interfaces`, `find_connection_owner`):
//!   snprintf-style — the host writes NUL-terminated UTF-8 JSON
//!   into the supplied buffer and returns the byte count needed
//!   including the NUL; the kernel retries once with a larger
//!   buffer. Negative return = error/unavailable, `0` = no result
//!   (owner lookup only).
//! - One running service per process is the supported shape
//!   (libbox registers one platform interface per process; the
//!   socket protector registry is process-wide). Creating several
//!   service objects is allowed, but only one should be started.
//! - Lifecycle mirrors libbox `StartOrReloadService` /
//!   `CloseService`: stop destroys the engine and its runtime
//!   (listeners close, tasks abort); start builds a fresh engine
//!   from the stored config. Selector state survives only via
//!   `experimental.cache_file`, exactly like upstream.

#![allow(clippy::missing_safety_doc)]

#[cfg(any(target_os = "android", sbffi_jni_check))]
mod jni;

use adapter::{PacketChannel, TunPlatform};
use common::{ConnectionOwner, CoreError, HostEnvironment, LogLevel};
use engine::Engine;
use option::TunOptions;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod abi;
mod convert;
mod exports_capture;
mod exports_config;
mod exports_diag;
mod exports_host;
mod exports_processing;
mod exports_service;
mod exports_state;
mod exports_ui_nodes;
mod exports_ui_tasks;
mod guard;
mod helpers;
mod platform;
mod service;

#[allow(unused_imports)]
pub use abi::*;
#[allow(unused_imports)]
pub use convert::*;
#[allow(unused_imports)]
pub use exports_capture::*;
#[allow(unused_imports)]
pub use exports_config::*;
#[allow(unused_imports)]
pub use exports_diag::*;
#[allow(unused_imports)]
pub use exports_host::*;
#[allow(unused_imports)]
pub use exports_processing::*;
#[allow(unused_imports)]
pub use exports_service::*;
#[allow(unused_imports)]
pub use exports_state::*;
#[allow(unused_imports)]
pub use exports_ui_nodes::*;
#[allow(unused_imports)]
pub use exports_ui_tasks::*;
#[allow(unused_imports)]
pub use guard::*;
#[allow(unused_imports)]
pub use helpers::*;
#[allow(unused_imports)]
pub use platform::*;
#[allow(unused_imports)]
pub use service::*;

#[cfg(test)]
mod tun_dns_tests;
