//! SBR CommandServer ui_* runtime diagnostics (batch 3).
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_dns_lookup.go`
//! (`ListUIDNSTransports`/`ClearUIDNSCache`/`QueryUIDNS`),
//! `ui_route_match.go` (`TestUIRouteMatch`),
//! `ui_endpoint_probe.go` (`ProbeUIEndpoint`), `ui_probe.go`
//! (routed WARP transport), `ui_providers.go` runtime half
//! (`ListUIProviders`/`UpdateUIProvider`), `ui_rule_set.go`
//! (`NewUIRuleSetUpdateTask` validation half).
//! Reimplemented from those files' logic; request/response JSON
//! shapes and error wording follow them.
//!
//! Deviations, stated explicitly:
//! - DNS `raw` is a miekg/dns-style rendering built here; record
//!   `value` for name-bearing rdata other than CNAME is decoded
//!   from plain labels (compressed pointers inside rdata are not
//!   normalized by this kernel's DNS decoder, so such values fall
//!   back to hex). HTTPS/SVCB values are hex.
//! - Route-match `rule`/`action` strings are this kernel's
//!   rendering (`route(<tag>)`, `reject`, ...), not Go
//!   `rule.String()` text. `pass` outbounds continue matching,
//!   as in the live router. Sniff actions are non-terminal steps.
//! - Probe dials through the routed outbound (or explicit tag
//!   resolved through groups); Go dials the matched outbound
//!   object directly. Certificate subject/issuer are RFC4514-ish
//!   renderings from x509-parser, not Go `pkix.Name.String()`.
//! - Routed WARP requests run over the live router with inbound
//!   `sbr-probe`; service-change mid-registration is detected by
//!   the ffi layer handing the task a fixed engine (a reload
//!   creates a new engine, the task keeps the old one until it
//!   finishes or is closed — Go cancels on instance change).
//!
//! Phase 3g-2: this runtime diagnostics surface
//! lives in the service domain as `ServiceManager`
//! methods, consuming dns/route/group/dial state through
//! the [`crate::host::ServiceHost`] service context and
//! the injected configuration snapshot; request/response
//! JSON shapes and error wording are unchanged.

use crate::manager::ServiceManager;
use crate::ui::{
    parse_target_url_pub, parse_url_pub, read_http_response_pub, request_bytes_pub, HttpRequest,
    HttpResponse, HttpTransport, NetError,
};
use common::RuleAction;
use common::{msg, CoreError, Target};
use common::{Message, QueryCtx, Record};
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
mod dns_query;
#[allow(unused_imports)]
pub use dns_query::*;
mod route_match;
#[allow(unused_imports)]
pub use route_match::*;
mod probe;
#[allow(unused_imports)]
pub use probe::*;
