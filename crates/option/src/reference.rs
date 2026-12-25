//! Tag Options: parameterized outbound references
//! (official sing-box v1.15.0-beta.5+, verified against
//! v1.15.0-beta.6 and reF1nd `347b973`).
//!
//! Reference (official, compared not copied):
//! - `option/outbound_reference.go` `OutboundReference`:
//!   a reference is a plain tag string or an object
//!   `{"tag": <tag>, ...parameters}`; the object form
//!   requires a non-empty `tag` ("missing outbound
//!   reference tag") and every other key is a parameter.
//! - Reference positions (`OutboundReference` fields):
//!   `DialerOptions.detour` (every outbound/endpoint/DNS
//!   server/NTP/http-client/shadowtls+reality handshake/
//!   cloudflared dialer/derp mesh/usbip-client/ccm/ocm/
//!   xhttp download detour), `route.final`,
//!   geoip/geosite `download_detour`, rule action
//!   `outbound` (route/bypass), rule-set remote
//!   `download_detour`, selector `outbounds`+`default`,
//!   urltest/loadbalance `outbounds`, clash-api
//!   `external_ui_download_detour`, and the reF1nd/SBR
//!   provider remote `download_detour` +
//!   `override_dialer.detour`. The inbound listen `detour`
//!   is an inbound reference and stays a plain string;
//!   `dns.final` is a DNS-server reference, also plain.
//! - Parameter sets are per target type
//!   (`adapter/outbound/reference.go` resolveReferences +
//!   `ParameterizedOutbound.DeriveOutbound`): WireGuard
//!   endpoints accept exactly `{"peer": <peer tag>}`
//!   (`protocol/wireguard/peer.go`), Tailscale endpoints
//!   exactly `{"exit_node": <node>}`
//!   (`protocol/tailscale/exit.go`); groups and every
//!   other outbound/endpoint type reject parameters.
//!   Unknown parameter keys are a decode error
//!   (DisallowUnknownFields in DeriveOutbound).
//! - Resolution mirrors the official derived-outbound
//!   model: a parameterized reference resolves to a
//!   derived tag `base[peer=p]` / `base[exit_node=x]`
//!   registered alongside the base, sharing its device.
//!   Here the parser rewrites the reference field to the
//!   derived tag string (all internal reference fields
//!   stay `String`) and synthesizes a derived endpoint
//!   entry carrying the selection
//!   (`common::DerivedEndpoint`); the engine builds it
//!   from the base node. Deviation: official returns the
//!   base outbound itself for the first WireGuard peer
//!   (resolved tag = base tag); here the first peer also
//!   gets a derived entry, so a group listing both the
//!   base and `{"peer": <first>}` has two members dialing
//!   the same peer instead of a duplicate-tag error.

use crate::*;
use serde_json::{Map, Value};
use std::cell::RefCell;

/// One parameterized reference seen during a parse scope.
#[derive(Debug, Clone)]
pub(crate) struct ParameterizedRef {
    pub derived_tag: String,
    pub base: String,
    /// (key, value) sorted by key; value None = present
    /// but not a string (decode error already recorded).
    pub params: Vec<(String, Option<String>)>,
}

thread_local! {
    /// Parameterized references for the innermost parse
    /// scope, same pattern as the GEN-02 type-error scopes
    /// in helpers.rs. The top-level config parse, provider
    /// inline sections and sing-box subscription documents
    /// each open a scope and resolve against their own
    /// outbound/endpoint lists. A parameterized reference
    /// parsed outside any scope is an explicit error
    /// (recorded in the type-error scope when one is open).
    static REF_SCOPES: RefCell<Vec<Vec<ParameterizedRef>>> =
        const { RefCell::new(Vec::new()) };
}

pub(crate) fn with_ref_scope<T>(f: impl FnOnce() -> T) -> (T, Vec<ParameterizedRef>) {
    REF_SCOPES.with(|scopes| scopes.borrow_mut().push(Vec::new()));
    let out = f();
    let refs = REF_SCOPES.with(|scopes| scopes.borrow_mut().pop().unwrap_or_default());
    (out, refs)
}

/// Drain the innermost scope without closing it (the
/// top-level parse resolves references after every section
/// is parsed but before cross-reference validation).
pub(crate) fn take_current_refs() -> Vec<ParameterizedRef> {
    REF_SCOPES.with(|scopes| {
        scopes
            .borrow_mut()
            .last_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}

fn record_ref(reference: ParameterizedRef, key: &str) {
    let recorded = REF_SCOPES.with(|scopes| {
        if let Some(scope) = scopes.borrow_mut().last_mut() {
            if !scope.iter().any(|r| r.derived_tag == reference.derived_tag) {
                scope.push(reference);
            }
            true
        } else {
            false
        }
    });
    if !recorded {
        record_parse_error(format!(
            "{key}: parameterized outbound reference is only supported in a full config, provider inline section or subscription document"
        ));
    }
}

/// Parse one outbound reference value: string tag or
/// `{"tag": ..., ...parameters}` object. Returns the
/// resolved tag string (derived tag when parameterized).
/// Missing/null -> None; wrong types and a missing object
/// tag record a decode error and return None, matching
/// the get_* helper contract.
pub(crate) fn parse_reference_value(key: &str, value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(tag) => Some(tag.clone()),
        Value::Object(fields) => {
            let tag = match fields.get("tag") {
                Some(Value::String(tag)) if !tag.is_empty() => tag.clone(),
                Some(Value::String(_)) | None => {
                    record_parse_error(format!("{key}: missing outbound reference tag"));
                    return None;
                }
                Some(other) => {
                    record_type_error("tag", "string", other);
                    return None;
                }
            };
            let mut params: Vec<(String, Option<String>)> = fields
                .iter()
                .filter(|(name, _)| name.as_str() != "tag")
                .map(|(name, value)| {
                    let parsed = match value {
                        Value::String(v) => Some(v.clone()),
                        other => {
                            record_type_error(name, "string", other);
                            None
                        }
                    };
                    (name.clone(), parsed)
                })
                .collect();
            params.sort_by(|a, b| a.0.cmp(&b.0));
            if params.is_empty() {
                return Some(tag);
            }
            let derived_tag = format!(
                "{tag}[{}]",
                params
                    .iter()
                    .map(|(name, value)| {
                        format!("{name}={}", value.as_deref().unwrap_or_default())
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            );
            record_ref(
                ParameterizedRef {
                    derived_tag: derived_tag.clone(),
                    base: tag,
                    params,
                },
                key,
            );
            Some(derived_tag)
        }
        other => {
            record_type_error(key, "outbound reference (string or object)", other);
            None
        }
    }
}

/// `get_str` for outbound-reference fields: accepts the
/// string and object forms (Tag Options).
pub(crate) fn get_ref(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key) {
        None => None,
        Some(value) => parse_reference_value(key, value),
    }
}

/// `get_str_list` for outbound-reference lists (group
/// `outbounds`): each element is a string or object
/// reference. A single string/object is accepted as a
/// one-element list, preserving the previous Listable
/// tolerance of this parser.
pub(crate) fn get_ref_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                // Go []OutboundReference: null element is the
                // zero reference (empty tag).
                Value::Null => Some(String::new()),
                item => parse_reference_value(key, item),
            })
            .collect(),
        Some(single) => parse_reference_value(key, single).into_iter().collect(),
    }
}

/// Validate parameterized references against the parsed
/// outbound/endpoint lists and synthesize derived
/// endpoint entries (official adapter/outbound/
/// reference.go resolveReferences). Problems are
/// collected, never silently dropped; a reference that
/// fails validation keeps its derived tag in the field,
/// so the dangling-reference checks also name it.
pub(crate) fn resolve_parameterized_refs(
    refs: Vec<ParameterizedRef>,
    outbounds: &[Outbound],
    endpoints: &mut Vec<Endpoint>,
    problems: &mut Vec<String>,
) {
    for reference in refs {
        let base = reference.base.as_str();
        if endpoints.iter().any(|e| e.tag == reference.derived_tag)
            || outbounds.iter().any(|o| o.tag == reference.derived_tag)
        {
            problems.push(format!(
                "duplicate derived outbound tag: {}",
                reference.derived_tag
            ));
            continue;
        }
        if let Some(outbound) = outbounds.iter().find(|o| o.tag == base) {
            if matches!(
                outbound.kind,
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            ) {
                problems.push(format!(
                    "outbound group[{base}] does not support parameters"
                ));
            } else {
                problems.push(format!(
                    "outbound/{}[{base}] does not support parameters",
                    outbound.type_name()
                ));
            }
            continue;
        }
        let Some(endpoint) = endpoints.iter().find(|e| e.tag == base).cloned() else {
            if base.contains('/') {
                problems.push(format!(
                    "parameterized outbound reference to provider node {base} is not supported; reference the endpoint inside the provider document instead"
                ));
            } else {
                problems.push(format!("outbound not found: {base}"));
            }
            continue;
        };
        if endpoint.derived.is_some() {
            problems.push(format!(
                "outbound/{}[{base}] does not support parameters",
                endpoint.type_name()
            ));
            continue;
        }
        let derived = match &endpoint.kind {
            EndpointKind::WireGuard(options) => match single_param(&reference, "peer", problems) {
                Some(peer) => {
                    if peer.is_empty() {
                        problems.push("missing peer tag".to_string());
                        None
                    } else if options.legacy_routing() {
                        problems
                            .push("peer selection is not supported with allowed_ips".to_string());
                        None
                    } else if !options.peers.iter().any(|p| p.tag == peer) {
                        problems.push(format!("WireGuard peer not found: {peer}"));
                        None
                    } else {
                        Some(common::DerivedEndpoint::WireGuardPeer {
                            base: base.to_string(),
                            peer: peer.to_string(),
                        })
                    }
                }
                None => None,
            },
            EndpointKind::Tailscale(_) => match single_param(&reference, "exit_node", problems) {
                Some(exit_node) => {
                    if exit_node.is_empty() {
                        problems.push("missing exit_node".to_string());
                        None
                    } else {
                        Some(common::DerivedEndpoint::TailscaleExitNode {
                            base: base.to_string(),
                            exit_node: exit_node.to_string(),
                        })
                    }
                }
                None => None,
            },
            _ => {
                problems.push(format!(
                    "outbound/{}[{base}] does not support parameters",
                    endpoint.type_name()
                ));
                None
            }
        };
        if let Some(derived) = derived {
            let mut entry = endpoint;
            entry.tag = reference.derived_tag;
            entry.derived = Some(derived);
            endpoints.push(entry);
        }
    }
}

/// Extract the single allowed parameter, reporting every
/// unknown key (official DeriveOutbound decodes with
/// DisallowUnknownFields). Returns None when the allowed
/// key is absent or any unknown key is present.
fn single_param<'a>(
    reference: &'a ParameterizedRef,
    allowed: &str,
    problems: &mut Vec<String>,
) -> Option<&'a str> {
    let mut value = None;
    let mut unknown = Vec::new();
    for (name, param_value) in &reference.params {
        if name == allowed {
            value = param_value.as_deref();
        } else {
            unknown.push(name.as_str());
        }
    }
    if !unknown.is_empty() {
        problems.push(format!(
            "derive outbound[{}]: unknown field{} {}",
            reference.base,
            if unknown.len() == 1 { "" } else { "s" },
            unknown
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        return None;
    }
    match value {
        Some(value) => Some(value),
        None => {
            // Present-but-wrong-type already recorded a decode
            // error at parse; absent means the parameter the
            // target requires was not given.
            if !reference.params.iter().any(|(name, _)| name == allowed) {
                problems.push(format!(
                    "derive outbound[{}]: missing {allowed}",
                    reference.base
                ));
            }
            None
        }
    }
}
