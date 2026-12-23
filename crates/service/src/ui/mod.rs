//! SBR `ui_*` config-document transforms: batch 1 default config
//! and node import/editing, batch 2 subscription source
//! apply/retain and provider document editing, batch 3 LAN
//! proxy toggle/listeners, retired-capture migration, profile
//! file decode, WARP registration and the HTTP profile task.
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_nodes.go` (ordered document values,
//! reference scan, set/remove, default template),
//! `ui_nodes_profile.go` (local-node marker, add/preserve),
//! `ui_nodes_parse.go`, `ui_nodes_link.go`, `ui_nodes_scheme.go`,
//! `ui_nodes_clash.go`, `ui_nodes_xhttp.go`,
//! `ui_nodes_subscription.go`, `ui_providers.go` (document
//! editing half). Reimplemented from those files' logic; test
//! vectors come from the matching `*_test.go`.
//!
//! Phase 3g-2 (Phase 0 freeze §3): configuration-document
//! transforms with no runtime state, moved whole from the
//! engine into the service domain's `ui` module; the ffi
//! crate consumes them as `service::ui::*`.
//!
//! Documents are edited as ordered values, so key order, fields
//! unknown to this code and integers beyond float64 precision reach
//! the core unchanged. The JSON reader accepts the comments and
//! trailing commas the core decoder accepts (the local-node marker
//! is a JSON comment).
//!
//! Deviations from the Go implementation, stated explicitly:
//! - Node option validation runs through this kernel's
//!   `option::parse` (with outbound/DNS references stubbed, since
//!   the Go check only decodes options). Fields this kernel does
//!   not implement (e.g. TLS `spoof`/`kernel_tx`) therefore
//!   refuse the node with an
//!   explicit "unimplemented fields" reason where the Go core,
//!   which implements them, keeps it. This matches the Go
//!   construct-check philosophy: never import a node the running
//!   core cannot build.
//! - The construct check is per node (option parse + VLESS
//!   encryption handshake validation); the Go batch construction
//!   stops at the first unlabelled failure, so a detour node can
//!   mask later refusals there. Here every node is checked.
//! - JSON syntax error text is this reader's own (row/column
//!   prefix follows `uiNodeSyntaxError`).

mod clash;
mod http_task;
mod lan;
mod link;
mod parse;
mod profile;
mod providers;
mod scheme;
mod subscription;
mod value;
mod warp;
mod xhttp;
#[allow(unused_imports)]
pub use value::*;
mod document;
#[allow(unused_imports)]
pub use document::*;

/// Full config parse for ui validation (Builder B8):
/// injected parser in production, option dev-dependency
/// registered here under cfg(test).
pub(crate) fn parse_config_checked(content: &str) -> Result<common::Options, String> {
    #[cfg(test)]
    adapter::register_config_parser(|input| option::parse(input).map_err(|e| e.to_string()));
    adapter::parse_config(content)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_batch2;
#[cfg(test)]
mod tests_batch3;

use std::collections::{HashMap, HashSet};

pub use http_task::{
    parse_target_url_pub, parse_url_pub, parsed_url_for, read_http_response_pub, request_bytes_pub,
    DirectHttpTransport, HttpRequest, HttpResponse, HttpTask, HttpTransport, NetError,
};
pub use lan::{read_lan_proxy_listeners, remove_retired_capture_options, set_lan_proxy_enabled};
pub use parse::parse_nodes;
pub use profile::{decode_profile_content, encode_profile_content, ProfileContent};
pub use providers::{
    apply_provider_subscription, list_config_providers, remove_provider_subscription,
};
pub use subscription::{apply_subscription_nodes, retain_subscription_nodes, SubscriptionUpdate};
pub use warp::{WarpTask, WARP_API};

// ---------------------------------------------------------------------
// Errors

#[derive(Debug, Clone)]
pub(crate) struct UiError {
    pub message: String,
    /// Unsupported feature (distinct from damaged input): subscription
    /// sources may omit these nodes with a visible report.
    pub unsupported: bool,
}

impl UiError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        UiError {
            message: message.into(),
            unsupported: false,
        }
    }
    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        UiError {
            message: message.into(),
            unsupported: true,
        }
    }
}

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) type UiResult<T> = Result<T, UiError>;

fn err<T>(message: impl Into<String>) -> UiResult<T> {
    Err(UiError::new(message))
}

// ---------------------------------------------------------------------
// Node kinds and validation (uiNodeKind/uiNodeProblem/uiNodeConstruct)

const ENDPOINT_TYPES: &[&str] = &[
    "wireguard",
    "masque-client",
    "masque-server",
    "openvpn-client",
    "openvpn-server",
    "openconnect",
    "ikev2-client",
    "ikev2-server",
    "sstp-client",
    "sstp-server",
    "tailscale",
];

const OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "block",
    "dns",
    "bridge",
    "selector",
    "urltest",
    "loadbalance",
    "pass",
    "socks",
    "shadowsocks",
    "vless",
    "vmess",
    "trojan",
    "anytls",
    "shadowtls",
    "hysteria",
    "hysteria2",
    "tuic",
    "ssh",
    "http",
    "naive",
    "snell",
    "cns",
    "tor",
];

/// Whether a type is a proxy node and whether the core keeps it
/// under endpoints. Endpoints are asked first (the removed
/// WireGuard outbound is still registered as a stub in Go).
pub(crate) fn node_kind(node_type: &str) -> (bool, bool) {
    match node_type {
        "" | "direct" | "block" | "dns" | "bridge" | "selector" | "urltest" | "tailscale" => {
            return (false, false)
        }
        _ => {}
    }
    if node_type.ends_with("-server") {
        return (false, false);
    }
    if ENDPOINT_TYPES.contains(&node_type) {
        return (true, true);
    }
    if OUTBOUND_TYPES.contains(&node_type) {
        return (true, false);
    }
    (false, false)
}

/// Whether the core knows the type, node or not.
pub(crate) fn node_registered(node_type: &str) -> bool {
    ENDPOINT_TYPES.contains(&node_type) || OUTBOUND_TYPES.contains(&node_type)
}

const SECRET_KEYS: &[&str] = &[
    "password",
    "uuid",
    "private_key",
    "private_key_passphrase",
    "pre_shared_key",
    "psk",
    "auth",
    "auth_str",
    "obfs",
    "username",
    "user",
    "encryption",
    "decryption",
];

/// Takes the credentials of a node out of a core message, which may
/// quote a malformed one.
pub(crate) fn redact(value: &Value, message: &str) -> String {
    let mut message = message.to_string();
    redact_into(value, &mut message);
    message
}

fn redact_into(value: &Value, message: &mut String) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                match item {
                    Value::Str(text) => {
                        if text.len() > 3 && SECRET_KEYS.contains(&key.as_str()) {
                            *message = message.replace(text.as_str(), "…");
                            if key == "encryption" || key == "decryption" {
                                for part in text.split('.') {
                                    if part.len() > 3 {
                                        *message = message.replace(part, "…");
                                    }
                                }
                            }
                        }
                    }
                    other => redact_into(other, message),
                }
            }
        }
        Value::List(list) => {
            for item in list {
                redact_into(item, message);
            }
        }
        _ => {}
    }
}

/// Validates one node with the core's option decoder. References to
/// other outbounds/DNS servers are stubbed: the Go check only
/// decodes options and does not resolve names, while this kernel's
/// `option::parse` also checks reference integrity.
pub(crate) fn check_options(node: &Object, is_endpoint: bool) -> UiResult<()> {
    let mut checked = node.clone();
    // A group default outside its member list decodes fine in Go;
    // keep the validator from refusing it by listing it as a member
    // of the checked copy only.
    if matches!(checked.text("type"), "selector" | "urltest" | "loadbalance") {
        let default = checked.text("default").to_string();
        if !default.is_empty()
            && !checked
                .list("outbounds")
                .iter()
                .any(|member| matches!(member, Value::Str(tag) if *tag == default))
        {
            let mut members = checked.list("outbounds").to_vec();
            members.push(Value::Str(default));
            checked.set("outbounds", Value::List(members));
        }
    }
    let wrapper = Object::of(vec![(
        "outbounds",
        Value::List(vec![Value::Object(checked.clone())]),
    )]);
    let own_tag = checked.text("tag").to_string();
    let mut stubs: Vec<Value> = Vec::new();
    let mut stubbed: HashSet<String> = HashSet::new();
    for reference in references(&wrapper) {
        if reference.tag != own_tag && stubbed.insert(reference.tag.clone()) {
            stubs.push(Value::Object(Object::of(vec![
                ("type", Value::from("direct")),
                ("tag", Value::Str(reference.tag)),
            ])));
        }
    }
    // domain_resolver names a DNS server of the target document.
    let mut resolvers: Vec<String> = Vec::new();
    collect_resolvers(&Value::Object(checked.clone()), &mut resolvers);
    let mut root = Object::new();
    if !resolvers.is_empty() {
        let servers = resolvers
            .iter()
            .map(|tag| {
                Value::Object(Object::of(vec![
                    ("type", Value::from("local")),
                    ("tag", Value::Str(tag.clone())),
                ]))
            })
            .collect();
        root.set(
            "dns",
            Value::Object(Object::of(vec![("servers", Value::List(servers))])),
        );
    }
    if is_endpoint {
        root.set("endpoints", Value::List(vec![Value::Object(checked)]));
        if !stubs.is_empty() {
            root.set("outbounds", Value::List(stubs));
        }
    } else {
        let mut outbounds = vec![Value::Object(checked)];
        outbounds.extend(stubs);
        root.set("outbounds", Value::List(outbounds));
    }
    let content = encode(&Value::Object(root), false);
    parse_config_checked(&content)
        .map_err(|error| UiError::new(redact(&Value::Object(node.clone()), &error)))?;
    Ok(())
}

fn collect_resolvers(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                if key == "domain_resolver" {
                    let server = match item {
                        Value::Str(text) => Some(text.clone()),
                        Value::Object(resolver) => {
                            let server = resolver.text("server");
                            (!server.is_empty()).then(|| server.to_string())
                        }
                        _ => None,
                    };
                    if let Some(server) = server {
                        if !out.contains(&server) {
                            out.push(server);
                        }
                    }
                }
                collect_resolvers(item, out);
            }
        }
        Value::List(list) => {
            for item in list {
                collect_resolvers(item, out);
            }
        }
        _ => {}
    }
}

/// Validates one node; the error does not name the node. Returns
/// whether it is an endpoint.
pub(crate) fn node_problem(node: &Object) -> UiResult<bool> {
    if node.text("tag").is_empty() {
        return err("a node needs a name");
    }
    let (is_node, is_endpoint) = node_kind(node.text("type"));
    if !is_node {
        return err(format!("{} is not a proxy node type", node.text("type")));
    }
    check_options(node, is_endpoint)?;
    Ok(is_endpoint)
}

/// node_problem with the node named in the error.
pub(crate) fn node_check(node: &Object) -> UiResult<bool> {
    node_problem(node).map_err(|error| {
        let tag = node.text("tag");
        if tag.is_empty() {
            error
        } else {
            UiError {
                message: format!("{tag}: {}", error.message),
                unsupported: error.unsupported,
            }
        }
    })
}

/// Nodes the core would refuse to construct, in order. The nodes
/// must have passed node_check; option decoding is re-run here so
/// this also stands alone, and the VLESS encryption handshake value
/// is validated the way construction does (option parsing keeps it
/// raw until dial time in this kernel).
pub(crate) fn construct_refusals(nodes: &[Object]) -> Vec<(usize, String)> {
    let mut refusals = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let (_, is_endpoint) = node_kind(node.text("type"));
        if let Err(error) = check_options(node, is_endpoint) {
            refusals.push((index, error.message));
            continue;
        }
        if node.text("type") == "vless" {
            if let Some(Value::Str(encryption)) = node.get("encryption") {
                if !encryption.is_empty() && common::parse_vless_encryption(encryption).is_err() {
                    let reason = redact(
                        &Value::Object(node.clone()),
                        &format!("invalid encryption: {encryption}"),
                    );
                    refusals.push((index, reason));
                }
            }
        }
    }
    refusals
}
