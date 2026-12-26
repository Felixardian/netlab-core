//! Batch 3 ui_* transforms and tasks.
//!
//! Reference (SBR branch `Felixardian/sing-box`,
//! `experimental/libbox/`): `ui_lan.go`
//! (`SetUILANProxyEnabled`/`ReadUILANProxyListeners`),
//! `ui_capture_migration.go` (`RemoveUIRetiredCaptureOptions`),
//! `profile_import.go` (`DecodeProfileContent`, official libbox),
//! `ui_warp.go` (`UIWARPRegistrationTask.Register` /
//! `RegisterWireGuard`), `ui_profile.go` + `ui_http.go`
//! (`UIHTTPTask.ProfileGet`). Reimplemented from those files'
//! logic; test vectors come from `ui_lan_test.go`,
//! `ui_warp_test.go`, `ui_profile_test.go`, `ui_capture_test.go`.
//!
//! Deviations, stated explicitly:
//! - LAN editing runs on the ordered document (unknown fields and
//!   key order survive, 2-space indent) where Go re-marshals the
//!   whole option struct (normalizes defaults/field order, drops
//!   unknown fields). Validation is this kernel's `option::parse`
//!   (which also expands modules) where Go `parseConfig` only
//!   decodes options after retired-capture migration; the
//!   migration is applied first here too, so `http_debug` never
//!   survives a LAN edit, matching Go.
//! - Capture migration output is the ordered document re-encoded
//!   compactly (Go `json.Marshal` of raw maps sorts keys); the
//!   no-change path returns the input byte-identical, as Go does.
//! - WARP MASQUE client key PEM is PKCS#8 (PKCS#8 private-key label) from
//!   rcgen where Go writes SEC1 (SEC1 EC private-key label); this kernel's
//!   endpoint TLS loader accepts PKCS#8. Certificate subject is
//!   empty, serial 1, -24h/+20y, digitalSignature + clientAuth,
//!   as Go.
//! - The generated MASQUE node is byte-shape identical to Go
//!   (`protocol: cf-connect-ip`, `http2_connect_mode: plain`,
//!   version 2/3), but this kernel's masque-client endpoint does
//!   not implement cf-connect-ip / HTTP/2 connect yet and refuses
//!   it explicitly at config check / node merge; WireGuard nodes
//!   are fully usable. Endpoint support is tracked in README.
//! - HTTP transport is HTTP/1.1 only (Go `NewHTTPClient` may use
//!   HTTP/2 and uTLS fingerprinting); redirects, gzip, basic auth
//!   from the URL and loop detection follow `ui_profile.go`.
//!   Errors never echo response bodies, status text beyond the
//!   code, URLs or credentials, as Go.

#[allow(unused_imports)]
use super::{decode, decode_object, encode, err, int_value, Object, UiError, UiResult, Value};
#[allow(unused_imports)]
use std::io::{Read, Write};
#[allow(unused_imports)]
use std::net::{IpAddr, ToSocketAddrs};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, Ordering};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------
// ui_lan.go

pub(crate) fn proxy_inbound(inbound_type: &str) -> bool {
    matches!(inbound_type, "mixed" | "http" | "socks")
}

/// `listen` as Go `ListenOptions.Listen.Build(127.0.0.1).Unmap()`:
/// omitted/null means loopback. A non-string or unparsable value is
/// a config error (option::parse has already run, this is a guard).
pub(crate) fn listen_addr(inbound: &Object) -> UiResult<IpAddr> {
    match inbound.get("listen") {
        None | Some(Value::Null) => Ok(IpAddr::from([127, 0, 0, 1])),
        Some(Value::Str(text)) => text
            .parse::<IpAddr>()
            .map(|addr| match addr {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            })
            .map_err(|_| UiError::new(format!("invalid listen address: {text}"))),
        Some(_) => err("listen must be a string"),
    }
}

pub(crate) fn listen_port(inbound: &Object) -> u16 {
    match inbound.get("listen_port") {
        Some(Value::Num(number)) => number.parse::<u32>().unwrap_or(0).min(65535) as u16,
        _ => 0,
    }
}

pub(crate) fn is_global_unicast(addr: IpAddr) -> bool {
    // netip Addr.IsGlobalUnicast: not unspecified/loopback/
    // multicast/link-local; private addresses count as global.
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && v4.octets()[0] != 0
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

pub(crate) fn is_link_local_unicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// `ReadUILANProxyListeners`: JSON array of
/// `{type,tag,listen,port,bindInterface,lan,tls,authentication,
/// endpoints}`. `interface_addresses` is the host JSON
/// `[{"address","interface"}]`.
pub fn read_lan_proxy_listeners(config: &str, interface_addresses: &str) -> Result<String, String> {
    read_lan_inner(config, interface_addresses).map_err(|error| error.message)
}

/// Go `parseConfig` decode-level validation for LAN: the document
/// must decode as options (listen address / port shapes), but
/// fields this kernel does not implement yet (`bind_interface`,
/// `netns`, unknown handwritten keys) are preserved, not refused
/// — Go re-marshals them, we keep them in the ordered document.
pub(crate) fn validate_lan_document(root: &Object) -> UiResult<()> {
    if root.optional_list("inbounds").is_none() {
        return err("inbounds must be a JSON array");
    }
    for item in root.list("inbounds") {
        let Value::Object(inbound) = item else {
            return err("inbounds entries must be JSON objects");
        };
        if inbound
            .get("type")
            .is_some_and(|v| !matches!(v, Value::Str(_)))
        {
            return err("inbound type must be a string");
        }
        // listen: string IP when present (badoption.Addr decode).
        listen_addr(inbound)?;
        if let Some(port) = inbound.get("listen_port") {
            let valid = matches!(port, Value::Num(number)
                if number.parse::<u32>().is_ok_and(|n| n <= 65535));
            if !valid {
                return err("listen_port must be between 0 and 65535");
            }
        }
    }
    Ok(())
}

pub(crate) fn read_lan_inner(config: &str, interface_addresses: &str) -> UiResult<String> {
    let root = decode_object(config)?;
    validate_lan_document(&root)?;
    let addresses = match decode(interface_addresses)? {
        Value::List(list) => list,
        _ => return err("interface addresses must be a JSON array"),
    };
    let mut device: Vec<(String, String)> = Vec::new();
    for item in &addresses {
        if let Value::Object(entry) = item {
            device.push((
                entry.text("address").to_string(),
                entry.text("interface").to_string(),
            ));
        }
    }
    let mut listeners: Vec<Value> = Vec::new();
    for item in root.list("inbounds") {
        let Value::Object(inbound) = item else {
            continue;
        };
        let inbound_type = inbound.text("type");
        if !proxy_inbound(inbound_type) {
            continue;
        }
        let listen = listen_addr(inbound)?;
        let port = listen_port(inbound);
        let bind_interface = inbound.text("bind_interface").to_string();
        let lan = !listen.is_loopback()
            && (listen.is_unspecified()
                || is_global_unicast(listen)
                || is_link_local_unicast(listen));
        let (tls, authentication) = match inbound_type {
            "mixed" | "http" => (
                inbound
                    .object("tls")
                    .is_some_and(|tls| matches!(tls.get("enabled"), Some(Value::Bool(true)))),
                !inbound.list("users").is_empty(),
            ),
            _ => (false, !inbound.list("users").is_empty()),
        };
        let mut endpoints: Vec<Value> = Vec::new();
        if lan && port != 0 && inbound.text("netns").is_empty() {
            for (address_text, interface) in &device {
                if !bind_interface.is_empty() && &bind_interface != interface {
                    continue;
                }
                let Ok(address) = address_text.parse::<IpAddr>() else {
                    continue;
                };
                let address = match address {
                    IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(v6)),
                    v4 => v4,
                };
                if !is_global_unicast(address) {
                    continue;
                }
                if listen.is_unspecified() {
                    // :: accepts IPv4 on a dual-stack socket;
                    // 0.0.0.0 accepts only IPv4.
                    if listen.is_ipv4() && !address.is_ipv4() {
                        continue;
                    }
                } else if listen != address {
                    continue;
                }
                let endpoint = match address {
                    IpAddr::V4(v4) => format!("{v4}:{port}"),
                    IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                };
                if !endpoints
                    .iter()
                    .any(|item| matches!(item, Value::Str(text) if *text == endpoint))
                {
                    endpoints.push(Value::Str(endpoint));
                }
            }
        }
        listeners.push(Value::Object(Object::of(vec![
            ("type", Value::from(inbound_type)),
            ("tag", Value::from(inbound.text("tag"))),
            ("listen", Value::Str(listen.to_string())),
            ("port", int_value(i64::from(port))),
            ("bindInterface", Value::Str(bind_interface)),
            ("lan", Value::Bool(lan)),
            ("tls", Value::Bool(tls)),
            ("authentication", Value::Bool(authentication)),
            ("endpoints", Value::List(endpoints)),
        ])));
    }
    Ok(encode(&Value::List(listeners), false))
}

/// `SetUILANProxyEnabled`: preserves ports, tags, authentication,
/// TLS and routing; an explicit LAN bind is retained when
/// enabling, disabling restricts proxy inbounds to loopback.
/// `initial_port` is used only when no proxy inbound exists.
pub fn set_lan_proxy_enabled(
    config: &str,
    enabled: bool,
    initial_port: i32,
) -> Result<String, String> {
    set_lan_inner(config, enabled, initial_port).map_err(|error| error.message)
}

pub(crate) fn set_lan_inner(config: &str, enabled: bool, initial_port: i32) -> UiResult<String> {
    // Go parseConfig drops retired capture options first.
    let migrated = remove_retired_capture_options(config).map_err(UiError::new)?;
    let mut root = decode_object(&migrated)?;
    validate_lan_document(&root)?;
    let mut inbounds = root.list("inbounds").to_vec();
    let mut found = false;
    for item in &mut inbounds {
        let Value::Object(inbound) = item else {
            continue;
        };
        if !proxy_inbound(inbound.text("type")) {
            continue;
        }
        found = true;
        let address = listen_addr(inbound)?;
        if (enabled && !address.is_loopback()) || (!enabled && address.is_loopback()) {
            continue;
        }
        let next = if enabled {
            if address.is_ipv4() {
                "0.0.0.0"
            } else {
                "::"
            }
        } else if address.is_ipv4() {
            "127.0.0.1"
        } else {
            "::1"
        };
        inbound.set("listen", Value::from(next));
    }
    if enabled && !found {
        if !(1..=65535).contains(&initial_port) {
            return err("choose a proxy port between 1 and 65535");
        }
        let mut tags: Vec<String> = Vec::new();
        for item in &inbounds {
            if let Value::Object(inbound) = item {
                tags.push(inbound.text("tag").to_string());
                if listen_port(inbound) == initial_port as u16
                    && inbound.get("listen_port").is_some()
                {
                    return err(format!(
                        "port {initial_port} is already used by this profile"
                    ));
                }
            }
        }
        let mut tag = "sbr-lan".to_string();
        let mut suffix = 2;
        while tags.contains(&tag) {
            tag = format!("sbr-lan-{suffix}");
            suffix += 1;
        }
        inbounds.push(Value::Object(Object::of(vec![
            ("type", Value::from("mixed")),
            ("tag", Value::Str(tag)),
            ("listen", Value::from("0.0.0.0")),
            ("listen_port", int_value(i64::from(initial_port))),
        ])));
    }
    if !inbounds.is_empty() || root.get("inbounds").is_some() {
        root.set("inbounds", Value::List(inbounds));
    }
    Ok(encode(&Value::Object(root), true))
}

// ---------------------------------------------------------------------
// ui_capture_migration.go

/// `RemoveUIRetiredCaptureOptions`: drop the retired
/// deep-processing fields (`experimental.http_debug` and the
/// removed mitm/http_rewrite/scripts/modules extension) from a
/// stored profile. No markers -> input unchanged. This is the
/// host-invoked cleanup path; parsing a config that still
/// carries non-empty removed fields errors explicitly instead
/// of silently dropping user data.
pub fn remove_retired_capture_options(content: &str) -> Result<String, String> {
    remove_retired_inner(content).map_err(|error| error.message)
}

pub(crate) fn remove_retired_inner(content: &str) -> UiResult<String> {
    const RETIRED: [&str; 5] = ["http_debug", "mitm", "http_rewrite", "scripts", "modules"];
    if !RETIRED.iter().any(|name| content.contains(name)) {
        return Ok(content.to_string());
    }
    let mut root = decode_object(content)?;
    let Some(Value::Object(mut experimental)) = root.get("experimental").cloned() else {
        if root.get("experimental").is_none() {
            return Ok(content.to_string());
        }
        return err("experimental must be a JSON object");
    };
    let mut changed = false;
    for name in RETIRED {
        changed |= experimental.get(name).is_some();
        experimental.remove(name);
    }
    if !changed {
        return Ok(content.to_string());
    }
    root.set("experimental", Value::Object(experimental));
    Ok(encode(&Value::Object(root), false))
}
