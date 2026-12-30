//! GEN-01/02/03 alignment for inbounds/outbounds.
//!
//! Official decode (option/inbound.go, option/outbound.go via
//! sing/common/json badjson): unknown fields are a decode
//! error (DisallowUnknownFields; only the http inbound/
//! outbound custom decoders ignore them, handled by the
//! parsers' check_keys), a known field with the wrong JSON
//! type is a decode error, and `badoption.Duration` is the
//! sing badoption duration (Go units plus `d` = 24h, sign
//! allowed, bare "0" allowed; no `w`/`y`).
//! This module is the type table for every inbound/outbound
//! field (option/*.go in the SBR branch); known keys are
//! type-checked here and every problem is listed at once,
//! merged with the parser's own collected problems.
//!
//! Negative durations decode fine upstream and are then
//! treated as unset/default by the constructors (`<= 0`
//! checks), so they are stripped from the cleaned object
//! instead of erroring; hop_interval fields are the exception
//! (sing-quic validates them positive) and stay for the
//! existing explicit errors. The d/w/y extension in
//! `parse_duration` stays for provider update_interval etc.,
//! but inbound/outbound duration fields reject it here.

use crate::{invalid, ConfigError};
use serde_json::{Map, Value};

/// Omission selects beta.6 on both endpoints. Only an explicit "legacy" opts out.
/// This policy never enables authenticated lengths. Invalid values fail closed.
pub(crate) fn vmess_length_mode(
    obj: &Map<String, Value>,
) -> Result<common::VmessLengthMode, ConfigError> {
    use common::VmessLengthMode;
    match obj.get("authenticated_length_mode") {
        None => Ok(VmessLengthMode::default()),
        Some(Value::String(s)) if s == "legacy" => Ok(VmessLengthMode::Legacy),
        Some(Value::String(s)) if s == "beta.6" => Ok(VmessLengthMode::Beta6),
        _ => Err(invalid(
            "vmess: authenticated_length_mode must be legacy or beta.6",
        )),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Str,
    Bool,
    Int,
    U16,
    U32,
    /// badoption.Listable[string] / NetworkList: string or list.
    StrList,
    /// Plain []string: list only.
    ArrStr,
    /// []OutboundReference (option/outbound_reference.go):
    /// list of string-or-object references.
    ArrRef,
    ArrObj,
    Obj,
    /// badoption.Duration: strict Go duration string.
    Dur,
    /// UDPTimeoutCompat: duration string or seconds number.
    DurOrNum,
    /// MemoryBytes/NetworkBytes/FwMark: number or string.
    NumOrStr,
    BoolOrObj,
    /// option/tls.go TLSFragment: bool or method string.
    BoolOrStr,
    StrOrObj,
    Headers,
    /// http inbound version: int or list of ints.
    IntOrIntList,
    IntList,
    U16List,
    U32List,
    Any,
}

use Kind::*;

type Spec = &'static [(&'static str, Kind)];

const LISTEN: Spec = &[
    ("listen", Str),
    ("listen_port", U16),
    ("bind_interface", Str),
    ("routing_mark", NumOrStr),
    ("reuse_addr", Bool),
    ("netns", Str),
    ("disable_tcp_keep_alive", Bool),
    ("tcp_keep_alive", Dur),
    ("tcp_keep_alive_interval", Dur),
    ("tcp_keep_alive_count", Int),
    ("tcp_fast_open", Bool),
    ("tcp_multi_path", Bool),
    ("udp_gso", Bool),
    ("udp_fragment", Bool),
    ("udp_timeout", DurOrNum),
    ("detour", Str),
    ("proxy_protocol", Bool),
    ("proxy_protocol_accept_no_header", Bool),
    ("sniff", Bool),
    ("sniff_override_destination", Bool),
    ("sniff_timeout", Dur),
    ("domain_strategy", Str),
    ("udp_disable_domain_unmapping", Bool),
];

const DIALER: Spec = &[
    // OutboundReference: string tag or {"tag": ...} object.
    ("detour", StrOrObj),
    ("bind_interface", Str),
    ("inet4_bind_address", Str),
    ("inet6_bind_address", Str),
    ("bind_address_no_port", Bool),
    ("protect_path", Str),
    ("routing_mark", NumOrStr),
    ("reuse_addr", Bool),
    ("netns", Str),
    ("connect_timeout", Dur),
    ("tcp_fast_open", Bool),
    ("tcp_multi_path", Bool),
    ("disable_tcp_keep_alive", Bool),
    ("tcp_keep_alive", Dur),
    ("tcp_keep_alive_interval", Dur),
    ("tcp_keep_alive_count", Int),
    ("udp_gso", Bool),
    ("udp_fragment", Bool),
    ("domain_resolver", StrOrObj),
    ("network_strategy", Str),
    ("network_type", StrList),
    ("fallback_network_type", StrList),
    ("fallback_delay", Dur),
    ("domain_strategy", Str),
];

const SERVER: Spec = &[("server", Str), ("server_port", U16)];

const QUIC: Spec = &[
    ("idle_timeout", Dur),
    ("keep_alive_period", Dur),
    ("stream_receive_window", NumOrStr),
    ("connection_receive_window", NumOrStr),
    ("max_concurrent_streams", Int),
    ("initial_packet_size", Int),
    ("disable_path_mtu_discovery", Bool),
];

fn inbound_spec(ty: &str) -> Option<Vec<(&'static str, Kind)>> {
    let extra: Spec = match ty {
        "mixed" => &[
            ("users", ArrObj),
            ("set_system_proxy", Bool),
            ("domain_resolver", StrOrObj),
            ("tls", Obj),
        ],
        "socks" => &[("users", ArrObj), ("domain_resolver", StrOrObj)],
        "http" => &[
            ("users", ArrObj),
            ("set_system_proxy", Bool),
            ("domain_resolver", StrOrObj),
            ("version", IntOrIntList),
            ("h3_congestion_control", Str),
            ("tls", Obj),
        ],
        "direct" => &[
            ("network", StrList),
            ("override_address", Str),
            ("override_port", U16),
        ],
        "shadowsocks" | "shadowsocksr" => &[
            ("network", StrList),
            ("method", Str),
            ("password", Str),
            ("users", ArrObj),
            ("destinations", ArrObj),
            ("multiplex", Obj),
            ("managed", Bool),
            ("obfs_mode", Str),
            ("obfs_host", Str),
        ],
        "vless" => &[
            ("users", ArrObj),
            ("decryption", Str),
            ("tls", Obj),
            ("multiplex", Obj),
            ("transport", Obj),
        ],
        "vmess" => &[
            ("authenticated_length_mode", Str),
            ("users", ArrObj),
            ("tls", Obj),
            ("multiplex", Obj),
            ("transport", Obj),
        ],
        "trojan" => &[
            ("users", ArrObj),
            ("tls", Obj),
            ("fallback", Obj),
            ("fallback_for_alpn", Obj),
            ("multiplex", Obj),
            ("transport", Obj),
        ],
        "anytls" => &[
            ("users", ArrObj),
            ("tls", Obj),
            ("padding_scheme", StrList),
            ("fallback", Obj),
            ("fallback_for_alpn", Obj),
        ],
        "shadowtls" => &[
            ("version", Int),
            ("password", Str),
            ("users", ArrObj),
            ("handshake", Obj),
            ("handshake_for_server_name", Obj),
            ("strict_mode", Bool),
            ("wildcard_sni", Str),
        ],
        "hysteria" => &[
            ("up", NumOrStr),
            ("up_mbps", Int),
            ("down", NumOrStr),
            ("down_mbps", Int),
            ("obfs", Str),
            ("users", ArrObj),
            ("recv_window_conn", NumOrStr),
            ("recv_window_client", NumOrStr),
            ("max_conn_client", Int),
            ("disable_mtu_discovery", Bool),
            ("tls", Obj),
        ],
        "hysteria2" => &[
            ("up_mbps", Int),
            ("down_mbps", Int),
            ("obfs", Obj),
            ("users", ArrObj),
            ("ignore_client_bandwidth", Bool),
            ("tls", Obj),
            ("masquerade", Any),
            ("bbr_profile", Str),
            ("brutal_debug", Bool),
            ("realm", Obj),
        ],
        "tuic" => &[
            ("users", ArrObj),
            ("congestion_control", Str),
            ("auth_timeout", Dur),
            ("zero_rtt_handshake", Bool),
            ("heartbeat", Dur),
            ("tls", Obj),
        ],
        "naive" => &[
            ("users", ArrObj),
            ("network", StrList),
            ("quic_congestion_control", Str),
            ("tls", Obj),
        ],
        "snell" => &[
            ("version", Int),
            ("psk", Str),
            ("users", ArrObj),
            ("obfs_mode", Str),
            ("mode", Str),
            ("multi_user_authentication", Str),
        ],
        "cns" => &[("key", Str), ("password", Str), ("flag", Str)],
        "redirect" => &[],
        "tproxy" => &[
            ("network", StrList),
            ("udp_mapping", Str),
            ("udp_filtering", Str),
            ("udp_nat_max", U32),
        ],
        "tun" => {
            return Some(vec![
                ("interface_name", Str),
                ("netns", Str),
                ("mtu", U32),
                ("address", StrList),
                ("dns_mode", Str),
                ("dns_address", StrList),
                ("auto_route", Bool),
                ("iproute2_table_index", Int),
                ("iproute2_rule_index", Int),
                ("auto_redirect", Bool),
                ("auto_redirect_disable_mark_mode", Bool),
                ("auto_redirect_input_mark", NumOrStr),
                ("auto_redirect_output_mark", NumOrStr),
                ("auto_redirect_reset_mark", NumOrStr),
                ("auto_redirect_nfqueue", U16),
                ("auto_redirect_iproute2_fallback_rule_index", Int),
                ("exclude_mptcp", Bool),
                ("loopback_address", StrList),
                ("strict_route", Bool),
                ("route_address", StrList),
                ("route_address_set", StrList),
                ("route_exclude_address", StrList),
                ("route_exclude_address_set", StrList),
                ("include_interface", StrList),
                ("exclude_interface", StrList),
                ("include_uid", U32List),
                ("include_uid_range", StrList),
                ("exclude_uid", U32List),
                ("exclude_uid_range", StrList),
                ("include_android_user", IntList),
                ("include_package", StrList),
                ("exclude_package", StrList),
                ("include_mac_address", StrList),
                ("exclude_mac_address", StrList),
                ("udp_timeout", DurOrNum),
                ("udp_mapping", Str),
                ("udp_filtering", Str),
                ("udp_nat_max", U32),
                ("multi_queue", Bool),
                ("platform", Obj),
                ("stack", Str),
                ("gso", Bool),
                ("inet4_address", StrList),
                ("inet6_address", StrList),
                ("inet4_route_address", StrList),
                ("inet6_route_address", StrList),
                ("inet4_route_exclude_address", StrList),
                ("inet6_route_exclude_address", StrList),
                ("endpoint_independent_nat", Bool),
                ("sniff", Bool),
                ("sniff_override_destination", Bool),
                ("sniff_timeout", Dur),
                ("domain_strategy", Str),
                ("udp_disable_domain_unmapping", Bool),
            ]);
        }
        "cloudflared" => {
            return Some(vec![
                ("token", Str),
                ("ha_connections", Int),
                ("protocol", Str),
                ("post_quantum", Bool),
                ("edge_ip_version", Int),
                ("datagram_version", Str),
                ("grace_period", Dur),
                ("region", Str),
                ("control_dialer", Obj),
                ("tunnel_dialer", Obj),
            ]);
        }
        "tailcat" => {
            let mut spec: Vec<(&'static str, Kind)> = vec![
                ("private_key", Str),
                ("pre_shared_key", Str),
                ("users", ArrObj),
                ("derp_map_url", Str),
                ("derp_region", Int),
                ("derp_servers", Any),
                ("http_client", StrOrObj),
            ];
            spec.extend_from_slice(DIALER);
            return Some(spec);
        }
        _ => return None,
    };
    let mut spec: Vec<(&'static str, Kind)> = Vec::new();
    spec.extend_from_slice(LISTEN);
    if matches!(ty, "http" | "hysteria" | "hysteria2" | "tuic") {
        spec.extend_from_slice(QUIC);
    }
    spec.extend_from_slice(extra);
    Some(spec)
}

fn outbound_spec(ty: &str) -> Option<Vec<(&'static str, Kind)>> {
    let (dialer, server, extra): (bool, bool, Spec) = match ty {
        "direct" => (
            true,
            false,
            &[
                ("direct_domain_strategy", Str),
                ("proxy_protocol", U16),
                ("override_address", Str),
                ("override_port", U16),
            ],
        ),
        "block" | "pass" | "dns" | "wireguard" => (false, false, &[]),
        "socks" => (
            true,
            true,
            &[
                ("version", Str),
                ("username", Str),
                ("password", Str),
                ("network", StrList),
                ("udp_over_tcp", BoolOrObj),
                ("inner_domain_resolver", StrOrObj),
            ],
        ),
        "shadowsocks" => (
            true,
            true,
            &[
                ("method", Str),
                ("password", Str),
                ("plugin", Str),
                ("plugin_opts", Str),
                ("network", StrList),
                ("udp_over_tcp", BoolOrObj),
                ("multiplex", Obj),
            ],
        ),
        "shadowsocksr" => (
            true,
            true,
            &[
                ("method", Str),
                ("password", Str),
                ("obfs", Str),
                ("obfs_param", Str),
                ("protocol", Str),
                ("protocol_param", Str),
                ("network", StrList),
            ],
        ),
        "vless" => (
            true,
            true,
            &[
                ("uuid", Str),
                ("flow", Str),
                ("encryption", Str),
                ("network", StrList),
                ("tls", Obj),
                ("multiplex", Obj),
                ("transport", Obj),
                ("packet_encoding", Str),
            ],
        ),
        "vmess" => (
            true,
            true,
            &[
                ("uuid", Str),
                ("security", Str),
                ("alter_id", Int),
                ("global_padding", Bool),
                ("authenticated_length", Bool),
                ("authenticated_length_mode", Str),
                ("network", StrList),
                ("tls", Obj),
                ("packet_encoding", Str),
                ("multiplex", Obj),
                ("transport", Obj),
            ],
        ),
        "trojan" => (
            true,
            true,
            &[
                ("password", Str),
                ("network", StrList),
                ("tls", Obj),
                ("multiplex", Obj),
                ("transport", Obj),
            ],
        ),
        "anytls" => (
            true,
            true,
            &[
                ("password", Str),
                ("idle_session_check_interval", Dur),
                ("idle_session_timeout", Dur),
                ("min_idle_session", Int),
                ("client_metadata", Str),
                ("disable_reuse", Bool),
                ("tls", Obj),
            ],
        ),
        "shadowtls" => (
            true,
            true,
            &[("version", Int), ("password", Str), ("tls", Obj)],
        ),
        "hysteria2" => (
            true,
            true,
            &[
                ("server_ports", StrList),
                ("hop_interval", Dur),
                ("hop_interval_max", Dur),
                ("up_mbps", Int),
                ("down_mbps", Int),
                ("obfs", Obj),
                ("password", Str),
                ("network", StrList),
                ("tls", Obj),
                ("bbr_profile", Str),
                ("brutal_debug", Bool),
                ("disable_chrome_parrot", Bool),
                ("realm", Obj),
            ],
        ),
        "hysteria" => (
            true,
            true,
            &[
                ("server_ports", StrList),
                ("hop_interval", Dur),
                ("up", NumOrStr),
                ("up_mbps", Int),
                ("down", NumOrStr),
                ("down_mbps", Int),
                ("obfs", Str),
                ("auth", Str),
                ("auth_str", Str),
                ("recv_window_conn", NumOrStr),
                ("recv_window", NumOrStr),
                ("disable_mtu_discovery", Bool),
                ("network", StrList),
                ("tls", Obj),
            ],
        ),
        "tuic" => (
            true,
            true,
            &[
                ("uuid", Str),
                ("password", Str),
                ("congestion_control", Str),
                ("udp_relay_mode", Str),
                ("udp_over_stream", Bool),
                ("zero_rtt_handshake", Bool),
                ("heartbeat", Dur),
                ("network", StrList),
                ("tls", Obj),
            ],
        ),
        "ssh" => (
            true,
            true,
            &[
                ("user", Str),
                ("password", Str),
                ("private_key", StrList),
                ("private_key_path", Str),
                ("private_key_passphrase", Str),
                ("host_key", StrList),
                ("host_key_algorithms", StrList),
                ("client_version", Str),
                ("cipher", StrList),
                ("mac", StrList),
                ("kex_algorithm", StrList),
            ],
        ),
        "http" => (
            true,
            true,
            &[
                ("username", Str),
                ("password", Str),
                ("path", Str),
                ("headers", Headers),
                ("version", Int),
                ("disable_version_fallback", Bool),
                ("connection_rotation_interval", Dur),
                ("h3_congestion_control", Str),
                ("udp_fast_open", Bool),
                ("del_host", Bool),
                ("tls", Obj),
            ],
        ),
        "naive" => (
            true,
            true,
            &[
                ("username", Str),
                ("password", Str),
                ("insecure_concurrency", Int),
                ("extra_headers", Headers),
                ("stream_receive_window", NumOrStr),
                ("connection_receive_window", NumOrStr),
                ("connection_rotation_interval", Dur),
                ("udp_over_tcp", BoolOrObj),
                ("quic", Bool),
                ("quic_congestion_control", Str),
                ("quic_session_receive_window", NumOrStr),
                ("tls", Obj),
            ],
        ),
        "snell" => (
            true,
            true,
            &[
                ("version", Int),
                ("psk", Str),
                ("userkey", Str),
                ("reuse", Bool),
                ("network", StrList),
                ("obfs_mode", Str),
                ("obfs_host", Str),
                ("mode", Str),
                ("quic_proxy_mode", Bool),
            ],
        ),
        "cns" => (
            true,
            true,
            &[
                ("key", Str),
                ("password", Str),
                ("flag", Str),
                ("network", StrList),
                ("headers", Headers),
            ],
        ),
        "tor" => (
            true,
            false,
            &[
                ("executable_path", Str),
                ("extra_args", ArrStr),
                ("data_directory", Str),
                ("torrc", Obj),
            ],
        ),
        "bridge" => (
            false,
            false,
            &[
                ("interface", Str),
                ("bridge_name", Str),
                ("iproute2_table_index", Int),
                ("iproute2_rule_index", Int),
                ("domain_resolver", StrOrObj),
            ],
        ),
        "tailcat" => (
            true,
            false,
            &[
                ("private_key", Str),
                ("server_public_key", Str),
                ("server_disco_key", Str),
                ("pre_shared_key", Str),
                ("derp_map_url", Str),
                ("derp_region", Int),
                ("derp_servers", Any),
                ("http_client", StrOrObj),
            ],
        ),
        "selector" => (
            false,
            false,
            &[
                ("outbounds", ArrRef),
                ("providers", ArrStr),
                ("exclude", Str),
                ("include", Str),
                ("use_all_providers", Bool),
                ("default", StrOrObj),
                ("interrupt_exist_connections", Bool),
            ],
        ),
        "urltest" => (
            false,
            false,
            &[
                ("outbounds", ArrRef),
                ("providers", ArrStr),
                ("exclude", Str),
                ("include", Str),
                ("use_all_providers", Bool),
                ("url", Str),
                ("interval", Dur),
                ("tolerance", U16),
                ("idle_timeout", Dur),
                ("interrupt_exist_connections", Bool),
                ("fallback", Obj),
            ],
        ),
        "loadbalance" => (
            false,
            false,
            &[
                ("outbounds", ArrRef),
                ("providers", ArrStr),
                ("exclude", Str),
                ("include", Str),
                ("use_all_providers", Bool),
                ("url", Str),
                ("interval", Dur),
                ("idle_timeout", Dur),
                ("ttl", Dur),
                ("strategy", Str),
            ],
        ),
        _ => return None,
    };
    let mut spec: Vec<(&'static str, Kind)> = Vec::new();
    if dialer {
        spec.extend_from_slice(DIALER);
    }
    if server {
        spec.extend_from_slice(SERVER);
    }
    if matches!(ty, "http" | "hysteria" | "hysteria2" | "tuic") {
        spec.extend_from_slice(QUIC);
    }
    spec.extend_from_slice(extra);
    Some(spec)
}

/// badoption.Duration syntax (Go units plus `d`); returns the sign.
pub(crate) fn go_duration_sign(s: &str) -> Option<bool> {
    let mut rest = s;
    let mut negative = false;
    if let Some(r) = rest.strip_prefix('-') {
        negative = true;
        rest = r;
    } else if let Some(r) = rest.strip_prefix('+') {
        rest = r;
    }
    if rest == "0" {
        return Some(negative);
    }
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let split = rest
            .find(|c: char| c.is_ascii_alphabetic() || c == 'µ' || c == 'μ')
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(split);
        // Go: decimal with optional fraction, at least one digit.
        let digits = num.chars().filter(|c| c.is_ascii_digit()).count();
        if digits == 0
            || num.matches('.').count() > 1
            || !num.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            return None;
        }
        let (unit, next) = ["ms", "us", "µs", "μs", "ns", "s", "m", "h", "d"]
            .iter()
            .find_map(|u| tail.strip_prefix(u).map(|n| (*u, n)))?;
        let _ = unit;
        rest = next;
    }
    Some(negative)
}

pub(crate) fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_int(v: &Value) -> bool {
    v.as_i64().is_some() || v.as_u64().is_some()
}

fn check_kind(kind: Kind, value: &Value, path: &str, problems: &mut Vec<String>) -> bool {
    // Go JSON null is a no-op for every field type here.
    if value.is_null() || kind == Any {
        return true;
    }
    let ok = match kind {
        Str => value.is_string(),
        Bool => value.is_boolean(),
        Int => is_int(value),
        U16 => value.as_u64().is_some_and(|n| u16::try_from(n).is_ok()),
        U32 => value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
        StrList => {
            value.is_string()
                || value
                    .as_array()
                    .is_some_and(|a| a.iter().all(|v| v.is_string() || v.is_null()))
        }
        // Go []string: a null element decodes to "" and is kept.
        ArrStr => value
            .as_array()
            .is_some_and(|a| a.iter().all(|v| v.is_string() || v.is_null())),
        ArrRef => value.as_array().is_some_and(|a| {
            a.iter()
                .all(|v| v.is_string() || v.is_object() || v.is_null())
        }),
        ArrObj => value
            .as_array()
            .is_some_and(|a| a.iter().all(|v| v.is_object())),
        Obj => value.is_object(),
        Dur => value
            .as_str()
            .is_some_and(|s| go_duration_sign(s).is_some()),
        DurOrNum => {
            is_int(value)
                || value
                    .as_str()
                    .is_some_and(|s| go_duration_sign(s).is_some())
        }
        NumOrStr => value.is_number() || value.is_string(),
        BoolOrObj => value.is_boolean() || value.is_object(),
        BoolOrStr => value.is_boolean() || value.is_string(),
        StrOrObj => value.is_string() || value.is_object(),
        Headers => value.as_object().is_some_and(|o| {
            o.values().all(|v| {
                v.is_string()
                    || v.is_null()
                    || v.as_array()
                        .is_some_and(|a| a.iter().all(|x| x.is_string() || x.is_null()))
            })
        }),
        IntOrIntList => is_int(value) || value.as_array().is_some_and(|a| a.iter().all(is_int)),
        IntList => is_int(value) || value.as_array().is_some_and(|a| a.iter().all(is_int)),
        U16List => {
            value.as_u64().is_some_and(|n| u16::try_from(n).is_ok())
                || value.as_array().is_some_and(|a| {
                    a.iter()
                        .all(|v| v.as_u64().is_some_and(|n| u16::try_from(n).is_ok()))
                })
        }
        U32List => {
            value.as_u64().is_some_and(|n| u32::try_from(n).is_ok())
                || value.as_array().is_some_and(|a| {
                    a.iter()
                        .all(|v| v.as_u64().is_some_and(|n| u32::try_from(n).is_ok()))
                })
        }
        Any => true,
    };
    if !ok {
        problems.push(format!(
            "{path}: wrong type {} (official decode error)",
            type_name(value)
        ));
    }
    ok
}

const USER_SPEC: Spec = &[
    ("name", Str),
    ("username", Str),
    ("password", Str),
    ("uuid", Str),
    ("flow", Str),
    ("alterId", Int),
    ("userkey", Str),
    ("psk", Str),
    ("auth", Str),
    ("auth_str", Str),
    ("public_key", Str),
];

fn tls_spec(inbound: bool) -> Vec<(&'static str, Kind)> {
    let mut spec: Vec<(&'static str, Kind)> = vec![
        ("enabled", Bool),
        ("engine", Str),
        ("disable_sni", Bool),
        ("server_name", Str),
        ("server_names", StrList),
        ("certificate_server_name", Str),
        ("insecure", Bool),
        ("alpn", StrList),
        ("min_version", Str),
        ("max_version", Str),
        ("cipher_suites", StrList),
        ("curve_preferences", StrList),
        ("certificate", StrList),
        ("certificate_path", Str),
        ("certificate_sha256", StrList),
        ("certificate_public_key_sha256", StrList),
        ("certificate_pin_sha256", Str),
        ("client_certificate", StrList),
        ("client_certificate_sha256", StrList),
        ("client_certificate_public_key_sha256", StrList),
        ("client_key", StrList),
        ("client_key_path", Str),
        ("key", StrList),
        ("key_path", Str),
        ("client_authentication", Str),
        ("fragment", BoolOrStr),
        ("fragment_fallback_delay", Dur),
        ("record_fragment", Bool),
        ("spoof", Str),
        ("spoof_method", Str),
        ("kernel_tx", Bool),
        ("kernel_rx", Bool),
        ("handshake_timeout", Dur),
        ("certificate_provider", StrOrObj),
        ("acme", Obj),
        ("ech", Obj),
        ("utls", Obj),
        ("reality", Obj),
        ("reject_unknown_sni", Bool),
    ];
    // option/tls.go: inbound client_certificate_path is
    // Listable, outbound is a plain string.
    spec.push((
        "client_certificate_path",
        if inbound { StrList } else { Str },
    ));
    spec
}

fn nested_spec(key: &str, inbound: bool) -> Option<Vec<(&'static str, Kind)>> {
    let spec: Vec<(&'static str, Kind)> = match key {
        "tls" => tls_spec(inbound),
        "transport" => vec![
            ("type", Str),
            ("path", Str),
            ("host", StrList),
            ("method", Str),
            ("headers", Headers),
            ("max_early_data", U32),
            ("early_data_header_name", Str),
            ("idle_timeout", Dur),
            ("ping_timeout", Dur),
            ("service_name", Str),
            ("permit_without_stream", Bool),
            // xhttp (SBR option/v2rayxhttp.go)
            ("mode", Str),
            ("x_padding_bytes", NumOrStr),
            ("x_padding_obfs_mode", Bool),
            ("x_padding_key", Str),
            ("x_padding_header", Str),
            ("x_padding_placement", Str),
            ("x_padding_method", Str),
            ("uplink_http_method", Str),
            ("session_placement", Str),
            ("session_key", Str),
            ("session_id_table", Str),
            ("session_id_length", NumOrStr),
            ("seq_placement", Str),
            ("seq_key", Str),
            ("uplink_data_placement", Str),
            ("uplink_data_key", Str),
            ("uplink_chunk_size", NumOrStr),
            ("no_grpc_header", Bool),
            ("no_sse_header", Bool),
            ("sc_max_each_post_bytes", NumOrStr),
            ("sc_min_posts_interval_ms", NumOrStr),
            ("sc_max_buffered_posts", Int),
            ("sc_stream_up_server_secs", NumOrStr),
            ("server_max_header_bytes", Int),
            ("xmux", Obj),
            ("download_settings", Obj),
            ("user_agent", Str),
            ("quic_congestion", Str),
            ("quic_up", U32),
        ],
        "multiplex" => vec![
            ("enabled", Bool),
            ("protocol", Str),
            ("max_connections", Int),
            ("min_streams", Int),
            ("max_streams", Int),
            ("padding", Bool),
            ("brutal", Obj),
        ],
        "brutal" => vec![("enabled", Bool), ("up_mbps", Int), ("down_mbps", Int)],
        "fallback" => vec![
            ("server", Str),
            ("server_port", U16),
            ("enabled", Bool),
            ("max_delay", Dur),
        ],
        "handshake" => {
            let mut s: Vec<(&'static str, Kind)> = SERVER.to_vec();
            s.extend_from_slice(DIALER);
            s
        }
        "obfs" => vec![
            ("type", Str),
            ("password", Str),
            ("min_packet_size", Int),
            ("max_packet_size", Int),
        ],
        "masquerade" => vec![
            ("type", Str),
            ("directory", Str),
            ("url", Str),
            ("rewrite_host", Bool),
            ("status_code", Int),
            ("headers", Headers),
            ("content", Str),
        ],
        "realm" => vec![
            ("server_url", Str),
            ("token", Str),
            ("realm_id", Str),
            ("stun_servers", StrList),
            ("ip_version", Int),
            ("port_mapping", Obj),
            ("http_client", StrOrObj),
            ("stun_domain_resolver", StrOrObj),
        ],
        "port_mapping" => vec![("enabled", Bool), ("timeout", Dur), ("lifetime", Dur)],
        "domain_resolver" | "inner_domain_resolver" | "stun_domain_resolver" => vec![
            ("server", Str),
            ("timeout", Dur),
            ("strategy", Str),
            ("disable_cache", Bool),
            ("disable_optimistic_cache", Bool),
            ("rewrite_ttl", U32),
            ("client_subnet", Str),
        ],
        "udp_over_tcp" => vec![("enabled", Bool), ("version", Int)],
        "ech" => vec![
            ("enabled", Bool),
            ("config", StrList),
            ("config_path", Str),
            ("query_server_name", Str),
            ("key", StrList),
            ("key_path", Str),
            ("pq_signature_schemes_enabled", Bool),
            ("dynamic_record_sizing_disabled", Bool),
        ],
        "utls" => vec![("enabled", Bool), ("fingerprint", Str)],
        "reality" => vec![
            ("enabled", Bool),
            ("public_key", Str),
            ("short_id", Any),
            ("handshake", Obj),
            ("private_key", Str),
            ("max_time_difference", Dur),
        ],
        "xmux" => vec![
            ("max_concurrency", NumOrStr),
            ("max_connections", NumOrStr),
            ("c_max_reuse_times", NumOrStr),
            ("h_max_request_times", NumOrStr),
            ("h_max_reusable_secs", NumOrStr),
            ("h_keep_alive_period", Int),
        ],
        "download_settings" => {
            let mut s: Vec<(&'static str, Kind)> = vec![
                ("enabled", Bool),
                ("server", Str),
                ("server_port", U16),
                ("tls", Obj),
            ];
            s.extend_from_slice(DIALER);
            if let Some(transport) = nested_spec("transport", inbound) {
                s.extend(transport.into_iter().filter(|(k, _)| *k != "type"));
            }
            s
        }
        "platform" => vec![("http_proxy", Obj)],
        "http_proxy" => vec![
            ("enabled", Bool),
            ("server", Str),
            ("server_port", U16),
            ("bypass_domain", StrList),
            ("match_domain", StrList),
        ],
        "control_dialer" | "tunnel_dialer" => DIALER.to_vec(),
        "local" | "shared" => vec![
            ("enabled", Bool),
            ("dns_mode", Str),
            ("data_plane", Str),
            ("cgroup_path", Str),
            ("default_interface", Bool),
            ("interface", StrList),
            ("ipv6", Bool),
            ("bypass_private_address", Bool),
            ("bypass_rule_set", StrList),
            ("bypass_exclude", StrList),
            ("include_source_cidr", StrList),
            ("exclude_source_cidr", StrList),
            ("include_uid", U32List),
            ("include_uid_range", StrList),
            ("exclude_uid", U32List),
            ("exclude_uid_range", StrList),
            ("include_android_user", IntList),
            ("include_package", StrList),
            ("exclude_package", StrList),
            ("include_mac_address", StrList),
            ("exclude_mac_address", StrList),
            ("bypass_port", U16List),
            ("bypass_port_range", StrList),
        ],
        "torrc" => return None,
        _ => return None,
    };
    Some(spec)
}

fn validate_obj(
    obj: &Map<String, Value>,
    spec: &[(&str, Kind)],
    path: &str,
    inbound: bool,
    problems: &mut Vec<String>,
) -> Map<String, Value> {
    let mut cleaned = obj.clone();
    for (key, kind) in spec {
        let Some(value) = obj.get(*key) else {
            continue;
        };
        let field_path = format!("{path}.{key}");
        if !check_kind(*kind, value, &field_path, problems) {
            continue;
        }
        // Negative duration = unset upstream (see module doc).
        let negative_duration = match kind {
            Dur => value
                .as_str()
                .is_some_and(|s| go_duration_sign(s) == Some(true)),
            DurOrNum => {
                value.as_i64().is_some_and(|n| n < 0)
                    || value
                        .as_str()
                        .is_some_and(|s| go_duration_sign(s) == Some(true))
            }
            _ => false,
        };
        if negative_duration
            && !matches!(
                *key,
                "connect_timeout"
                    | "fallback_delay"
                    | "hop_interval"
                    | "hop_interval_max"
                    | "sniff_timeout"
                    | "connection_rotation_interval"
            )
        {
            cleaned.remove(*key);
            continue;
        }
        match *key {
            "users" | "destinations" => {
                if let Some(items) = value.as_array() {
                    let mut out = Vec::new();
                    for (i, item) in items.iter().enumerate() {
                        if let Some(item) = item.as_object() {
                            let item_spec: Vec<(&str, Kind)> = if *key == "users" {
                                USER_SPEC.to_vec()
                            } else {
                                vec![
                                    ("name", Str),
                                    ("password", Str),
                                    ("server", Str),
                                    ("server_port", U16),
                                ]
                            };
                            out.push(Value::Object(validate_obj(
                                item,
                                &item_spec,
                                &format!("{field_path}[{i}]"),
                                inbound,
                                problems,
                            )));
                        } else {
                            out.push(item.clone());
                        }
                    }
                    cleaned.insert(key.to_string(), Value::Array(out));
                }
            }
            "fallback_for_alpn" | "handshake_for_server_name" => {
                if let Some(map) = value.as_object() {
                    let mut out = Map::new();
                    for (name, item) in map {
                        match item.as_object() {
                            Some(item) => {
                                let mut item_spec: Vec<(&str, Kind)> = SERVER.to_vec();
                                if *key == "handshake_for_server_name" {
                                    item_spec.extend_from_slice(DIALER);
                                }
                                out.insert(
                                    name.clone(),
                                    Value::Object(validate_obj(
                                        item,
                                        &item_spec,
                                        &format!("{field_path}.{name}"),
                                        inbound,
                                        problems,
                                    )),
                                );
                            }
                            None => {
                                if !item.is_null() {
                                    problems.push(format!(
                                        "{field_path}.{name}: wrong type {} (official decode error)",
                                        type_name(item)
                                    ));
                                }
                                out.insert(name.clone(), item.clone());
                            }
                        }
                    }
                    cleaned.insert(key.to_string(), Value::Object(out));
                }
            }
            "torrc" => {
                if let Some(map) = value.as_object() {
                    for (name, item) in map {
                        if !item.is_string() && !item.is_null() {
                            problems.push(format!(
                                "{field_path}.{name}: wrong type {} (official decode error)",
                                type_name(item)
                            ));
                        }
                    }
                }
            }
            "derp_servers" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        if let Some(item) = item.as_object() {
                            // beta.5 generic DERPServerOptions
                            // (option/tailscale.go, shared by
                            // tailcat): server/server_port/
                            // stun_port/tls. The old tailcat
                            // entry fields (host/ipv4/ipv6/
                            // derp_port/cert_name) are unknown
                            // fields upstream and error here.
                            for key in item.keys() {
                                if !matches!(
                                    key.as_str(),
                                    "server" | "server_port" | "stun_port" | "tls"
                                ) {
                                    problems
                                        .push(format!("{field_path}[{i}]: unknown field: {key}"));
                                }
                            }
                            validate_obj(
                                item,
                                &[
                                    ("server", Str),
                                    ("server_port", U16),
                                    ("stun_port", U16),
                                    ("tls", Obj),
                                ],
                                &format!("{field_path}[{i}]"),
                                inbound,
                                problems,
                            );
                        } else if !item.is_string() && !item.is_null() {
                            problems.push(format!(
                                "{field_path}[{i}]: wrong type {} (official decode error)",
                                type_name(item)
                            ));
                        }
                    }
                } else if let Some(item) = value.as_object() {
                    // Listable: a single object entry.
                    for key in item.keys() {
                        if !matches!(key.as_str(), "server" | "server_port" | "stun_port" | "tls") {
                            problems.push(format!("{field_path}: unknown field: {key}"));
                        }
                    }
                    validate_obj(
                        item,
                        &[
                            ("server", Str),
                            ("server_port", U16),
                            ("stun_port", U16),
                            ("tls", Obj),
                        ],
                        &field_path,
                        inbound,
                        problems,
                    );
                } else if !value.is_string() && !value.is_null() {
                    problems.push(format!(
                        "{field_path}: wrong type {} (official decode error)",
                        type_name(value)
                    ));
                }
            }
            _ => {
                if let (Some(nested), Some(item)) = (nested_spec(key, inbound), value.as_object()) {
                    let cleaned_nested =
                        validate_obj(item, &nested, &field_path, inbound, problems);
                    cleaned.insert(key.to_string(), Value::Object(cleaned_nested));
                }
            }
        }
    }
    cleaned
}

/// Validate one inbound/outbound object; returns the cleaned
/// object (negative durations stripped) for the parser plus
/// every type problem found. Problems do not short-circuit:
/// the caller still runs the parser so its collected problems
/// (tun validation, unknown fields, ...) are reported in the
/// same error. Unknown type names return the object unchanged
/// so the parser produces the official unknown-type error.
pub(crate) fn validate_inout(
    obj: &Map<String, Value>,
    ty: &str,
    inbound: bool,
) -> (Map<String, Value>, Vec<String>) {
    let spec = if inbound {
        inbound_spec(ty)
    } else {
        outbound_spec(ty)
    };
    let Some(spec) = spec else {
        return (obj.clone(), Vec::new());
    };
    let what = format!("{} {ty}", if inbound { "inbound" } else { "outbound" });
    let mut problems = Vec::new();
    // type/tag are key fields: wrong type is a decode error.
    for key in ["type", "tag"] {
        if let Some(value) = obj.get(key) {
            check_kind(Str, value, &format!("{what}.{key}"), &mut problems);
        }
    }
    let cleaned = validate_obj(obj, &spec, &what, inbound, &mut problems);
    (cleaned, problems)
}

/// Merge validate_inout problems into a parser result: a
/// config with type problems never parses successfully, and
/// when the parser also fails both problem lists are kept.
pub(crate) fn merge_problems<T>(
    result: Result<T, ConfigError>,
    problems: Vec<String>,
) -> Result<T, ConfigError> {
    if problems.is_empty() {
        return result;
    }
    match result {
        Ok(_) => Err(invalid(problems.join("; "))),
        Err(e) => Err(invalid(format!("{e}; {}", problems.join("; ")))),
    }
}

#[cfg(test)]
mod vmess_length_mode_tests {
    use super::*;
    use common::VmessLengthMode;
    use serde_json::json;

    #[test]
    fn vmess_length_mode_is_per_endpoint_and_strict() {
        let mut obj = Map::new();
        assert_eq!(vmess_length_mode(&obj).unwrap(), VmessLengthMode::Beta6);
        assert_eq!(vmess_length_mode(&obj).unwrap(), VmessLengthMode::default());
        for (name, mode) in [
            ("legacy", VmessLengthMode::Legacy),
            ("beta.6", VmessLengthMode::Beta6),
        ] {
            obj.insert("authenticated_length_mode".into(), json!(name));
            assert_eq!(vmess_length_mode(&obj).unwrap(), mode);
            for inbound in [true, false] {
                assert!(validate_inout(&obj, "vmess", inbound).1.is_empty());
            }
        }
        for invalid in [
            json!(""),
            json!("auto"),
            json!("beta6"),
            json!("Legacy"),
            json!(null),
            json!(false),
            json!(1),
            json!([]),
            json!({}),
        ] {
            obj.insert("authenticated_length_mode".into(), invalid);
            assert!(vmess_length_mode(&obj).is_err());
        }
    }

    #[test]
    fn vmess_length_mode_type_errors_are_collected() {
        for inbound in [true, false] {
            let obj = json!({"authenticated_length_mode": true, "tls": 1});
            let (_, problems) = validate_inout(obj.as_object().unwrap(), "vmess", inbound);
            assert!(problems
                .iter()
                .any(|s| s.contains("authenticated_length_mode")));
            assert!(problems.iter().any(|s| s.contains("tls")));
        }
    }
}
