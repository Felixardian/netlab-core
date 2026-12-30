use super::*;

/// option/wireguard.go + protocol/wireguard/endpoint.go +
/// transport/wireguard/endpoint.go validation, problems listed all
/// at once.
pub(crate) fn parse_wireguard(obj: &Map<String, Value>) -> Result<WireGuardOptions, ConfigError> {
    crate::wire::check_scalars(obj, "wireguard");
    let mut keys = vec![
        "type",
        "tag",
        "tcp_congestion_control",
        "gso",
        "inner_domain_resolver",
        "system",
        "name",
        "mtu",
        "address",
        "private_key",
        "listen_port",
        "peers",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "workers",
        "on_demand",
        "detour",
        "domain_resolver",
    ];
    keys.extend(DIALER_EXTRA_KEYS);
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !keys.contains(&key.as_str()) {
            problems.push(format!("wireguard endpoint: unknown field: {key}"));
        }
    }
    // DialerOptions fields we do not implement (non-empty = error).
    for key in DIALER_UNIMPL {
        if obj.get(*key).is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
        }) {
            problems.push(format!("wireguard endpoint: unimplemented field: {key}"));
        }
    }
    let mut wg = WireGuardOptions {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        private_key: get_str(obj, "private_key").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        detour: get_ref(obj, "detour").filter(|d| !d.is_empty()),
        ..Default::default()
    };
    parse_device_common(
        obj,
        "wireguard",
        &mut problems,
        &mut wg.tcp_congestion_control,
        &mut wg.gso,
        &mut wg.inner_domain_resolver,
    );
    wg.mtu = match obj.get("mtu") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: mtu must be an unsigned integer".into());
                0
            }
        },
    };
    wg.listen_port = match obj.get("listen_port") {
        None | Some(Value::Null) => 0,
        Some(_) => match get_u16(obj, "listen_port") {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: listen_port must be 0-65535".into());
                0
            }
        },
    };
    wg.udp_nat_max = match obj.get("udp_nat_max") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push("wireguard endpoint: udp_nat_max must be an unsigned integer".into());
                0
            }),
    };
    wg.workers = match obj.get("workers") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_i64().unwrap_or_else(|| {
            problems.push("wireguard endpoint: workers must be an integer".into());
            0
        }),
    };
    // transport/wireguard/endpoint.go: missing private key / decode.
    if wg.private_key.is_empty() {
        problems.push("missing private key".into());
    } else {
        match base64_decode_strict(&wg.private_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid private key, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push("decode private key: illegal base64 data".into()),
        }
    }
    for prefix in &wg.address {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard endpoint: invalid address prefix: {prefix}"
            ));
        }
    }
    // protocol/wireguard/endpoint.go NewEndpoint conflict.
    if wg.detour.is_some() && wg.listen_port != 0 {
        problems.push("`listen_port` is conflict with `detour`".into());
    }
    for (key, value) in [
        ("udp_mapping", &wg.udp_mapping),
        ("udp_filtering", &wg.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "wireguard endpoint: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    wg.udp_timeout = match obj.get("udp_timeout") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(_) => {
            problems.push("wireguard endpoint: invalid udp_timeout".into());
            None
        }
    };
    wg.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    if let Some(peers) = obj.get("peers").filter(|v| !v.is_null()) {
        match peers.as_array() {
            None => problems.push("wireguard endpoint: peers must be an array".into()),
            Some(peers) => {
                for (i, peer) in peers.iter().enumerate() {
                    // Keep the peer even with problems so
                    // endpoint-level checks (explicit mode,
                    // duplicate tags) still see it and all
                    // problems are reported together.
                    let (peer, peer_problems) = parse_wireguard_peer(peer, i);
                    wg.peers.push(peer);
                    problems.extend(peer_problems);
                }
            }
        }
    }
    // reF1nd mixed mode (beta.6-reF1nd.1): any explicit
    // allowed_ips puts the endpoint in explicit routing
    // mode. Peers with allowed_ips join the primary
    // cryptokey table and may also carry a tag; peers
    // omitting allowed_ips must carry a non-empty tag and
    // act as pure tag-selected outbound peers. An explicit
    // empty list is rejected. Without any allowed_ips the
    // first peer is the default route. Duplicate peer
    // tags are an error.
    if wg.explicit_routing() {
        for (i, peer) in wg.peers.iter().enumerate() {
            if peer.allowed_ips_set && peer.allowed_ips.is_empty() {
                problems.push(format!("missing allowed ips for peer {i}"));
            }
            if !peer.allowed_ips_set && peer.tag.is_empty() {
                problems.push(format!(
                    "missing tag for peer {i}: peers without allowed_ips must set a tag in explicit routing mode"
                ));
            }
        }
    }
    let mut peer_tags = std::collections::HashSet::new();
    for peer in &wg.peers {
        if !peer.tag.is_empty() && !peer_tags.insert(peer.tag.as_str()) {
            problems.push(format!("duplicate WireGuard peer tag: {}", peer.tag));
        }
    }
    if problems.is_empty() {
        Ok(wg)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

pub(crate) fn parse_wireguard_peer(v: &Value, index: usize) -> (WireGuardPeer, Vec<String>) {
    let obj = match obj_of(v, "wireguard peer") {
        Ok(obj) => obj,
        Err(e) => return (WireGuardPeer::default(), vec![e.to_string()]),
    };
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if ![
            "tag",
            "address",
            "port",
            "public_key",
            "pre_shared_key",
            "allowed_ips",
            "persistent_keepalive_interval",
            "reserved",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("wireguard peer {index}: unknown field: {key}"));
        }
    }
    // option/wireguard.go checkPeerFields: an explicit
    // empty peer tag is an error, not an untagged peer.
    if matches!(obj.get("tag"), Some(Value::String(tag)) if tag.is_empty()) {
        problems.push(format!("empty tag for peer {index}"));
    }
    let mut peer = WireGuardPeer {
        tag: get_str(obj, "tag").unwrap_or_default(),
        address: get_str(obj, "address").unwrap_or_default(),
        public_key: get_str(obj, "public_key").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        allowed_ips: get_str_list(obj, "allowed_ips"),
        // Explicit allowed_ips selects explicit routing
        // (empty list rejected at endpoint level);
        // absent/null leaves the peer tag-selected.
        allowed_ips_set: obj.get("allowed_ips").is_some_and(|v| !v.is_null()),
        ..Default::default()
    };
    peer.port = match obj.get("port") {
        None => 0,
        Some(_) => get_u16(obj, "port").unwrap_or_else(|| {
            problems.push(format!("wireguard peer {index}: port must be 0-65535"));
            0
        }),
    };
    peer.persistent_keepalive_interval = match obj.get("persistent_keepalive_interval") {
        None => 0,
        Some(_) => get_u16(obj, "persistent_keepalive_interval").unwrap_or_else(|| {
            problems.push(format!(
                "wireguard peer {index}: persistent_keepalive_interval must be 0-65535"
            ));
            0
        }),
    };
    // transport/wireguard/endpoint.go peer key validation.
    match base64_decode_strict(&peer.public_key) {
        Some(bytes) if bytes.len() == 32 => {}
        Some(bytes) => problems.push(format!(
            "invalid public key for peer {index}, required 32 bytes, got {}",
            bytes.len()
        )),
        None => problems.push(format!(
            "decode public key for peer {index}: illegal base64 data"
        )),
    }
    if !peer.pre_shared_key.is_empty() {
        match base64_decode_strict(&peer.pre_shared_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid pre shared key for peer {index}, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push(format!(
                "decode pre shared key for peer {index}: illegal base64 data"
            )),
        }
    }
    // Missing allowed_ips is handled at endpoint level,
    // where the routing mode is known.
    for prefix in &peer.allowed_ips {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard peer {index}: invalid allowed_ips prefix: {prefix}"
            ));
        }
    }
    if let Some(reserved) = obj.get("reserved").filter(|v| !v.is_null()) {
        match reserved.as_array() {
            Some(values) => {
                for value in values {
                    match value.as_u64().and_then(|n| u8::try_from(n).ok()) {
                        Some(n) => peer.reserved.push(n),
                        None => {
                            problems.push(format!("wireguard peer {index}: reserved must be bytes"))
                        }
                    }
                }
            }
            None => problems.push(format!("wireguard peer {index}: reserved must be an array")),
        }
        if !peer.reserved.is_empty() && peer.reserved.len() != 3 {
            problems.push(format!(
                "invalid reserved value for peer {index}, required 3 bytes, got {}",
                peer.reserved.len()
            ));
        }
    }
    (peer, problems)
}
