//! Split from `masque.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- Capsules (RFC 9484 §4, transport/masque/capsule.go) ----

pub(super) const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub(super) const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub(super) const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
pub(super) const CAPSULE_DATAGRAM: u64 = 0x00;

pub(super) fn capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, capsule_type);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

pub(super) fn address_capsule(capsule_type: u64, addresses: &[(u64, IpAddr, u8)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (request_id, ip, bits) in addresses {
        put_varint(&mut payload, *request_id);
        match ip {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
            }
        }
        payload.push(*bits);
    }
    capsule(capsule_type, &payload)
}

pub(super) fn parse_address_capsule(payload: &[u8]) -> Result<Vec<(u64, IpAddr, u8)>, CoreError> {
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (request_id, used) =
            get_varint(rest).ok_or_else(|| msg("masque: truncated address capsule"))?;
        rest = &rest[used..];
        let version = *rest
            .first()
            .ok_or_else(|| msg("masque: truncated address"))?;
        let addr_len = match version {
            4 => 4,
            6 => 16,
            other => return Err(msg(format!("masque: invalid IP version: {other}"))),
        };
        if rest.len() < 1 + addr_len + 1 {
            return Err(msg("masque: truncated address"));
        }
        let ip = if addr_len == 4 {
            IpAddr::V4(std::net::Ipv4Addr::new(rest[1], rest[2], rest[3], rest[4]))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[1..17]);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        };
        let bits = rest[1 + addr_len];
        rest = &rest[1 + addr_len + 1..];
        out.push((request_id, ip, bits));
    }
    Ok(out)
}

pub(super) fn route_capsule(routes: &[(IpAddr, IpAddr, u8)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (start, end, protocol) in routes {
        match start {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
            }
        }
        match end {
            IpAddr::V4(v4) => payload.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => payload.extend_from_slice(&v6.octets()),
        }
        payload.push(*protocol);
    }
    capsule(CAPSULE_ROUTE_ADVERTISEMENT, &payload)
}

/// Capsule events surfaced to the session owner (client
/// supervisor / server handler) instead of being drained.
pub(super) enum CapsuleEvent {
    AddressAssign(Vec<(IpAddr, u8)>),
    AddressRequest(Vec<(u64, IpAddr, u8)>),
    Routes(Result<Vec<RouteRange>, CoreError>),
}

pub(super) fn capsule_event(capsule_type: u64, payload: &[u8]) -> Option<CapsuleEvent> {
    match capsule_type {
        CAPSULE_ADDRESS_ASSIGN => parse_address_capsule(payload).ok().map(|assigned| {
            CapsuleEvent::AddressAssign(
                assigned
                    .into_iter()
                    .map(|(_, ip, bits)| (ip, bits))
                    .collect(),
            )
        }),
        CAPSULE_ADDRESS_REQUEST => parse_address_capsule(payload)
            .ok()
            .map(CapsuleEvent::AddressRequest),
        CAPSULE_ROUTE_ADVERTISEMENT => Some(CapsuleEvent::Routes(parse_route_capsule(payload))),
        _ => None,
    }
}

// ---- HTTP/1.1 + HTTP/2 server, HTTP/1.1 client ----

pub(super) fn capsule_datagram(packet: &[u8], include_context_id: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    if include_context_id {
        put_varint(&mut payload, 0);
    }
    payload.extend_from_slice(packet);
    capsule(CAPSULE_DATAGRAM, &payload)
}

/// Drain complete capsules from `pending`.
pub(super) fn drain_capsules(pending: &mut Vec<u8>) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some((capsule_type, used)) = get_varint(pending) {
        let Some((len, used2)) = get_varint(&pending[used..]) else {
            break;
        };
        let total = used + used2 + len as usize;
        if pending.len() < total {
            break;
        }
        out.push((capsule_type, pending[used + used2..total].to_vec()));
        pending.drain(..total);
    }
    out
}

pub(super) async fn assign_client_addresses(
    options: &MasqueServerOptions,
    addresses: &[(IpAddr, u8)],
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
    username: &str,
) -> Vec<(u64, IpAddr, u8)> {
    // users[].address is the user's address pool
    // (option/vpn.go VPNServerUser, validated against the
    // server pools at parse); otherwise first-fit from the
    // server prefixes.
    let reserved: Vec<(IpAddr, u8)> = options
        .users
        .iter()
        .find(|user| user.username == username)
        .map(|user| parse_addresses(&user.address))
        .unwrap_or_default();
    let mut client_addresses = Vec::new();
    let mut assigned = assigned.lock().await;
    if !reserved.is_empty() {
        let gateways: Vec<IpAddr> = addresses.iter().map(|(gateway, _)| *gateway).collect();
        for prefix in &reserved {
            let Some(ip) = user_pool_candidate(*prefix, &assigned, &gateways) else {
                continue;
            };
            let bits = addresses
                .iter()
                .find(|(gateway, _)| gateway.is_ipv4() == ip.is_ipv4())
                .map(|(_, bits)| *bits)
                .unwrap_or(if ip.is_ipv6() { 128 } else { 32 });
            assigned.insert(ip);
            client_addresses.push((client_addresses.len() as u64, ip, bits));
        }
        return client_addresses;
    }
    for (index, (gateway, bits)) in addresses.iter().enumerate() {
        let mut candidate = next_ip(*gateway);
        while assigned.contains(&candidate) || addresses.iter().any(|(ip, _)| *ip == candidate) {
            candidate = next_ip(candidate);
        }
        assigned.insert(candidate);
        client_addresses.push((index as u64, candidate, *bits));
    }
    client_addresses
}
