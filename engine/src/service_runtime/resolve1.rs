// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// resolve1 Manager over the system bus
// (`service/resolved/service.go` Start +
// `service/resolved/resolve1.go`).

// SetLink* state lives on the Engine so the resolved DNS
// transport reads what the D-Bus manager writes
// (service/resolved updateCallback/deleteCallback).
pub(crate) type ResolvedLinks = crate::dns::ResolvedLinksState;

pub(crate) const RESOLVE1_INTROSPECTION: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.resolve1.Manager">
    <method name="ResolveHostname">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="addresses" type="a(iiay)" direction="out"/>
      <arg name="canonical" type="s" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveAddress">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="address" type="ay" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="names" type="a(is)" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveRecord">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="class" type="q" direction="in"/>
      <arg name="type" type="q" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="records" type="a(iqqay)" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveService">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="type" type="s" direction="in"/>
      <arg name="domain" type="s" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="srv" type="a(qqqsa(iiay)s)" direction="out"/>
      <arg name="txt" type="aay" direction="out"/>
      <arg name="canonical_name" type="s" direction="out"/>
      <arg name="canonical_type" type="s" direction="out"/>
      <arg name="canonical_domain" type="s" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="SetLinkDNS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iay)" direction="in"/>
    </method>
    <method name="SetLinkDNSEx">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iayqs)" direction="in"/>
    </method>
    <method name="SetLinkDomains">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="domains" type="a(sb)" direction="in"/>
    </method>
    <method name="SetLinkDefaultRoute">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="enable" type="b" direction="in"/>
    </method>
    <method name="SetLinkLLMNR">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkMulticastDNS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSOverTLS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSSEC">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="SetLinkDNSSECNegativeTrustAnchors">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="names" type="as" direction="in"/>
    </method>
    <method name="RevertLink">
      <arg name="ifindex" type="i" direction="in"/>
    </method>
    <method name="RegisterService">
      <arg name="identifier" type="s" direction="in"/>
      <arg name="name_template" type="s" direction="in"/>
      <arg name="type" type="s" direction="in"/>
      <arg name="port" type="q" direction="in"/>
      <arg name="priority" type="q" direction="in"/>
      <arg name="weight" type="q" direction="in"/>
      <arg name="txt" type="aay" direction="in"/>
      <arg name="object_path" type="o" direction="out"/>
    </method>
    <method name="UnregisterService">
      <arg name="object_path" type="o" direction="in"/>
    </method>
    <method name="ResetStatistics"/>
    <method name="FlushCaches"/>
    <method name="ResetServerFeatures"/>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg name="machine_uuid" type="s" direction="out"/>
    </method>
  </interface>
</node>
"#;

pub(crate) fn dbus_arg_i32(body: &[DbusValue], index: usize) -> i32 {
    match body.get(index) {
        Some(DbusValue::Int32(v)) => *v,
        _ => 0,
    }
}

pub(crate) fn dbus_arg_string(body: &[DbusValue], index: usize) -> String {
    match body.get(index) {
        Some(DbusValue::Str(s)) | Some(DbusValue::ObjectPath(s)) => s.clone(),
        _ => String::new(),
    }
}

pub(crate) fn dbus_arg_bytes(body: &[DbusValue], index: usize) -> Vec<u8> {
    match body.get(index) {
        Some(DbusValue::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                DbusValue::Byte(b) => Some(*b),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn dbus_bytes_value(bytes: &[u8]) -> DbusValue {
    DbusValue::Array(bytes.iter().map(|b| DbusValue::Byte(*b)).collect())
}

pub(crate) fn dns_rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "Success",
        1 => "FormatError",
        2 => "ServerFailure",
        3 => "NameError",
        4 => "NotImplemented",
        5 => "Refused",
        6 => "YXDomain",
        7 => "YXRRSet",
        8 => "NXRRSet",
        9 => "NotAuth",
        10 => "NotZone",
        _ => "ServerFailure",
    }
}

pub(crate) fn dns_pack_record(record: &crate::dns::Record) -> Vec<u8> {
    let mut out = Vec::new();
    for label in record.name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&record.rtype.to_be_bytes());
    out.extend_from_slice(&record.class.to_be_bytes());
    out.extend_from_slice(&record.ttl.to_be_bytes());
    out.extend_from_slice(&(record.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&record.rdata);
    out
}

pub(crate) fn dns_decode_name_rdata(rdata: &[u8], offset: usize) -> String {
    let mut labels = Vec::new();
    let mut pos = offset;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + 1 + len > rdata.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&rdata[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    if labels.is_empty() {
        String::new()
    } else {
        format!("{}.", labels.join("."))
    }
}

pub(crate) type DbusReply = Result<(String, Vec<DbusValue>), (String, String)>;

pub(crate) fn dbus_failed(message: impl Into<String>) -> (String, String) {
    ("org.freedesktop.DBus.Error.Failed".into(), message.into())
}

/// service/resolved getLink: a new link resolves its
/// interface by index (unknown index is a D-Bus error);
/// the name is stored for bind-interface dialing (S3).
fn resolved_link_name(links: &ResolvedLinks, if_index: i32) -> Result<String, (String, String)> {
    if let Some(name) = links
        .links
        .lock()
        .unwrap()
        .get(&if_index)
        .map(|link| link.interface_name.clone())
        .filter(|name| !name.is_empty())
    {
        return Ok(name);
    }
    crate::dns::interface_name_by_index(if_index)
        .ok_or_else(|| dbus_failed(format!("interface {if_index} not found")))
}

pub(crate) async fn resolve1_dispatch(
    engine: &Arc<Engine>,
    tag: &str,
    links: &ResolvedLinks,
    message: &DbusMessage,
) -> DbusReply {
    if message.interface == "org.freedesktop.DBus.Introspectable" && message.member == "Introspect"
    {
        return Ok((
            "s".into(),
            vec![DbusValue::Str(RESOLVE1_INTROSPECTION.into())],
        ));
    }
    if message.interface == "org.freedesktop.DBus.Peer" {
        return match message.member.as_str() {
            "Ping" => Ok((String::new(), Vec::new())),
            "GetMachineId" => Ok((
                "s".into(),
                vec![DbusValue::Str(
                    std::fs::read_to_string("/etc/machine-id")
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                )],
            )),
            _ => Err((
                "org.freedesktop.DBus.Error.UnknownMethod".into(),
                format!("unknown method {}", message.member),
            )),
        };
    }
    if message.interface != "org.freedesktop.resolve1.Manager" {
        return Err((
            "org.freedesktop.DBus.Error.UnknownInterface".into(),
            format!("unknown interface {}", message.interface),
        ));
    }
    let body = &message.body;
    match message.member.as_str() {
        "ResolveHostname" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let family = dbus_arg_i32(body, 2);
            let strategy = match family {
                2 => Some("ipv4_only"),
                10 => Some("ipv6_only"),
                _ => None,
            };
            let addresses = engine
                .resolve_domain(&hostname, None, strategy, tag, true)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let items = addresses
                .iter()
                .map(|ip| {
                    let (family, bytes) = match ip {
                        std::net::IpAddr::V4(v4) => (2, v4.octets().to_vec()),
                        std::net::IpAddr::V6(v6) => (10, v6.octets().to_vec()),
                    };
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Int32(family),
                        dbus_bytes_value(&bytes),
                    ])
                })
                .collect();
            let canonical = format!("{}.", hostname.trim_end_matches('.'));
            Ok((
                "a(iiay)st".into(),
                vec![
                    DbusValue::Array(items),
                    DbusValue::Str(canonical),
                    DbusValue::Uint64(0),
                ],
            ))
        }
        "ResolveAddress" => {
            let if_index = dbus_arg_i32(body, 0);
            let address = dbus_arg_bytes(body, 2);
            let ip = match address.len() {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&address);
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                }
                _ => return Err(dbus_failed("invalid address")),
            };
            let reverse = match ip {
                std::net::IpAddr::V4(v4) => {
                    let o = v4.octets();
                    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
                }
                std::net::IpAddr::V6(v6) => {
                    let mut name = String::new();
                    for byte in v6.octets().iter().rev() {
                        name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
                    }
                    format!("{name}ip6.arpa")
                }
            };
            let query = crate::dns::Message::query(0, &reverse, 12);
            let response = engine
                .dns_exchange(&query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let names = response
                .answers
                .iter()
                .filter(|record| record.rtype == 12)
                .map(|record| {
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Str(dns_decode_name_rdata(&record.rdata, 0)),
                    ])
                })
                .collect();
            Ok((
                "a(is)t".into(),
                vec![DbusValue::Array(names), DbusValue::Uint64(0)],
            ))
        }
        "ResolveRecord" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let q_class = match body.get(2) {
                Some(DbusValue::Uint16(v)) => *v,
                _ => 1,
            };
            let q_type = match body.get(3) {
                Some(DbusValue::Uint16(v)) => *v,
                _ => 0,
            };
            let mut query = crate::dns::Message::query(0, &hostname, q_type);
            if let Some(question) = query.questions.first_mut() {
                question.qclass = q_class;
            }
            let response = engine
                .dns_exchange(&query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let records = response
                .answers
                .iter()
                .map(|record| {
                    DbusValue::Struct(vec![
                        DbusValue::Int32(if_index),
                        DbusValue::Uint16(record.rtype),
                        DbusValue::Uint16(record.class),
                        dbus_bytes_value(&dns_pack_record(record)),
                    ])
                })
                .collect();
            Ok((
                "a(iqqay)t".into(),
                vec![DbusValue::Array(records), DbusValue::Uint64(0)],
            ))
        }
        "ResolveService" => {
            let if_index = dbus_arg_i32(body, 0);
            let hostname = dbus_arg_string(body, 1);
            let service_type = dbus_arg_string(body, 2);
            let domain = dbus_arg_string(body, 3);
            let family = dbus_arg_i32(body, 4);
            let mut service_name = hostname.clone();
            if !hostname.is_empty() && !service_name.ends_with('.') {
                service_name.push('.');
            }
            service_name.push_str(&service_type);
            if !service_name.ends_with('.') {
                service_name.push('.');
            }
            service_name.push_str(&domain);
            if !service_name.ends_with('.') {
                service_name.push('.');
            }
            let srv_query = crate::dns::Message::query(0, &service_name, 33);
            let srv_response = engine
                .dns_exchange(&srv_query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let rcode = srv_response.flags & 0x000f;
            if rcode != 0 {
                return Err((
                    format!(
                        "org.freedesktop.resolve1.DnsError.{}",
                        dns_rcode_name(rcode)
                    ),
                    dns_rcode_name(rcode).into(),
                ));
            }
            let txt_query = crate::dns::Message::query(0, &service_name, 16);
            let txt_response = engine
                .dns_exchange(&txt_query, tag)
                .await
                .map_err(|e| dbus_failed(e.to_string()))?;
            let strategy = match family {
                2 => Some("ipv4_only"),
                10 => Some("ipv6_only"),
                _ => None,
            };
            let mut srv_data = Vec::new();
            for record in srv_response.answers.iter().filter(|r| r.rtype == 33) {
                if record.rdata.len() < 7 {
                    continue;
                }
                let priority = u16::from_be_bytes([record.rdata[0], record.rdata[1]]);
                let weight = u16::from_be_bytes([record.rdata[2], record.rdata[3]]);
                let port = u16::from_be_bytes([record.rdata[4], record.rdata[5]]);
                let target = dns_decode_name_rdata(&record.rdata, 6);
                let addresses = engine
                    .resolve_domain(target.trim_end_matches('.'), None, strategy, tag, true)
                    .await
                    .unwrap_or_default();
                let address_items = addresses
                    .iter()
                    .map(|ip| {
                        let (family, bytes) = match ip {
                            std::net::IpAddr::V4(v4) => (2, v4.octets().to_vec()),
                            std::net::IpAddr::V6(v6) => (10, v6.octets().to_vec()),
                        };
                        DbusValue::Struct(vec![
                            DbusValue::Int32(if_index),
                            DbusValue::Int32(family),
                            dbus_bytes_value(&bytes),
                        ])
                    })
                    .collect();
                let cname = srv_response
                    .answers
                    .iter()
                    .find(|r| {
                        r.rtype == 5 && r.name.trim_end_matches('.') == target.trim_end_matches('.')
                    })
                    .map(|r| dns_decode_name_rdata(&r.rdata, 0))
                    .unwrap_or_default();
                srv_data.push(DbusValue::Struct(vec![
                    DbusValue::Uint16(priority),
                    DbusValue::Uint16(weight),
                    DbusValue::Uint16(port),
                    DbusValue::Str(target),
                    DbusValue::Array(address_items),
                    DbusValue::Str(cname),
                ]));
            }
            let txt_data = txt_response
                .answers
                .iter()
                .filter(|r| r.rtype == 16)
                .map(|record| dbus_bytes_value(&dns_pack_record(record)))
                .collect();
            Ok((
                "a(qqqsa(iiay)s)aayssst".into(),
                vec![
                    DbusValue::Array(srv_data),
                    DbusValue::Array(txt_data),
                    DbusValue::Str(format!("{}.", hostname.trim_end_matches('.'))),
                    DbusValue::Str(format!("{}.", service_type.trim_end_matches('.'))),
                    DbusValue::Str(format!("{}.", domain.trim_end_matches('.'))),
                    DbusValue::Uint64(0),
                ],
            ))
        }
        "SetLinkDNS" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut addresses = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        addresses.push((dbus_arg_i32(parts, 0), dbus_arg_bytes(parts, 1)));
                    }
                }
            }
            let name = resolved_link_name(links, if_index)?;
            let mut guard = links.links.lock().unwrap();
            let link = guard.entry(if_index).or_default();
            link.interface_name = name;
            link.dns = addresses;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDNSEx" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut addresses = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        addresses.push((
                            dbus_arg_i32(parts, 0),
                            dbus_arg_bytes(parts, 1),
                            match parts.get(2) {
                                Some(DbusValue::Uint16(v)) => *v,
                                _ => 0,
                            },
                            dbus_arg_string(parts, 3),
                        ));
                    }
                }
            }
            let name = resolved_link_name(links, if_index)?;
            let mut guard = links.links.lock().unwrap();
            let link = guard.entry(if_index).or_default();
            link.interface_name = name;
            link.dns_ex = addresses;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDomains" => {
            let if_index = dbus_arg_i32(body, 0);
            let mut domains = Vec::new();
            if let Some(DbusValue::Array(items)) = body.get(1) {
                for item in items {
                    if let DbusValue::Struct(parts) = item {
                        domains.push((
                            dbus_arg_string(parts, 0),
                            matches!(parts.get(1), Some(DbusValue::Bool(true))),
                        ));
                    }
                }
            }
            let name = resolved_link_name(links, if_index)?;
            let mut guard = links.links.lock().unwrap();
            let link = guard.entry(if_index).or_default();
            link.interface_name = name;
            link.domains = domains;
            Ok((String::new(), Vec::new()))
        }
        "SetLinkDefaultRoute" => {
            let if_index = dbus_arg_i32(body, 0);
            let enabled = matches!(body.get(1), Some(DbusValue::Bool(true)));
            let name = resolved_link_name(links, if_index)?;
            {
                let mut guard = links.links.lock().unwrap();
                let link = guard.entry(if_index).or_default();
                link.interface_name = name;
                link.default_route = enabled;
            }
            let mut sequence = links.default_route_sequence.lock().unwrap();
            sequence.retain(|it| *it != if_index);
            if enabled {
                sequence.push(if_index);
            }
            Ok((String::new(), Vec::new()))
        }
        "SetLinkLLMNR"
        | "SetLinkMulticastDNS"
        | "SetLinkDNSSEC"
        | "SetLinkDNSSECNegativeTrustAnchors"
        | "ResetStatistics"
        | "ResetServerFeatures" => Ok((String::new(), Vec::new())),
        "SetLinkDNSOverTLS" => {
            let if_index = dbus_arg_i32(body, 0);
            let mode = dbus_arg_string(body, 1);
            let name = resolved_link_name(links, if_index)?;
            let mut guard = links.links.lock().unwrap();
            let link = guard.entry(if_index).or_default();
            link.interface_name = name;
            link.dns_over_tls = mode == "yes";
            Ok((String::new(), Vec::new()))
        }
        "RevertLink" => {
            let if_index = dbus_arg_i32(body, 0);
            // getLink errors on an unknown index even here.
            resolved_link_name(links, if_index)?;
            links.links.lock().unwrap().remove(&if_index);
            links
                .default_route_sequence
                .lock()
                .unwrap()
                .retain(|it| *it != if_index);
            Ok((String::new(), Vec::new()))
        }
        "RegisterService" | "UnregisterService" => {
            // Official: not implemented.
            Err(dbus_failed("not implemented"))
        }
        "FlushCaches" => {
            engine.clear_dns_cache();
            Ok((String::new(), Vec::new()))
        }
        _ => Err((
            "org.freedesktop.DBus.Error.UnknownMethod".into(),
            format!("unknown method {}", message.member),
        )),
    }
}
