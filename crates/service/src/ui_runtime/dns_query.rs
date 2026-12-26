//! Split from `ui_runtime.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) fn request_object(
    request_json: &str,
    what: &str,
) -> Result<Map<String, Value>, CoreError> {
    serde_json::from_str::<Value>(request_json)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .ok_or_else(|| msg(format!("invalid {what} request")))
}

pub(crate) fn req_str(request: &Map<String, Value>, key: &str) -> String {
    request
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

pub(crate) fn req_bool(request: &Map<String, Value>, key: &str) -> bool {
    request.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn req_u16(request: &Map<String, Value>, key: &str) -> u16 {
    request
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------
// ui_dns_lookup.go

pub(crate) fn dns_record_type(raw: &str) -> Result<(u16, &'static str), CoreError> {
    let name = raw.trim().to_ascii_uppercase();
    let name = if name.is_empty() { "A" } else { &name };
    Ok(match name {
        "A" => (1, "A"),
        "AAAA" => (28, "AAAA"),
        "CNAME" => (5, "CNAME"),
        "TXT" => (16, "TXT"),
        "MX" => (15, "MX"),
        "NS" => (2, "NS"),
        "HTTPS" => (65, "HTTPS"),
        "SRV" => (33, "SRV"),
        "PTR" => (12, "PTR"),
        "SOA" => (6, "SOA"),
        "ANY" => (255, "ANY"),
        _ => return Err(msg("unsupported DNS record type")),
    })
}

pub(crate) fn normalize_dns_domain(raw: &str, qtype: u16) -> Result<String, CoreError> {
    let mut trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(msg("enter a domain name"));
    }
    if trimmed.contains("://") {
        let parsed = parse_url_pub(&trimmed).ok_or_else(|| msg("invalid URL"))?;
        trimmed = parsed.0.trim().to_string();
    } else if let Some(slash) = trimmed.find('/') {
        trimmed.truncate(slash);
    }
    let trimmed = trimmed.trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || trimmed.contains([' ', '\t', '\r', '\n']) {
        return Err(msg("invalid domain name"));
    }
    if qtype == 12 {
        if let Ok(addr) = trimmed.parse::<IpAddr>() {
            return Ok(reverse_name(addr));
        }
    }
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(msg("invalid domain name"));
    }
    Ok(normalized)
}

pub(crate) fn reverse_name(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(v6) => {
            let mut nibbles: Vec<String> = Vec::new();
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

pub(crate) fn dns_type_name(rtype: u16) -> String {
    match rtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

pub(crate) fn decode_plain_name(rdata: &[u8]) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = 0;
    loop {
        let len = *rdata.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), pos + 1));
        }
        if len & 0xc0 != 0 || pos + 1 + len > rdata.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&rdata[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
}

pub(crate) fn record_value(record: &Record) -> String {
    let rdata = &record.rdata;
    match record.rtype {
        1 | 28 => record
            .ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| hex(rdata)),
        2 | 5 | 12 => decode_plain_name(rdata)
            .map(|(name, _)| format!("{name}."))
            .unwrap_or_else(|| hex(rdata)),
        15 if rdata.len() > 2 => {
            let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
            match decode_plain_name(&rdata[2..]) {
                Some((name, _)) => format!("{preference} {name}."),
                None => hex(rdata),
            }
        }
        16 => {
            let mut parts = Vec::new();
            let mut pos = 0;
            while pos < rdata.len() {
                let len = rdata[pos] as usize;
                pos += 1;
                if pos + len > rdata.len() {
                    break;
                }
                parts.push(format!(
                    "\"{}\"",
                    String::from_utf8_lossy(&rdata[pos..pos + len])
                ));
                pos += len;
            }
            parts.join(" ")
        }
        33 if rdata.len() > 6 => {
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            match decode_plain_name(&rdata[6..]) {
                Some((name, _)) => format!("{priority} {weight} {port} {name}."),
                None => hex(rdata),
            }
        }
        6 => match decode_plain_name(rdata) {
            Some((mname, used)) => match decode_plain_name(&rdata[used..]) {
                Some((rname, used2)) if used + used2 + 20 <= rdata.len() => {
                    let numbers: Vec<u32> = (0..5)
                        .map(|index| {
                            let at = used + used2 + index * 4;
                            u32::from_be_bytes([
                                rdata[at],
                                rdata[at + 1],
                                rdata[at + 2],
                                rdata[at + 3],
                            ])
                        })
                        .collect();
                    format!(
                        "{mname}. {rname}. {} {} {} {} {}",
                        numbers[0], numbers[1], numbers[2], numbers[3], numbers[4]
                    )
                }
                _ => hex(rdata),
            },
            None => hex(rdata),
        },
        _ => hex(rdata),
    }
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn convert_records(records: &[Record]) -> Vec<Value> {
    records
        .iter()
        .filter(|record| record.rtype != 41)
        .map(|record| {
            json!({
                "name": record.name.trim_end_matches('.'),
                "type": dns_type_name(record.rtype),
                "ttl": record.ttl,
                "value": record_value(record),
            })
        })
        .collect()
}

pub(crate) fn rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE{other}"),
    }
}

pub(crate) fn raw_message(message: &Message) -> String {
    let flags = message.flags;
    let mut flag_names = Vec::new();
    if flags & 0x8000 != 0 {
        flag_names.push("qr");
    }
    if flags & 0x0400 != 0 {
        flag_names.push("aa");
    }
    if flags & 0x0200 != 0 {
        flag_names.push("tc");
    }
    if flags & 0x0100 != 0 {
        flag_names.push("rd");
    }
    if flags & 0x0080 != 0 {
        flag_names.push("ra");
    }
    let mut out = format!(
        ";; opcode: QUERY, status: {}, id: {}\n;; flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n",
        rcode_name(message.rcode()),
        message.id,
        flag_names.join(" "),
        message.questions.len(),
        message.answers.len(),
        message.authority.len(),
        message.additional.len(),
    );
    for question in &message.questions {
        out.push_str(&format!(
            "\n;; QUESTION SECTION:\n;{}.\t\tIN\t{}\n",
            question.name.trim_end_matches('.'),
            dns_type_name(question.qtype)
        ));
    }
    let sections: [(&str, &[Record]); 3] = [
        ("ANSWER", &message.answers),
        ("AUTHORITY", &message.authority),
        ("ADDITIONAL", &message.additional),
    ];
    for (name, records) in sections {
        if records.is_empty() {
            continue;
        }
        out.push_str(&format!("\n;; {name} SECTION:\n"));
        for record in records {
            out.push_str(&format!(
                "{}.\t{}\tIN\t{}\t{}\n",
                record.name.trim_end_matches('.'),
                record.ttl,
                dns_type_name(record.rtype),
                record_value(record)
            ));
        }
    }
    out
}

impl ServiceManager {
    pub(crate) fn dns_server_type_name(&self, tag: &str) -> Option<String> {
        self.options
            .dns
            .servers
            .iter()
            .find(|server| server.tag == tag)
            .map(|server| server.kind.type_name().to_string())
    }

    /// `ListUIDNSTransports`.
    pub fn ui_list_dns_transports(&self) -> String {
        let default_tag = self
            .options
            .dns
            .final_server
            .clone()
            .or_else(|| self.options.dns.servers.first().map(|s| s.tag.clone()))
            .unwrap_or_default();
        let transports: Vec<Value> = self
            .options
            .dns
            .servers
            .iter()
            .map(|server| {
                json!({
                    "tag": server.tag,
                    "type": server.kind.type_name(),
                    "isDefault": !server.tag.is_empty() && server.tag == default_tag,
                })
            })
            .collect();
        json!({ "transports": transports }).to_string()
    }

    /// `ClearUIDNSCache` (kernel cache; the host-side cache is
    /// the platform callback).
    pub fn ui_clear_dns_cache(&self) {
        self.clear_dns_cache();
    }

    /// `QueryUIDNS`.
    pub async fn ui_query_dns(self: &Arc<Self>, request_json: &str) -> Result<String, CoreError> {
        self.scoped(Box::pin(self.ui_query_dns_entry(request_json)))
            .await
    }

    pub(crate) async fn ui_query_dns_entry(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        let request = request_object(request_json, "DNS query")?;
        let (qtype, record_type) = dns_record_type(&req_str(&request, "recordType"))?;
        let domain = normalize_dns_domain(&req_str(&request, "domain"), qtype)?;
        let server_tag = req_str(&request, "server").trim().to_string();
        let mut server_type = String::new();
        if !server_tag.is_empty() {
            match self.dns_server_type_name(&server_tag) {
                Some(kind) => server_type = kind,
                None => return Err(msg("DNS server not found")),
            }
        }
        let query = Message::query(0, &domain, qtype);
        let ctx = QueryCtx {
            flow: None,
            inbound: "sbr-dashboard",
            server: (!server_tag.is_empty()).then_some(server_tag.as_str()),
            disable_cache: req_bool(&request, "disableCache"),
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
            deadline: None,
            used_server: None,
            lookup: false,
            used_strategy: None,
            strategy: None,
            response_checker: None,
            server_log_tag: None,
        };
        let start = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            self.host().dns_exchange_ctx(&query, &ctx),
        )
        .await
        .map_err(|_| msg("DNS query timed out"))??;
        let duration_ms = start.elapsed().as_millis() as i64;
        let mut result = Map::new();
        result.insert("domain".into(), json!(domain));
        result.insert("recordType".into(), json!(record_type));
        if !server_tag.is_empty() {
            result.insert("server".into(), json!(server_tag));
        }
        if !server_type.is_empty() {
            result.insert("serverType".into(), json!(server_type));
        }
        result.insert("rcode".into(), json!(rcode_name(response.rcode())));
        result.insert("rcodeValue".into(), json!(response.rcode()));
        result.insert("authoritative".into(), json!(response.flags & 0x0400 != 0));
        result.insert("truncated".into(), json!(response.flags & 0x0200 != 0));
        result.insert(
            "recursionAvailable".into(),
            json!(response.flags & 0x0080 != 0),
        );
        result.insert("durationMs".into(), json!(duration_ms));
        for (key, records) in [
            ("answers", &response.answers),
            ("authority", &response.authority),
            ("additional", &response.additional),
        ] {
            let converted = convert_records(records);
            if !converted.is_empty() {
                result.insert(key.into(), Value::Array(converted));
            }
        }
        result.insert("raw".into(), json!(raw_message(&response)));
        Ok(Value::Object(result).to_string())
    }
}
