// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub(crate) fn rules_json(&self) -> Value {
        // experimental/clashapi/rules.go getRules: DNS rules
        // first, then route rules; type is the rule kind
        // (default/logical), payload the rule String, proxy
        // the action String. disabled/uuid are omitempty.
        let mut rules: Vec<Value> = Vec::new();
        for (index, rule) in self.options.dns.rules.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "type".into(),
                json!(match rule {
                    common::DnsRule::Default { .. } => "default",
                    common::DnsRule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(dns_rule_string(rule)));
            entry.insert("proxy".into(), json!(dns_action_string(rule.action())));
            if self.host().dns_rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.host().dns_rule_uuid(index).filter(|u| !u.is_empty()) {
                entry.insert("uuid".into(), json!(uuid));
            }
            rules.push(Value::Object(entry));
        }
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "type".into(),
                json!(match rule {
                    common::Rule::Default { .. } => "default",
                    common::Rule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(rule_string(rule)));
            entry.insert("proxy".into(), json!(route_action_string(rule.action())));
            if self.host().rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.host().route_rule_uuid(index).filter(|u| !u.is_empty()) {
                entry.insert("uuid".into(), json!(uuid));
            }
            rules.push(Value::Object(entry));
        }
        json!({ "rules": rules })
    }

    pub(crate) fn rule_providers_json(&self) -> Value {
        let mut providers = Map::new();
        for set in &self.options.route.rule_sets {
            // reF1nd clashapi/ruleprovider.go ruleSetInfo:
            // vehicleType = ToUpper(ruleSet.Type()),
            // behavior = ToUpper(ruleSet.Format()); no
            // format field. SRS sets report BINARY, not the
            // mihomo "classical" behavior.
            let (vehicle, behavior) = match &set.kind {
                common::RuleSetKind::Remote { format, .. } => {
                    ("REMOTE".to_string(), format.to_uppercase())
                }
                common::RuleSetKind::Local { format, .. } => {
                    ("LOCAL".to_string(), format.to_uppercase())
                }
                common::RuleSetKind::Inline { .. } => ("INLINE".to_string(), "SOURCE".to_string()),
            };
            for tag in &set.tags {
                let updated = self
                    .host()
                    .rule_set_last_updated(tag)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                providers.insert(
                    tag.clone(),
                    json!({
                        "name": tag,
                        "type": "Rule",
                        "vehicleType": vehicle,
                        "behavior": behavior,
                        "ruleCount": self.host().rule_set_rule_count(tag),
                        "updatedAt": jiff::Timestamp::from_second(updated)
                            .map(|t| t.to_string())
                            .unwrap_or_default(),
                    }),
                );
            }
        }
        json!({"providers": providers})
    }

    pub(crate) async fn handle_rule_provider(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // ruleprovider.go: chi /{name} + getEscapeParam, so a
        // panel sends a slash tag percent-encoded
        // (geosite%2Fgoogle) and it unescapes to the full tag.
        // Our path is decoded up front, so the whole rest is
        // the tag — splitting at the first '/' looked up
        // "geosite" and 404'd every slash tag. Accepting the
        // raw-slash form too is a superset of upstream.
        let name = rest.strip_suffix('/').unwrap_or(rest);
        let exists = self
            .options
            .route
            .rule_sets
            .iter()
            .any(|s| s.tags.iter().any(|t| t == name));
        if !exists {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match request.method.as_str() {
            "GET" => {
                let value = self
                    .rule_providers_json()
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .cloned()
                    .unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, value).await;
            }
            "PUT" => {
                // ruleprovider.go updateRuleProvider: local
                // Update() is a no-op and inline sets have no
                // update, both 204; a remote fetch failure is
                // 500, not 503.
                let is_remote = self.options.route.rule_sets.iter().any(|set| {
                    set.tags.iter().any(|t| t == name)
                        && matches!(set.kind, common::RuleSetKind::Remote { .. })
                });
                if !is_remote {
                    self.respond(stream, api, 204, "text/plain", b"", "").await;
                } else {
                    // Bounded handler wait, same as provider
                    // refresh: a stalled rule-set fetch must
                    // not pin the connection indefinitely.
                    match tokio::time::timeout(
                        Duration::from_secs(30),
                        self.host().refresh_rule_set(name),
                    )
                    .await
                    {
                        Ok(Ok(())) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                        Ok(Err(e)) => self.respond_error(stream, api, 500, &e.to_string()).await,
                        Err(_) => {
                            self.respond_error(stream, api, 500, "rule provider refresh timeout")
                                .await
                        }
                    }
                }
            }
            _ => {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
        }
    }

    /// GET /dns/query?name=&type= (clashapi/dns.go queryDNS):
    /// type is a miekg/dns StringToType name (default A,
    /// unknown is 400 "invalid query type"), the response
    /// carries Status/Question/Server/TC/RD/RA/AD/CD and
    /// Answer/Authority/Additional only when non-empty;
    /// exchange failure is 500.
    pub(crate) async fn handle_dns_query(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
        request: &Request,
    ) {
        let name = request.query.get("name").cloned().unwrap_or_default();
        let qtype_text = request
            .query
            .get("type")
            .filter(|t| !t.is_empty())
            .map(String::as_str)
            .unwrap_or("A");
        let Some(qtype) = dns_type_from_name(qtype_text) else {
            self.respond_error(stream, api, 400, "invalid query type")
                .await;
            return;
        };
        let query = common::Message::query(0, &name, qtype);
        // Bounded handler wait: the DNS exchange has its
        // own per-server deadlines, but a wedged resolver
        // path must not pin the panel connection.
        match tokio::time::timeout(
            Duration::from_secs(10),
            self.host().dns_exchange(&query, ""),
        )
        .await
        {
            Err(_) => {
                self.respond_error(stream, api, 504, "dns query timeout")
                    .await;
            }
            Ok(Ok(response)) => {
                let questions: Vec<Value> = if response.questions.is_empty() {
                    vec![json!({
                        "Name": format!("{}.", name.trim_end_matches('.')),
                        "Qtype": qtype,
                        "Qclass": 1,
                    })]
                } else {
                    response
                        .questions
                        .iter()
                        .map(|q| {
                            json!({
                                "Name": format!("{}.", q.name.trim_end_matches('.')),
                                "Qtype": q.qtype,
                                "Qclass": q.qclass,
                            })
                        })
                        .collect()
                };
                let mut body = Map::new();
                body.insert("Status".into(), json!(response.flags & 0x000f));
                body.insert("Question".into(), json!(questions));
                body.insert("Server".into(), json!("internal"));
                body.insert("TC".into(), json!(response.flags & 0x0200 != 0));
                body.insert("RD".into(), json!(response.flags & 0x0100 != 0));
                body.insert("RA".into(), json!(response.flags & 0x0080 != 0));
                body.insert("AD".into(), json!(response.flags & 0x0020 != 0));
                body.insert("CD".into(), json!(response.flags & 0x0010 != 0));
                for (key, records) in [
                    ("Answer", &response.answers),
                    ("Authority", &response.authority),
                    ("Additional", &response.additional),
                ] {
                    if !records.is_empty() {
                        let values: Vec<Value> = records
                            .iter()
                            .map(|record| {
                                json!({
                                    "name": format!("{}.", record.name.trim_end_matches('.')),
                                    "type": record.rtype,
                                    "TTL": record.ttl,
                                    "data": dns_rdata_string(record),
                                })
                            })
                            .collect();
                        body.insert(key.into(), json!(values));
                    }
                }
                self.respond_json(stream, api, 200, Value::Object(body))
                    .await;
            }
            Ok(Err(e)) => {
                self.respond_error(stream, api, 500, &e.to_string()).await;
            }
        }
    }

    pub(crate) fn connections_json(&self) -> Value {
        // connections.go connectionsSnapshot: dns outbound
        // connections are filtered out.
        let (up, down) = self.traffic_totals();
        let connections: Vec<Value> = self
            .host()
            .connections_snapshot()
            .iter()
            .filter(|info| info.outbound_type != "dns")
            .map(|info| {
                let process_path = if !info.process_path.is_empty() {
                    info.process_path.clone()
                } else if !info.package_name.is_empty() {
                    info.package_name.clone()
                } else {
                    String::new()
                };
                let process_path = if !process_path.is_empty() {
                    if !info.user.is_empty() {
                        format!("{process_path} ({})", info.user)
                    } else if let Some(uid) = info.user_id.filter(|uid| *uid >= 0) {
                        format!("{process_path} ({uid})")
                    } else {
                        process_path
                    }
                } else if let Some(uid) = info.user_id.filter(|uid| *uid >= 0) {
                    uid.to_string()
                } else {
                    String::new()
                };
                json!({
                    "id": info.id,
                    "metadata": {
                        "network": info.network,
                        "type": inbound_name(info),
                        "sourceIP": info.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        "destinationIP": info.destination_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        "sourcePort": info.source_port.map(|port| port.to_string()).unwrap_or_default(),
                        "destinationPort": info.destination_port.to_string(),
                        "host": if !info.domain.is_empty() { info.domain.clone() } else { info.host.clone() },
                        "sniffHost": info.sniff_host,
                        "dnsMode": "normal",
                        "processPath": process_path,
                    },
                    "upload": info.upload.load(Ordering::Relaxed),
                    "download": info.download.load(Ordering::Relaxed),
                    "start": rfc3339_ms(info.start_unix_ms),
                    "chains": if info.chain.is_empty() { vec![info.outbound.clone()] } else { info.chain.clone() },
                    "rule": info.rule.clone().unwrap_or_else(|| "final".into()),
                    "rulePayload": "",
                })
            })
            .collect();
        json!({
            "downloadTotal": down,
            "uploadTotal": up,
            "connections": connections,
            "memory": clash_memory_inuse_bytes(),
        })
    }
}

/// miekg/dns StringToType (common types panels query).
pub(crate) fn dns_type_from_name(name: &str) -> Option<u16> {
    Some(match name {
        "A" => 1,
        "NS" => 2,
        "MD" => 3,
        "MF" => 4,
        "CNAME" => 5,
        "SOA" => 6,
        "MB" => 7,
        "MG" => 8,
        "MR" => 9,
        "NULL" => 10,
        "PTR" => 12,
        "HINFO" => 13,
        "MINFO" => 14,
        "MX" => 15,
        "TXT" => 16,
        "RP" => 17,
        "AFSDB" => 18,
        "SIG" => 24,
        "KEY" => 25,
        "AAAA" => 28,
        "LOC" => 29,
        "SRV" => 33,
        "NAPTR" => 35,
        "KX" => 36,
        "CERT" => 37,
        "DNAME" => 39,
        "OPT" => 41,
        "APL" => 42,
        "DS" => 43,
        "SSHFP" => 44,
        "IPSECKEY" => 45,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "DHCID" => 49,
        "NSEC3" => 50,
        "NSEC3PARAM" => 51,
        "TLSA" => 52,
        "SMIMEA" => 53,
        "HIP" => 55,
        "CDS" => 59,
        "CDNSKEY" => 60,
        "OPENPGPKEY" => 61,
        "CSYNC" => 62,
        "ZONEMD" => 63,
        "SVCB" => 64,
        "HTTPS" => 65,
        "SPF" => 99,
        "UINFO" => 100,
        "UID" => 101,
        "GID" => 102,
        "UNSPEC" => 103,
        "NID" => 104,
        "L32" => 105,
        "L64" => 106,
        "LP" => 107,
        "EUI48" => 108,
        "EUI64" => 109,
        "TKEY" => 249,
        "TSIG" => 250,
        "IXFR" => 251,
        "AXFR" => 252,
        "MAILB" => 253,
        "MAILA" => 254,
        "ANY" => 255,
        "URI" => 256,
        "CAA" => 257,
        "TA" => 32768,
        "DLV" => 32769,
        _ => return None,
    })
}

/// dns.go rr2Json data: the rdata presentation format
/// (rr.String() past the header). Common types decode;
/// anything else falls back to hex.
pub(crate) fn dns_rdata_string(record: &common::Record) -> String {
    if let Some(ip) = record.ip() {
        return ip.to_string();
    }
    let rdata = &record.rdata;
    let name_at = |pos: usize| {
        common::decode_name(rdata, pos)
            .ok()
            .map(|(name, next)| (format!("{}.", name.trim_end_matches('.')), next))
    };
    match record.rtype {
        // CNAME/NS/PTR/DNAME: single domain name.
        5 | 2 | 12 | 39 => {
            if let Some((name, _)) = name_at(0) {
                return name;
            }
        }
        // MX: preference + name.
        15 if rdata.len() > 2 => {
            if let Some((name, _)) = name_at(2) {
                return format!("{} {name}", u16::from_be_bytes([rdata[0], rdata[1]]));
            }
        }
        // SOA: mname rname serial refresh retry expire minimum.
        6 => {
            if let Some((mname, next)) = name_at(0) {
                if let Some((rname, next)) = name_at(next) {
                    if rdata.len() >= next + 20 {
                        let word = |i: usize| {
                            u32::from_be_bytes([
                                rdata[next + i * 4],
                                rdata[next + i * 4 + 1],
                                rdata[next + i * 4 + 2],
                                rdata[next + i * 4 + 3],
                            ])
                        };
                        return format!(
                            "{mname} {rname} {} {} {} {} {}",
                            word(0),
                            word(1),
                            word(2),
                            word(3),
                            word(4)
                        );
                    }
                }
            }
        }
        // SRV: priority weight port target.
        33 if rdata.len() > 6 => {
            if let Some((name, _)) = name_at(6) {
                let word = |i: usize| u16::from_be_bytes([rdata[i], rdata[i + 1]]);
                return format!("{} {} {} {name}", word(0), word(2), word(4));
            }
        }
        // TXT: quoted character-strings.
        16 => {
            let mut parts = Vec::new();
            let mut pos = 0;
            while pos < rdata.len() {
                let len = rdata[pos] as usize;
                pos += 1;
                let end = (pos + len).min(rdata.len());
                parts.push(format!("\"{}\"", String::from_utf8_lossy(&rdata[pos..end])));
                pos = end;
            }
            if !parts.is_empty() {
                return parts.join(" ");
            }
        }
        // HTTPS/SVCB: priority + target (+ params, hex tail).
        64 | 65 if rdata.len() > 2 => {
            if let Some((name, next)) = name_at(2) {
                let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
                if next >= rdata.len() {
                    return format!("{priority} {name}");
                }
                let tail: String = rdata[next..].iter().map(|b| format!("{b:02x}")).collect();
                return format!("{priority} {name} {tail}");
            }
        }
        _ => {}
    }
    rdata.iter().map(|b| format!("{b:02x}")).collect()
}
