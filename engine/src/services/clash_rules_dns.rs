// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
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
                    option::DnsRule::Default { .. } => "default",
                    option::DnsRule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(dns_rule_string(rule)));
            entry.insert("proxy".into(), json!(dns_action_string(rule.action())));
            if self.dns_rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.dns_rule_uuids.get(index).filter(|u| !u.is_empty()) {
                entry.insert("uuid".into(), json!(uuid));
            }
            rules.push(Value::Object(entry));
        }
        for (index, rule) in self.options.route.rules.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "type".into(),
                json!(match rule {
                    option::Rule::Default { .. } => "default",
                    option::Rule::Logical { .. } => "logical",
                }),
            );
            entry.insert("payload".into(), json!(rule_string(rule)));
            entry.insert("proxy".into(), json!(route_action_string(rule.action())));
            if self.rule_disabled(index) {
                entry.insert("disabled".into(), json!(true));
            }
            if let Some(uuid) = self.rule_uuids.get(index).filter(|u| !u.is_empty()) {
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
                option::RuleSetKind::Remote { format, .. } => {
                    ("REMOTE".to_string(), format.to_uppercase())
                }
                option::RuleSetKind::Local { format, .. } => {
                    ("LOCAL".to_string(), format.to_uppercase())
                }
                option::RuleSetKind::Inline { .. } => ("INLINE".to_string(), "SOURCE".to_string()),
            };
            for tag in &set.tags {
                let updated = self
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
                        "ruleCount": self.rule_set_rule_count(tag),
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
        api: &option::ClashApiOptions,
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
            "PUT" => match self.refresh_rule_set(name).await {
                Ok(()) => self.respond(stream, api, 204, "text/plain", b"", "").await,
                Err(e) => self.respond_error(stream, api, 503, &e.to_string()).await,
            },
            _ => {
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
        }
    }

    /// GET /dns/query?name=&type= (clash dns.go shape).
    pub(crate) async fn handle_dns_query(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
    ) {
        let Some(name) = request.query.get("name").filter(|n| !n.is_empty()) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        let qtype = match request
            .query
            .get("type")
            .map(|t| t.to_ascii_uppercase())
            .as_deref()
        {
            Some("AAAA") => 28,
            Some("CNAME") => 5,
            Some("MX") => 15,
            Some("TXT") => 16,
            Some("NS") => 2,
            Some("SOA") => 6,
            Some("SRV") => 33,
            Some("HTTPS") => 65,
            Some(other) => other.parse().unwrap_or(1),
            None => 1,
        };
        let query = crate::dns::Message::query(0, name, qtype);
        match self.dns_exchange(&query, "").await {
            Ok(response) => {
                let answers: Vec<Value> = response
                    .answers
                    .iter()
                    .map(|record| {
                        let data = match record.ip() {
                            Some(ip) => ip.to_string(),
                            None => record
                                .rdata
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>(),
                        };
                        json!({
                            "name": record.name,
                            "type": record.rtype,
                            "TTL": record.ttl,
                            "data": data,
                        })
                    })
                    .collect();
                self.respond_json(
                    stream,
                    api,
                    200,
                    json!({
                        "Status": response.flags & 0x000f,
                        "TC": response.flags & 0x0200 != 0,
                        "RD": response.flags & 0x0100 != 0,
                        "RA": response.flags & 0x0080 != 0,
                        "AD": false,
                        "CD": false,
                        "Question": [{"Name": name, "type": qtype}],
                        "Answer": answers,
                    }),
                )
                .await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    pub(crate) fn connections_json(&self) -> Value {
        // connections.go connectionsSnapshot: dns outbound
        // connections are filtered out.
        let (up, down) = self.traffic_totals();
        let connections: Vec<Value> = self
            .connections
            .lock()
            .unwrap()
            .values()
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
            "memory": process_memory_bytes(),
        })
    }
}
