// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn outbound_type_name(&self, tag: &str) -> Option<&'static str> {
        if self.is_endpoint(tag) {
            return Some("WireGuard");
        }
        // constant/proxy.go ProxyDisplayName; block -> Reject
        // (proxies.go proxyInfo).
        Some(match self.kind_clone(tag)? {
            OutboundKind::Direct { .. } => "Direct",
            OutboundKind::Block => "Reject",
            OutboundKind::Pass => "Pass",
            OutboundKind::Socks { .. } => "SOCKS",
            OutboundKind::Selector { .. } => "Selector",
            OutboundKind::UrlTest { .. } => "URLTest",
            OutboundKind::LoadBalance { .. } => "LoadBalance",
            OutboundKind::Shadowsocks { .. } => "Shadowsocks",
            OutboundKind::Vless { .. } => "VLESS",
            OutboundKind::Vmess { .. } => "VMess",
            OutboundKind::Trojan { .. } => "Trojan",
            OutboundKind::AnyTls { .. } => "AnyTLS",
            OutboundKind::ShadowTls { .. } => "ShadowTLS",
            OutboundKind::Hysteria2 { .. } => "Hysteria2",
            OutboundKind::Tuic { .. } => "TUIC",
            OutboundKind::Ssh { .. } => "SSH",
            OutboundKind::Http { .. } => "HTTP",
            OutboundKind::Naive { .. } => "Naive",
            OutboundKind::Snell { .. } => "Snell",
            OutboundKind::Hysteria { .. } => "Hysteria",
            OutboundKind::Cns { .. } => "CNS",
            OutboundKind::Tor { .. } => "Tor",
            OutboundKind::Bridge { .. } => "Bridge",
        })
    }

    pub(crate) fn proxy_info_json(&self, tag: &str) -> Option<Value> {
        let type_name = self.outbound_type_name(tag)?;
        // Panels render delay from history[-1].delay; an always
        // empty history made every node look untested in the web
        // UI even after urltest/manual checks completed.
        let history = match self.known_delay(tag) {
            Some(delay) => json!([{
                "time": jiff::Timestamp::now().to_string(),
                "delay": delay,
            }]),
            None => json!([]),
        };
        let mut info = json!({
            "type": type_name,
            "name": tag,
            "udp": self.member_supports_network(tag, "udp"),
            "history": history,
            "alive": true,
            "extra": {},
        });
        let members = self.group_members(tag);
        if !members.is_empty() {
            let now = match self.kind_clone(tag) {
                Some(OutboundKind::UrlTest { .. }) => self
                    .urltest_selected(tag)
                    .unwrap_or_else(|| members[0].clone()),
                Some(OutboundKind::Selector { default, .. }) => self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone()),
                _ => members[0].clone(),
            };
            info["now"] = json!(now);
            info["all"] = json!(members);
        }
        Some(info)
    }

    pub(crate) fn proxies_json(&self) -> Value {
        // proxies.go getProxies: GLOBAL pseudo-group first, default
        // outbound first in its member list, direct/block excluded
        // from GLOBAL (but present as entries).
        let mut tags: Vec<String> = self
            .options
            .outbounds
            .iter()
            .map(|o| o.tag.clone())
            .collect();
        let mut dynamic: Vec<String> = self.dynamic.lock().unwrap().keys().cloned().collect();
        dynamic.sort();
        tags.extend(dynamic);
        tags.extend(self.options.endpoints.iter().map(|e| e.tag.clone()));
        let mut dynamic_endpoints: Vec<String> = self
            .dynamic_endpoints
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        dynamic_endpoints.sort();
        tags.extend(dynamic_endpoints);
        let default_tag = self.default_outbound_tag();
        let mut global_all: Vec<String> = tags
            .iter()
            .filter(|tag| {
                !matches!(
                    self.kind_clone(tag),
                    Some(OutboundKind::Direct { .. } | OutboundKind::Block)
                )
            })
            .cloned()
            .collect();
        global_all.sort_by_key(|tag| tag != &default_tag);
        let mut proxies = Map::new();
        proxies.insert(
            "GLOBAL".into(),
            json!({
                "type": "Fallback",
                "name": "GLOBAL",
                "udp": true,
                "history": [],
                "alive": true,
                "extra": {},
                "all": global_all,
                "now": default_tag,
            }),
        );
        for tag in &tags {
            if let Some(info) = self.proxy_info_json(tag) {
                proxies.insert(tag.clone(), info);
            }
        }
        json!({"proxies": proxies})
    }

    /// proxies.go delay query: `timeout` (ms, required) and
    /// `url` (default the generate_204 link). The panel's url
    /// is used as given — panels commonly configure an http://
    /// test url to skip the TLS handshake, and silently
    /// rewriting it to https made probes slower and fail on
    /// nodes that pass plain HTTP fine.
    pub(crate) fn delay_params(request: &Request) -> Option<(String, u64)> {
        let timeout_ms: u64 = request.query.get("timeout").and_then(|v| v.parse().ok())?;
        let url = request
            .query
            .get("url")
            .filter(|u| !u.is_empty())
            .cloned()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        Some((url, timeout_ms))
    }

    /// proxies.go getGroupDelay: probe every member, respond
    /// with the member -> delay map (reachable members only).
    pub(crate) async fn handle_group_delay(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        name: &str,
    ) {
        let Some((url, timeout_ms)) = Self::delay_params(request) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        match self
            .group_delay_check(name, &url, Duration::from_millis(timeout_ms))
            .await
        {
            Ok(delays) => {
                self.respond_json(stream, api, 200, json!(delays)).await;
            }
            Err(e) => {
                self.respond_error(stream, api, 503, &e.to_string()).await;
            }
        }
    }

    pub(crate) async fn handle_proxy(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        rest: &str,
    ) {
        // Tags may contain '/' (percent-encoded in the request,
        // decoded with the path): prefer a whole-rest known tag,
        // then a known tag before a trailing /delay, over
        // splitting at the first '/'.
        let (name, sub) = if self.outbound_type_name(rest).is_some() {
            (rest, None)
        } else if let Some(name) = rest
            .strip_suffix("/delay")
            .filter(|name| self.outbound_type_name(name).is_some())
        {
            (name, Some("delay"))
        } else {
            match rest.split_once('/') {
                Some((name, sub)) => (name, Some(sub)),
                None => (rest, None),
            }
        };
        if self.outbound_type_name(name).is_none() {
            self.respond_error(stream, api, 404, "Resource not found")
                .await;
            return;
        }
        match (request.method.as_str(), sub) {
            ("GET", None) => {
                let info = self.proxy_info_json(name).unwrap_or(Value::Null);
                self.respond_json(stream, api, 200, info).await;
            }
            ("PUT", None) => {
                // proxies.go updateProxy.
                let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                if !matches!(self.kind_clone(name), Some(OutboundKind::Selector { .. })) {
                    self.respond_error(stream, api, 400, "Must be a Selector")
                        .await;
                    return;
                }
                let member = body.get("name").and_then(Value::as_str).unwrap_or("");
                match self.select(name, member) {
                    Ok(()) => {
                        self.respond(stream, api, 204, "text/plain", b"", "").await;
                    }
                    Err(_) => {
                        self.respond_error(stream, api, 400, "Selector update error: not found")
                            .await;
                    }
                }
            }
            ("GET", Some("delay")) => {
                // proxies.go getProxyDelay.
                let Some((url, timeout_ms)) = Self::delay_params(request) else {
                    self.respond_error(stream, api, 400, "Body invalid").await;
                    return;
                };
                let started = Instant::now();
                match self
                    .probe_timeout(name, &url, Duration::from_millis(timeout_ms))
                    .await
                {
                    Ok(delay) => {
                        self.manual_delays
                            .lock()
                            .unwrap()
                            .entry("__clash__".to_string())
                            .or_default()
                            .insert(name.to_string(), delay);
                        self.respond_json(stream, api, 200, json!({"delay": delay}))
                            .await;
                    }
                    Err(error) => {
                        // A failed probe must not leave a stale
                        // success in history: panels render the
                        // node alive with the old delay.
                        self.log_tagged(
                            LogLevel::Warn,
                            "clash-api",
                            format!(
                                "urltest probe failed {} {}",
                                crate::urltest::member_descriptor(self, name),
                                crate::urltest::probe_error_summary(&error.to_string())
                            ),
                        );
                        if let Some(entry) = self.manual_delays.lock().unwrap().get_mut("__clash__")
                        {
                            entry.remove(name);
                        }
                        if started.elapsed() >= Duration::from_millis(timeout_ms) {
                            self.respond_error(stream, api, 504, "Timeout").await;
                        } else {
                            self.respond_error(stream, api, 503, &error.to_string())
                                .await;
                        }
                    }
                }
            }
            (_, None) | (_, Some("delay")) => {
                // chi: /proxies/{name}[/delay] known, method not.
                self.respond(stream, api, 405, "text/plain", b"", "").await;
            }
            _ => {
                self.respond_error(stream, api, 404, "Resource not found")
                    .await;
            }
        }
    }

    /// Last known delay for a node from any source: manual
    /// checks, urltest/loadbalance groups, provider health.
    pub(crate) fn known_delay(&self, tag: &str) -> Option<u16> {
        if let Some(delay) = self
            .manual_delays
            .lock()
            .unwrap()
            .values()
            .find_map(|group| group.get(tag).copied())
        {
            return Some(delay);
        }
        for outbound in &self.options.outbounds {
            if let Some(delay) = self
                .urltest_latencies(&outbound.tag)
                .get(tag)
                .copied()
                .or_else(|| self.loadbalance_latencies(&outbound.tag).get(tag).copied())
            {
                return Some(delay);
            }
        }
        for provider in &self.options.providers {
            if let Some(delay) = self.provider_health(&provider.tag).get(tag).copied() {
                return Some(delay);
            }
        }
        None
    }
}
