// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn outbound_type_name(&self, tag: &str) -> Option<&'static str> {
        if let Some(endpoint) = self.endpoint_clone(tag) {
            // constant/proxy.go ProxyDisplayName per endpoint
            // type; reporting every endpoint as WireGuard made
            // MASQUE/OpenVPN/OpenConnect/IKEv2 nodes lie to
            // panels.
            return Some(match endpoint.kind {
                option::EndpointKind::WireGuard(_) => "WireGuard",
                option::EndpointKind::MasqueClient(_) => "MASQUE Client",
                option::EndpointKind::MasqueServer(_) => "MASQUE Server",
                option::EndpointKind::OpenVpnClient(_) => "OpenVPN Client",
                option::EndpointKind::OpenVpnServer(_) => "OpenVPN Server",
                option::EndpointKind::OpenConnect(_) => "OpenConnect",
                option::EndpointKind::IkeV2Client(_) => "IKEv2 Client",
                option::EndpointKind::IkeV2Server(_) => "IKEv2 Server",
                option::EndpointKind::SstpClient(_) => "SSTP Client",
                option::EndpointKind::SstpServer(_) => "SSTP Server",
                option::EndpointKind::Tailscale(_) => "Tailscale",
            });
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

    /// adapter.OutboundGroup membership by kind (selector /
    /// urltest / loadbalance), including provider-injected
    /// groups. `/group` and `/group/{name}` 404 for anything
    /// else (api_meta_group.go getGroup).
    pub(crate) fn is_group(&self, tag: &str) -> bool {
        matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        )
    }

    /// protocol/group/selector.go RealTag: follow group
    /// selections to the leaf (loadbalance keeps its own tag,
    /// it has no single selection).
    pub(crate) fn real_tag(&self, tag: &str) -> String {
        let mut current = tag.to_string();
        for _ in 0..16 {
            match self.kind_clone(&current) {
                Some(OutboundKind::Selector { default, .. }) => {
                    let members = self.group_members(&current);
                    let picked = self
                        .group
                        .selections
                        .lock()
                        .unwrap()
                        .get(&current)
                        .cloned()
                        .filter(|m| members.contains(m))
                        .or_else(|| default.filter(|d| members.contains(d)))
                        .or_else(|| members.first().cloned());
                    match picked {
                        Some(next) => current = next,
                        None => return String::new(),
                    }
                }
                Some(OutboundKind::UrlTest { .. }) => {
                    let members = self.group_members(&current);
                    let picked = self
                        .urltest_selected(&current)
                        .filter(|m| members.contains(m))
                        .or_else(|| members.first().cloned());
                    match picked {
                        Some(next) => current = next,
                        None => return String::new(),
                    }
                }
                _ => return current,
            }
        }
        current
    }

    pub(crate) fn proxy_info_json(&self, tag: &str) -> Option<Value> {
        let type_name = self.outbound_type_name(tag)?;
        // proxies.go proxyInfo: history is the single
        // URLTestHistory of RealTag(tag) with its real probe
        // time; a failed probe deletes it. `alive`/`extra`
        // are panel-compat fields reF1nd does not emit: alive
        // is false only after a recorded failure, true when
        // never probed or last probe succeeded.
        let real = self.real_tag(tag);
        let entry = if real.is_empty() {
            None
        } else {
            self.urltest_history_entry(&real)
                .or_else(|| self.urltest_history_entry(tag))
        };
        let (history, alive) = match entry {
            Some(Some((unix_ms, delay))) => (
                json!([{
                    "time": rfc3339_ms(unix_ms.max(0) as u64),
                    "delay": delay,
                }]),
                true,
            ),
            Some(None) => (json!([]), false),
            None => match self.known_delay(tag) {
                // Delays recorded before the history store
                // existed in this process (urltest/provider
                // state) still surface, without inventing a
                // probe time: epoch would lie, so reuse the
                // group/provider record only as alive+delay
                // with the current time omitted is impossible
                // in the shape; panels key on delay. Use the
                // earliest honest value available: none, so
                // report delay with time of this read is the
                // old fake. Instead seed history now.
                Some(delay) => {
                    self.record_urltest_history(tag, Some(delay));
                    let seeded = self.urltest_history_entry(tag).flatten();
                    match seeded {
                        Some((unix_ms, delay)) => (
                            json!([{
                                "time": rfc3339_ms(unix_ms.max(0) as u64),
                                "delay": delay,
                            }]),
                            true,
                        ),
                        None => (json!([]), true),
                    }
                }
                None => (json!([]), true),
            },
        };
        let mut info = json!({
            "type": type_name,
            "name": tag,
            "udp": self.member_supports_network(tag, "udp"),
            "history": history,
            "alive": alive,
            "extra": {},
        });
        if self.is_group(tag) {
            let members = self.group_members(tag);
            // proxyInfo now = Selected(TCP) tag, "" when the
            // group has no selection (empty group); selector
            // and urltest fall back to their default/first
            // member, loadbalance has no single selection.
            let now = match self.kind_clone(tag) {
                Some(OutboundKind::UrlTest { .. }) => self
                    .urltest_selected(tag)
                    .filter(|m| members.contains(m))
                    .or_else(|| members.first().cloned())
                    .unwrap_or_default(),
                Some(OutboundKind::Selector { default, .. }) => self
                    .group
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned())
                    .unwrap_or_default(),
                _ => String::new(),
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
        let mut dynamic: Vec<String> = self.group.dynamic.lock().unwrap().keys().cloned().collect();
        dynamic.sort();
        tags.extend(dynamic);
        tags.extend(self.options.endpoints.iter().map(|e| e.tag.clone()));
        let mut dynamic_endpoints: Vec<String> = self
            .group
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
        // proxies.go getProxies: the implicit Compatible
        // fallback gets its own entry when the default
        // outbound or any group's member list references it
        // and no real outbound carries the tag; otherwise
        // panels render a dangling now/all reference.
        let need_compatible = default_tag == "Compatible"
            || tags.iter().any(|tag| {
                self.is_group(tag) && self.group_members(tag).iter().any(|m| m == "Compatible")
            });
        if need_compatible && !proxies.contains_key("Compatible") {
            if let Some(info) = self.proxy_info_json("Compatible") {
                proxies.insert("Compatible".into(), info);
            }
        }
        json!({"proxies": proxies})
    }

    /// proxies.go getProxyDelay / api_meta_group.go
    /// getGroupDelay query: `timeout` (ms, required) and
    /// `url`. An `http://` url is discarded upstream
    /// (url = ""), falling back to the default
    /// generate_204 link in common/urltest.URLTest; only
    /// https (or empty) panel urls are honored.
    /// getProxyDelay parses timeout as ParseInt(_, 10, 16),
    /// getGroupDelay as ParseInt(_, 10, 32): out-of-range is
    /// 400 Body invalid. Negative parses and immediately
    /// expires the probe context (504).
    pub(crate) fn delay_params_bits(request: &Request, bits: u32) -> Option<(String, i64)> {
        let timeout: i64 = request.query.get("timeout")?.parse().ok()?;
        let (min, max) = if bits == 16 {
            (i16::MIN as i64, i16::MAX as i64)
        } else {
            (i32::MIN as i64, i32::MAX as i64)
        };
        if !(min..=max).contains(&timeout) {
            return None;
        }
        let url = request.query.get("url").cloned().unwrap_or_default();
        let url = if url.starts_with("http://") || url.is_empty() {
            "https://www.gstatic.com/generate_204".to_string()
        } else {
            url
        };
        Some((url, timeout))
    }

    /// api_meta_group.go getGroupDelay: probe every member,
    /// respond with the member -> delay map (reachable
    /// members only); an error answers 504, not 503.
    pub(crate) async fn handle_group_delay(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        name: &str,
    ) {
        let Some((url, timeout_ms)) = Self::delay_params_bits(request, 32) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        // An expired panel timeout is an already-cancelled
        // overall context upstream: the batch returns an
        // empty result without deleting history, not a 504.
        let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
        // urltest/loadbalance groups probe their configured
        // link (their URLTest(ctx)); selector groups probe
        // the query url.
        let url = self.group_test_link(name).unwrap_or(url);
        match self.group_delay_check(name, &url, timeout).await {
            Ok(delays) => {
                self.respond_json(stream, api, 200, json!(delays)).await;
            }
            Err(e) => {
                self.respond_error(stream, api, 504, &e.to_string()).await;
            }
        }
    }

    /// proxies.go getProxyDelay, shared by
    /// /proxies/{name}/delay and the provider single-node
    /// healthcheck. Failure text is the fixed upstream
    /// string — the raw probe error can carry node
    /// server/credential details and must not leak to panels.
    pub(crate) async fn handle_proxy_delay(
        self: &Arc<Self>,
        stream: &mut TcpStream,
        api: &option::ClashApiOptions,
        request: &Request,
        name: &str,
    ) {
        let Some((url, timeout_ms)) = Self::delay_params_bits(request, 16) else {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return;
        };
        if timeout_ms <= 0 {
            self.record_urltest_history(&self.real_tag(name), None);
            self.respond_error(stream, api, 504, "Timeout").await;
            return;
        }
        let timeout = Duration::from_millis(timeout_ms as u64);
        let started = Instant::now();
        // No probe gates upstream: getProxyDelay runs
        // urltest.URLTest directly under the panel timeout
        // (warm-up included for multiplex outbounds).
        match self.probe_timeout(name, &url, timeout).await {
            Ok(delay) => {
                self.group
                    .manual_delays
                    .lock()
                    .unwrap()
                    .entry("__clash__".to_string())
                    .or_default()
                    .insert(name.to_string(), delay);
                let real = self.real_tag(name);
                self.record_urltest_history(&real, Some(delay));
                if real != name {
                    self.record_urltest_history(name, Some(delay));
                }
                self.respond_json(stream, api, 200, json!({"delay": delay}))
                    .await;
            }
            Err(error) => {
                self.log_tagged(
                    LogLevel::Warn,
                    "clash-api",
                    format!(
                        "urltest probe failed {} {}",
                        crate::urltest::member_descriptor(self, name),
                        crate::urltest::probe_error_summary(&error.to_string())
                    ),
                );
                if let Some(entry) = self
                    .group
                    .manual_delays
                    .lock()
                    .unwrap()
                    .get_mut("__clash__")
                {
                    entry.remove(name);
                }
                let real = self.real_tag(name);
                self.record_urltest_history(&real, None);
                if real != name {
                    self.record_urltest_history(name, None);
                }
                if started.elapsed() >= timeout {
                    self.respond_error(stream, api, 504, "Timeout").await;
                } else {
                    self.respond_error(stream, api, 503, "An error occurred in the delay test")
                        .await;
                }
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
                self.handle_proxy_delay(stream, api, request, name).await;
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
            .group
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
