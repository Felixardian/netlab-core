// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub(crate) fn new_connection_info(
        &self,
        target: &Target,
        network: &str,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<ConnectionInfo> {
        let seq = self.host().next_connection_seq();
        let id = format!("{seq:016x}");
        let inbound_type = self
            .options
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == target.inbound)
            .map(|inbound| inbound.type_name().to_string())
            .unwrap_or_default();
        // B-T3: trafficcontrol Chain is the reversed
        // OutboundChain (common/trafficcontrol/tracker.go
        // newTrackerMetadata slices.Reverse): leaf first,
        // then the groups resolved during the dial outward.
        let mut chain = adapter::group_chain_snapshot();
        if chain.last().map(String::as_str) != Some(leaf) {
            chain.push(leaf.to_string());
        }
        chain.reverse();
        let rule = matched_rule.and_then(|index| {
            self.options.route.rules.get(index).map(|rule| {
                format!(
                    "{} => {}",
                    rule_string(rule),
                    route_action_string(rule.action())
                )
            })
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Arc::new(ConnectionInfo {
            id,
            seq: seq as u32,
            created: Instant::now(),
            inbound: target.inbound.clone(),
            network: network.to_string(),
            host: target.host.clone(),
            destination_port: target.port,
            source: target
                .meta
                .source_ip
                .map(|ip| match target.meta.source_port {
                    Some(port) => format!("{ip}:{port}"),
                    None => ip.to_string(),
                }),
            outbound: leaf.to_string(),
            start_unix: now_ms / 1000,
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            close_notify: Arc::new(tokio::sync::Notify::new()),
            inbound_type,
            source_ip: target.meta.source_ip,
            source_port: target.meta.source_port,
            destination_ip: target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok()),
            domain: if target.host.parse::<std::net::IpAddr>().is_ok() {
                target.meta.sniffed_domain.clone().unwrap_or_default()
            } else {
                target.host.clone()
            },
            sniff_host: target.meta.sniffed_domain.clone().unwrap_or_default(),
            process_path: target.meta.process_path.clone().unwrap_or_default(),
            package_name: target.meta.package_name.clone().unwrap_or_default(),
            user: target
                .meta
                .user
                .clone()
                .or_else(|| target.meta.auth_user.clone())
                .unwrap_or_default(),
            user_id: target.meta.user_id,
            source_mac: target.meta.source_mac_address.clone().unwrap_or_default(),
            source_hostname: target.meta.source_hostname.clone().unwrap_or_default(),
            outbound_type: self
                .outbound_type_name(leaf)
                .map(|name| name.to_ascii_lowercase())
                .unwrap_or_default(),
            chain,
            rule,
            start_unix_ms: now_ms,
            closed_unix_ms: AtomicU64::new(0),
        })
    }

    /// Register a tracked connection: active table,
    /// observability open event/statistics, and the extra
    /// counters (v2ray stats + observability outbound bytes).
    pub(crate) fn register_connection(
        &self,
        info: &Arc<ConnectionInfo>,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        self.host().insert_connection(info.clone());
        let (mut extra_up, mut extra_down) = self.stats_counters_for(target, leaf);
        if let Some(observability) = self.observability_state() {
            let (up, down) = observability.connection_opened(info);
            extra_up.push(up);
            extra_down.push(down);
        }
        (extra_up, extra_down)
    }

    pub(crate) fn unregister_connection(&self, info: &Arc<ConnectionInfo>) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // trafficcontrol closed-connection retention: default
        // limit 1000 with no TTL; observability overrides
        // both (manager.go Start). Retained even without
        // observability so enabling it later in the same
        // process is not required for recent history. The
        // tunnel manager removes/stamps/retains in the
        // former order.
        let (limit, ttl) = match self.observability_state() {
            Some(observability) => (observability.recent_limit, Some(observability.recent_ttl)),
            None => (1000, None),
        };
        self.host().finish_connection(info, limit, ttl, now_ms);
        if let Some(observability) = self.observability_state() {
            observability.connection_closed(info);
        }
    }

    /// daemon SetGroupExpand persistence (cache_file
    /// group_expand bucket).
    pub(crate) fn store_group_expand(&self, group: &str, expand: bool) {
        if let Some(cache) = self.cache_file() {
            cache.store_group_expand(group, expand);
        }
    }

    pub(crate) fn load_group_expand(&self, group: &str) -> Option<bool> {
        let cache = self.cache_file()?;
        let (expand, loaded) = cache.load_group_expand(group);
        loaded.then_some(expand)
    }

    pub fn recent_history_cutoff_ms(&self) -> Option<u64> {
        let ttl = self.observability_state()?.recent_ttl;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Some(now.saturating_sub(ttl).as_millis() as u64)
    }

    pub(crate) fn observability_state(&self) -> Option<Arc<ObservabilityState>> {
        self.observability.lock().unwrap().clone()
    }

    /// Wrap a dialed stream with traffic counting + connection
    /// tracking (official trafficcontrol.Manager tracker).
    pub fn track_connection(
        self: &Arc<Self>,
        stream: BoxStream,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> BoxStream {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        // protocol inbound logger: tag inbound/<type>[<tag>],
        // connection id prefix, "inbound connection to <dst>".
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound connection to {}:{} via outbound[{}] rule[{}]",
                target.host,
                target.port,
                leaf,
                matched_rule.map_or_else(|| "final".to_string(), |i| i.to_string())
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        // Transparent counting layer (detail batch 4): the
        // relay splices through it when the dialed stream
        // is a bare socket, crediting the same counters.
        let mut upload = vec![info.upload.clone(), self.host().traffic_counters().0];
        upload.extend(extra_up);
        let mut download = vec![info.download.clone(), self.host().traffic_counters().1];
        download.extend(extra_down);
        common::counting_stream(
            stream,
            upload,
            download,
            info.closed.clone(),
            info.close_notify.clone(),
            Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            })),
        )
    }

    /// v2ray_api counters for one connection
    /// (experimental/v2rayapi/stats.go RoutedConnection):
    /// a category counts only when its tag is non-empty and
    /// listed; empty allow-lists count nothing.
    pub fn stats_counters_for(
        &self,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return (Vec::new(), Vec::new());
        };
        if !api.stats_enabled {
            return (Vec::new(), Vec::new());
        }
        let mut names = Vec::new();
        if !target.inbound.is_empty() && api.stats_inbounds.contains(&target.inbound) {
            names.push(format!("inbound>>>{}", target.inbound));
        }
        if !leaf.is_empty() && api.stats_outbounds.iter().any(|t| t == leaf) {
            names.push(format!("outbound>>>{leaf}"));
        }
        // stats.go RoutedConnection counts metadata.User
        // (the authenticated inbound user name), not AuthUser.
        if let Some(user) = &target.meta.user {
            if !user.is_empty() && api.stats_users.contains(user) {
                names.push(format!("user>>>{user}"));
            }
        }
        let up = names
            .iter()
            .map(|name| {
                self.host()
                    .stat_counter(&format!("{name}>>>traffic>>>uplink"))
            })
            .collect();
        let down = names
            .iter()
            .map(|name| {
                self.host()
                    .stat_counter(&format!("{name}>>>traffic>>>downlink"))
            })
            .collect();
        (up, down)
    }

    /// Wrap a routed UDP packet connection with traffic
    /// counting + connection tracking (status/connections
    /// totals include UDP, like upstream trafficcontrol).
    pub fn track_packet_connection(
        self: &Arc<Self>,
        conn: adapter::PacketConn,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> adapter::PacketConn {
        let info = self.new_connection_info(target, "udp", leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound packet connection to {}:{} via outbound[{}] rule[{}]",
                target.host,
                target.port,
                leaf,
                matched_rule.map_or_else(|| "final".to_string(), |i| i.to_string())
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        Arc::new(CountingPacket {
            inner: conn,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.host().traffic_counters().0,
            total_down: self.host().traffic_counters().1,
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            close_notify: info.close_notify.clone(),
            on_drop: Mutex::new(Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            }))),
        })
    }

    /// Create + register a flow tracker for a pre-match
    /// packet-forwarded flow.
    pub fn new_flow_tracker(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<dyn adapter::FlowTracker> {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound {} flow to {}:{}",
                target.network, target.host, target.port
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        Arc::new(EngineFlowTracker {
            engine: Arc::downgrade(self),
            info,
            extra_up,
            extra_down,
            total_up: self.host().traffic_counters().0,
            total_down: self.host().traffic_counters().1,
            interrupt: Mutex::new(None),
            handle: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}
