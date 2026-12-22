// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Aborts the wrapped tasks when dropped: outer
/// cancellation of the mDNS exchange must not detach the
/// per-target tasks. Aborting an already-finished task is
/// a no-op, so the normal completion path is unaffected.
struct AbortOnDrop(Vec<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

impl Engine {
    // ---- mdns (dns/transport/mdns) ----

    pub(crate) async fn exchange_mdns(
        self: &Arc<Self>,
        query: &Message,
        interface_names: &[String],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let targets = self
            .mdns_targets(interface_names, ctx.server_log_tag())
            .map_err(|e| msg(format!("mdns: prepare interfaces: {e}")))?;
        self.mdns_exchange_targets(query, &targets).await
    }

    pub(crate) fn mdns_targets(
        &self,
        interface_names: &[String],
        log_tag: &str,
    ) -> Result<Vec<MdnsTarget>, CoreError> {
        let interfaces = list_interfaces();
        let mut chosen: Vec<NetInterface> = Vec::new();
        if !interface_names.is_empty() {
            for name in interface_names {
                match interfaces.iter().find(|i| &i.name == name) {
                    Some(iface) if mdns_usable(iface) => chosen.push(iface.clone()),
                    Some(_) => self.log_tagged(
                        common::LogLevel::Warn,
                        log_tag,
                        format!("mdns: interface {name} is not usable"),
                    ),
                    None if interfaces.is_empty() => {
                        // No enumeration on this platform: try the
                        // named interface for both families; socket
                        // binding errors explicitly if unsupported.
                        chosen.push(NetInterface {
                            name: name.clone(),
                            mac: None,
                            flags: IFF_UP | IFF_BROADCAST | IFF_MULTICAST,
                            v6_prefixes: Vec::new(),
                            v4_prefixes: Vec::new(),
                        });
                    }
                    None => self.log_tagged(
                        common::LogLevel::Warn,
                        log_tag,
                        format!("mdns: interface {name} not found"),
                    ),
                }
            }
        } else {
            // Official: usable, non-point-to-point, excluding the
            // tun interfaces the monitor reports as ours.
            let tun_names: Vec<&str> = self
                .options
                .inbounds
                .iter()
                .filter_map(|inbound| match &inbound.kind {
                    option::InboundKind::Tun(tun) => tun.interface_name.as_deref(),
                    _ => None,
                })
                .collect();
            chosen = interfaces
                .into_iter()
                .filter(|iface| {
                    mdns_usable(iface)
                        && iface.flags & IFF_POINTOPOINT == 0
                        && !tun_names.contains(&iface.name.as_str())
                })
                .collect();
        }
        if chosen.is_empty() {
            return Err(msg("mdns: missing usable interface"));
        }
        let mut targets = Vec::new();
        for iface in chosen {
            // interfaceFamilies: official derives from interface
            // addresses; here IPv4 from the broadcast flag (no
            // getifaddrs), IPv6 from /proc/net/if_inet6. A named
            // interface without enumeration data tries both.
            let supports4 = iface.flags & IFF_BROADCAST != 0;
            let supports6 = !iface.v6_prefixes.is_empty()
                || (iface.mac.is_none() && interface_names.contains(&iface.name));
            if supports4 {
                targets.push(MdnsTarget {
                    iface: iface.name.clone(),
                    family: 4,
                    dest: SocketAddr::new(IpAddr::from([224, 0, 0, 251]), MDNS_PORT),
                    v6_prefixes: Vec::new(),
                    v4_prefixes: iface.v4_prefixes.clone(),
                });
            }
            if supports6 {
                targets.push(MdnsTarget {
                    iface: iface.name.clone(),
                    family: 6,
                    dest: SocketAddr::new(IpAddr::V6("ff02::fb".parse().unwrap()), MDNS_PORT),
                    v6_prefixes: iface.v6_prefixes.clone(),
                    v4_prefixes: Vec::new(),
                });
            }
        }
        if targets.is_empty() {
            return Err(msg("missing usable mDNS interfaces"));
        }
        Ok(targets)
    }

    /// Fan the query out to all targets in parallel, merge
    /// answers for MDNS_TIMEOUT (mdns.go Exchange).
    pub(crate) async fn mdns_exchange_targets(
        self: &Arc<Self>,
        query: &Message,
        targets: &[MdnsTarget],
    ) -> Result<Message, CoreError> {
        let question = &query.questions[0];
        // makeQueryMessage: bare question, cache-flush bit
        // stripped, id 0, no RD/EDNS.
        let mut request = Message::query(0, &question.name, question.qtype);
        request.flags = 0;
        request.questions[0].qclass = question.qclass & 0x7fff;
        let raw = request.encode();
        let mut handles = Vec::new();
        for target in targets {
            let target = target.clone();
            let raw = raw.clone();
            let question = question.clone();
            // Registered with the engine TaskTracker (102
            // pattern) so stop aborts in-flight targets;
            // the guard below also aborts them if this
            // exchange future itself is cancelled (timeout /
            // caller drop) instead of detaching them for up
            // to MDNS_TIMEOUT.
            handles.push(runtime::spawn_scoped(async move {
                mdns_exchange_target(&target, &raw, &question).await
            }));
        }
        let _abort_on_drop =
            AbortOnDrop(handles.iter().map(|handle| handle.abort_handle()).collect());
        let mut response = mdns_new_response(query);
        let mut seen: std::collections::HashSet<String> = Default::default();
        let mut completed = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(Ok(partial)) => {
                    completed += 1;
                    mdns_merge(&mut response, partial, &mut seen);
                }
                Ok(Err(e)) => errors.push(e.to_string()),
                Err(e) => errors.push(format!("mdns: exchange task failed: {e}")),
            }
        }
        if !response.answers.is_empty()
            || !response.authority.is_empty()
            || !response.additional.is_empty()
        {
            return Ok(response);
        }
        if completed == 0 {
            return Err(msg(errors.join("; ")));
        }
        Ok(response)
    }

    // ---- query-only ECH (common/tls/ech.go) ----

    /// Fetch the ECHConfigList for `query_name` from its DNS
    /// HTTPS record, cached until the record TTL expires
    /// (ech.go loadECHConfigList + echClientState). Resolver
    /// selection mirrors common/dialer.NewDNSQueryOptions with
    /// newDialer=true: outbound domain_resolver, else
    /// route.default_domain_resolver, else the single/default
    /// transport, else an explicit missing-resolver error.
    pub async fn fetch_ech_config_list(
        self: &Arc<Self>,
        query_name: &str,
        resolver: Option<&option::DomainResolver>,
        inbound: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let name = query_name.trim_end_matches('.').to_string();
        if let Some((expiry, cached)) = self
            .dns
            .dns_state
            .ech
            .lock()
            .unwrap()
            .get(&name.to_ascii_lowercase())
            .cloned()
        {
            if expiry > Instant::now() {
                return Ok(cached);
            }
        }
        let effective = resolver.filter(|r| r.server_tag().is_some()).or_else(|| {
            self.options
                .route
                .default_domain_resolver
                .as_ref()
                .filter(|r| r.server_tag().is_some())
        });
        if effective.is_none() && self.options.dns.servers.len() >= 2 {
            return Err(msg(format!(
                "fetch ECH config list for {name}: ECH config query requires `domain_resolver` or `route.default_domain_resolver`"
            )));
        }
        let query = Message::query(rand_id(), &name, TYPE_HTTPS);
        let ctx = QueryCtx {
            server: effective.and_then(|r| r.server_tag()),
            disable_cache: effective.is_some_and(|r| r.disable_cache),
            rewrite_ttl: effective.and_then(|r| r.rewrite_ttl),
            client_subnet: effective.and_then(|r| r.client_subnet.clone()),
            disable_optimistic_cache: effective.is_some_and(|r| r.disable_optimistic_cache),
            // DomainResolveOptions timeout: 0 inherits the
            // dns timeout, negative expires immediately
            // (dns/client.go exchange timeout handling).
            timeout: effective
                .and_then(|r| r.timeout.as_deref())
                .and_then(parse_signed_timeout)
                .and_then(|(negative, magnitude)| {
                    if negative {
                        Some(Duration::ZERO)
                    } else if magnitude.is_zero() {
                        None
                    } else {
                        Some(magnitude)
                    }
                }),
            ..QueryCtx::basic(inbound)
        };
        let response = Box::pin(self.dns_exchange_ctx(&query, &ctx))
            .await
            .map_err(|e| msg(format!("fetch ECH config list for {name}: {e}")))?;
        if response.rcode() != 0 {
            return Err(msg(format!(
                "fetch ECH config list for {name}: {}",
                rcode_name(response.rcode())
            )));
        }
        for record in &response.answers {
            if record.rtype != TYPE_HTTPS {
                continue;
            }
            if let Some(ech) = parse_svcb_ech(&record.rdata) {
                if !ech.is_empty() {
                    self.dns.dns_state.ech.lock().unwrap().insert(
                        name.to_ascii_lowercase(),
                        (
                            Instant::now() + Duration::from_secs(record.ttl as u64),
                            ech.clone(),
                        ),
                    );
                    return Ok(ech);
                }
            }
        }
        Err(msg(format!(
            "no ECH config found in DNS records for {name}"
        )))
    }

    /// The outbound's domain_resolver (dialer options), for the
    /// ECH query handler installed around dial_leaf.
    pub(crate) fn domain_resolver_for(&self, tag: &str) -> Option<option::DomainResolver> {
        let mut outbound = self
            .options
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .cloned()
            .or_else(|| self.group.dynamic.lock().unwrap().get(tag).cloned())?;
        option::outbound_domain_resolver_mut(&mut outbound.kind).and_then(|slot| slot.clone())
    }

    /// ECH DNS-HTTPS query handler bound to this engine and the
    /// leaf outbound's domain_resolver (tls::tls hook).
    pub(crate) fn ech_config_query_handler(
        self: &Arc<Self>,
        tag: &str,
    ) -> tls::tls::EchConfigQuery {
        let engine = self.clone();
        let resolver = self.domain_resolver_for(tag);
        Arc::new(move |query_name: String| {
            let engine = engine.clone();
            let resolver = resolver.clone();
            Box::pin(async move {
                engine
                    .fetch_ech_config_list(&query_name, resolver.as_ref(), "")
                    .await
            })
        })
    }
}

#[cfg(test)]
mod abort_on_drop_tests {
    use super::AbortOnDrop;

    #[tokio::test]
    async fn drop_aborts_pending_task() {
        let handle = tokio::spawn(std::future::pending::<()>());
        let guard = AbortOnDrop(vec![handle.abort_handle()]);
        drop(guard);
        let error = handle.await.unwrap_err();
        assert!(error.is_cancelled());
    }
}
