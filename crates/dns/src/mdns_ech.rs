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

impl DnsRouter {
    // ---- mdns (dns/transport/mdns) ----

    pub async fn exchange_mdns(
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

    pub fn mdns_targets(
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
                .tun_interface_names
                .iter()
                .map(String::as_str)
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
    pub async fn mdns_exchange_targets(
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
        resolver: Option<&common::DomainResolver>,
        inbound: &str,
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_scoped_ech(query_name, resolver, inbound, EchOwner::Direct, None)
            .await
    }

    pub(crate) async fn fetch_scoped_ech(
        self: &Arc<Self>,
        query_name: &str,
        resolver: Option<&common::DomainResolver>,
        inbound: &str,
        owner: EchOwner,
        retry: Option<tls::ech_query::EchRetrySender>,
    ) -> Result<Vec<u8>, CoreError> {
        let name = query_name.trim_end_matches('.');
        let default_resolver = self.ctx().default_domain_resolver();
        let effective = resolver.filter(|r| r.server_tag().is_some()).or_else(|| {
            default_resolver
                .as_ref()
                .filter(|r| r.server_tag().is_some())
        });
        if effective.is_none() && self.options.dns.servers.len() >= 2 {
            return Err(msg(format!(
                "fetch ECH config list for {name}: ECH config query requires `domain_resolver` or `route.default_domain_resolver`"
            )));
        }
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
        // Resolve policy before looking up a hit. Never let a warm entry
        // bypass resolver validation or alias another client's DNS view.
        let key = EchCacheKey {
            owner,
            name: name.to_ascii_lowercase(),
            inbound: inbound.to_owned(),
            server: ctx.server.map(str::to_owned),
            strategy: effective.and_then(|r| r.strategy.clone()),
            disable_cache: ctx.disable_cache,
            disable_optimistic_cache: ctx.disable_optimistic_cache,
            rewrite_ttl: ctx.rewrite_ttl,
            timeout: ctx.timeout,
            // A fresh HTTPS question has no wire ECS option.
            client_subnet: ctx
                .client_subnet
                .as_deref()
                .or(self.options.dns.client_subnet.as_deref())
                .and_then(normalize_client_subnet),
        };
        // Capture the effective E2 key under the same lock as the read.
        // No resolver reconstruction or second lookup on rejection.
        let bind_retry = |cache: &EchCache, expiry: Option<Instant>, seen: &[u8]| {
            if let Some(tx) = retry {
                let router = Arc::downgrade(self);
                let key = key.clone();
                let generation = cache.generation;
                let original = seen.to_vec();
                let _ = tx.send(Box::new(move |list| {
                    if let Some(router) = router.upgrade() {
                        let mut cache = router.dns_state.ech.lock().unwrap();
                        cache.replace_rejected_ech(key, generation, expiry, &original, list);
                    }
                }));
            }
        };
        let generation = {
            let mut cache = self.dns_state.ech.lock().unwrap();
            let now = Instant::now();
            if let Some((expiry, cached)) = cache.entries.get(&key) {
                if *expiry > now {
                    bind_retry(&cache, Some(*expiry), cached);
                    return Ok(cached.clone());
                }
                cache.entries.remove(&key);
            }
            cache.generation
        };
        let query = Message::query(rand_id(), name, TYPE_HTTPS);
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
                    let mut cache = self.dns_state.ech.lock().unwrap();
                    if cache.generation != generation {
                        return Ok(ech);
                    }
                    let now = Instant::now();
                    // As in loadECHConfigList, don't overwrite the winner
                    // of another same-scope miss while DNS was in flight.
                    if let Some((expiry, current)) = cache.entries.get(&key) {
                        if *expiry > now {
                            bind_retry(&cache, Some(*expiry), current);
                            return Ok(current.clone());
                        }
                    }
                    if record.ttl > 0 {
                        cache.sweep_ech(now);
                        let expiry = now + Duration::from_secs(u64::from(record.ttl));
                        bind_retry(&cache, Some(expiry), &ech);
                        cache.entries.insert(key, (expiry, ech.clone()));
                    } else {
                        bind_retry(&cache, None, &ech);
                    }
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
    pub fn domain_resolver_for(&self, tag: &str) -> Option<common::DomainResolver> {
        self.ctx().domain_resolver_for(tag)
    }

    /// ECH DNS-HTTPS query handler bound to this engine and the
    /// leaf outbound's domain_resolver (tls::tls hook).
    pub fn ech_config_query_handler(self: &Arc<Self>, tag: &str) -> tls::tls::EchConfigQuery {
        let router = self.clone();
        // Hold the host context strong in the handler, as
        // the former Arc<Engine> capture did.
        let host = self.ctx();
        let resolver = self.domain_resolver_for(tag);
        let owner = EchOwner::Outbound(tag.to_owned());
        Arc::new(move |query_name: String| {
            let router = router.clone();
            let owner = tls::ech_query::current_ech_query_scope()
                .map(EchOwner::Client)
                .unwrap_or_else(|| owner.clone());
            let retry = tls::ech_query::take_ech_retry_sender();
            let _host = host.clone();
            let resolver = resolver.clone();
            Box::pin(async move {
                let _host = _host;
                router
                    .fetch_scoped_ech(&query_name, resolver.as_ref(), "", owner, retry)
                    .await
            })
        })
    }
}

impl EchCache {
    // Reap expired names of replaced configurations on both insertion paths.
    fn sweep_ech(&mut self, now: Instant) {
        if self.next_sweep.is_none_or(|deadline| now >= deadline) {
            self.entries.retain(|_, (expiry, _)| *expiry > now);
            self.next_sweep = Some(now + Duration::from_secs(60));
        }
    }

    // common/tls/ech.go SetECHConfigList, constant/dns.go DefaultDNSTTL.
    // Keep the E2 clear fence and refuse stale concurrent handshakes.
    fn replace_rejected_ech(
        &mut self,
        key: EchCacheKey,
        generation: u64,
        expiry: Option<Instant>,
        original: &[u8],
        list: &[u8],
    ) {
        if self.generation != generation
            || !matches!(key.owner, EchOwner::Client(_))
            || list.is_empty()
        {
            return;
        }
        match (self.entries.get(&key), expiry) {
            (Some((deadline, value)), Some(seen)) if *deadline == seen && value == original => {}
            (None, None) => {} // Zero TTL: the DNS answer was never cached.
            _ => return,
        }
        let now = Instant::now();
        self.sweep_ech(now);
        self.entries
            .insert(key, (now + Duration::from_secs(600), list.to_vec()));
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

#[cfg(test)]
mod ech_retry_tests {
    use super::*;

    fn client_key() -> EchCacheKey {
        EchCacheKey {
            owner: EchOwner::Client(Default::default()),
            name: "cache.test".into(),
            inbound: String::new(),
            server: Some("one".into()),
            strategy: None,
            disable_cache: true,
            disable_optimistic_cache: false,
            rewrite_ttl: None,
            timeout: None,
            client_subnet: None,
        }
    }

    #[test]
    fn ech_retry_replaces_only_the_original_client_and_policy_for_600_seconds() {
        let key = client_key();
        let other = client_key();
        let mut policy = key.clone();
        policy.server = Some("two".into());
        let mut name = key.clone();
        name.name = "other.test".into();
        let mut cache = EchCache::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        for k in [&key, &other, &policy, &name] {
            cache.entries.insert(k.clone(), (deadline, vec![1]));
        }
        let ttl = Duration::from_secs(600);
        let min = Instant::now() + ttl;
        cache.replace_rejected_ech(key.clone(), 0, Some(deadline), &[1], &[2]);
        let max = Instant::now() + ttl;
        let (expiry, list) = &cache.entries[&key];
        assert!((min..=max).contains(expiry));
        assert_eq!(list, &[2]);
        for k in [&other, &policy, &name] {
            assert_eq!(cache.entries[k], (deadline, vec![1]));
        }
    }

    #[test]
    fn ech_retry_cannot_restore_cleared_or_overwrite_newer_entries() {
        let mut cache = EchCache {
            generation: 1,
            ..Default::default()
        };
        let key = client_key();
        let deadline = Instant::now() + Duration::from_secs(60);
        cache.replace_rejected_ech(key.clone(), 0, None, &[1], &[2]);
        cache.replace_rejected_ech(key.clone(), 1, Some(deadline), &[1], &[2]);
        assert!(cache.entries.is_empty());
        cache.entries.insert(key.clone(), (deadline, vec![1]));
        for (generation, expiry, original) in [
            (0, Some(deadline), 1),
            (1, Some(deadline + Duration::from_secs(1)), 1),
            (1, Some(deadline), 3),
            (1, None, 1),
        ] {
            cache.replace_rejected_ech(key.clone(), generation, expiry, &[original], &[2]);
            assert_eq!(cache.entries[&key], (deadline, vec![1]));
        }
    }

    #[test]
    fn ech_retry_zero_ttl_needs_a_client_and_first_update_wins() {
        let mut cache = EchCache::default();
        let key = client_key();
        for owner in [EchOwner::Direct, EchOwner::Outbound("one".into())] {
            let mut unscoped = key.clone();
            unscoped.owner = owner;
            cache.replace_rejected_ech(unscoped, 0, None, &[1], &[2]);
        }
        cache.replace_rejected_ech(key.clone(), 0, None, &[1], &[]);
        assert!(cache.entries.is_empty());
        cache.replace_rejected_ech(key.clone(), 0, None, &[1], &[2]);
        cache.replace_rejected_ech(key.clone(), 0, None, &[1], &[3]);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.entries[&key].1, [2]);
    }
}
