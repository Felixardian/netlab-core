// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    // Boxed future: the ECH query handler installed below calls
    // back into the DNS router, whose detour path re-enters
    // dial_leaf; an opaque async-fn type here makes Send
    // inference cyclic (E0391).
    pub(crate) fn dial_leaf<'a>(
        self: &'a Arc<Self>,
        tag: &'a str,
        target: &'a Target,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send + 'a>,
    > {
        let engine = self.clone();
        let tag = tag.to_owned();
        let target = target.clone();
        // A mux session can legitimately re-enter its own outbound once.
        let leg = if target.meta.protocol.as_deref() == Some("mux-session") {
            "mux"
        } else {
            "tcp"
        };
        chain_hop(tag.clone(), leg, async move {
            // No outer Vision splice may leak into a detour.
            common::without_vision_splice(engine.dial_leaf_scoped(&tag, &target, depth)).await
        })
    }

    pub(crate) async fn dial_leaf_scoped(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
        depth: usize,
    ) -> Result<BoxStream, CoreError> {
        self.group.wait_network().await?;
        // A6 Touch: groups resolved for this dial so far
        // (route chain; detour groups touch at their own
        // inner leaf dial entry).
        self.urltest_touch_groups(&adapter::group_chain_snapshot());
        // Internal dial (detour/probe/dns): registers under the
        // groups it resolves so a selection switch interrupts it
        // even without interrupt_exist_connections.
        // Query-only ECH (common/tls/ech.go): the TLS layer
        // fetches the config list through this leaf's
        // domain_resolver via the DNS router (dns.rs).
        let ech_query = self.ech_config_query_handler(tag);
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let dialer = self.dialer_for(tag);
            let result = tls::tls::with_ech_config_query(
                ech_query,
                Box::pin(net::socket::with_interface_history(
                    self.interface_history(tag, &dialer),
                    net::with_dialer_options(
                        dialer,
                        Box::pin(self.dial_leaf_inner(tag, target, depth)),
                    ),
                )),
            )
            .await;
            if let Err(error) = &result {
                let chain = adapter::group_chain_snapshot();
                if !common::dial_gate::suppressed(error) {
                    self.urltest_dial_failed(&chain, tag, error);
                }
            }
            return result;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let dialer = self.dialer_for(tag);
        let result = adapter::GROUP_CHAIN
            .scope(
                chain.clone(),
                tls::tls::with_ech_config_query(
                    ech_query,
                    Box::pin(net::socket::with_interface_history(
                        self.interface_history(tag, &dialer),
                        net::with_dialer_options(
                            dialer,
                            Box::pin(self.dial_leaf_inner(tag, target, depth)),
                        ),
                    )),
                ),
            )
            .await;
        let groups = chain.lock().unwrap().0.clone();
        match result {
            Ok(stream) => Ok(self.wrap_group_stream(stream, &groups, false)),
            Err(error) => {
                if !common::dial_gate::suppressed(&error) {
                    self.urltest_dial_failed(&groups, tag, &error);
                }
                Err(error)
            }
        }
    }
}

// An immutable path, shared by siblings without copying all ancestors
// into every frame. Each poll segment owns an Arc to its parent segment.
struct Hop {
    parent: Option<Arc<Hop>>,
    tag: String,
    leg: &'static str,
    depth: usize,
}

tokio::task_local! {
    static ACTIVE_HOPS: Arc<Hop>;
}

/// Go's detour.DialContext/ListenPacket recurse on growable goroutine stacks.
/// Periodically resume the next *owned* future on a fresh Tokio poll stack.
/// The interval bounds stack consumption, never the length of a valid chain.
/// Only DNS exchanges consume the separate DNS recursion budget.
pub(super) fn chain_hop<T: Send + 'static>(
    tag: String,
    leg: &'static str,
    future: impl std::future::Future<Output = Result<T, CoreError>> + Send + 'static,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, CoreError>> + Send>> {
    Box::pin(async move {
        let parent = ACTIVE_HOPS.try_with(Arc::clone).ok();
        let ancestors = std::iter::successors(parent.as_deref(), |h| h.parent.as_deref());
        if ancestors.clone().any(|h| h.tag == tag && h.leg == leg) {
            let mut tags: Vec<_> = ancestors.map(|h| h.tag.as_str()).collect();
            tags.reverse();
            tags.push(&tag);
            return Err(msg(format!(
                "circular outbound dependency: {}",
                tags.join(" -> ")
            )));
        }
        let segment = if cfg!(debug_assertions) { 2 } else { 8 };
        let depth = parent.as_ref().map_or(0, |p| p.depth + 1);
        let split = depth != 0 && depth.is_multiple_of(segment);
        let path = Arc::new(Hop {
            parent,
            tag,
            leg,
            depth,
        });
        let next = ACTIVE_HOPS.scope(path, Box::pin(future));
        if !split {
            return next.await;
        }
        // Preserve the caller's engine generation, group registration, DNS
        // depth and route hints. Dialer options and ECH are set per leaf.
        let groups = adapter::GROUP_CHAIN.try_with(Clone::clone).ok();
        let dns_depth = adapter::EXCHANGE_DIAL_DEPTH.try_with(|d| *d).unwrap_or(0);
        let next: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, CoreError>> + Send>,
        > = Box::pin(next);
        let next = adapter::EXCHANGE_DIAL_DEPTH.scope(
            dns_depth,
            net::with_route_dialer_override(
                net::current_route_dialer_override(),
                net::with_udp_connect(
                    net::current_udp_connect(),
                    net::with_route_destination_ips(net::current_route_destination_ips(), next),
                ),
            ),
        );
        let next = tls::tls::with_route_tls_fragment(
            tls::tls::RouteTlsFragment::current(),
            Box::pin(next),
        );
        let next = common::dialer::DialProgress::inherit(next);
        let task = runtime::spawn_scoped(async move {
            match groups {
                Some(chain) => adapter::GROUP_CHAIN.scope(chain, next).await,
                None => next.await,
            }
        });
        struct Cancel(tokio::task::AbortHandle);
        impl Drop for Cancel {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _cancel = Cancel(task.abort_handle());
        task.await
            .map_err(|e| msg(format!("outbound dial task: {e}")))?
    })
}

#[cfg(test)]
mod batch112_scope {
    use super::*;
    fn walk(n: usize) -> adapter::BoxFuture<'static, Result<(), CoreError>> {
        chain_hop(format!("test{n}"), "tcp", async move {
            if n < 40 {
                return walk(n + 1).await;
            }
            assert!(net::current_udp_connect());
            assert_eq!(adapter::EXCHANGE_DIAL_DEPTH.with(|d| *d), 7);
            assert!(tls::tls::RouteTlsFragment::current().fragment);
            adapter::record_group_chain("leaf");
            chain_hop("test0".into(), "tcp", async { Ok(()) }).await
        })
    }
    #[tokio::test]
    async fn batch112_preserves_scopes_and_detects_runtime_cycle() {
        let groups = Arc::new(Mutex::new((Vec::new(), false)));
        let tls = tls::tls::RouteTlsFragment {
            fragment: true,
            ..Default::default()
        };
        let e = adapter::GROUP_CHAIN
            .scope(
                groups.clone(),
                adapter::EXCHANGE_DIAL_DEPTH.scope(
                    7,
                    net::with_udp_connect(true, tls::tls::with_route_tls_fragment(tls, walk(0))),
                ),
            )
            .await
            .unwrap_err();
        let expected = (0..=40)
            .chain([0])
            .map(|i| format!("test{i}"))
            .collect::<Vec<_>>()
            .join(" -> ");
        assert_eq!(
            e.to_string(),
            format!("circular outbound dependency: {expected}")
        );
        assert_eq!(groups.lock().unwrap().0, ["leaf"]);
    }
}
