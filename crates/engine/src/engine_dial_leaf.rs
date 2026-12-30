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
        let tag_owned = tag.to_string();
        Box::pin(async move {
            // Every leaf starts splice-free: a nested dial
            // (detour/DNS/ECH) inline in an outer Vision dial
            // must not inherit its splice (ack pollution ->
            // premature raw uplink -> inner-TLS decrypt
            // failure). A Vision leaf installs its own scope.
            common::without_vision_splice(async move {
                adapter::with_exchange_dial_guard(
                    &format!("dial {tag_owned}"),
                    Box::pin(
                        async move { engine.dial_leaf_scoped(&tag_owned, target, depth).await },
                    ),
                )
                .await?
            })
            .await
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
                Box::pin(net::with_dialer_options(
                    dialer,
                    Box::pin(self.dial_leaf_inner(tag, target, depth)),
                )),
            )
            .await;
            if let Err(error) = &result {
                let chain = adapter::group_chain_snapshot();
                self.urltest_dial_failed(&chain, tag, error);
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
                    Box::pin(net::with_dialer_options(
                        dialer,
                        Box::pin(self.dial_leaf_inner(tag, target, depth)),
                    )),
                ),
            )
            .await;
        let groups = chain.lock().unwrap().0.clone();
        match result {
            Ok(stream) => Ok(self.wrap_group_stream(stream, &groups, false)),
            Err(error) => {
                self.urltest_dial_failed(&groups, tag, &error);
                Err(error)
            }
        }
    }
}
