// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- tailcat inbound/outbound wiring
// (protocol/tailscale/tailcat_{inbound,outbound}.go) ----

impl Engine {
    /// DERP map fetcher through the configured http_client
    /// (tailcat_derp.go start: ResolveTransport with the
    /// empty client meaning a fresh direct transport).
    pub(crate) fn tailcat_map_fetcher(
        self: &Arc<Self>,
        http_client: &Option<option::HttpClientRef>,
    ) -> Result<Option<endpoint::tailcat::MapFetcher>, CoreError> {
        let transport = self
            .resolve_http_client_direct(http_client)
            .map_err(|e| msg(format!("create DERP map http client: {e}")))?;
        let weak = Arc::downgrade(self);
        let fetcher: endpoint::tailcat::MapFetcher =
            Arc::new(move |url: String, headers: Vec<(String, String)>| {
                let weak = weak.clone();
                let transport = transport.clone();
                Box::pin(async move {
                    let engine = weak.upgrade().ok_or_else(|| msg("engine dropped"))?;
                    let response = engine
                        .http_request_raw("GET", &url, &transport, &headers, None)
                        .await?;
                    Ok((response.status, response.headers, response.body))
                })
            });
        Ok(Some(fetcher))
    }

    /// Cached lazy tailcat client per outbound tag
    /// (TailcatOutbound node lifetime).
    pub(crate) fn tailcat_client(
        self: &Arc<Self>,
        tag: &str,
        options: &option::TailcatOutboundOptions,
    ) -> Result<Arc<endpoint::tailcat::TailcatClient>, CoreError> {
        let mut clients = self.proto_cache.tailcat_clients.lock().unwrap();
        if let Some(client) = clients.get(tag) {
            return Ok(client.clone());
        }
        let fetcher = if options.derp.derp_servers.is_empty() {
            self.tailcat_map_fetcher(&options.derp.http_client)?
        } else {
            None
        };
        let client = endpoint::tailcat::TailcatClient::new(
            self.clone() as Arc<dyn DialContext>,
            tag.to_string(),
            options.clone(),
            fetcher,
        )?;
        clients.insert(tag.to_string(), client.clone());
        Ok(client)
    }

    /// TailcatOutbound.DialContext: IPOnly — domains resolve
    /// through the DNS router first, then dial serially.
    pub(crate) async fn dial_tailcat(
        self: &Arc<Self>,
        tag: &str,
        options: &option::TailcatOutboundOptions,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        let client = self.tailcat_client(tag, options)?;
        let ips: Vec<IpAddr> = match target.host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => {
                self.resolve_domain(&target.host, None, None, &target.inbound, true)
                    .await?
            }
        };
        if ips.is_empty() {
            return Err(msg(format!(
                "tailcat outbound {tag}: resolve {}: no addresses",
                target.host
            )));
        }
        let mut last_error = None;
        for ip in ips {
            match client.dial_tcp(SocketAddr::new(ip, target.port)).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap())
    }

    /// TailcatOutbound.ListenPacket (IPOnly packet conn;
    /// NAT64 mapping inside the client).
    pub(crate) async fn listen_packet_tailcat(
        self: &Arc<Self>,
        tag: &str,
        options: &option::TailcatOutboundOptions,
    ) -> Result<PacketConn, CoreError> {
        let client = self.tailcat_client(tag, options)?;
        client.listen_packet().await
    }
}
