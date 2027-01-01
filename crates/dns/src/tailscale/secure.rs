//! Encrypted netmap resolvers. Numeric dialing and the authenticated name
//! are separate. The bootstrap never sees the user's DNS question.
use super::*;

pub(super) struct Upstream {
    host: String,
    authority: String,
    path: Option<String>,
    port: u16,
}

impl Upstream {
    pub(super) fn parse(raw: &str) -> Result<Self, CoreError> {
        let invalid = || msg("tailscale DNS: invalid encrypted resolver");
        if raw.contains(['#', '\\']) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid());
        }
        let uri = raw.parse::<http::Uri>().map_err(|_| invalid())?;
        let authority = uri.authority().ok_or_else(invalid)?;
        let host = authority.host().trim_matches(['[', ']']);
        if authority.as_str().contains('@')
            || host.is_empty()
            || rustls::pki_types::ServerName::try_from(host).is_err()
        {
            return Err(invalid());
        }
        let (path, default) = match uri.scheme_str() {
            Some("https") => {
                let p = uri.path_and_query().map(|s| s.as_str()).unwrap_or("/");
                let path = if p == "/" && !raw["https://".len()..].contains('/') {
                    "/dns-query"
                } else {
                    p
                };
                if !path.starts_with('/') {
                    return Err(invalid());
                }
                (Some(path.to_owned()), 443)
            }
            Some("tls") if uri.query().is_none() && matches!(uri.path(), "" | "/") => (None, 853),
            _ => return Err(invalid()),
        };
        let port = match authority.port_u16() {
            Some(0) => return Err(invalid()),
            Some(p) => p,
            None if authority.as_str() != authority.host() => return Err(invalid()),
            None => default,
        };
        Ok(Self {
            host: host.to_owned(),
            authority: authority.to_string(),
            path,
            port,
        })
    }

    pub(super) async fn exchange(
        &self,
        router: &Arc<DnsRouter>,
        node: &Arc<dyn adapter::TailscaleDnsNode>,
        query: &Message,
        hints: &[IpAddr],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let addresses = if let Ok(ip) = self.host.parse::<IpAddr>() {
            vec![ip]
        } else if !hints.is_empty() {
            hints.to_vec()
        } else {
            let tag = router.tailscale_fallback()?;
            if router
                .options
                .dns
                .servers
                .iter()
                .any(|s| s.tag == tag && matches!(s.kind, DnsServerKind::Group { .. }))
            {
                return Err(msg(
                    "tailscale DNS: bootstrap requires a non-recursive resolver",
                ));
            }
            Box::pin(router.resolve_domain(&self.host, Some(&tag), None, "", true)).await?
        };
        let mut last = msg("tailscale DNS: no bootstrap address");
        for (index, ip) in addresses.iter().enumerate() {
            let budget = router.ctx_remaining(ctx) / (addresses.len() - index) as u32;
            let attempt = async {
                let stream = node.dial_tcp(SocketAddr::new(*ip, self.port)).await?;
                let tls = common::TlsOptions {
                    enabled: true,
                    alpn: if self.path.is_some() {
                        vec!["h2".into(), "http/1.1".into()]
                    } else {
                        vec!["dot".into()]
                    },
                    ..Default::default()
                };
                self.round_trip(router, stream, query, ctx, tls).await
            };
            match tokio::time::timeout(budget, attempt).await {
                Ok(Ok(response)) => return Ok(response),
                Ok(Err(e)) => last = e,
                Err(_) => last = msg("tailscale DNS: encrypted exchange timeout"),
            }
        }
        Err(last)
    }

    async fn round_trip(
        &self,
        router: &Arc<DnsRouter>,
        stream: common::BoxStream,
        query: &Message,
        ctx: &QueryCtx<'_>,
        tls: common::TlsOptions,
    ) -> Result<Message, CoreError> {
        let (mut stream, alpn) =
            common::without_vision_splice(tls::tls::tls_wrap_alpn(stream, &tls, &self.host))
                .await
                .map_err(|_| msg("tailscale DNS: TLS verification or handshake failed"))?;
        if let Some(path) = &self.path {
            router
                .tailscale_doh(stream, alpn.as_deref(), &self.authority, path, query, ctx)
                .await
        } else {
            if !matches!(alpn.as_deref(), None | Some("dot")) {
                return Err(msg("tailscale DNS: invalid DoT ALPN"));
            }
            tcp_exchange(&mut stream, query, router.ctx_remaining(ctx)).await
        }
    }
}

#[cfg(test)]
#[test]
fn encrypted_uri_validation() {
    let dns = Upstream::parse("https://dns.test").unwrap();
    assert_eq!((dns.port, dns.path.as_deref()), (443, Some("/dns-query")));
    let dot = Upstream::parse("tls://[2001:db8::1]").unwrap();
    assert_eq!((dot.port, dot.host.as_str()), (853, "2001:db8::1"));
    for s in [
        "http://x/",
        "tls://x/ignored",
        "tls://x:0",
        "tls://x:abc",
        "https://x:99999/x",
        "https://user@x/x",
        "https://x/#f",
        "https://a/a\r\nx",
        "https://a\\b/x",
        "tls://x?dns=1",
        "https:///query",
    ] {
        assert!(Upstream::parse(s).is_err(), "{s}");
    }
}
