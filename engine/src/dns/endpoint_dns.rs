// Endpoint-bound DNS servers (official
// `protocol/{ikev2,openconnect,openvpn,sstp}/dns_transport.go`;
// tailscale has its own netmap transport). SSTP resolvers
// come from IPCP (general resolvers, no split domains).
//
// Semantics mirrored from upstream docs: queries are sent
// through the endpoint to the resolvers pushed by the VPN
// server; split-DNS domains (IKEv2 RFC 8598, OpenConnect
// X-CSTP-Split-DNS, OpenVPN resolve-domains/DOMAIN-ROUTE/
// search suffixes) always use the pushed resolvers;
// accept_default_resolvers lets unmatched queries use the
// general resolvers — for IKEv2/OpenConnect only when no
// split domains were pushed (OpenConnect: or the server
// requests tunnel-all-DNS) — otherwise unmatched queries
// return NXDOMAIN. accept_search_domain retries
// single-label names under each pushed search domain until
// one resolves; all-NXDOMAIN falls through to the original
// name's normal behavior.

use super::*;
use adapter::{EndpointDnsConfig, EndpointDnsResolver};

fn name_under(name: &str, suffix: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    !suffix.is_empty() && (name == suffix || name.ends_with(&format!(".{suffix}")))
}

/// Resolver group answering `name`, or `None` for NXDOMAIN.
/// Pure selection, unit-tested below.
pub(crate) fn select_endpoint_resolvers<'a>(
    config: &'a EndpointDnsConfig,
    name: &str,
    accept_default_resolvers: bool,
) -> Option<&'a EndpointDnsResolver> {
    // Split group with the longest matching domain wins.
    let mut best: Option<(&EndpointDnsResolver, usize)> = None;
    for resolver in &config.resolvers {
        for domain in &resolver.domains {
            if name_under(name, domain) {
                let len = domain.len();
                if best.is_none_or(|(_, best_len)| len > best_len) {
                    best = Some((resolver, len));
                }
            }
        }
    }
    if let Some((resolver, _)) = best {
        return Some(resolver);
    }
    let general = config.resolvers.iter().find(|r| r.domains.is_empty())?;
    if config
        .split_domains
        .iter()
        .any(|domain| name_under(name, domain))
    {
        return Some(general);
    }
    if accept_default_resolvers
        && (!config.default_requires_no_split
            || config.split_domains.is_empty()
            || config.tunnel_all_dns)
    {
        return Some(general);
    }
    None
}

impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn exchange_endpoint_dns(
        self: &Arc<Self>,
        query: &Message,
        type_name: &str,
        endpoint: Option<&str>,
        accept_default_resolvers: bool,
        accept_search_domain: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let tag = endpoint.unwrap_or_default();
        if tag.is_empty() {
            return Err(msg(format!("missing {type_name} endpoint tag")));
        }
        let configured = self
            .endpoint_clone(tag)
            .ok_or_else(|| msg(format!("endpoint not found: {tag}")))?;
        let kind_ok = match type_name {
            "ikev2" => matches!(configured.kind, option::EndpointKind::IkeV2Client(_)),
            "openconnect" => matches!(configured.kind, option::EndpointKind::OpenConnect(_)),
            "openvpn" => matches!(configured.kind, option::EndpointKind::OpenVpnClient(_)),
            "sstp" => matches!(configured.kind, option::EndpointKind::SstpClient(_)),
            _ => false,
        };
        if !kind_ok {
            return Err(msg(format!(
                "endpoint is not a {type_name} client endpoint: {tag}"
            )));
        }
        if query.questions.len() != 1 {
            return Err(msg(format!(
                "dns {type_name} server: expected one question"
            )));
        }
        let node = self.endpoint_node(tag).await?;
        // waitReadyForDNS: pushed DNS config only exists
        // after the (possibly interactive-auth) connect.
        node.wait_ready().await?;
        let config = node.dns_config().unwrap_or_default();
        let question = &query.questions[0];
        let name = question.name.trim_end_matches('.').to_string();
        if accept_search_domain && !name.contains('.') && !config.search_domains.is_empty() {
            for domain in &config.search_domains {
                let expanded = format!("{name}.{}", domain.trim_end_matches('.'));
                let mut rewritten = query.clone();
                rewritten.questions[0].name = expanded.clone();
                match self
                    .exchange_endpoint_dns_once(
                        &node,
                        &config,
                        &rewritten,
                        type_name,
                        accept_default_resolvers,
                        ctx,
                    )
                    .await
                {
                    Ok(mut response) if response.rcode() != 3 => {
                        response.questions = query.questions.clone();
                        for record in &mut response.answers {
                            if record.name.eq_ignore_ascii_case(&expanded) {
                                record.name = question.name.clone();
                            }
                        }
                        return Ok(response);
                    }
                    Ok(_) => continue,
                    // 137: official sequential strategy —
                    // transport errors continue to the next
                    // candidate, original name last.
                    Err(_) => continue,
                }
            }
            // Every expansion NXDOMAIN: original name follows
            // normal default-resolver behavior (below).
        }
        self.exchange_endpoint_dns_once(
            &node,
            &config,
            query,
            type_name,
            accept_default_resolvers,
            ctx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_endpoint_dns_once(
        self: &Arc<Self>,
        node: &Arc<dyn adapter::Endpoint>,
        config: &EndpointDnsConfig,
        query: &Message,
        type_name: &str,
        accept_default_resolvers: bool,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let name = &query.questions[0].name;
        let Some(resolver) = select_endpoint_resolvers(config, name, accept_default_resolvers)
        else {
            return Ok(query.response_to(3));
        };
        if resolver.dnssec_required {
            return Err(msg(format!(
                "dns {type_name} server: pushed dnssec yes is not supported"
            )));
        }
        if !resolver.transport.is_empty() {
            return Err(msg(format!(
                "dns {type_name} server: pushed resolver transport {} is unimplemented (plain UDP/TCP only)",
                resolver.transport
            )));
        }
        if resolver.addresses.is_empty() {
            return Err(msg(format!(
                "dns {type_name} server: endpoint pushed no DNS resolvers"
            )));
        }
        let timeout = self.ctx_remaining(ctx);
        let wire = query.encode();
        let conn = node.listen_packet().await?;
        let mut last_error = msg(format!("dns {type_name} server: no usable resolvers"));
        for address in &resolver.addresses {
            let dst = common::UdpAddr::new(address.ip().to_string(), address.port());
            let attempt = async {
                conn.send_to(&wire, &dst).await?;
                loop {
                    let (src, payload) = conn.recv_from().await?;
                    let Ok(mut response) = Message::decode(&payload) else {
                        continue;
                    };
                    if dns_udp_response_matches(query, &response, &src, &dst) {
                        mark_tc_if_oversize(query, payload.len(), &mut response);
                        return Ok::<Message, CoreError>(response);
                    }
                }
            };
            match tokio::time::timeout(timeout, attempt).await {
                Ok(Ok(response)) => {
                    // TC bit: retry over TCP through the
                    // endpoint (transport.ExchangeSequential
                    // truncation handling).
                    if response.flags & 0x0200 != 0 {
                        match self
                            .exchange_endpoint_dns_tcp(node, query, *address, timeout)
                            .await
                        {
                            Ok(tcp_response) => return Ok(tcp_response),
                            Err(error) => last_error = error,
                        }
                    } else {
                        return Ok(response);
                    }
                }
                Ok(Err(error)) => last_error = error,
                Err(_) => {
                    last_error = msg(format!(
                        "dns {type_name} server: resolver {address} timeout"
                    ))
                }
            }
        }
        Err(last_error)
    }

    async fn exchange_endpoint_dns_tcp(
        &self,
        node: &Arc<dyn adapter::Endpoint>,
        query: &Message,
        address: SocketAddr,
        timeout: Duration,
    ) -> Result<Message, CoreError> {
        let wire = query.try_encode()?;
        if wire.len() > 65535 {
            return Err(msg("dns: message too large for length framing"));
        }
        let attempt = async {
            let mut stream = node.dial_tcp(address).await?;
            stream
                .write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .map_err(|e| msg(format!("endpoint dns tcp write: {e}")))?;
            stream
                .write_all(&wire)
                .await
                .map_err(|e| msg(format!("endpoint dns tcp write: {e}")))?;
            let mut len_buf = [0u8; 2];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| msg(format!("endpoint dns tcp read: {e}")))?;
            let mut payload = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| msg(format!("endpoint dns tcp read: {e}")))?;
            let response = Message::decode(&payload)?;
            if response.id != query.id {
                return Err(msg("endpoint dns tcp: response id mismatch"));
            }
            Ok::<Message, CoreError>(response)
        };
        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| msg("endpoint dns tcp: timeout"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(default_requires_no_split: bool) -> EndpointDnsConfig {
        EndpointDnsConfig {
            resolvers: vec![
                EndpointDnsResolver {
                    addresses: vec!["10.0.0.53:53".parse().unwrap()],
                    ..Default::default()
                },
                EndpointDnsResolver {
                    addresses: vec!["10.0.0.54:53".parse().unwrap()],
                    domains: vec!["corp.example".into()],
                    ..Default::default()
                },
            ],
            split_domains: vec!["internal.example".into()],
            search_domains: vec!["internal.example".into()],
            tunnel_all_dns: false,
            default_requires_no_split,
        }
    }

    #[test]
    fn split_group_and_split_domain_always_use_pushed() {
        let cfg = config(true);
        let group = select_endpoint_resolvers(&cfg, "host.corp.example", false).unwrap();
        assert_eq!(group.addresses[0].to_string(), "10.0.0.54:53");
        let general = select_endpoint_resolvers(&cfg, "host.internal.example", false).unwrap();
        assert_eq!(general.addresses[0].to_string(), "10.0.0.53:53");
        // Suffix boundary: not a subdomain.
        assert!(select_endpoint_resolvers(&cfg, "evilcorp.example", true).is_none());
    }

    #[test]
    fn accept_default_semantics_per_type() {
        // IKEv2/OpenConnect: split pushed -> unmatched
        // NXDOMAIN even with accept_default_resolvers.
        let cfg = config(true);
        assert!(select_endpoint_resolvers(&cfg, "example.com", true).is_none());
        assert!(select_endpoint_resolvers(&cfg, "example.com", false).is_none());
        // No split domains: accept_default uses general.
        let mut no_split = config(true);
        no_split.split_domains.clear();
        assert!(select_endpoint_resolvers(&no_split, "example.com", true).is_some());
        assert!(select_endpoint_resolvers(&no_split, "example.com", false).is_none());
        // Tunnel-all-DNS overrides split presence.
        let mut all = config(true);
        all.tunnel_all_dns = true;
        assert!(select_endpoint_resolvers(&all, "example.com", true).is_some());
        // OpenVPN: accept_default applies to any unmatched.
        let ovpn = config(false);
        assert!(select_endpoint_resolvers(&ovpn, "example.com", true).is_some());
        assert!(select_endpoint_resolvers(&ovpn, "example.com", false).is_none());
    }
}
