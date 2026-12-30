//! reF1nd common/badhttp/badhttp.go ForwardedSource takes the first
//! syntactically valid IP and keeps the transport port. This metadata can be
//! supplied by an untrusted peer. An explicit trusted-proxy list opts into
//! the stricter F-TR1 extension. Source selection is separate from forwarding:
//! ReverseProxy.Rewrite strips incoming forwarding headers by default.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XForwardedForOptions {
    pub enabled: bool,
    /// Trusted proxy CIDRs (bare IPs mean /32 or /128).
    pub trusted_proxies: Vec<String>,
}

impl XForwardedForOptions {
    fn trusted(&self, ip: IpAddr) -> bool {
        crate::util::cidr_match(&self.trusted_proxies, normalize(ip))
    }

    /// Validated chain entries (client..=last proxy before
    /// us) plus the direct peer, or None when the policy is
    /// disabled, the peer is untrusted, or the header is
    /// absent/malformed.
    fn validated_chain(
        &self,
        peer: SocketAddr,
        values: &[&str],
    ) -> Option<(Vec<SocketAddr>, usize)> {
        if !self.enabled || self.trusted_proxies.is_empty() {
            return None;
        }
        let peer_ip = normalize(peer.ip());
        if !self.trusted(peer_ip) {
            return None;
        }
        let mut entries: Vec<SocketAddr> = Vec::new();
        for value in values {
            for part in value.split(',') {
                entries.push(parse_entry(part.trim())?);
            }
        }
        if entries.is_empty() {
            return None;
        }
        // Walk right-to-left over entries + peer, stripping
        // trusted hops; first non-trusted is the client.
        // Everything left of it is an unverified prefix.
        let mut client_idx = 0;
        for (idx, entry) in entries.iter().enumerate().rev() {
            if self.trusted(entry.ip()) {
                continue;
            }
            client_idx = idx;
            break;
        }
        Some((entries, client_idx))
    }

    /// Split before decoding so a malformed entry cannot hide an adjacent
    /// IP in compatibility mode or disappear from a strict proxy chain.
    pub fn http_values(headers: &http::HeaderMap) -> Vec<&str> {
        headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .map(|entry| std::str::from_utf8(entry).unwrap_or_default())
            .collect()
    }

    /// Client source override under the policy. Port 0
    /// means the entry carried no port (caller keeps the
    /// peer port, matching prior handler convention).
    pub fn client_source(&self, peer: SocketAddr, values: &[&str]) -> Option<SocketAddr> {
        if !self.enabled {
            return values.iter().flat_map(|v| v.split(',')).find_map(|part| {
                let text = part.trim();
                let text = text
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(text);
                text.parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(normalize(ip), peer.port()))
            });
        }
        let (entries, idx) = self.validated_chain(peer, values)?;
        Some(entries[idx])
    }

    /// HTTP handlers always have a transport peer. Missing or invalid
    /// forwarded addresses leave the peer unchanged.
    pub fn request_source(&self, peer: SocketAddr, values: &[&str]) -> SocketAddr {
        match self.client_source(peer, values) {
            Some(addr) if addr.port() == 0 => SocketAddr::new(addr.ip(), peer.port()),
            Some(addr) => addr,
            None => peer,
        }
    }

    /// Rebuilt XFF value for downstream forwarding:
    /// validated client, the trusted hops after it, and the
    /// direct peer. None means strip the header entirely.
    pub fn rebuilt(&self, peer: SocketAddr, values: &[&str]) -> Option<String> {
        let (entries, idx) = self.validated_chain(peer, values)?;
        let mut parts: Vec<String> = entries[idx..]
            .iter()
            .map(|addr| normalize(addr.ip()).to_string())
            .collect();
        parts.push(normalize(peer.ip()).to_string());
        Some(parts.join(", "))
    }
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// One XFF entry: bare IP, `ip:port`, or `[v6]:port`.
/// Anything else (hostnames, `unknown`, empty, zones)
/// invalidates the whole chain.
fn parse_entry(part: &str) -> Option<SocketAddr> {
    if part.is_empty() || part.contains('%') {
        return None;
    }
    if let Ok(ip) = part.parse::<IpAddr>() {
        return Some(SocketAddr::new(normalize(ip), 0));
    }
    let addr: SocketAddr = part.parse().ok()?;
    Some(SocketAddr::new(normalize(addr.ip()), addr.port()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> XForwardedForOptions {
        XForwardedForOptions {
            enabled: true,
            trusted_proxies: vec!["10.0.0.0/8".into(), "2001:db8:ffff::/48".into()],
        }
    }

    fn peer(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_uses_forwarded_ip_but_never_rebuilds() {
        let off = XForwardedForOptions::default();
        assert_eq!(
            off.client_source(peer("10.0.0.2:443"), &["203.0.113.7"]),
            Some(peer("203.0.113.7:443"))
        );
        assert_eq!(off.rebuilt(peer("10.0.0.2:443"), &["203.0.113.7"]), None);
        // Enabled but no trusted list: no implicit trust-all.
        let empty = XForwardedForOptions {
            enabled: true,
            trusted_proxies: vec![],
        };
        assert_eq!(
            empty.client_source(peer("10.0.0.2:443"), &["203.0.113.7"]),
            None
        );
    }

    #[test]
    fn untrusted_peer_forgery_ignored() {
        let p = policy();
        assert_eq!(
            p.client_source(peer("198.51.100.9:1234"), &["203.0.113.7"]),
            None
        );
        assert_eq!(p.rebuilt(peer("198.51.100.9:1234"), &["203.0.113.7"]), None);
    }

    #[test]
    fn nested_trusted_chain_and_forged_prefix() {
        let p = policy();
        // client -> A(10.0.0.1) -> B(peer 10.0.0.2) -> us
        assert_eq!(
            p.client_source(peer("10.0.0.2:443"), &["203.0.113.7, 10.0.0.1"])
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.7"
        );
        assert_eq!(
            p.rebuilt(peer("10.0.0.2:443"), &["203.0.113.7, 10.0.0.1"])
                .unwrap(),
            "203.0.113.7, 10.0.0.1, 10.0.0.2"
        );
        // Forged prefix left of the real client is dropped.
        assert_eq!(
            p.client_source(peer("10.0.0.2:443"), &["192.0.2.99, 203.0.113.7, 10.0.0.1"])
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.7"
        );
        assert_eq!(
            p.rebuilt(peer("10.0.0.2:443"), &["192.0.2.99, 203.0.113.7, 10.0.0.1"])
                .unwrap(),
            "203.0.113.7, 10.0.0.1, 10.0.0.2"
        );
        // All-trusted chain: leftmost entry is the source.
        assert_eq!(
            p.client_source(peer("10.0.0.2:443"), &["10.0.0.1"])
                .unwrap()
                .ip()
                .to_string(),
            "10.0.0.1"
        );
    }

    #[test]
    fn multiple_fields_ipv6_and_ports() {
        let p = policy();
        // Two header fields concatenate in order.
        assert_eq!(
            p.client_source(peer("10.0.0.2:443"), &["203.0.113.7", "10.0.0.1"])
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.7"
        );
        // IPv6 client + trusted v6 proxy, bracketed port kept.
        let src = p
            .client_source(
                peer("[2001:db8:ffff::2]:443"),
                &["[2001:db8:1::7]:8443, 2001:db8:ffff::1"],
            )
            .unwrap();
        assert_eq!(src.to_string(), "[2001:db8:1::7]:8443");
        // IPv4-mapped peer matches the v4 trusted CIDR.
        assert_eq!(
            p.client_source(peer("[::ffff:10.0.0.2]:443"), &["203.0.113.7"])
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.7"
        );
    }

    #[test]
    fn malformed_chain_discarded() {
        let p = policy();
        for bad in [
            "bogus, 10.0.0.1",
            "203.0.113.7, unknown",
            "203.0.113.7,, 10.0.0.1",
            "",
            "example.com, 10.0.0.1",
            "[fe80::1%5]:443, 10.0.0.1",
            "203.0.113.7:99999, 10.0.0.1",
        ] {
            assert_eq!(p.client_source(peer("10.0.0.2:443"), &[bad]), None, "{bad}");
            assert_eq!(p.rebuilt(peer("10.0.0.2:443"), &[bad]), None, "{bad}");
        }
    }
}
