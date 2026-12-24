//! DNS cache key + persistent bucket naming
//! (dns/client.go dnsCacheKey). Sunk from dns (Builder
//! convergence B9): service cache_file restore reads
//! keys without depending on the dns domain; dns
//! re-exports the old paths.

/// Cache key (`dns/client.go` dnsCacheKey): the question
/// (name/qtype/qclass) plus transport tag, effective client
/// subnet and transport environment. The tag is always
/// present: `independent_cache` is deprecated and a no-op
/// upstream (dns/router.go only reports it), so answers never
/// leak across servers by default.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub transport: String,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub client_subnet: Option<String>,
    pub environment: u64,
}

impl CacheKey {
    /// dns/client.go dnsCacheKey.persistentName: transport
    /// tag, then `\x00` + client subnet and `\x01` +
    /// environment in base36 when present. This is the
    /// dns_cache transport bucket name; qname/qtype are the
    /// entry key inside it. Qclass is not persisted upstream
    /// (restored entries are class IN).
    pub fn persistent_name(&self) -> String {
        let mut name = self.transport.clone();
        if let Some(subnet) = &self.client_subnet {
            name.push('\x00');
            name.push_str(subnet);
        }
        if self.environment != 0 {
            name.push('\x01');
            name.push_str(&crate::to_base36(self.environment));
        }
        name
    }

    pub fn persistent_qname(&self) -> String {
        // miekg dns.Question.Name is an FQDN with trailing dot.
        if self.name.ends_with('.') {
            self.name.clone()
        } else {
            format!("{}.", self.name)
        }
    }
}

/// Inverse of `CacheKey::persistent_name` plus the entry
/// qname/qtype (bucket-name round-trip; the lazy
/// persistent load keys off the live CacheKey directly).
pub fn parse_persistent_cache_key(bucket: &str, qname: &str, qtype: u16) -> Option<CacheKey> {
    let (transport, rest) = match bucket.split_once('\x00') {
        Some((transport, rest)) => (transport, Some(rest)),
        None => match bucket.split_once('\x01') {
            Some((transport, environment)) => {
                return Some(CacheKey {
                    transport: transport.to_string(),
                    name: qname.trim_end_matches('.').to_string(),
                    qtype,
                    qclass: 1,
                    client_subnet: None,
                    environment: u64::from_str_radix(environment, 36).ok()?,
                });
            }
            None => (bucket, None),
        },
    };
    if transport.is_empty() {
        return None;
    }
    let (client_subnet, environment) = match rest {
        None => (None, 0),
        Some(rest) => match rest.split_once('\x01') {
            Some((subnet, environment)) => (
                Some(subnet.to_string()),
                u64::from_str_radix(environment, 36).ok()?,
            ),
            None => (Some(rest.to_string()), 0),
        },
    };
    Some(CacheKey {
        transport: transport.to_string(),
        name: qname.trim_end_matches('.').to_string(),
        qtype,
        qclass: 1,
        client_subnet,
        environment,
    })
}

/// dns/client.go NewClient: cache capacity floor is 1024,
/// whatever `cache_capacity` says (0/unset included).
pub fn cache_capacity(configured: Option<u32>) -> usize {
    configured.unwrap_or(0).max(1024) as usize
}
