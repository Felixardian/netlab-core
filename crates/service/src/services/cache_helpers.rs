// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn dns_cache_key_bytes(qname: &str, qtype: u16) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + qname.len());
    key.extend_from_slice(&qtype.to_be_bytes());
    key.extend_from_slice(qname.as_bytes());
    key
}

/// fakeip.go putFakeIP bidirectional dedupe, inside a
/// write transaction (sees its own writes, so a batch
/// of allocations dedupes against itself).
pub(crate) fn put_fakeip(
    tx: &mut crate::bbolt_db::WriteTx,
    ip: std::net::IpAddr,
    domain: &str,
) -> Result<(), String> {
    let address_bytes: Vec<u8> = match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let domain_bucket_name = if ip.is_ipv4() {
        BUCKET_FAKEIP_DOMAIN4
    } else {
        BUCKET_FAKEIP_DOMAIN6
    };
    let old_domain = tx.get_path(&[BUCKET_FAKEIP], &address_bytes)?;
    if let Some(old_domain) = old_domain {
        if old_domain != domain.as_bytes()
            && tx.get_path(&[domain_bucket_name], &old_domain)?.as_deref()
                == Some(address_bytes.as_slice())
        {
            tx.delete_path(&[domain_bucket_name], &old_domain)?;
        }
    }
    let old_address = tx.get_path(&[domain_bucket_name], domain.as_bytes())?;
    if let Some(old_address) = old_address {
        // Only drop the old address index when it names
        // this domain: a dangling domain index pointing
        // at another owner's address (corruption) must
        // not delete that owner's mapping (batch 3).
        if old_address != address_bytes
            && tx.get_path(&[BUCKET_FAKEIP], &old_address)?.as_deref() == Some(domain.as_bytes())
        {
            tx.delete_path(&[BUCKET_FAKEIP], &old_address)?;
        }
    }
    tx.put_path(&[BUCKET_FAKEIP], &address_bytes, domain.as_bytes())?;
    tx.put_path(&[domain_bucket_name], domain.as_bytes(), &address_bytes)?;
    Ok(())
}

/// Migrate a pre-bbolt JSON cache.db (this kernel's old
/// format: {version, namespaces:{cache_id:{mode, selected,
/// fakeip, fakeip_next4/6, dns}}}) into the official bucket
/// shape. FakeIP metadata is synthesized with zero ranges
/// here; load_fakeip then resets mappings unless ranges
/// match, so migrated fakeip entries are preserved only
/// when the caller stamps real ranges before loading —
/// start_cache_file does that via stamp_migrated_fakeip.
pub(crate) fn migrate_legacy_json(bytes: &[u8]) -> Option<crate::bbolt::Bucket> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let namespaces = value.get("namespaces")?.as_object()?;
    let mut root = crate::bbolt::Bucket::default();
    for (cache_id, namespace) in namespaces {
        let Some(namespace) = namespace.as_object() else {
            continue;
        };
        let ns_key: Option<Vec<u8>> = if cache_id.is_empty() {
            None
        } else {
            let mut key = vec![0u8];
            key.extend_from_slice(cache_id.as_bytes());
            Some(key)
        };
        if let Some(mode) = namespace.get("mode").and_then(Value::as_str) {
            let key = ns_key.clone().unwrap_or_else(|| b"default".to_vec());
            root.bucket_mut(BUCKET_MODE)
                .put(key, mode.as_bytes().to_vec());
        }
        // Selected/dns go under the namespace bucket when set.
        let target: &mut crate::bbolt::Bucket = match &ns_key {
            None => &mut root,
            Some(key) => root.bucket_mut(key),
        };
        if let Some(selected) = namespace.get("selected").and_then(Value::as_object) {
            let bucket = target.bucket_mut(BUCKET_SELECTED);
            for (group, member) in selected {
                if let Some(member) = member.as_str() {
                    bucket.put(group.as_bytes().to_vec(), member.as_bytes().to_vec());
                }
            }
        }
        if let Some(dns) = namespace.get("dns").and_then(Value::as_object) {
            for (key, entry) in dns {
                let (Some(expire), Some(hex)) = (
                    entry.get("expire").and_then(Value::as_u64),
                    entry.get("message").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let Some(raw) = hex_decode(hex) else {
                    continue;
                };
                // Old persistent key: v2\ntransport\nname\n
                // qtype\nqclass\nsubnet\nenvironment or legacy
                // transport\nname\nqtype.
                let parts: Vec<&str> = key.split('\n').collect();
                let (transport, name, qtype, subnet, environment) = match parts.as_slice() {
                    ["v2", transport, name, qtype, _qclass, subnet, environment] => {
                        (*transport, *name, *qtype, *subnet, *environment)
                    }
                    [transport, name, qtype] if !transport.is_empty() => {
                        (*transport, *name, *qtype, "", "0")
                    }
                    _ => continue,
                };
                let Ok(qtype) = qtype.parse::<u16>() else {
                    continue;
                };
                // dns/client.go persistentName.
                let mut bucket_name = transport.to_string();
                if !subnet.is_empty() {
                    bucket_name.push('\x00');
                    bucket_name.push_str(subnet);
                }
                if let Ok(environment) = environment.parse::<u64>() {
                    if environment != 0 {
                        bucket_name.push('\x01');
                        bucket_name.push_str(&to_base36(environment));
                    }
                }
                let qname = if name.ends_with('.') {
                    name.to_string()
                } else {
                    format!("{name}.")
                };
                let mut value = expire.to_be_bytes().to_vec();
                value.extend_from_slice(&raw);
                target
                    .bucket_mut(BUCKET_DNS_CACHE)
                    .bucket_mut(bucket_name.as_bytes())
                    .put(dns_cache_key_bytes(&qname, qtype), value);
            }
        }
        if let Some(fakeip) = namespace.get("fakeip").and_then(Value::as_object) {
            for (key, ip_text) in fakeip {
                let Some(ip_text) = ip_text.as_str() else {
                    continue;
                };
                let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let domain = match key.rsplit_once('#') {
                    Some((domain, "4" | "6")) => domain,
                    _ => key.as_str(),
                };
                // Tree-shaped dedupe for the one-time
                // legacy migration (the runtime path uses
                // put_fakeip on a WriteTx).
                let address_bytes: Vec<u8> = match ip {
                    std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                    std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                let domain_bucket_name = if ip.is_ipv4() {
                    BUCKET_FAKEIP_DOMAIN4
                } else {
                    BUCKET_FAKEIP_DOMAIN6
                };
                root.bucket_mut(BUCKET_FAKEIP)
                    .put(address_bytes.clone(), domain.as_bytes().to_vec());
                root.bucket_mut(domain_bucket_name)
                    .put(domain.as_bytes().to_vec(), address_bytes);
            }
            // Counters ride along in a marker the loader
            // stamps into real metadata (see
            // stamp_migrated_fakeip); without ranges the
            // official reset rule applies on first load.
            let next4 = namespace
                .get("fakeip_next4")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let next6 = namespace
                .get("fakeip_next6")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u128>().ok())
                .unwrap_or(0);
            root.bucket_mut(BUCKET_FAKEIP).put(
                b"fakeip_legacy_next".to_vec(),
                format!("{next4}:{next6}").into_bytes(),
            );
        }
    }
    Some(root)
}

pub(crate) use common::to_base36;

impl CacheFile {
    /// After legacy migration, stamp fakeip metadata with
    /// the configured ranges + migrated counters so the
    /// official range-match rule keeps the mappings. No-op
    /// for native bbolt files (no legacy marker).
    pub fn stamp_migrated_fakeip(&self) {
        let _ = self.transact(|tx, state| {
            let Some(marker) = tx.get_path(&[BUCKET_FAKEIP], b"fakeip_legacy_next")? else {
                return Ok(());
            };
            let marker = String::from_utf8_lossy(&marker).into_owned();
            if let Some((next4, next6)) = marker.split_once(':') {
                state.fakeip_next4 = next4.parse().unwrap_or(0);
                state.fakeip_next6 = next6.parse().unwrap_or(0);
            }
            tx.delete_path(&[BUCKET_FAKEIP], b"fakeip_legacy_next")?;
            let metadata = Self::fakeip_metadata_bytes(state);
            tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
            Ok(())
        });
    }
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
