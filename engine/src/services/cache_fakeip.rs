// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    // ---- fakeip (experimental/cachefile/fakeip.go) ----

    pub fn set_fakeip_ranges(&self, range4: Option<(u128, u32)>, range6: Option<(u128, u32)>) {
        let mut state = self.state.lock().unwrap();
        state.fakeip_range4 = range4;
        state.fakeip_range6 = range6;
    }

    pub(crate) fn fakeip_metadata_bytes(state: &CacheState) -> Vec<u8> {
        // adapter/fakeip_metadata.go: four length-prefixed
        // netip Prefix/Addr MarshalBinary values. Prefix =
        // addr bytes + bits byte; invalid = empty.
        fn prefix(range: Option<(u128, u32)>, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, bits)) => {
                    let mut out = if v6 {
                        base.to_be_bytes().to_vec()
                    } else {
                        (base as u32).to_be_bytes().to_vec()
                    };
                    out.push(bits as u8);
                    out
                }
            }
        }
        fn current(range: Option<(u128, u32)>, next: u128, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, _)) => {
                    // Official pool current starts at
                    // network+1 before any allocation.
                    let value = base + next.max(1);
                    if v6 {
                        value.to_be_bytes().to_vec()
                    } else {
                        (value as u32).to_be_bytes().to_vec()
                    }
                }
            }
        }
        let mut out = Vec::new();
        for part in [
            prefix(state.fakeip_range4, false),
            prefix(state.fakeip_range6, true),
            current(state.fakeip_range4, state.fakeip_next4 as u128, false),
            current(state.fakeip_range6, state.fakeip_next6, true),
        ] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(&part);
        }
        out
    }

    pub(crate) fn parse_fakeip_metadata(data: &[u8]) -> Option<FakeIpMetadata> {
        let mut pos = 0;
        let mut parts: Vec<&[u8]> = Vec::new();
        for _ in 0..4 {
            let len = u16::from_be_bytes(data.get(pos..pos + 2)?.try_into().ok()?) as usize;
            pos += 2;
            parts.push(data.get(pos..pos + len)?);
            pos += len;
        }
        fn prefix(part: &[u8]) -> Option<Option<(u128, u32)>> {
            match part.len() {
                0 => Some(None),
                5 => Some(Some((
                    u32::from_be_bytes(part[..4].try_into().ok()?) as u128,
                    u32::from(part[4]),
                ))),
                17 => Some(Some((
                    u128::from_be_bytes(part[..16].try_into().ok()?),
                    u32::from(part[16]),
                ))),
                _ => None,
            }
        }
        fn addr(part: &[u8]) -> Option<Option<u128>> {
            match part.len() {
                0 => Some(None),
                4 => Some(Some(u32::from_be_bytes(part.try_into().ok()?) as u128)),
                16 => Some(Some(u128::from_be_bytes(part.try_into().ok()?))),
                _ => None,
            }
        }
        Some((
            prefix(parts[0])?,
            prefix(parts[1])?,
            addr(parts[2])?,
            addr(parts[3])?,
        ))
    }

    /// Load persisted fakeip mappings in the dns snapshot
    /// shape (`domain#4`/`domain#6` -> ip, next offsets).
    /// Official store Start: metadata ranges must match the
    /// configured ranges or storage is reset (mappings
    /// wiped). A legacy-migrated file carries synthesized
    /// metadata only when ranges were known at migration;
    /// see migrate_legacy_json.
    pub fn load_fakeip(&self) -> (HashMap<String, String>, u32, u128) {
        let mut state = self.state.lock().unwrap();
        let metadata = state
            .root
            .bucket(BUCKET_FAKEIP)
            .and_then(|bucket| bucket.get(KEY_FAKEIP_METADATA))
            .and_then(Self::parse_fakeip_metadata);
        let ranges_match = match &metadata {
            Some((range4, range6, _, _)) => {
                *range4 == state.fakeip_range4 && *range6 == state.fakeip_range6
            }
            None => false,
        };
        if !ranges_match {
            // dns/transport/fakeip/store.go Start resetPools +
            // FakeIPReset. Only when a fakeip range is
            // configured at all; with no fakeip server the
            // buckets are left untouched.
            if state.fakeip_range4.is_some() || state.fakeip_range6.is_some() {
                state.root.delete_bucket(BUCKET_FAKEIP);
                state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN4);
                state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN6);
                state.fakeip_next4 = 0;
                state.fakeip_next6 = 0;
                if let Err(e) = self.save_locked(&mut state) {
                    self.logger.log_tagged(
                        LogLevel::Warn,
                        "cache-file",
                        format!("cache_file save failed: {e}"),
                    );
                }
            }
            return (HashMap::new(), 0, 0);
        }
        let (_, _, current4, current6) = metadata.unwrap();
        let next4 = match (state.fakeip_range4, current4) {
            (Some((base, _)), Some(current)) => {
                current.saturating_sub(base).min(u32::MAX as u128) as u32
            }
            _ => 0,
        };
        let next6 = match (state.fakeip_range6, current6) {
            (Some((base, _)), Some(current)) => current.saturating_sub(base),
            _ => 0,
        };
        state.fakeip_next4 = state.fakeip_next4.max(next4);
        state.fakeip_next6 = state.fakeip_next6.max(next6);
        // loadFakeIP: domain buckets only count when the
        // address bucket agrees.
        let mut map = HashMap::new();
        if let Some(address_bucket) = state.root.bucket(BUCKET_FAKEIP) {
            for (bucket_name, suffix, v6) in [
                (BUCKET_FAKEIP_DOMAIN4, "4", false),
                (BUCKET_FAKEIP_DOMAIN6, "6", true),
            ] {
                if let Some(domain_bucket) = state.root.bucket(bucket_name) {
                    for (domain, entry) in &domain_bucket.entries {
                        let crate::bbolt::Entry::Value(address) = entry else {
                            continue;
                        };
                        if address.len() != if v6 { 16 } else { 4 } || domain.is_empty() {
                            continue;
                        }
                        if address_bucket.get(address) == Some(domain.as_slice()) {
                            let ip: std::net::IpAddr = if v6 {
                                std::net::Ipv6Addr::from(
                                    <[u8; 16]>::try_from(address.as_slice()).unwrap(),
                                )
                                .into()
                            } else {
                                std::net::Ipv4Addr::from(
                                    <[u8; 4]>::try_from(address.as_slice()).unwrap(),
                                )
                                .into()
                            };
                            map.insert(
                                format!("{}#{suffix}", String::from_utf8_lossy(domain)),
                                ip.to_string(),
                            );
                        }
                    }
                }
            }
        }
        (map, state.fakeip_next4, state.fakeip_next6)
    }

    pub fn store_fakeip(&self, map: &HashMap<String, String>, next4: u32, next6: u128) {
        // Merge, never replace: exchange_fakeip snapshots and
        // stores on every query from concurrent tasks, so an
        // older snapshot can land after a newer one. Counters
        // only move forward. Each entry goes through the
        // official putFakeIP bidirectional dedupe.
        let entries: Vec<(String, String)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut state = self.state.lock().unwrap();
        state.fakeip_next4 = state.fakeip_next4.max(next4);
        state.fakeip_next6 = state.fakeip_next6.max(next6);
        for (key, ip_text) in entries {
            let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
                continue;
            };
            let domain = match key.rsplit_once('#') {
                Some((domain, "4" | "6")) => domain.to_string(),
                _ => key,
            };
            put_fakeip(&mut state.root, ip, &domain);
        }
        let metadata = Self::fakeip_metadata_bytes(&state);
        state
            .root
            .bucket_mut(BUCKET_FAKEIP)
            .put(KEY_FAKEIP_METADATA.to_vec(), metadata);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!("cache_file save failed: {e}"),
            );
        }
    }

    /// clash_api fakeip flush (FakeIPReset): drop the three
    /// buckets including metadata. The in-memory allocation
    /// counters also restart (dns flush_fakeip), matching
    /// official Store.Reset.
    pub fn clear_fakeip(&self) {
        let mut state = self.state.lock().unwrap();
        state.root.delete_bucket(BUCKET_FAKEIP);
        state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN4);
        state.root.delete_bucket(BUCKET_FAKEIP_DOMAIN6);
        state.fakeip_next4 = 0;
        state.fakeip_next6 = 0;
        if let Err(e) = self.save_locked(&mut state) {
            self.logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!("cache_file save failed: {e}"),
            );
        }
    }
}
