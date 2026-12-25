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
        // Lease allocations are durable before they are
        // answered, so there is no queued fakeip state to
        // persist first; flush only drains dns/rdrc.
        self.flush();
        let mut state = self.state.lock().unwrap();
        let metadata = match state.db.get_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA) {
            Ok(value) => value.and_then(|value| Self::parse_fakeip_metadata(&value)),
            Err(error) => {
                self.note_read_error(&mut state, error);
                None
            }
        };
        // Lease meta with a matching fingerprint also
        // proves the range config, even before the first
        // allocation writes official metadata: without
        // this, every restart before the first lease
        // would reset and bump the generation.
        let lease_meta = match state.db.get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY) {
            Ok(value) => value.and_then(|value| LeaseMeta::decode(&value)),
            Err(error) => {
                self.note_read_error(&mut state, error);
                None
            }
        };
        let ranges_match = match &metadata {
            Some((range4, range6, _, _)) => {
                *range4 == state.fakeip_range4 && *range6 == state.fakeip_range6
            }
            None => lease_meta.is_some_and(|meta| {
                meta.fingerprint == lease_fingerprint(state.fakeip_range4, state.fakeip_range6)
            }),
        };
        if !ranges_match {
            // dns/transport/fakeip/store.go Start resetPools +
            // FakeIPReset. Only when a fakeip range is
            // configured at all; with no fakeip server the
            // buckets are left untouched.
            if state.fakeip_range4.is_some() || state.fakeip_range6.is_some() {
                drop(state);
                // One transaction: official buckets and
                // lease bucket drop together, generation
                // bumps under the new fingerprint.
                self.reset_fakeip_storage();
            }
            return (HashMap::new(), 0, 0);
        }
        let (next4, next6) = match metadata {
            Some((_, _, current4, current6)) => {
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
                (next4, next6)
            }
            // No official metadata yet: cursors come from
            // lease meta (ranges_match proved it exists
            // and matches).
            None => {
                let meta = lease_meta.unwrap();
                (meta.cursor4.min(u32::MAX as u128) as u32, meta.cursor6)
            }
        };
        state.fakeip_next4 = state.fakeip_next4.max(next4);
        state.fakeip_next6 = state.fakeip_next6.max(next6);
        // loadFakeIP: domain buckets only count when the
        // address bucket agrees. Both buckets stream from
        // the snapshot; the returned map is the consumer's
        // allocation table, not cache residency.
        let mut address_map: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        if let Err(error) =
            state
                .db
                .for_each_path(&[BUCKET_FAKEIP], &mut |key, is_bucket, value| {
                    if !is_bucket {
                        address_map.insert(key.to_vec(), value.to_vec());
                    }
                    true
                })
        {
            self.note_read_error(&mut state, error);
            return (HashMap::new(), state.fakeip_next4, state.fakeip_next6);
        }
        let mut map = HashMap::new();
        for (bucket_name, suffix, v6) in [
            (BUCKET_FAKEIP_DOMAIN4, "4", false),
            (BUCKET_FAKEIP_DOMAIN6, "6", true),
        ] {
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            if let Err(error) =
                state
                    .db
                    .for_each_path(&[bucket_name], &mut |key, is_bucket, value| {
                        if !is_bucket {
                            entries.push((key.to_vec(), value.to_vec()));
                        }
                        true
                    })
            {
                self.note_read_error(&mut state, error);
                return (HashMap::new(), state.fakeip_next4, state.fakeip_next6);
            }
            for (domain, address) in entries {
                if address.len() != if v6 { 16 } else { 4 } || domain.is_empty() {
                    continue;
                }
                if address_map.get(&address) == Some(&domain) {
                    let ip: std::net::IpAddr = if v6 {
                        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(address.as_slice()).unwrap())
                            .into()
                    } else {
                        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(address.as_slice()).unwrap())
                            .into()
                    };
                    map.insert(
                        format!("{}#{suffix}", String::from_utf8_lossy(&domain)),
                        ip.to_string(),
                    );
                }
            }
        }
        let (next4, next6) = (state.fakeip_next4, state.fakeip_next6);
        drop(state);
        // Pre-lease database: stamp generation/fingerprint
        // /cursors now (mappings adopted untouched), so
        // lease state exists before the first allocation.
        self.stamp_lease_meta_if_absent(next4, next6);
        (map, next4, next6)
    }

    /// clash_api fakeip flush (FakeIPReset): drop the three
    /// buckets including metadata. The in-memory allocation
    /// counters also restart (dns flush_fakeip), matching
    /// official Store.Reset.
    pub fn clear_fakeip(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        self.reset_fakeip_storage();
    }
}
