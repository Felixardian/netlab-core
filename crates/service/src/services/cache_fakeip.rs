// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Drop queued fakeip entries (flush/reset/clear paths),
/// keeping pending count/size accounting exact.
pub(crate) fn drop_pending_fakeip(state: &mut CacheState) {
    for ((domain, _), _) in state.pending.fakeip.drain() {
        state.pending.count -= 1;
        state.pending.size -= (domain.len() + 16) as i64;
    }
}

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
        // A reused in-process cache (restart/reload) may
        // still hold queued allocations from the previous
        // engine; persist them before reading the buckets
        // back, or the restored table misses them and their
        // addresses can be reallocated to other domains.
        self.flush();
        let mut state = self.state.lock().unwrap();
        let metadata = match state.db.get_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA) {
            Ok(value) => value.and_then(|value| Self::parse_fakeip_metadata(&value)),
            Err(error) => {
                self.note_read_error(&mut state, error);
                None
            }
        };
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
                drop_pending_fakeip(&mut state);
                state.fakeip_next4 = 0;
                state.fakeip_next6 = 0;
                drop(state);
                self.mutate(|tx| {
                    tx.delete_bucket_path(&[BUCKET_FAKEIP])?;
                    tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN4])?;
                    tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN6])?;
                    Ok(())
                });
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
        (map, state.fakeip_next4, state.fakeip_next6)
    }

    /// Queue one newly allocated mapping for the batched
    /// flush (pending.go shape, like store_dns_entry).
    /// Hits never reach here. No formatting, no commit, no
    /// fsync on the query path: flush() applies the batch
    /// through put_fakeip + metadata and commits outside
    /// the state lock. Counters only move forward (wrap
    /// reuse keeps the high-water mark; load then resets
    /// the offset into range on the next allocation).
    pub fn store_fakeip_entry(&self, domain: &str, ip: std::net::IpAddr, next4: u32, next6: u128) {
        let domain = domain.trim_end_matches('.');
        let key = (domain.to_string(), ip.is_ipv6());
        let fakeip_len = {
            let mut state = self.state.lock().unwrap();
            state.fakeip_next4 = state.fakeip_next4.max(next4);
            state.fakeip_next6 = state.fakeip_next6.max(next6);
            // Batch reserve: size the queue for a full batch
            // once instead of rehashing through a burst.
            if state.pending.fakeip.capacity() < FAKEIP_BATCH_ENTRIES {
                let additional = FAKEIP_BATCH_ENTRIES - state.pending.fakeip.len();
                state.pending.fakeip.reserve(additional);
            }
            // Wrap reuse: this address's previous owner may
            // still be queued in the same batch. Drop that
            // entry so batch apply order cannot resurrect it
            // over the new owner (put_fakeip dedupes against
            // the persisted buckets at flush).
            let stale: Vec<(String, bool)> = state
                .pending
                .fakeip
                .iter()
                .filter(|(queued_key, queued_ip)| **queued_ip == ip && *queued_key != &key)
                .map(|(queued_key, _)| queued_key.clone())
                .collect();
            for stale_key in stale {
                state.pending.fakeip.remove(&stale_key);
                state.pending.count -= 1;
                state.pending.size -= (stale_key.0.len() + 16) as i64;
            }
            let added = state.pending.fakeip.insert(key, ip).is_none();
            if added {
                self.enqueue_locked(&mut state, true, (domain.len() + 16) as i64);
            }
            state.pending.fakeip.len()
        };
        // First entry arms the batch window; a full batch
        // flushes immediately (buffer_size also signals via
        // enqueue_locked).
        if fakeip_len == 1 || fakeip_len >= FAKEIP_BATCH_ENTRIES {
            self.flush_notify.notify_one();
        }
    }

    /// clash_api fakeip flush (FakeIPReset): drop the three
    /// buckets including metadata. The in-memory allocation
    /// counters also restart (dns flush_fakeip), matching
    /// official Store.Reset.
    pub fn clear_fakeip(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        {
            let mut state = self.state.lock().unwrap();
            drop_pending_fakeip(&mut state);
            state.fakeip_next4 = 0;
            state.fakeip_next6 = 0;
        }
        self.mutate(|tx| {
            tx.delete_bucket_path(&[BUCKET_FAKEIP])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN4])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN6])?;
            Ok(())
        });
    }
}
