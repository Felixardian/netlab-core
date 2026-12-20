// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    // ---- dns_cache / rdrc pending writes (pending.go) ----

    pub(crate) fn enqueue_locked(&self, state: &mut CacheState, added: bool, size_delta: i64) {
        if added {
            state.pending.count += 1;
            if state.pending.count == 1 && !self.flush_interval.is_zero() {
                self.flush_notify.notify_one();
            }
        }
        state.pending.size += size_delta;
        if state.pending.size >= self.buffer_size {
            self.flush_notify.notify_one();
        }
    }

    /// SaveDNSCacheAsync: queue only; flush by buffer_size /
    /// flush_interval / explicit flush().
    pub fn store_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
        expire_unix: u64,
        raw_message: &[u8],
    ) {
        let mut value = Vec::with_capacity(8 + raw_message.len());
        value.extend_from_slice(&expire_unix.to_be_bytes());
        value.extend_from_slice(raw_message);
        let key = (transport.to_string(), qname.to_string(), qtype);
        let mut state = self.state.lock().unwrap();
        let old_len = state
            .pending
            .dns_cache
            .get(&key)
            .map(|old| old.len() as i64);
        let size_delta = value.len() as i64 - old_len.unwrap_or(0)
            + if old_len.is_none() {
                qname.len() as i64
            } else {
                0
            };
        state.pending.dns_cache.insert(key, value);
        self.enqueue_locked(&mut state, old_len.is_none(), size_delta);
    }

    /// LoadDNSCache: pending/writing first, then the bucket.
    pub fn load_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
    ) -> Option<(Vec<u8>, u64)> {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let state = self.state.lock().unwrap();
        let pending_value = state
            .pending
            .dns_cache
            .get(&key)
            .or_else(|| {
                state
                    .writing
                    .as_ref()
                    .and_then(|writing| writing.dns_cache.get(&key))
            })
            .cloned();
        let value = match pending_value {
            Some(value) => Some(value),
            None => self
                .bucket(&state.root, BUCKET_DNS_CACHE)
                .and_then(|bucket| bucket.bucket(transport.as_bytes()))
                .and_then(|bucket| bucket.get(&dns_cache_key_bytes(qname, qtype)))
                .map(|value| value.to_vec()),
        }?;
        if value.len() < 8 {
            return None;
        }
        let expire = u64::from_be_bytes(value[..8].try_into().ok()?);
        Some((value[8..].to_vec(), expire))
    }

    /// All persisted dns_cache entries for startup restore:
    /// (transport bucket name, qname, qtype, expire, raw).
    pub fn load_dns(&self) -> Vec<(String, String, u16, u64, Vec<u8>)> {
        self.read(|cache, root| {
            let mut out = Vec::new();
            if let Some(bucket) = cache.bucket(root, BUCKET_DNS_CACHE) {
                for (transport, entry) in &bucket.entries {
                    let crate::bbolt::Entry::Bucket(transport_bucket) = entry else {
                        continue;
                    };
                    for (key, entry) in &transport_bucket.entries {
                        let crate::bbolt::Entry::Value(value) = entry else {
                            continue;
                        };
                        if key.len() < 2 || value.len() < 8 {
                            continue;
                        }
                        let qtype = u16::from_be_bytes([key[0], key[1]]);
                        let qname = String::from_utf8_lossy(&key[2..]).into_owned();
                        let expire = u64::from_be_bytes(value[..8].try_into().unwrap());
                        out.push((
                            String::from_utf8_lossy(transport).into_owned(),
                            qname,
                            qtype,
                            expire,
                            value[8..].to_vec(),
                        ));
                    }
                }
            }
            out
        })
    }

    /// ClearDNSCache (clash_api /cache/dns/flush reaches this
    /// through dnsRouter.ClearCache upstream).
    pub fn clear_dns_cache(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        let drained: Vec<_> = state.pending.dns_cache.drain().collect();
        for (key, entry) in drained {
            state.pending.count -= 1;
            state.pending.size -= (key.1.len() + entry.len()) as i64;
        }
        self.delete_bucket(&mut state.root, BUCKET_DNS_CACHE);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!("cache_file save failed: {e}"),
            );
        }
    }

    /// SaveRDRCAsync (rdrc.go queueRDRC).
    pub fn store_rdrc(&self, transport: &str, qname: &str, qtype: u16) {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let expire = unix_now() + self.rdrc_timeout.as_secs();
        let mut state = self.state.lock().unwrap();
        let loaded = state.pending.rdrc.contains_key(&key);
        state.pending.rdrc.insert(key, expire);
        if !loaded {
            self.enqueue_locked(&mut state, true, qname.len() as i64);
        }
    }

    /// LoadRDRC: rejected while the entry is unexpired.
    pub fn load_rdrc(&self, transport: &str, qname: &str, qtype: u16) -> bool {
        let key = (transport.to_string(), qname.to_string(), qtype);
        let now = unix_now();
        let state = self.state.lock().unwrap();
        if let Some(expire) = state.pending.rdrc.get(&key).or_else(|| {
            state
                .writing
                .as_ref()
                .and_then(|writing| writing.rdrc.get(&key))
        }) {
            if now < *expire {
                return true;
            }
        }
        match self
            .bucket(&state.root, BUCKET_RDRC)
            .and_then(|bucket| bucket.bucket(transport.as_bytes()))
            .and_then(|bucket| bucket.get(&dns_cache_key_bytes(qname, qtype)))
        {
            Some(content) if content.len() >= 8 => {
                now < u64::from_be_bytes(content[..8].try_into().unwrap())
            }
            _ => false,
        }
    }

    pub(crate) fn clear_rdrc(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        for key in state.pending.rdrc.keys().cloned().collect::<Vec<_>>() {
            state.pending.count -= 1;
            state.pending.size -= key.1.len() as i64;
        }
        state.pending.rdrc.clear();
        self.delete_bucket(&mut state.root, BUCKET_RDRC);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log_tagged(LogLevel::Warn, "cache-file", format!("clear RDRC: {e}"));
        }
    }

    /// cleanupDNSCache / cleanupRDRC: drop expired (and
    /// malformed) entries and empty transport buckets.
    pub(crate) fn cleanup_bucket(&self, bucket_name: &[u8], optimistic: Duration) {
        let now = unix_now();
        self.mutate(|cache, root| {
            let Some(bucket) = (match cache.namespace_key() {
                None => root.entries.get_mut(bucket_name),
                Some(namespace) => root
                    .entries
                    .get_mut(&namespace)
                    .and_then(|entry| match entry {
                        crate::bbolt::Entry::Bucket(ns) => ns.entries.get_mut(bucket_name),
                        _ => None,
                    }),
            }) else {
                return;
            };
            let crate::bbolt::Entry::Bucket(bucket) = bucket else {
                return;
            };
            let mut empty_transports = Vec::new();
            for (transport, entry) in bucket.entries.iter_mut() {
                let crate::bbolt::Entry::Bucket(transport_bucket) = entry else {
                    continue;
                };
                transport_bucket.entries.retain(|_, entry| match entry {
                    crate::bbolt::Entry::Value(value) => {
                        if value.len() < 8 {
                            return false;
                        }
                        let expire = u64::from_be_bytes(value[..8].try_into().unwrap());
                        now <= expire + optimistic.as_secs()
                    }
                    crate::bbolt::Entry::Bucket(_) => true,
                });
                if transport_bucket.entries.is_empty() {
                    empty_transports.push(transport.clone());
                }
            }
            for transport in empty_transports {
                bucket.entries.remove(&transport);
            }
        });
    }
}
