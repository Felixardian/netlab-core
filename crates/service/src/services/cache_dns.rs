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
        state
            .pending
            .dns_cache
            .insert(key, std::sync::Arc::from(value));
        self.enqueue_locked(&mut state, old_len.is_none(), size_delta);
    }

    /// LoadDNSCache: pending/writing first, then the bucket.
    pub fn load_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
    ) -> Option<(Vec<u8>, u64)> {
        let decode = |value: &[u8]| {
            if value.len() < 8 {
                return None;
            }
            let expire = u64::from_be_bytes(value[..8].try_into().ok()?);
            Some((value[8..].to_vec(), expire))
        };
        let mut state = self.state.lock().unwrap();
        // A committed-only read needs neither an owned map key nor an
        // Arc copy of the bucket value. Keep all three lookups under
        // the same lock so a flush cannot change their precedence.
        if !state.pending.dns_cache.is_empty() || state.writing.is_some() {
            let key = (transport.to_string(), qname.to_string(), qtype);
            if let Some(value) = state.pending.dns_cache.get(&key).or_else(|| {
                state
                    .writing
                    .as_ref()
                    .and_then(|writing| writing.dns_cache.get(&key))
            }) {
                return decode(value);
            }
        }

        let key = dns_cache_key_bytes(qname, qtype);
        let transport = transport.as_bytes();
        let result = match self.namespace_key() {
            Some(ns) => state.db.get_path(&[&ns, BUCKET_DNS_CACHE, transport], &key),
            None => state.db.get_path(&[BUCKET_DNS_CACHE, transport], &key),
        };
        match result {
            Ok(Some(value)) => decode(&value),
            Ok(None) => None,
            Err(error) => {
                self.note_read_error(&mut state, error);
                None
            }
        }
    }

    /// Serialize with flush so a writing batch cannot resurrect the rejected
    /// entry. A replacement queued after the read must survive.
    pub fn delete_dns_entry(
        &self,
        transport: &str,
        qname: &str,
        qtype: u16,
        expire: u64,
        wire: &[u8],
    ) {
        let _flush = self.flush_lock.lock().unwrap();
        let same = |v: &[u8]| {
            v.get(..8) == Some(expire.to_be_bytes().as_slice()) && v.get(8..) == Some(wire)
        };
        let key = (transport.to_owned(), qname.to_owned(), qtype);
        let mut state = self.state.lock().unwrap();
        if let Some(value) = state.pending.dns_cache.get(&key) {
            if !same(value) {
                return;
            }
            let bytes = value.len() + qname.len();
            state.pending.dns_cache.remove(&key);
            state.pending.count -= 1;
            state.pending.size -= bytes as i64;
        }
        drop(state);
        let mut path = self.bucket_path(BUCKET_DNS_CACHE);
        path.push(transport.as_bytes().to_vec());
        let key = dns_cache_key_bytes(qname, qtype);
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            if tx.get_path(&refs, &key)?.as_deref().is_some_and(same) {
                tx.delete_path(&refs, &key)?;
            }
            Ok(())
        });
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
        drop(state);
        let path = self.bucket_path(BUCKET_DNS_CACHE);
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.delete_bucket_path(&refs).map(|_| ())
        });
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
        let mut state = self.state.lock().unwrap();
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
        let mut path = self.bucket_path(BUCKET_RDRC);
        path.push(transport.as_bytes().to_vec());
        let refs = Self::path_refs(&path);
        match state.db.get_path(&refs, &dns_cache_key_bytes(qname, qtype)) {
            Ok(Some(content)) if content.len() >= 8 => {
                now < u64::from_be_bytes(content[..8].try_into().unwrap())
            }
            Ok(_) => false,
            Err(error) => {
                self.note_read_error(&mut state, error);
                false
            }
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
        drop(state);
        let path = self.bucket_path(BUCKET_RDRC);
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.delete_bucket_path(&refs).map(|_| ())
        });
    }

    /// cleanupDNSCache / cleanupRDRC: drop expired (and
    /// malformed) entries and empty transport buckets.
    /// The scan runs inside the write transaction (its
    /// view, commit lock held) so a concurrent flush
    /// cannot re-add an entry between scan and delete;
    /// a cleanup that finds nothing expired writes
    /// nothing.
    pub(crate) fn cleanup_bucket(&self, bucket_name: &[u8], optimistic: Duration) {
        let now = unix_now();
        let path = self.bucket_path(bucket_name);
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            let mut transports: Vec<Vec<u8>> = Vec::new();
            tx.for_each_path(&refs, &mut |key, is_bucket, _value| {
                if is_bucket {
                    transports.push(key.to_vec());
                }
                true
            })?;
            for transport in transports {
                let mut transport_path = path.clone();
                transport_path.push(transport.clone());
                let transport_refs = Self::path_refs(&transport_path);
                let mut expired: Vec<Vec<u8>> = Vec::new();
                let mut total = 0usize;
                let mut has_sub_bucket = false;
                tx.for_each_path(&transport_refs, &mut |key, is_bucket, value| {
                    if is_bucket {
                        has_sub_bucket = true;
                    } else {
                        total += 1;
                        let keep = value.len() >= 8 && {
                            let expire = u64::from_be_bytes(value[..8].try_into().unwrap());
                            now <= expire + optimistic.as_secs()
                        };
                        if !keep {
                            expired.push(key.to_vec());
                        }
                    }
                    true
                })?;
                if !has_sub_bucket && expired.len() == total {
                    tx.delete_bucket_path(&transport_refs)?;
                } else {
                    for key in expired {
                        tx.delete_path(&transport_refs, &key)?;
                    }
                }
            }
            Ok(())
        });
    }
}
