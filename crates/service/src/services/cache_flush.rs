// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    /// pending.go Flush: write pending dns/rdrc entries;
    /// on failure they return to pending.
    pub fn flush(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        if state.pending.count == 0 {
            return;
        }
        let writing = std::mem::take(&mut state.pending);
        for (key, value) in &writing.dns_cache {
            let (transport, qname, qtype) = key;
            self.create_bucket(&mut state.root, BUCKET_DNS_CACHE)
                .bucket_mut(transport.as_bytes())
                .put(dns_cache_key_bytes(qname, *qtype), value.clone());
        }
        for (key, expire) in &writing.rdrc {
            let (transport, qname, qtype) = key;
            self.create_bucket(&mut state.root, BUCKET_RDRC)
                .bucket_mut(transport.as_bytes())
                .put(
                    dns_cache_key_bytes(qname, *qtype),
                    expire.to_be_bytes().to_vec(),
                );
        }
        if let Err(e) = self.save_locked(&mut state) {
            self.logger
                .log_tagged(LogLevel::Warn, "cache-file", format!("save cache: {e}"));
            // Entries go back to pending (pending.go Flush).
            let was_empty = state.pending.count == 0;
            for (key, entry) in writing.dns_cache {
                if !state.pending.dns_cache.contains_key(&key) {
                    state.pending.size += (key.1.len() + entry.len()) as i64;
                    state.pending.count += 1;
                    state.pending.dns_cache.insert(key, entry);
                }
            }
            for (key, expire) in writing.rdrc {
                if !state.pending.rdrc.contains_key(&key) {
                    state.pending.size += key.1.len() as i64;
                    state.pending.count += 1;
                    state.pending.rdrc.insert(key, expire);
                }
            }
            if was_empty && state.pending.count > 0 && !self.flush_interval.is_zero() {
                self.flush_notify.notify_one();
            }
        }
    }

    /// Background pending flush loop (pending.go loopFlush):
    /// buffer_size signal flushes immediately; the first
    /// pending entry arms a flush_interval timer. Spawned by
    /// start_cache_file; exits when the cache is dropped.
    pub fn spawn_flush_loop(self: &Arc<Self>) {
        // The loop must not hold a strong reference while
        // waiting: that would keep the lifetime flock (and
        // the cache) alive after the engine is dropped,
        // blocking a restart on the same path.
        let weak = Arc::downgrade(self);
        let notify = self.flush_notify.clone();
        runtime::spawn_scoped(async move {
            loop {
                if weak.upgrade().is_none() {
                    return;
                }
                // Wait for a signal, but re-check periodically
                // so a dropped cache ends the loop.
                let notified = notify.notified();
                tokio::pin!(notified);
                let signaled = tokio::select! {
                    _ = &mut notified => true,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => false,
                };
                if !signaled {
                    continue;
                }
                // flush_interval timer: the first pending
                // entry arms it; a buffer-full signal flushes
                // without waiting. Distinguish by size.
                let wait = {
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    let (count, size) = {
                        let state = cache.state.lock().unwrap();
                        (state.pending.count, state.pending.size)
                    };
                    if count > 0 && size < cache.buffer_size && !cache.flush_interval.is_zero() {
                        cache.flush_interval
                    } else {
                        Duration::ZERO
                    }
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if let Some(cache) = weak.upgrade() {
                    cache.flush();
                }
            }
        });
    }

    /// startCacheCleanup (cache.go): store_dns clears rdrc
    /// and periodically cleans dns_cache; store_rdrc alone
    /// periodically cleans rdrc. Optimistic timeout /
    /// disable-expire are DNS-client settings this kernel
    /// does not model yet, so cleanup uses expire as-is.
    pub fn start_cache_cleanup(self: &Arc<Self>) {
        if self.store_dns {
            self.clear_rdrc();
            self.cleanup_bucket(BUCKET_DNS_CACHE, Duration::ZERO);
            let weak = Arc::downgrade(self);
            runtime::spawn_scoped(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    cache.cleanup_bucket(BUCKET_DNS_CACHE, Duration::ZERO);
                }
            });
        } else if self.store_rdrc {
            self.cleanup_bucket(BUCKET_RDRC, Duration::ZERO);
            let interval = (self.rdrc_timeout / 2).max(Duration::from_secs(1));
            let weak = Arc::downgrade(self);
            runtime::spawn_scoped(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    cache.cleanup_bucket(BUCKET_RDRC, Duration::ZERO);
                }
            });
        }
    }
}
