// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    /// pending.go Flush: apply pending dns/rdrc/fakeip
    /// entries to the root, then commit. The root is
    /// shallow-cloned under the state lock (Arc-shared
    /// tree; later mutations copy-on-write their path) and
    /// the dirty-page planning + commit + fsync runs
    /// outside it (under
    /// commit_lock), so query-path enqueues never wait on
    /// disk. On failure entries return to pending.
    pub fn flush(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let (writing, mut snapshot_root, mut gen, mut last_written) = {
            let mut state = self.state.lock().unwrap();
            if state.pending.count == 0 {
                return;
            }
            let writing = std::mem::take(&mut state.pending);
            for (key, value) in &writing.dns_cache {
                let (transport, qname, qtype) = key;
                self.create_bucket(&mut state.root, BUCKET_DNS_CACHE)
                    .bucket_mut(transport.as_bytes())
                    .put_arc(
                        std::sync::Arc::from(dns_cache_key_bytes(qname, *qtype)),
                        value.clone(),
                    );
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
            if !writing.fakeip.is_empty() {
                for ((domain, _is_v6), ip) in &writing.fakeip {
                    put_fakeip(&mut state.root, *ip, domain);
                }
                let metadata = Self::fakeip_metadata_bytes(&state);
                state
                    .root
                    .bucket_mut(BUCKET_FAKEIP)
                    .put(KEY_FAKEIP_METADATA.to_vec(), metadata);
            }
            state.root_gen += 1;
            let gen = state.root_gen;
            let last_written = state.last_written;
            (writing, state.root.clone(), gen, last_written)
        };
        // Commit outside the state lock, reconciling with
        // synchronous saves that raced us: commit_lock
        // serializes commits, root_gen/committed_gen say
        // whether our snapshot is current, already
        // persisted by a newer save, or superseded by a
        // newer root whose save failed (commit that one
        // instead of overwriting it with our snapshot).
        let outcome = loop {
            let _commit_guard = self.commit_lock.lock().unwrap();
            // Never block on the state lock while holding
            // commit_lock: a synchronous save holds state
            // and waits for commit_lock, so blocking here
            // deadlocks. Release and retry instead; that
            // save then commits and the generation check
            // below settles who persists what.
            let state = match self.state.try_lock() {
                Ok(state) => state,
                Err(_) => {
                    drop(_commit_guard);
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
            };
            if state.committed_gen >= gen {
                // A newer (or equal) root already persisted,
                // including these entries unless a clear
                // intentionally removed them.
                return;
            }
            if state.root_gen != gen {
                snapshot_root = state.root.clone();
                gen = state.root_gen;
                last_written = state.last_written;
            }
            drop(state);
            match self.commit_snapshot(&snapshot_root, last_written) {
                Ok(outcome) => break outcome,
                Err(e) => {
                    self.logger.log_tagged(
                        LogLevel::Warn,
                        "cache-file",
                        format!("save cache: {e}"),
                    );
                    drop(_commit_guard);
                    self.requeue_pending(writing);
                    return;
                }
            }
        };
        let mut state = self.state.lock().unwrap();
        if outcome.corrupted && state.root_gen == gen {
            state.root = crate::bbolt::Bucket::default();
            state.pending = PendingWrites::default();
            state.writing = None;
        }
        if state.committed_gen < gen {
            state.txid = outcome.txid;
            state.last_written = Some(outcome.fingerprint);
            state.committed_gen = gen;
        }
    }

    /// Entries go back to pending after a failed flush
    /// (pending.go Flush), skipping any a newer enqueue
    /// already replaced.
    fn requeue_pending(&self, writing: PendingWrites) {
        let mut state = self.state.lock().unwrap();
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
        for (key, ip) in writing.fakeip {
            if !state.pending.fakeip.contains_key(&key) {
                state.pending.size += (key.0.len() + 16) as i64;
                state.pending.count += 1;
                state.pending.fakeip.insert(key, ip);
            }
        }
        if was_empty && state.pending.count > 0 && !self.flush_interval.is_zero() {
            self.flush_notify.notify_one();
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
                    let (count, size, fakeip_len) = {
                        let state = cache.state.lock().unwrap();
                        (
                            state.pending.count,
                            state.pending.size,
                            state.pending.fakeip.len(),
                        )
                    };
                    // Batch window: a full fakeip batch or a
                    // full buffer flushes now; otherwise wait
                    // flush_interval when configured, else the
                    // short fakeip window so allocations land
                    // promptly without a commit per query.
                    // dns/rdrc-only pending with no interval
                    // keeps the former buffer-only behavior.
                    if count > 0 && size < cache.buffer_size && fakeip_len < FAKEIP_BATCH_ENTRIES {
                        if !cache.flush_interval.is_zero() {
                            cache.flush_interval
                        } else if fakeip_len > 0 {
                            FAKEIP_BATCH_WINDOW
                        } else {
                            Duration::ZERO
                        }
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
