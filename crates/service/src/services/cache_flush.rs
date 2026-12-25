// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    /// pending.go Flush: apply pending dns/rdrc/fakeip
    /// entries in one write transaction, then commit.
    /// The transaction is built under commit+state locks
    /// (only the touched node paths load), the state lock
    /// drops for apply+fsync so query-path enqueues never
    /// wait on disk, and readers keep the previous
    /// snapshot until the committed one swaps in. On
    /// failure entries return to pending.
    pub fn flush(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let _commit_guard = self.commit_lock.lock().unwrap();
        let (writing, plan) = {
            let mut state = self.state.lock().unwrap();
            if state.pending.count == 0 {
                return;
            }
            match self.prepare_locked(&mut state) {
                Ok(true) => {}
                Ok(false) => {
                    // Corrupted and reset empty: the queued
                    // batch is lost like upstream's failed
                    // batch (prepare cleared pending).
                    return;
                }
                Err(e) => {
                    self.logger.log_tagged(
                        LogLevel::Warn,
                        "cache-file",
                        format!("save cache: {e}"),
                    );
                    return;
                }
            }
            let writing = std::mem::take(&mut state.pending);
            // Visible to load_dns_entry/load_rdrc while the
            // commit applies outside the state lock.
            state.writing = Some(writing.clone());
            let metadata = if writing.fakeip.is_empty() {
                None
            } else {
                Some(Self::fakeip_metadata_bytes(&state))
            };
            let mut tx = state.db.begin_write();
            let applied = (|| -> Result<(), String> {
                for (key, value) in &writing.dns_cache {
                    let (transport, qname, qtype) = key;
                    let mut path = self.bucket_path(BUCKET_DNS_CACHE);
                    path.push(transport.as_bytes().to_vec());
                    let refs = Self::path_refs(&path);
                    tx.put_path(&refs, &dns_cache_key_bytes(qname, *qtype), value)?;
                }
                for (key, expire) in &writing.rdrc {
                    let (transport, qname, qtype) = key;
                    let mut path = self.bucket_path(BUCKET_RDRC);
                    path.push(transport.as_bytes().to_vec());
                    let refs = Self::path_refs(&path);
                    tx.put_path(
                        &refs,
                        &dns_cache_key_bytes(qname, *qtype),
                        &expire.to_be_bytes(),
                    )?;
                }
                if let Some(metadata) = &metadata {
                    for ((domain, _is_v6), ip) in &writing.fakeip {
                        put_fakeip(&mut tx, *ip, domain)?;
                    }
                    tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, metadata)?;
                }
                Ok(())
            })();
            let plan = applied.and_then(|_| tx.plan_commit());
            match plan {
                Ok(plan) => (writing, plan),
                Err(e) => {
                    self.logger.log_tagged(
                        LogLevel::Warn,
                        "cache-file",
                        format!("save cache: {e}"),
                    );
                    state.writing = None;
                    drop(state);
                    self.requeue_pending(writing);
                    return;
                }
            }
        };
        let outcome = match plan {
            Some(plan) => self.apply_plan(&plan),
            None => Ok(()),
        };
        match outcome {
            Ok(()) => {
                let mut state = self.state.lock().unwrap();
                state.writing = None;
            }
            Err(e) => {
                self.logger
                    .log_tagged(LogLevel::Warn, "cache-file", format!("save cache: {e}"));
                {
                    let mut state = self.state.lock().unwrap();
                    state.writing = None;
                }
                self.requeue_pending(writing);
            }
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
