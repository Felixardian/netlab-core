// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    /// pending.go Flush: apply pending dns/rdrc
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
        if was_empty && state.pending.count > 0 && !self.flush_interval.is_zero() {
            self.flush_notify.notify_one();
        }
    }

    /// (Re)spawn the background loops into the current
    /// engine generation. Called on every start_cache_file,
    /// fresh or reused: on reuse the previous generation's
    /// loops were aborted by its stop (or are superseded
    /// here), and pending writes queued by the new
    /// generation need a live flush loop.
    pub fn ensure_cache_loops(self: &Arc<Self>) {
        self.spawn_flush_loop();
        self.start_cache_cleanup();
    }

    fn flush_loop_current(&self, generation: u64) -> bool {
        self.flush_loop_gen
            .load(std::sync::atomic::Ordering::SeqCst)
            == generation
    }

    fn cleanup_loop_current(&self, generation: u64) -> bool {
        self.cleanup_loop_gen
            .load(std::sync::atomic::Ordering::SeqCst)
            == generation
    }

    /// Background pending flush loop (pending.go loopFlush):
    /// buffer_size signal flushes immediately; the first
    /// pending entry arms a flush_interval timer. Spawned by
    /// start_cache_file; exits when the cache is dropped or
    /// a newer generation supersedes it (cache reuse).
    pub fn spawn_flush_loop(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        let generation = self.flush_loop_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.flush_loop_alive.store(true, Ordering::SeqCst);
        // Wake the superseded loop so it exits and hands its
        // signal over (see below) instead of consuming it.
        self.flush_notify.notify_waiters();
        // The loop must not hold a strong reference while
        // waiting: that would keep the lifetime flock (and
        // the cache) alive after the engine is dropped,
        // blocking a restart on the same path.
        let weak = Arc::downgrade(self);
        let notify = self.flush_notify.clone();
        runtime::spawn_scoped(async move {
            let _guard = LoopAliveGuard {
                weak: weak.clone(),
                generation,
                cleanup: false,
            };
            loop {
                let Some(cache) = weak.upgrade() else {
                    return;
                };
                if !cache.flush_loop_current(generation) {
                    // Superseded: hand any consumed flush
                    // signal to the current loop.
                    notify.notify_one();
                    return;
                }
                drop(cache);
                // Wait for a signal. Detail batch 6: no
                // periodic re-check wakeup — CacheFile::drop
                // notify_waiters()s this Notify, and the weak
                // check at the loop top then ends the loop.
                // (If drop happens while flushing, the next
                // iteration's weak check returns instead.)
                notify.notified().await;
                // flush_interval timer: the first pending
                // entry arms it; a buffer-full signal flushes
                // without waiting. Distinguish by size.
                let wait = {
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    if !cache.flush_loop_current(generation) {
                        notify.notify_one();
                        return;
                    }
                    let (count, size) = {
                        let state = cache.state.lock().unwrap();
                        (state.pending.count, state.pending.size)
                    };
                    // A full buffer flushes now; otherwise
                    // wait flush_interval when configured.
                    // (FakeIP leases group-commit on their
                    // own queue, never through pending.)
                    if count > 0 && size < cache.buffer_size {
                        cache.flush_interval
                    } else {
                        Duration::ZERO
                    }
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if let Some(cache) = weak.upgrade() {
                    if !cache.flush_loop_current(generation) {
                        notify.notify_one();
                        return;
                    }
                    cache.flush();
                }
            }
        });
        // Pending writes that survived the previous
        // generation (or queued before this spawn) arm the
        // new loop now; their original signal may have been
        // dropped with the old loop.
        if self.state.lock().unwrap().pending.count > 0 {
            self.flush_notify.notify_one();
        }
    }

    /// startCacheCleanup (cache.go): store_dns clears rdrc
    /// and periodically cleans dns_cache; store_rdrc alone
    /// periodically cleans rdrc. Optimistic timeout /
    /// disable-expire are DNS-client settings this kernel
    /// does not model yet, so cleanup uses expire as-is.
    /// Respawned on cache reuse like the flush loop; the
    /// superseded loop wakes and exits.
    pub fn start_cache_cleanup(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        let (bucket, interval) = if self.store_dns {
            self.clear_rdrc();
            (BUCKET_DNS_CACHE, Duration::from_secs(3600))
        } else if self.store_rdrc {
            (
                BUCKET_RDRC,
                (self.rdrc_timeout / 2).max(Duration::from_secs(1)),
            )
        } else {
            return;
        };
        self.cleanup_bucket(bucket, Duration::ZERO);
        let generation = self.cleanup_loop_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.cleanup_loop_alive.store(true, Ordering::SeqCst);
        self.loop_wake.notify_waiters();
        let weak = Arc::downgrade(self);
        let wake = self.loop_wake.clone();
        runtime::spawn_scoped(async move {
            let _guard = LoopAliveGuard {
                weak: weak.clone(),
                generation,
                cleanup: true,
            };
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = wake.notified() => {}
                }
                let Some(cache) = weak.upgrade() else {
                    return;
                };
                if !cache.cleanup_loop_current(generation) {
                    return;
                }
                cache.cleanup_bucket(bucket, Duration::ZERO);
            }
        });
    }
}

/// Clears the loop-alive flag on loop exit (drop, abort or
/// supersede), but only if this loop is still the current
/// generation: a superseded loop exiting must not mark
/// its replacement dead.
struct LoopAliveGuard {
    weak: std::sync::Weak<CacheFile>,
    generation: u64,
    cleanup: bool,
}

impl Drop for LoopAliveGuard {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        if let Some(cache) = self.weak.upgrade() {
            if self.cleanup {
                if cache.cleanup_loop_current(self.generation) {
                    cache.cleanup_loop_alive.store(false, Ordering::SeqCst);
                }
            } else if cache.flush_loop_current(self.generation) {
                cache.flush_loop_alive.store(false, Ordering::SeqCst);
            }
        }
    }
}

#[cfg(test)]
mod cache_loop_tests {
    use super::*;

    /// Cache reuse across generations: the first
    /// generation's flush loop is aborted by its stop, the
    /// reused cache respawns the loop into the new
    /// generation, and pending writes flush again instead
    /// of only dropping their signal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reused_cache_respawns_flush_loop() {
        let dir = std::env::temp_dir().join(format!(
            "netlab-cache-reuse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let cache = Arc::new(
            CacheFile::open(
                dir.join("cache.db").to_string_lossy().into_owned(),
                String::new(),
                false,
                true,
                false,
                Duration::from_secs(60),
                0,
                Duration::from_millis(50),
                logger,
            )
            .unwrap(),
        );
        // Generation 1: loops spawn, then stop aborts them.
        let scope1 = runtime::EngineScope::new();
        runtime::with_engine_scope(
            scope1.clone(),
            Box::pin(async {
                cache.ensure_cache_loops();
            }),
        )
        .await;
        assert!(cache
            .flush_loop_alive
            .load(std::sync::atomic::Ordering::SeqCst));
        scope1.close_tasks();
        assert!(scope1.wait_tasks(Duration::from_secs(2)).await);
        // Pending write queued while no loop is alive: its
        // flush signal drops.
        cache.store_dns_entry("local", "reuse.example.", 1, u64::MAX / 2, b"answer");
        assert_eq!(cache.state.lock().unwrap().pending.count, 1);
        // Generation 2 reuses the cache and respawns loops;
        // the surviving pending write flushes.
        let scope2 = runtime::EngineScope::new();
        runtime::with_engine_scope(
            scope2.clone(),
            Box::pin(async {
                cache.ensure_cache_loops();
            }),
        )
        .await;
        for _ in 0..100 {
            if cache.state.lock().unwrap().pending.count == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            cache.state.lock().unwrap().pending.count,
            0,
            "reused cache never flushed pending writes"
        );
        assert!(cache
            .flush_loop_alive
            .load(std::sync::atomic::Ordering::SeqCst));
        scope2.close_tasks();
        drop(cache);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
