// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

use crate::bbolt_db::{Db, WriteTx};

impl CacheFile {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        path: String,
        cache_id: String,
        store_fakeip: bool,
        store_dns: bool,
        store_rdrc: bool,
        rdrc_timeout: Duration,
        buffer_size: u64,
        flush_interval: Duration,
        logger: Arc<Logger>,
    ) -> Result<CacheFile, CoreError> {
        // Absolutize once at open: saves/flush/Drop re-resolve
        // self.path on every write, and the FFI host restores
        // cwd to Android "/" on stop, so a relative path
        // turned every later save into EROFS (fakeip mappings
        // silently never persisted).
        let path = cache_registry_key(&path);
        // cache.go start(): open-or-create under the bbolt
        // lifetime flock (databaseOptions Timeout 1s, outer
        // loop 10 attempts: lock timeout retries immediately,
        // other non-corruption errors sleep 100ms, a corrupt
        // database is reset empty). The reset truncates in
        // place instead of unlinking so the lock (and inode)
        // survives, unlike upstream remove+reopen.
        // Opening reads only the meta pages + freelist
        // (crate::bbolt_db::Db::open); the bucket tree
        // stays on disk however large the cache is.
        if let Some(parent) = std::path::Path::new(&path).parent() {
            if !parent.as_os_str().is_empty() {
                // Persist each newly created directory's name too.
                let missing = parent
                    .ancestors()
                    .take_while(|p| !p.exists())
                    .collect::<Vec<_>>();
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {path}: {e}")))?;
                for dir in missing.into_iter().rev() {
                    sync_parent_dir(dir, store_fakeip, &logger)?;
                }
            }
        }
        let mut db = Db::empty();
        let mut lock_file: Option<std::fs::File> = None;
        let mut last_error: Option<String> = None;
        for attempt in 0..10 {
            let mut file = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
            {
                Ok(file) => file,
                Err(e) => {
                    last_error = Some(format!("cache_file {path}: {e}"));
                    if attempt < 9 {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    continue;
                }
            };
            if !try_flock(&file, Duration::from_secs(1)) {
                last_error = Some(format!("cache_file {path}: timeout waiting for file lock"));
                continue;
            }
            match Self::open_snapshot(&mut file, &logger) {
                Ok(snapshot) => {
                    if let Some(note) = snapshot.meta_fallback() {
                        logger.log_tagged(
                            LogLevel::Warn,
                            "cache-file",
                            format!("{note}; serving txid {}", snapshot.meta().txid),
                        );
                    }
                    // One parent-directory sync per open:
                    // a newly created cache file's directory
                    // entry must be durable before the first
                    // commit ack can claim power-loss safety
                    // (file sync alone does not persist the
                    // name). Official bbolt does not do this;
                    // our durable-lease ack does, so the
                    // entry is synced here instead of on
                    // every commit.
                    sync_parent_dir(std::path::Path::new(&path), store_fakeip, &logger)?;
                    db = snapshot;
                    lock_file = Some(file);
                    last_error = None;
                    break;
                }
                Err(e) => {
                    last_error = Some(format!("cache_file {path}: {e}"));
                    if attempt < 9 {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
        if let Some(error) = last_error {
            return Err(msg(error));
        }
        let cache = CacheFile {
            path,
            cache_id,
            store_fakeip,
            store_dns,
            store_rdrc,
            rdrc_timeout,
            buffer_size: if buffer_size == 0 {
                1024 * 1024
            } else {
                buffer_size as i64
            },
            flush_interval,
            state: Mutex::new(CacheState {
                db,
                db_corrupt: None,
                pending: PendingWrites::default(),
                writing: None,
                fakeip_range4: None,
                fakeip_range6: None,
                fakeip_next4: 0,
                fakeip_next6: 0,
                last_commit: None,
            }),
            flush_lock: Mutex::new(()),
            commit_lock: Mutex::new(()),
            flush_notify: Arc::new(tokio::sync::Notify::new()),
            flush_loop_gen: std::sync::atomic::AtomicU64::new(0),
            flush_loop_alive: std::sync::atomic::AtomicBool::new(false),
            cleanup_loop_gen: std::sync::atomic::AtomicU64::new(0),
            cleanup_loop_alive: std::sync::atomic::AtomicBool::new(false),
            loop_wake: Arc::new(tokio::sync::Notify::new()),
            fakeip_lease: LeaseQueue::new(),
            logger,
            lock_file: Mutex::new(lock_file),
        };
        cache.cleanup_unknown_buckets();
        Ok(cache)
    }

    /// Snapshot the locked file, creating/migrating/
    /// resetting it first when needed. Only the legacy
    /// JSON shape is ever read whole (it is this kernel's
    /// pre-bbolt format, migrated once); a bbolt file is
    /// mapped, not loaded.
    fn open_snapshot(file: &mut std::fs::File, logger: &Arc<Logger>) -> Result<Db, std::io::Error> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let len = file.metadata()?.len();
        if len == 0 {
            // A zero-length cache.db is either brand new
            // or was truncated/replaced externally (or a
            // reset/replace died mid-way): every mapping
            // and selection is gone. Log it — silently
            // serving a fresh database hid the device
            // 452 -> 6 fakeip collapse.
            logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                "cache_file is empty (new or truncated externally): starting with an empty database; fakeip mappings and selections are lost",
            );
            file.write_all(&crate::bbolt_db::fresh_image(crate::bbolt_db::PAGE_SIZE))?;
            file.sync_all()?;
            return Db::open(file).map_err(std::io::Error::other);
        }
        let mut first = [0u8; 1];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut first)?;
        if first[0] == b'{' && crate::bbolt_db::checked_meta(file)?.is_err() {
            // Pre-bbolt JSON cache.db written by this
            // kernel: migrate namespaces into the official
            // bucket shape instead of wiping
            // selections/mode/fakeip on upgrade.
            let mut bytes = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut bytes)?;
            let image = match migrate_legacy_json(&bytes) {
                Some(migrated) => {
                    logger.log_tagged(
                        LogLevel::Info,
                        "cache-file",
                        "migrated legacy JSON cache to bbolt format",
                    );
                    crate::bbolt::serialize(&migrated, 1)
                }
                None => {
                    logger.log_tagged(
                        LogLevel::Error,
                        "cache-file",
                        "database corrupted: invalid legacy cache: resetting",
                    );
                    crate::bbolt_db::fresh_image(crate::bbolt_db::PAGE_SIZE)
                }
            };
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&image)?;
            file.sync_all()?;
            return Db::open(file).map_err(std::io::Error::other);
        }
        match Db::open_checked(file)? {
            Ok(db) => Ok(db),
            Err(error) => {
                logger.log_tagged(
                    LogLevel::Error,
                    "cache-file",
                    format!("database corrupted: {error}: resetting"),
                );
                file.set_len(0)?;
                file.seek(SeekFrom::Start(0))?;
                file.write_all(&crate::bbolt_db::fresh_image(crate::bbolt_db::PAGE_SIZE))?;
                file.sync_all()?;
                Db::open(file).map_err(std::io::Error::other)
            }
        }
    }

    /// cache.go start() unknown-bucket cleanup. The
    /// namespaced branch upstream deletes the namespace
    /// bucket itself when it finds an unknown sub-bucket
    /// (b.DeleteBucket(name) with the outer name); that
    /// wipes every namespaced bucket, so it is not
    /// replicated — unknown sub-buckets are deleted
    /// individually instead (stated deviation). Only
    /// bucket names are read, never values.
    fn cleanup_unknown_buckets(&self) {
        let deletions: Vec<Vec<Vec<u8>>> = {
            let state = self.state.lock().unwrap();
            let mut deletions = Vec::new();
            let mut top: Vec<(Vec<u8>, bool)> = Vec::new();
            let _ = state.db.for_each_path(&[], &mut |key, is_bucket, _value| {
                top.push((key.to_vec(), is_bucket));
                true
            });
            for (name, is_bucket) in top {
                if name.first() == Some(&0) {
                    if is_bucket {
                        let mut sub_names = Vec::new();
                        let _ = state.db.for_each_path(&[&name], &mut |key, _b, _v| {
                            sub_names.push(key.to_vec());
                            true
                        });
                        for sub in sub_names {
                            if !BUCKET_NAME_LIST.contains(&sub.as_slice()) {
                                deletions.push(vec![name.clone(), sub]);
                            }
                        }
                    }
                } else if !BUCKET_NAME_LIST.contains(&name.as_slice())
                    && !name.starts_with(b"fakeip_")
                {
                    deletions.push(vec![name]);
                }
            }
            deletions
        };
        if deletions.is_empty() {
            return;
        }
        self.logger.log_tagged(
            LogLevel::Warn,
            "cache-file",
            format!(
                "deleting {} unknown cache bucket(s) at open: {:?}",
                deletions.len(),
                deletions
                    .iter()
                    .map(|path| path
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect::<Vec<_>>()
                        .join("/"))
                    .collect::<Vec<_>>()
            ),
        );
        self.mutate(|tx| {
            for path in &deletions {
                let refs: Vec<&[u8]> = path.iter().map(|part| part.as_slice()).collect();
                tx.delete_bucket_path(&refs)?;
            }
            Ok(())
        });
    }

    pub(crate) fn namespace_key(&self) -> Option<Vec<u8>> {
        if self.cache_id.is_empty() {
            None
        } else {
            let mut key = vec![0u8];
            key.extend_from_slice(self.cache_id.as_bytes());
            Some(key)
        }
    }

    /// cache.go bucket() path: the namespaced bucket
    /// path for `name` (namespace bucket first when a
    /// cache_id is set).
    pub(crate) fn bucket_path(&self, name: &[u8]) -> Vec<Vec<u8>> {
        match self.namespace_key() {
            None => vec![name.to_vec()],
            Some(namespace) => vec![namespace, name.to_vec()],
        }
    }

    pub(crate) fn path_refs(path: &[Vec<u8>]) -> Vec<&[u8]> {
        path.iter().map(|part| part.as_slice()).collect()
    }

    /// Read from the committed snapshot. A structural
    /// read error (deep corruption) logs, flags the
    /// database for reset on the next write transaction
    /// (official resetDB timing), and reads as missing.
    pub(crate) fn with_db<T>(&self, f: impl FnOnce(&Db) -> Result<T, String>) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        match f(&state.db) {
            Ok(value) => Some(value),
            Err(error) => {
                self.note_read_error(&mut state, error);
                None
            }
        }
    }

    pub(crate) fn note_read_error(&self, state: &mut CacheState, error: String) {
        if state.db_corrupt.is_none() {
            self.logger.log_tagged(
                LogLevel::Error,
                "cache-file",
                format!("database corrupted: {error}: resetting on next write"),
            );
            state.db_corrupt = Some(error);
        }
    }

    /// One incremental write transaction — the interface
    /// the FakeIP durable-lease work builds on: the
    /// closure sees its own writes through `tx`
    /// (get/put/delete/create-bucket/iterate by bucket
    /// path), commit is atomic (dirty pages + freelist,
    /// sync, meta flip, sync), and returning Err or
    /// dropping the transaction rolls back with nothing
    /// written. The closure runs under the commit+state
    /// locks: keep it short, never await, never re-enter
    /// CacheFile methods that take those locks.
    ///
    /// `Ok(None)` means the database was found corrupted
    /// and reset empty before the closure ran, so the
    /// triggering write is lost like upstream's failed
    /// batch (cache.go resetDB).
    pub(crate) fn transact<T>(
        &self,
        f: impl FnOnce(&mut WriteTx, &mut CacheState) -> Result<T, String>,
    ) -> Result<Option<T>, CoreError> {
        let _commit_guard = self.commit_lock.lock().unwrap();
        let (value, plan) = {
            let mut state = self.state.lock().unwrap();
            if !self.prepare_locked(&mut state)? {
                return Ok(None);
            }
            let mut tx = state.db.begin_write();
            let value = f(&mut tx, &mut state).map_err(msg)?;
            let plan = tx.plan_commit().map_err(msg)?;
            (value, plan)
        };
        if let Some(plan) = plan {
            self.apply_plan(&plan)?;
        }
        Ok(Some(value))
    }

    /// Synchronous save for the infrequent cache mutations
    /// (mode/selection/subscription/...). The
    /// fakeip/dns/rdrc hot path never comes here; it queues
    /// pending entries and flush() commits them in one
    /// transaction outside the state lock's apply phase.
    pub(crate) fn mutate(&self, f: impl FnOnce(&mut WriteTx) -> Result<(), String>) {
        match self.transact(|tx, _state| f(tx)) {
            Ok(_) => {}
            Err(e) => {
                self.logger.log_tagged(
                    LogLevel::Warn,
                    "cache-file",
                    format!("cache_file save failed: {e}"),
                );
            }
        }
    }

    /// Pre-transaction damage check (caller holds the
    /// commit and state locks). Returns false when the
    /// database was corrupted and reset empty — the triggering
    /// write is lost, pending entries are dropped. The
    /// check itself is O(1) (meta identity + inode, no
    /// whole-file scan).
    pub(crate) fn prepare_locked(&self, state: &mut CacheState) -> Result<bool, CoreError> {
        // A missing name can be recreated from our locked snapshot.
        // A different inode may belong to another live writer. Neither
        // delete nor overwrite it, even on the corruption-reset path.
        let mut guard = self.lock_file.lock().unwrap();
        let Some(file) = guard.as_mut() else {
            drop(guard);
            self.replaced_locked(state)?;
            return Ok(true);
        };
        match check_path(file, &self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                drop(guard);
                self.replaced_locked(state)?;
                return Ok(true);
            }
            Err(error) => return Err(msg(format!("cache_file {}: {error}", self.path))),
            Ok(()) => {}
        }
        if let Some(error) = state.db_corrupt.take() {
            drop(guard);
            self.reset_locked(state, Some(&error))?;
            state.pending = PendingWrites::default();
            state.writing = None;
            return Ok(false);
        }
        match crate::bbolt_db::checked_meta(file)
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?
        {
            Ok(meta) if meta == state.db.meta() => Ok(true),
            Ok(_) => {
                // A length-valid but torn root/freelist may still win
                // the cheap meta probe. Reopen through full selection
                // before deciding whether the locked image changed.
                let db = Db::open(file).map_err(msg)?;
                if db.meta() != state.db.meta() {
                    if self.store_fakeip {
                        // This includes an uncertain final sync. Do not
                        // adopt an unacknowledged generation under live
                        // DNS mappings. Recovery must run again at open.
                        return Err(msg("cache_file: durable snapshot changed; reopen required"));
                    }
                    self.logger.log_tagged(
                        LogLevel::Warn,
                        "cache-file",
                        "cache file changed externally: adopting on-disk state",
                    );
                    state.db = db;
                }
                Ok(true)
            }
            Err(error) => {
                drop(guard);
                self.reset_locked(state, Some(&error))?;
                state.pending = PendingWrites::default();
                state.writing = None;
                Ok(false)
            }
        }
    }

    /// cache.go resetDB: truncate in place (lock and
    /// inode survive), write a fresh empty database,
    /// drop the old snapshot first so its mapping is
    /// gone before the truncate.
    fn reset_locked(
        &self,
        state: &mut CacheState,
        corruption: Option<&str>,
    ) -> Result<(), CoreError> {
        use std::io::{Seek, SeekFrom, Write};
        if let Some(error) = corruption {
            self.logger.log_tagged(
                LogLevel::Error,
                "cache-file",
                format!("database corrupted: {error}: resetting"),
            );
        }
        // The whole tree is gone; fakeip allocation
        // counters restart with it (batch 3 recovery
        // re-stamps lease meta on the fresh database,
        // and a stale in-memory cursor must not floor
        // the fresh pool into a phantom gap).
        state.fakeip_next4 = 0;
        state.fakeip_next6 = 0;
        state.db = Db::empty();
        let mut guard = self.lock_file.lock().unwrap();
        if guard.is_none() {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&self.path)
                .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            if !try_flock(&file, Duration::from_secs(1)) {
                return Err(msg(format!(
                    "cache_file {}: timeout waiting for file lock",
                    self.path
                )));
            }
            *guard = Some(file);
        }
        let file = guard.as_mut().unwrap();
        file.set_len(0)
            .and_then(|_| file.seek(SeekFrom::Start(0)))
            .and_then(|_| file.write_all(&crate::bbolt_db::fresh_image(crate::bbolt_db::PAGE_SIZE)))
            .and_then(|_| file.sync_all())
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        state.db = Db::open(file).map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        Ok(())
    }

    /// Restore a missing path without releasing the old lock or
    /// dropping the only snapshot until the new image is durable.
    fn replaced_locked(&self, state: &mut CacheState) -> Result<(), CoreError> {
        self.logger.log_tagged(
            LogLevel::Warn,
            "cache-file",
            format!(
                "cache path missing: restoring locked txid {}",
                state.db.meta().txid
            ),
        );
        let mut guard = self.lock_file.lock().unwrap();
        if state.db_corrupt.is_some() {
            return Err(msg("cache_file: cannot restore a corrupt snapshot"));
        }
        let old_db = &state.db;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&self.path)
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        if !try_flock(&file, Duration::from_secs(1)) {
            return Err(msg(format!(
                "cache_file {}: timeout waiting for file lock",
                self.path
            )));
        }
        if old_db.file_len() == 0 {
            use std::io::Write;
            file.write_all(&crate::bbolt_db::fresh_image(crate::bbolt_db::PAGE_SIZE))
                .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        } else {
            old_db
                .write_image_to(&mut file)
                .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        }
        file.sync_all()
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        sync_parent_dir(
            std::path::Path::new(&self.path),
            self.store_fakeip,
            &self.logger,
        )?;
        let restored = Db::open(&file).map_err(msg)?;
        if old_db.file_len() != 0 && restored.meta() != old_db.meta() {
            return Err(msg("cache_file: restored snapshot mismatch"));
        }
        check_path(&file, &self.path).map_err(|e| msg(e.to_string()))?;
        state.db = restored;
        *guard = Some(file);
        Ok(())
    }

    /// Apply a planned commit through the locked handle
    /// (caller holds commit_lock, not the state lock),
    /// then publish only the verified snapshot. After a failed
    /// final sync the on-disk outcome can be uncertain.
    pub(crate) fn apply_plan(&self, plan: &crate::bbolt_db::CommitPlan) -> Result<(), CoreError> {
        let mut guard = self.lock_file.lock().unwrap();
        let Some(file) = guard.as_mut() else {
            return Err(msg(format!("cache_file {}: no locked handle", self.path)));
        };
        check_path(file, &self.path)
            .and_then(|_| apply_commit(file, plan, self.store_fakeip))
            .and_then(|_| check_path(file, &self.path))
            .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        let db = Db::open(file).map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
        // Verify the commit actually landed before acking
        // it: on Android external-storage FUSE, msync/fsync
        // can report success while the newest meta never
        // becomes visible, and the next start then serves
        // an old consistent image (device fakeip
        // 452 -> 6, generation still 1, no reset log).
        // A txid mismatch or meta fallback here fails the
        // transaction (lease callers SERVFAIL) instead of
        // acking durability that did not happen.
        if let Some(note) = db.meta_fallback() {
            return Err(msg(format!(
                "cache_file: {note}; refusing to ack txid {}",
                plan.txid
            )));
        }
        if db.meta().txid != plan.txid {
            return Err(msg(format!(
                "cache_file {}: commit txid {} not visible after apply (file serves txid {}); refusing to ack",
                self.path,
                plan.txid,
                db.meta().txid
            )));
        }
        drop(guard);
        let mut state = self.state.lock().unwrap();
        state.db = db;
        state.last_commit = Some(plan.stats);
        Ok(())
    }

    /// Startup identity for the device log: which image
    /// this open actually served.
    pub(crate) fn db_file_len(&self) -> u64 {
        self.state.lock().unwrap().db.file_len()
    }

    pub(crate) fn db_txid(&self) -> u64 {
        self.state.lock().unwrap().db.meta().txid
    }

    #[cfg(test)]
    pub(crate) fn last_commit_stats(&self) -> Option<crate::bbolt_db::CommitStats> {
        self.state.lock().unwrap().last_commit
    }
}

/// Match both device and inode. A replacement is never ours to unlink.
fn check_path(file: &std::fs::File, path: &str) -> std::io::Result<()> {
    let current = std::fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = file.metadata()?;
        if (current.dev(), current.ino()) != (held.dev(), held.ino()) {
            return Err(std::io::Error::other(
                "locked cache file was replaced; reopen required",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (file, current);
    Ok(())
}

/// Verify only dirty bytes through the locked descriptor. This catches
/// a stale read after a reported successful write, not a device that
/// lies about stable storage. Scratch space is bounded per commit.
fn verify_write(
    file: &mut std::fs::File,
    offset: u64,
    bytes: &[u8],
    scratch: &mut [u8],
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    for chunk in bytes.chunks(scratch.len()) {
        file.read_exact(&mut scratch[..chunk.len()])?;
        if chunk != &scratch[..chunk.len()] {
            return Err(std::io::Error::other("cache commit read-back mismatch"));
        }
    }
    Ok(())
}

/// Keep the lifetime lock on the same inode. Use ordered writes on
/// every platform, including Android FUSE. A failed sync is terminal
/// for this call. Never retry it through a second write mechanism.
fn apply_commit(
    file: &mut std::fs::File,
    plan: &crate::bbolt_db::CommitPlan,
    durable: bool,
) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let len = stage_pages(file, plan, durable)?;
    let (slot, meta) = &plan.meta_write;
    file.seek(SeekFrom::Start(*slot))?;
    file.write_all(meta)?;
    file.sync_all()?;
    verify_write(file, *slot, meta, &mut [0; 4096])?;
    if len > plan.image_len {
        file.set_len(plan.image_len)?;
        file.sync_all()?;
    }
    Ok(())
}

/// Keep staging separate so a second interruption before publication
/// can be exercised against the same writes as production.
fn stage_pages(
    file: &mut std::fs::File,
    plan: &crate::bbolt_db::CommitPlan,
    durable: bool,
) -> std::io::Result<u64> {
    use std::io::{Seek, SeekFrom, Write};
    let (slot, _) = &plan.meta_write;
    if plan.retire_meta {
        // An older snapshot may only be winning because the newest
        // transaction is truncated. Invalidate its magic *before*
        // growing/reusing pages, so another crash cannot revive it.
        file.seek(SeekFrom::Start(*slot + 16))?;
        file.write_all(&[0; 4])?;
        file.sync_all()?;
    }
    let len = file.metadata()?.len();
    if len < plan.image_len {
        file.set_len(plan.image_len)?;
    }
    for (offset, chunk) in &plan.writes {
        file.seek(SeekFrom::Start(*offset))?;
        file.write_all(chunk)?;
    }
    file.sync_all()?;
    let mut scratch = [0; 4096];
    if durable {
        for (offset, chunk) in &plan.writes {
            verify_write(file, *offset, chunk, &mut scratch)?;
        }
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch80_power_loss_during_recovery_cannot_resurrect_a_torn_commit() {
        let dir = std::env::temp_dir().join(format!(
            "cache-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        use std::io::Write;
        file.write_all(&crate::bbolt_db::fresh_image(4096)).unwrap();
        let plan = |file: &std::fs::File, value: &[u8]| {
            let db = Db::open(file).unwrap();
            let mut tx = db.begin_write();
            tx.put_path(&[b"selected"], b"g", value).unwrap();
            tx.plan_commit().unwrap().unwrap()
        };
        let old = plan(&file, b"retained");
        apply_commit(&mut file, &old, true).unwrap();
        let torn = plan(&file, &[3; 65536]);
        apply_commit(&mut file, &torn, true).unwrap();
        file.set_len(old.image_len + 32).unwrap();
        let retry = plan(&file, &[4; 131072]);
        assert!(retry.retire_meta && retry.image_len >= torn.image_len);
        stage_pages(&mut file, &retry, true).unwrap();
        {
            let reopened = Db::open(&file).unwrap();
            assert_eq!(reopened.meta().txid, old.txid);
            assert_eq!(
                reopened.get_path(&[b"selected"], b"g").unwrap().unwrap(),
                b"retained"
            );
            assert!(verify_write(&mut file, 0, b"bad", &mut [0; 8]).is_err());
        }
        apply_commit(&mut file, &retry, true).unwrap();
        let reopened = Db::open(&file).unwrap();
        assert_eq!(reopened.meta().txid, retry.txid);
        assert!(reopened.meta_fallback().is_none());
        drop(reopened);
        drop(file);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
