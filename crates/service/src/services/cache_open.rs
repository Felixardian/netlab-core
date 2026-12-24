// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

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
        if let Some(parent) = std::path::Path::new(&path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {path}: {e}")))?;
            }
        }
        let mut root = crate::bbolt::Bucket::default();
        let mut txid = 0u64;
        let mut lock_file: Option<std::fs::File> = None;
        let mut dirty = false;
        let mut last_written: Option<(u64, u64)> = None;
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
            use std::io::{Read, Seek, SeekFrom, Write};
            let mut bytes = Vec::new();
            let read_result = file
                .seek(SeekFrom::Start(0))
                .and_then(|_| file.read_to_end(&mut bytes));
            if let Err(e) = read_result {
                last_error = Some(format!("cache_file {path}: {e}"));
                if attempt < 9 {
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
            if !bytes.is_empty() {
                if bytes.first() == Some(&b'{') {
                    // Pre-bbolt JSON cache.db written by this
                    // kernel: migrate namespaces into the
                    // official bucket shape instead of wiping
                    // selections/mode/fakeip on upgrade.
                    match migrate_legacy_json(&bytes) {
                        Some(migrated) => {
                            logger.log_tagged(
                                LogLevel::Info,
                                "cache-file",
                                "migrated legacy JSON cache to bbolt format",
                            );
                            root = migrated;
                            dirty = true;
                        }
                        None => {
                            logger.log_tagged(
                                LogLevel::Error,
                                "cache-file",
                                "database corrupted: invalid legacy cache: resetting",
                            );
                            let _ = file.set_len(0);
                            let _ = file.seek(SeekFrom::Start(0));
                            let _ = file.flush();
                            dirty = true;
                        }
                    }
                } else {
                    match crate::bbolt::parse_with_info(&bytes) {
                        Ok((parsed, info)) => {
                            root = parsed;
                            txid = info.txid;
                            last_written = Some(cache_fingerprint(&bytes));
                        }
                        Err(error) => {
                            logger.log_tagged(
                                LogLevel::Error,
                                "cache-file",
                                format!("database corrupted: {error}: resetting"),
                            );
                            let _ = file.set_len(0);
                            let _ = file.seek(SeekFrom::Start(0));
                            let _ = file.flush();
                            dirty = true;
                        }
                    }
                }
            }
            lock_file = Some(file);
            last_error = None;
            break;
        }
        if let Some(error) = last_error {
            return Err(msg(error));
        }
        // cache.go start() unknown-bucket cleanup. The
        // namespaced branch upstream deletes the namespace
        // bucket itself when it finds an unknown sub-bucket
        // (b.DeleteBucket(name) with the outer name); that
        // wipes every namespaced bucket, so it is not
        // replicated — unknown sub-buckets are deleted
        // individually instead (stated deviation).
        let top_keys: Vec<std::sync::Arc<[u8]>> = root.entries.keys().cloned().collect();
        for name in top_keys {
            if name.first() == Some(&0) {
                if let Some(crate::bbolt::Entry::Bucket(namespace)) = root.entries.get_mut(&*name) {
                    std::sync::Arc::make_mut(namespace)
                        .entries
                        .retain(|key, _| BUCKET_NAME_LIST.contains(&&**key));
                }
            } else if !BUCKET_NAME_LIST.contains(&&*name) && !name.starts_with(b"fakeip_") {
                root.entries.remove(&*name);
            }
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
                root,
                txid,
                root_gen: 0,
                committed_gen: 0,
                pending: PendingWrites::default(),
                writing: None,
                fakeip_range4: None,
                fakeip_range6: None,
                fakeip_next4: 0,
                fakeip_next6: 0,
                last_written,
            }),
            flush_lock: Mutex::new(()),
            commit_lock: Mutex::new(()),
            flush_notify: Arc::new(tokio::sync::Notify::new()),
            logger,
            lock_file: Mutex::new(lock_file),
        };
        if dirty {
            // Persist the reset/migrated tree immediately
            // (upstream reset recreates the database file).
            let mut state = cache.state.lock().unwrap();
            if let Err(e) = cache.save_locked(&mut state) {
                cache.logger.log_tagged(
                    LogLevel::Warn,
                    "cache-file",
                    format!("cache_file save failed: {e}"),
                );
            }
        }
        Ok(cache)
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

    /// cache.go bucket(): namespaced lookup, no creation.
    pub(crate) fn bucket<'a>(
        &self,
        root: &'a crate::bbolt::Bucket,
        key: &[u8],
    ) -> Option<&'a crate::bbolt::Bucket> {
        match self.namespace_key() {
            None => root.bucket(key),
            Some(namespace) => root.bucket(&namespace)?.bucket(key),
        }
    }

    /// cache.go createBucket().
    pub(crate) fn create_bucket<'a>(
        &self,
        root: &'a mut crate::bbolt::Bucket,
        key: &[u8],
    ) -> &'a mut crate::bbolt::Bucket {
        match self.namespace_key() {
            None => root.bucket_mut(key),
            Some(namespace) => root.bucket_mut(&namespace).bucket_mut(key),
        }
    }

    pub(crate) fn delete_bucket(&self, root: &mut crate::bbolt::Bucket, key: &[u8]) {
        match self.namespace_key() {
            None => root.delete_bucket(key),
            Some(namespace) => {
                if let Some(crate::bbolt::Entry::Bucket(bucket)) =
                    root.entries.get_mut(&namespace[..])
                {
                    std::sync::Arc::make_mut(bucket).delete_bucket(key);
                }
            }
        }
    }

    /// Synchronous save for the infrequent cache mutations
    /// (mode/selection/subscription/...): caller holds the
    /// state lock and has already mutated the root. The
    /// fakeip/dns/rdrc hot path never comes here; it queues
    /// pending entries and flush() commits outside the
    /// state lock.
    pub(crate) fn save_locked(&self, state: &mut CacheState) -> Result<(), CoreError> {
        state.root_gen += 1;
        let gen = state.root_gen;
        let _commit_guard = self.commit_lock.lock().unwrap();
        let outcome = self.commit_snapshot(&state.root, state.last_written)?;
        if outcome.corrupted {
            // resetDB dropped the tree; mirror it in memory
            // (the triggering write is lost, like upstream's
            // failed batch).
            state.root = crate::bbolt::Bucket::default();
            state.pending = PendingWrites::default();
            state.writing = None;
        }
        state.txid = outcome.txid;
        state.last_written = Some(outcome.fingerprint);
        state.committed_gen = state.committed_gen.max(gen);
        Ok(())
    }

    /// Commit of a root snapshot: damage check,
    /// plan_commit dirty-page planning, apply + fsync.
    /// Caller must hold commit_lock; must NOT need the
    /// state lock (flush() calls this after dropping it,
    /// so the planning/commit/fsync never blocks enqueue).
    pub(crate) fn commit_snapshot(
        &self,
        root: &crate::bbolt::Bucket,
        last_written: Option<(u64, u64)>,
    ) -> Result<CommitOutcome, CoreError> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            }
        }
        let mut guard = self.lock_file.lock().unwrap();
        // One read of the previous image serves both the
        // runtime corruption check and dirty-page planning
        // (formerly the file was read twice and the whole
        // tree re-parsed per commit).
        let (mut previous, read_not_found) = match std::fs::read(&self.path) {
            Ok(bytes) => (Some(bytes), false),
            Err(e) => (None, e.kind() == std::io::ErrorKind::NotFound),
        };
        // Runtime corruption detection (cache.go batch ->
        // resetDB): bbolt surfaces ErrInvalid/ErrChecksum/
        // ErrVersionMismatch from a transaction when the
        // file was damaged under it; here the tree lives in
        // memory, so before each save compare the on-disk
        // image with the fingerprint of what this instance
        // last wrote. A changed image that no longer parses
        // as bbolt is corruption: delete the file, reopen
        // empty and drop the in-memory tree (the triggering
        // write is lost, like upstream's failed batch). A
        // changed-but-valid image (or a deleted/replaced
        // file) only reopens the path and keeps the tree.
        let mut corrupted = false;
        if let Some(expected) = last_written {
            match self.detect_runtime_damage(&guard, expected, previous.as_deref(), read_not_found)
            {
                RuntimeDamage::None => {}
                RuntimeDamage::Corrupted(error) => {
                    self.reset_file(&mut guard, Some(&error))?;
                    corrupted = true;
                    previous = None;
                }
                RuntimeDamage::Replaced => {
                    self.reset_file(&mut guard, None)?;
                    previous = None;
                }
            }
        }
        // Copy-on-write transaction (crate::bbolt
        // plan_commit): unchanged tree pages are reused in
        // place, dirty pages land only in pages the
        // previous transaction freed or past its high-water
        // mark, then the alternate meta page flips last.
        // Applied through an mmap on unix (msync between
        // data and meta, bbolt's ordering); positioned
        // writes with the same ordering elsewhere. Renaming
        // a tmp file over the path would replace the locked
        // inode and silently drop the lifetime lock, so
        // writes stay on this handle.
        let empty = crate::bbolt::Bucket::default();
        let root = if corrupted { &empty } else { root };
        let previous = previous.filter(|bytes| !bytes.is_empty());
        let plan = crate::bbolt::plan_commit(previous.as_deref(), root);
        match guard.as_mut() {
            Some(file) => apply_commit(file, &plan)
                .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?,
            None => {
                // No locked handle (never opened / reset
                // failed to reopen): materialize the image
                // from the previous bytes + dirty writes.
                let mut image = previous.clone().unwrap_or_default();
                image.resize(plan.image_len as usize, 0);
                for (offset, chunk) in &plan.writes {
                    image[*offset as usize..*offset as usize + chunk.len()].copy_from_slice(chunk);
                }
                let (offset, meta) = &plan.meta_write;
                image[*offset as usize..*offset as usize + meta.len()].copy_from_slice(meta);
                let tmp = format!("{}.tmp", self.path);
                std::fs::write(&tmp, &image)
                    .and_then(|_| std::fs::rename(&tmp, &self.path))
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            }
        }
        Ok(CommitOutcome {
            txid: plan.txid,
            fingerprint: plan.fingerprint,
            corrupted,
        })
    }

    fn detect_runtime_damage(
        &self,
        guard: &Option<std::fs::File>,
        expected: (u64, u64),
        previous: Option<&[u8]>,
        read_not_found: bool,
    ) -> RuntimeDamage {
        // Deleted or replaced path: writes through the held
        // handle would land in an unlinked inode.
        #[cfg(unix)]
        if let Some(file) = guard {
            use std::os::unix::fs::MetadataExt;
            match (file.metadata(), std::fs::metadata(&self.path)) {
                (Ok(held), Ok(on_disk)) if held.ino() != on_disk.ino() => {
                    return RuntimeDamage::Replaced;
                }
                (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    return RuntimeDamage::Replaced;
                }
                _ => {}
            }
        }
        let bytes = match previous {
            Some(bytes) => bytes,
            None if read_not_found => return RuntimeDamage::Replaced,
            // Unreadable for another reason: let the write
            // path surface the real error.
            None => return RuntimeDamage::None,
        };
        if cache_fingerprint(bytes) == expected {
            return RuntimeDamage::None;
        }
        if bytes.is_empty() {
            // Truncated under us: the image we wrote is gone.
            return RuntimeDamage::Corrupted("unexpected end of file".to_string());
        }
        match crate::bbolt::parse(bytes) {
            Ok(_) => RuntimeDamage::None,
            Err(error) => RuntimeDamage::Corrupted(error),
        }
    }

    /// cache.go resetDB file half: close, remove the file
    /// and reopen it under the lifetime flock. The caller
    /// drops the in-memory tree itself when `corruption`
    /// is set (CommitOutcome::corrupted); without it
    /// (deleted/replaced path) the tree is kept and the
    /// caller's commit rewrites it into the fresh file.
    fn reset_file(
        &self,
        guard: &mut Option<std::fs::File>,
        corruption: Option<&str>,
    ) -> Result<(), CoreError> {
        if let Some(error) = corruption {
            self.logger.log_tagged(
                LogLevel::Error,
                "cache-file",
                format!("database corrupted: {error}: resetting"),
            );
        }
        // Close first so the flock is released and removal
        // also works on non-unix.
        drop(guard.take());
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(msg(format!("cache_file {}: {e}", self.path))),
        }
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
        Ok(())
    }

    /// Mutate the bucket tree and persist (official batch()).
    pub(crate) fn mutate(&self, f: impl FnOnce(&Self, &mut crate::bbolt::Bucket)) {
        let mut state = self.state.lock().unwrap();
        f(self, &mut state.root);
        if let Err(e) = self.save_locked(&mut state) {
            self.logger.log_tagged(
                LogLevel::Warn,
                "cache-file",
                format!("cache_file save failed: {e}"),
            );
        }
    }

    pub(crate) fn read<T>(&self, f: impl FnOnce(&Self, &crate::bbolt::Bucket) -> T) -> T {
        let state = self.state.lock().unwrap();
        f(self, &state.root)
    }
}

pub(crate) struct CommitOutcome {
    pub(crate) txid: u64,
    pub(crate) fingerprint: (u64, u64),
    /// On-disk image was corrupted and reset empty; the
    /// caller must drop its in-memory tree to match.
    pub(crate) corrupted: bool,
}

enum RuntimeDamage {
    None,
    Corrupted(String),
    Replaced,
}

pub(crate) fn cache_fingerprint(bytes: &[u8]) -> (u64, u64) {
    // FNV-1a; only compared against this instance's own
    // last image, so collision resistance is not a concern
    // beyond noticing external modification.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (bytes.len() as u64, hash)
}

/// Apply a bbolt commit plan to the locked handle: grow
/// first (extra pages past the old high-water mark are
/// ignored by the old meta), write data/freelist pages,
/// sync, write the meta page, sync, then set the exact
/// length (shrink only after the meta flip).
fn apply_commit(file: &mut std::fs::File, plan: &crate::bbolt::CommitPlan) -> std::io::Result<()> {
    let len = plan.image_len;
    if file.metadata()?.len() < len {
        file.set_len(len)?;
    }
    #[cfg(unix)]
    if apply_commit_mmap(file, plan).is_ok() {
        file.set_len(len)?;
        return file.sync_all();
    }
    use std::io::{Seek, SeekFrom, Write};
    for (offset, chunk) in &plan.writes {
        file.seek(SeekFrom::Start(*offset))?;
        file.write_all(chunk)?;
    }
    file.sync_all()?;
    file.seek(SeekFrom::Start(plan.meta_write.0))?;
    file.write_all(&plan.meta_write.1)?;
    file.sync_all()?;
    file.set_len(len)?;
    file.sync_all()
}

/// mmap apply (unix): MAP_SHARED over the whole file,
/// copy data pages, msync, copy the meta page, msync it,
/// munmap. Any failure falls back to positioned writes in
/// the caller (the plan is idempotent until the meta
/// lands, and re-applying the same meta is harmless).
#[cfg(unix)]
fn apply_commit_mmap(
    file: &mut std::fs::File,
    plan: &crate::bbolt::CommitPlan,
) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn msync(addr: *mut u8, len: usize, flags: i32) -> i32;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_SHARED: i32 = 1;
    #[cfg(target_os = "macos")]
    const MS_SYNC: i32 = 0x10;
    #[cfg(not(target_os = "macos"))]
    const MS_SYNC: i32 = 4;
    let len = plan.image_len as usize;
    // SAFETY: fd is owned by `file`; the mapping is
    // unmapped before returning and never aliased by a
    // Rust reference that outlives it. Writes stay inside
    // the mapping (plan offsets are within the image).
    unsafe {
        let base = mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            file.as_raw_fd(),
            0,
        );
        if base.is_null() || base as isize == -1 {
            return Err(std::io::Error::last_os_error());
        }
        let result = (|| -> std::io::Result<()> {
            for (offset, chunk) in &plan.writes {
                std::ptr::copy_nonoverlapping(
                    chunk.as_ptr(),
                    base.add(*offset as usize),
                    chunk.len(),
                );
            }
            if msync(base, len, MS_SYNC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let (meta_offset, meta) = &plan.meta_write;
            std::ptr::copy_nonoverlapping(
                meta.as_ptr(),
                base.add(*meta_offset as usize),
                meta.len(),
            );
            if msync(base.add(*meta_offset as usize), meta.len(), MS_SYNC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })();
        munmap(base, len);
        result
    }
}
