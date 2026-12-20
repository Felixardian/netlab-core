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
        let mut lock_file: Option<std::fs::File> = None;
        let mut dirty = false;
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
                    match crate::bbolt::parse(&bytes) {
                        Ok(parsed) => root = parsed,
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
        let top_keys: Vec<Vec<u8>> = root.entries.keys().cloned().collect();
        for name in top_keys {
            if name.first() == Some(&0) {
                if let Some(crate::bbolt::Entry::Bucket(namespace)) = root.entries.get_mut(&name) {
                    namespace
                        .entries
                        .retain(|key, _| BUCKET_NAME_LIST.contains(&key.as_slice()));
                }
            } else if !BUCKET_NAME_LIST.contains(&name.as_slice()) && !name.starts_with(b"fakeip_")
            {
                root.entries.remove(&name);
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
                txid: 0,
                pending: PendingWrites::default(),
                writing: None,
                fakeip_range4: None,
                fakeip_range6: None,
                fakeip_next4: 0,
                fakeip_next6: 0,
            }),
            flush_lock: Mutex::new(()),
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
                if let Some(crate::bbolt::Entry::Bucket(bucket)) = root.entries.get_mut(&namespace)
                {
                    bucket.delete_bucket(key);
                }
            }
        }
    }

    pub(crate) fn save_locked(&self, state: &mut CacheState) -> Result<(), CoreError> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))?;
            }
        }
        state.txid += 1;
        let bytes = crate::bbolt::serialize(&state.root, state.txid);
        // Write through the flock()ed handle: renaming a tmp
        // file over the path would replace the locked inode
        // and silently drop the lifetime lock. A crash
        // mid-write leaves a corrupt file, which the next
        // open resets (cache.go corrupted-database path).
        let mut guard = self.lock_file.lock().unwrap();
        match guard.as_mut() {
            Some(file) => {
                use std::io::{Seek, SeekFrom, Write};
                file.seek(SeekFrom::Start(0))
                    .and_then(|_| file.write_all(&bytes))
                    .and_then(|_| file.set_len(bytes.len() as u64))
                    .and_then(|_| file.sync_all())
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))
            }
            None => {
                let tmp = format!("{}.tmp", self.path);
                std::fs::write(&tmp, bytes)
                    .and_then(|_| std::fs::rename(&tmp, &self.path))
                    .map_err(|e| msg(format!("cache_file {}: {e}", self.path)))
            }
        }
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
