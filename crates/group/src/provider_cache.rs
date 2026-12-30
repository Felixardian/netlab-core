//! reF1nd provider/remote/remote.go: candidate storage is separate from
//! the last good cache. Only the engine's final Started stage may promote.
use crate::{provider_fetch::normalize_update_interval, GroupHost, GroupManager};
use adapter::SavedBinary;
use common::{msg, CoreError, LogLevel, ProviderKind};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::SystemTime,
};

// Two engine instances may deliberately share a cache_file. Keep compare,
// publish and cleanup serialized even across their independent group locks.
// Never call the node factory or application callbacks while holding this.
static CACHE_IO: Mutex<()> = Mutex::new(());

fn write_atomic(path: &str, bytes: &[u8]) -> Result<(), CoreError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = Path::new(path);
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let temp = path.with_file_name(format!(
        ".provider-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(&temp)?;
    let result = (|| {
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result.map_err(Into::into)
}

pub(crate) struct CacheTarget<'a> {
    pub tag: &'a str,
    pub url: &'a str,
    pub path: Option<&'a str>,
}

pub(crate) struct Promotion {
    // Identity of both stores at load time. A later restart-required
    // update must survive an older generation's success *or* failure.
    file_id: Option<[u8; 32]>,
    record_id: Option<[u8; 32]>,
    value: SavedBinary,
}

fn digest(text: &str) -> String {
    common::sha256_hash(text.as_bytes())
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
}

fn record_id(record: Option<&SavedBinary>) -> Option<[u8; 32]> {
    record.map(|v| common::sha256_hash(&v.marshal()))
}

impl CacheTarget<'_> {
    fn key(&self) -> String {
        format!("\0pending:{}", self.tag)
    }
    fn prefix(&self) -> String {
        format!("# sing-box-provider-pending: v1 {} ", digest(self.tag))
    }
    fn header(&self) -> String {
        format!("{}{}", self.prefix(), digest(self.url))
    }
    fn pending_path(&self) -> Option<String> {
        self.path.map(|p| format!("{p}.pending"))
    }

    // A directory, a symlink, or a different owner's file is never ours.
    // Inspect only the bounded header before reading any payload.
    fn owned_file(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let Some(path) = self.pending_path() else {
            return Ok(None);
        };
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_file() => return Err(msg("unrelated pending file")),
            _ => {}
        }
        let mut reader = BufReader::new(fs::File::open(path)?);
        let mut bytes = Vec::new();
        (&mut reader).take(256).read_until(b'\n', &mut bytes)?;
        if !bytes.starts_with(self.prefix().as_bytes()) {
            return Err(msg("unrelated pending file"));
        }
        reader.take((32 << 20) + 1024).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    fn record(&self, host: &dyn GroupHost) -> Option<SavedBinary> {
        host.cache_load_subscription(&self.key()).filter(|v| {
            !v.url_hash.is_empty()
                || !v.content.is_empty()
                || v.hash != [0; 16]
                || v.last_updated_unix != 0
                || !v.last_etag.is_empty()
        })
    }

    fn clear(&self, host: &dyn GroupHost) -> Result<(), CoreError> {
        if let Some(path) = self.pending_path() {
            if self.owned_file()?.is_some() {
                fs::remove_file(path)?;
            }
        }
        if self.record(host).is_some() {
            host.cache_save_subscription_checked(&self.key(), &SavedBinary::default())?;
        }
        Ok(())
    }

    fn candidate(&self, host: &dyn GroupHost) -> Result<Option<Promotion>, CoreError> {
        let record = self.record(host);
        let file = match self.owned_file() {
            Ok(file) => file,
            Err(e) => {
                if record.is_some() && matches!(&e, CoreError::Msg(_)) {
                    host.cache_save_subscription_checked(&self.key(), &SavedBinary::default())?;
                }
                return Err(e);
            }
        };
        if record.is_none() && file.is_none() {
            return Ok(None);
        }
        let record_id = record_id(record.as_ref());
        let file_id = file.as_deref().map(common::sha256_hash);
        let mut value = record.unwrap_or_default();
        let url_hash = common::sha256_hash(self.url.as_bytes());
        let valid_url = value.url_hash.is_empty() || value.url_hash == url_hash;
        let valid = match file {
            Some(bytes) => {
                let verified = !host.cache_file_exists()
                    || (record_id.is_some() && common::md5_hash(&bytes) == value.hash);
                if let Some(payload) = bytes.strip_prefix(format!("{}\n", self.header()).as_bytes())
                {
                    value.content = payload.to_vec();
                    if !host.cache_file_exists() {
                        value.last_updated_unix = self
                            .pending_path()
                            .and_then(|p| {
                                fs::metadata(p)
                                    .ok()?
                                    .modified()
                                    .ok()?
                                    .duration_since(SystemTime::UNIX_EPOCH)
                                    .ok()
                            })
                            .map_or(0, |d| d.as_secs() as i64);
                    }
                    verified
                } else {
                    false
                }
            }
            None => self.path.is_none(),
        };
        if !valid || !valid_url || value.content.is_empty() || !value.within_caps() {
            self.clear(host)?;
            return Err(msg("invalid pending provider cache"));
        }
        value.url_hash = url_hash.to_vec();
        Ok(Some(Promotion {
            file_id,
            record_id,
            value,
        }))
    }

    fn current(&self, host: &dyn GroupHost, p: &Promotion) -> Result<bool, CoreError> {
        Ok(p.record_id == record_id(self.record(host).as_ref())
            && p.file_id == self.owned_file()?.as_deref().map(common::sha256_hash))
    }

    fn persist(
        &self,
        host: &dyn GroupHost,
        value: &SavedBinary,
        pending: bool,
    ) -> Result<(), CoreError> {
        if self.path.is_none() && !host.cache_file_exists() {
            return Ok(());
        }
        if !value.within_caps() {
            return Err(msg("provider cache record exceeds limit"));
        }
        let mut record = value.clone();
        let path = if pending {
            self.pending_path()
        } else {
            self.path.map(str::to_owned)
        };
        let previous = if let Some(path) = &path {
            let previous = if pending {
                self.owned_file()?
            } else if host.cache_file_exists() {
                match fs::read(path) {
                    Ok(bytes) => Some(bytes),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };
            let mut bytes = if pending {
                format!("{}\n", self.header()).into_bytes()
            } else {
                Vec::new()
            };
            bytes.append(&mut record.content);
            record.hash = common::md5_hash(&bytes);
            write_atomic(path, &bytes)?;
            previous
        } else {
            None
        };
        if host.cache_file_exists() {
            let key = if pending {
                self.key()
            } else {
                self.tag.to_owned()
            };
            if let Err(e) = host.cache_save_subscription_checked(&key, &record) {
                if let Some(path) = path {
                    if let Some(bytes) = previous {
                        write_atomic(&path, &bytes)?;
                    } else {
                        fs::remove_file(path)?;
                    }
                }
                return Err(e);
            }
        }
        Ok(())
    }
}

impl GroupManager {
    pub(crate) fn restore_pending(&self, target: &CacheTarget<'_>) -> bool {
        let host = self.host();
        let candidate = {
            let _io = CACHE_IO.lock().unwrap();
            target.candidate(host.as_ref())
        };
        let mut promotion = match candidate {
            Ok(None) => return false,
            Err(error) => {
                self.log_tagged(
                    LogLevel::Warn,
                    &host.provider_log_tag(target.tag),
                    format!("skip pending cache: {error}"),
                );
                return false;
            }
            Ok(Some(p)) => p,
        };
        let value = &mut promotion.value;
        let result = std::str::from_utf8(&value.content)
            .map_err(|_| msg("invalid pending text"))
            .and_then(|text| self.load_cached_remote(target.tag, text, true));
        let is_raw = match result {
            Ok(is_raw) => is_raw,
            Err(error) => {
                self.log_tagged(
                    LogLevel::Warn,
                    &host.provider_log_tag(target.tag),
                    format!("reject pending cache: {error}"),
                );
                let cleanup = (|| {
                    let _io = CACHE_IO.lock().unwrap();
                    if target.current(host.as_ref(), &promotion)? {
                        target.clear(host.as_ref())?;
                    }
                    Ok::<_, CoreError>(())
                })();
                if let Err(error) = cleanup {
                    self.log_tagged(LogLevel::Warn, "outbound/provider", error.to_string());
                }
                return false;
            }
        };
        if !is_raw {
            value.last_updated_unix = 0;
            value.last_etag.clear();
            value
                .content
                .splice(..0, b"# sing-box-provider-raw: v1\n".iter().copied());
        }
        {
            let mut states = self.providers_state.lock().unwrap();
            let state = states.entry(target.tag.to_owned()).or_default();
            state.etag = value.last_etag.clone();
            state.updated_at = u64::try_from(value.last_updated_unix)
                .ok()
                .filter(|n| *n > 0)
                .and_then(|n| {
                    SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(n))
                });
        }
        self.promotions
            .lock()
            .unwrap()
            .insert(target.tag.to_owned(), promotion);
        true
    }

    pub(crate) fn save_remote_result(
        &self,
        target: &CacheTarget<'_>,
        value: SavedBinary,
        restart: bool,
        not_modified: bool,
    ) -> Result<(), CoreError> {
        let host = self.host();
        let mut promotions = self.promotions.lock().unwrap();
        let _io = CACHE_IO.lock().unwrap();
        if self.providers_cancel_token().is_cancelled() {
            return Err(msg("provider cancelled"));
        }
        if restart {
            return target.persist(host.as_ref(), &value, true);
        }
        if let Some(promo) = promotions.get_mut(target.tag) {
            if !target.current(host.as_ref(), promo)? {
                return Err(msg("pending provider generation changed"));
            }
            if not_modified {
                promo.value = value;
            } else {
                target.persist(host.as_ref(), &value, true)?;
                *promo = target
                    .candidate(host.as_ref())?
                    .ok_or_else(|| msg("pending provider write lost"))?;
            }
        } else {
            target.persist(host.as_ref(), &value, false)?;
            // Never delete a file that is not owned by this tag.
            if target.owned_file().is_ok() {
                target.clear(host.as_ref())?;
            }
        }
        Ok(())
    }

    /// box.go StartStateStarted is last. A failed promotion keeps the
    /// candidate for a later start. A rejected start discards only its
    /// own candidate, leaving the previous committed value untouched.
    pub fn finish_provider_start(self: &Arc<Self>, success: bool) {
        let host = self.host();
        for provider in host.providers() {
            let ProviderKind::Remote {
                url,
                path,
                update_interval,
                health_check,
                ..
            } = provider.kind
            else {
                continue;
            };
            let tag = provider.tag;
            let target = CacheTarget {
                tag: &tag,
                url: &url,
                path: path.as_deref(),
            };
            let result = {
                let mut promotions = self.promotions.lock().unwrap();
                let Some(promo) = promotions.remove(&tag) else {
                    continue;
                };
                let _io = CACHE_IO.lock().unwrap();
                (|| {
                    if !target.current(host.as_ref(), &promo)? {
                        return Err(msg("pending provider generation changed"));
                    }
                    if success {
                        target.persist(host.as_ref(), &promo.value, false)?;
                    }
                    target.clear(host.as_ref())
                })()
            };
            if let Err(error) = result {
                self.log_tagged(
                    LogLevel::Warn,
                    &host.provider_log_tag(&tag),
                    format!("finish pending provider cache: {error}"),
                );
            }
            if success && !self.providers_cancel_token().is_cancelled() {
                self.spawn_remote_update_loop(
                    tag.clone(),
                    normalize_update_interval(update_interval.as_deref()),
                );
                self.spawn_health_loop(tag, health_check);
            }
        }
    }
}
