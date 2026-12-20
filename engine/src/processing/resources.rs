// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn decode_resource_data(resource: &RewriteResource) -> Result<Vec<u8>, CoreError> {
    match resource.data_type.as_str() {
        "" | "text" => Ok(resource.data.clone().into_bytes()),
        "base64" => option::base64_decode_strict(&resource.data)
            .ok_or_else(|| msg("invalid base64 resource data")),
        "tiny-gif" => {
            option::base64_decode_strict("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
                .ok_or_else(|| msg("tiny-gif decode"))
        }
        "file" => Err(msg(format!(
            "file resource {:?} must load through the resource store",
            resource.data
        ))),
        other => Err(msg(format!("unknown data_type {other}"))),
    }
}

// ================= file/URL resources =================
// `processing_resources.go`: local paths stay inside the
// profile directory; remote resources cache on disk, refresh
// in the background once stale, keep the last usable copy on
// failure, and retry no sooner than min(interval, 60s).

pub(crate) const RESOURCE_DATA_LIMIT: usize = 15 * 1024 * 1024;
pub(crate) const RESOURCE_SCRIPT_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const RESOURCE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DECODE_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ResourceSpec {
    pub(crate) path: String,
    pub(crate) remote: bool,
    pub(crate) script: bool,
    pub(crate) debug: bool,
    pub(crate) interval: Duration,
}

impl ResourceSpec {
    pub(crate) fn limit(&self) -> usize {
        if self.script {
            RESOURCE_SCRIPT_LIMIT
        } else {
            RESOURCE_DATA_LIMIT
        }
    }
}

pub(crate) enum LocalData {
    Embedded(Vec<u8>),
    Resource(ResourceSpec),
}

/// Validate a resource/script path shape at compile time (no IO):
/// http(s) URL, or a relative local path without `..`, absolute
/// prefix or another scheme.
pub(crate) fn compile_resource(
    path: &str,
    script: bool,
    debug: bool,
    interval_secs: i64,
) -> Result<ResourceSpec, CoreError> {
    if path.is_empty() {
        return Err(msg("resource path must not be empty"));
    }
    if interval_secs < 0 {
        return Err(msg("resource update_interval must not be negative"));
    }
    let remote = path.starts_with("http://") || path.starts_with("https://");
    if remote {
        parse_url(path)?;
    } else {
        if path.contains("://") {
            return Err(msg(format!("unsupported resource scheme in {path:?}")));
        }
        let candidate = std::path::Path::new(path);
        if candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(msg(format!(
                "local resource {path:?} must stay inside the profile directory"
            )));
        }
    }
    Ok(ResourceSpec {
        path: path.to_string(),
        remote,
        script,
        debug,
        interval: Duration::from_secs(if interval_secs > 0 {
            interval_secs as u64
        } else {
            86400
        }),
    })
}

pub(crate) fn local_data(
    resource: &RewriteResource,
    interval_override: i64,
) -> Result<LocalData, CoreError> {
    if resource.data_type == "file" {
        let interval = if interval_override > 0 {
            interval_override
        } else {
            resource.update_interval
        };
        Ok(LocalData::Resource(compile_resource(
            &resource.data,
            false,
            false,
            interval,
        )?))
    } else {
        Ok(LocalData::Embedded(decode_resource_data(resource)?))
    }
}

#[derive(Default)]
pub(crate) struct ResourceState {
    pub(crate) data: Option<Vec<u8>>,
    pub(crate) fetched_unix: i64,
    pub(crate) next_attempt_unix: i64,
    pub(crate) refreshing: bool,
}

#[derive(Default)]
pub(crate) struct ResourceStore {
    pub(crate) dir: Mutex<Option<std::path::PathBuf>>,
    pub(crate) states: Mutex<HashMap<String, ResourceState>>,
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl ResourceStore {
    pub(crate) fn key(&self, spec: &ResourceSpec) -> String {
        // Cache identity mirrors SBR: kind, limit and path.
        format!(
            "{}:{}:{}",
            if spec.script { "script" } else { "data" },
            spec.limit(),
            spec.path
        )
    }

    pub(crate) fn cache_path(&self, spec: &ResourceSpec) -> Option<std::path::PathBuf> {
        use sha2::Digest;
        let dir = self.dir.lock().unwrap().clone()?;
        let hash = sha2::Sha256::digest(self.key(spec).as_bytes());
        let name = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
        Some(dir.join("resource-cache").join(format!("{name}.json")))
    }

    pub(crate) fn read_disk_cache(&self, spec: &ResourceSpec) -> Option<(Vec<u8>, i64)> {
        let path = self.cache_path(spec)?;
        let text = std::fs::read_to_string(path).ok()?;
        let value: serde_json::Value = serde_json::from_str(&text).ok()?;
        let fetched = value.get("fetched_unix")?.as_i64()?;
        let data = option::base64_decode_strict(value.get("data")?.as_str()?)?;
        if data.len() > spec.limit() {
            return None;
        }
        Some((data, fetched))
    }

    pub(crate) fn write_disk_cache(&self, spec: &ResourceSpec, data: &[u8]) {
        let Some(path) = self.cache_path(spec) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let document = serde_json::json!({
            "fetched_unix": unix_now(),
            "data": base64_encode(data),
        });
        let pending = path.with_extension("json.pending");
        if std::fs::write(&pending, document.to_string()).is_ok() {
            let _ = std::fs::rename(&pending, &path);
        }
    }

    pub(crate) fn read_local(&self, spec: &ResourceSpec) -> Result<Vec<u8>, CoreError> {
        let root = self
            .dir
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| msg("local resources need the active profile directory"))?;
        let root = root
            .canonicalize()
            .map_err(|e| msg(format!("profile directory: {e}")))?;
        let path = root
            .join(&spec.path)
            .canonicalize()
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        if !path.starts_with(&root) {
            return Err(msg(format!(
                "local resource {:?} escapes the profile directory",
                spec.path
            )));
        }
        let meta = std::fs::metadata(&path)
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        if !meta.is_file() {
            return Err(msg(format!("local resource {:?} is not a file", spec.path)));
        }
        if meta.len() > spec.limit() as u64 {
            return Err(msg(format!(
                "local resource {:?} exceeds {} bytes",
                spec.path,
                spec.limit()
            )));
        }
        let data = std::fs::read(&path)
            .map_err(|e| msg(format!("local resource {:?}: {e}", spec.path)))?;
        Self::validate(spec, &data)?;
        Ok(data)
    }

    pub(crate) fn validate(spec: &ResourceSpec, data: &[u8]) -> Result<(), CoreError> {
        if data.len() > spec.limit() {
            return Err(msg(format!(
                "resource {:?} exceeds {} bytes",
                spec.path,
                spec.limit()
            )));
        }
        if spec.script && std::str::from_utf8(data).is_err() {
            return Err(msg(format!("script resource {:?} is not UTF-8", spec.path)));
        }
        Ok(())
    }

    pub(crate) fn fetch_remote(
        spec: &ResourceSpec,
        dial: Option<&ScriptDial>,
        skip_verify: bool,
    ) -> Result<Vec<u8>, CoreError> {
        let response = http_exchange_blocking(
            "GET",
            &spec.path,
            &[],
            &[],
            dial,
            skip_verify,
            RESOURCE_TIMEOUT,
            true,
            spec.limit(),
            None,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(msg(format!("resource HTTP status {}", response.status)));
        }
        Self::validate(spec, &response.body)?;
        Ok(response.body)
    }

    /// Cached values serve immediately (stale ones refresh in
    /// the background); only a cold cache waits for the download.
    pub(crate) fn load(
        self: &Arc<Self>,
        spec: &ResourceSpec,
        dial: Option<ScriptDial>,
        skip_verify: bool,
    ) -> Result<Vec<u8>, CoreError> {
        if !spec.remote {
            let key = self.key(spec);
            if spec.script && !spec.debug {
                if let Some(data) = self
                    .states
                    .lock()
                    .unwrap()
                    .get(&key)
                    .and_then(|state| state.data.clone())
                {
                    return Ok(data);
                }
            }
            // `debug` local scripts re-read the file every run.
            let data = self.read_local(spec)?;
            if spec.script && !spec.debug {
                self.states.lock().unwrap().insert(
                    key,
                    ResourceState {
                        data: Some(data.clone()),
                        fetched_unix: unix_now(),
                        ..Default::default()
                    },
                );
            }
            return Ok(data);
        }
        let key = self.key(spec);
        let now = unix_now();
        let interval = spec.interval.as_secs() as i64;
        {
            let mut states = self.states.lock().unwrap();
            let state = states.entry(key.clone()).or_default();
            if state.data.is_none() {
                if let Some((data, fetched)) = self.read_disk_cache(spec) {
                    state.data = Some(data);
                    state.fetched_unix = fetched;
                }
            }
            if let Some(data) = state.data.clone() {
                let stale = now >= state.fetched_unix + interval;
                if stale && !state.refreshing && now >= state.next_attempt_unix {
                    state.refreshing = true;
                    state.next_attempt_unix = now + interval.min(60);
                    let store = self.clone();
                    let spec = spec.clone();
                    std::thread::spawn(move || {
                        let result = Self::fetch_remote(&spec, dial.as_ref(), skip_verify);
                        let mut states = store.states.lock().unwrap();
                        if let Some(state) = states.get_mut(&store.key(&spec)) {
                            state.refreshing = false;
                            match result {
                                Ok(data) => {
                                    store.write_disk_cache(&spec, &data);
                                    state.data = Some(data);
                                    state.fetched_unix = unix_now();
                                    state.next_attempt_unix = state.fetched_unix + interval;
                                }
                                // Keep the last usable cache.
                                Err(_) => {
                                    state.next_attempt_unix = unix_now() + interval.min(60);
                                }
                            }
                        }
                    });
                }
                return Ok(data);
            }
            if now < state.next_attempt_unix {
                return Err(msg(
                    "resource download retry is waiting after an earlier failure",
                ));
            }
            state.next_attempt_unix = now + interval.min(60);
        }
        let data = Self::fetch_remote(spec, dial.as_ref(), skip_verify)?;
        self.write_disk_cache(spec, &data);
        let mut states = self.states.lock().unwrap();
        let state = states.entry(key).or_default();
        state.data = Some(data.clone());
        state.fetched_unix = unix_now();
        state.next_attempt_unix = state.fetched_unix + interval;
        Ok(data)
    }
}
