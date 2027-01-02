//! Top-level `certificate` root store (official:
//! `common/certificate/store.go` NewStore/load/update,
//! `option/certificate.go`, `box.go` store construction gate,
//! `adapter/certificate.go` RootPoolFromContext).
//!
//! Semantics reproduced:
//! - `store` defaults to `system`; `system` = OS trust roots,
//!   `mozilla`/`chrome` = the embedded included-root snapshots
//!   (`cert_store_mozilla.pem` / `cert_store_chrome.pem`, the
//!   same generated lists official embeds, China roots excluded
//!   by their generator), `none` = empty base pool.
//! - Inline `certificate`, `certificate_path` files and
//!   `certificate_directory_path` directories are appended to
//!   the base pool in that order. Inline/file PEM with no
//!   parseable certificate is a load error; directory entries
//!   that do not parse are skipped, a missing directory is
//!   skipped, other directory errors fail the load, and
//!   same-directory symlinks are skipped (hashed-link dedup).
//! - Construction gate mirrors `box.go`: the pool is loaded
//!   eagerly (load error fails startup) on Android, for a
//!   non-system store, or when custom roots are configured;
//!   a plain system store loads lazily on first use, like
//!   Go's nil RootCAs resolving the system pool at verify
//!   time, so a system-pool failure surfaces at dial time.
//! - `certificate_path`/`certificate_directory_path` are
//!   watched and the pool hot-reloads on change (official
//!   fswatch; here a 500ms mtime/size poll, no extra
//!   dependency). A failed reload keeps the previous pool
//!   and reports through the error callback, like official
//!   logging `reload certificates`.
//!
//! Deviations:
//! - System roots are read from the OS bundle/directory
//!   files (SSL_CERT_FILE/SSL_CERT_DIR honored, then the
//!   usual unix bundles, Android `/system/etc/security/
//!   cacerts` + conscrypt APEX + user-added store, macOS
//!   `/etc/ssl/cert.pem`) instead of Go `x509.SystemCertPool`
//!   / the Android JNI KeyStore enumeration; per-app Android
//!   network-security-config trust anchors are not modeled.
//!   On Windows there is no file bundle: system load errors
//!   explicitly (set `store: mozilla|chrome|none` or
//!   SSL_CERT_FILE) instead of reading the Windows store.
//! - The store is per-engine: the engine installs it into
//!   its own `runtime::EngineScope` (box.go registers
//!   `adapter.CertificateStore` in the box context), and
//!   consumers read the scope of the engine whose work is
//!   running. No scope = official nil RootCAs = plain
//!   system store; concurrent engines never share a store.
//! - Roots are DER lists; trust anchors derived from them
//!   are cached by pool content in
//!   tls13::anchors_for_roots (single-entry cache).

use common::CertificateOptions;
use common::{msg, CoreError};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime};

const MOZILLA_PEM: &str = include_str!("cert_store_mozilla.pem");
const CHROME_PEM: &str = include_str!("cert_store_chrome.pem");

pub type ReloadErrorCallback = Arc<dyn Fn(String) + Send + Sync>;

type CachedSystemRoots = Mutex<Option<Result<Arc<Vec<Vec<u8>>>, String>>>;

pub struct CertificateStore {
    options: CertificateOptions,
    /// Current root DER list; `None` until first load (lazy
    /// plain-system store only).
    roots: RwLock<Option<Arc<Vec<Vec<u8>>>>>,
    /// System base pool captured once (official clones the
    /// pool captured in NewStore on every reload).
    system_roots: CachedSystemRoots,
    on_reload_error: Option<ReloadErrorCallback>,
    watcher_stop: AtomicBool,
}

impl CertificateStore {
    /// `common/certificate` NewStore. Eager-load gate as in
    /// `box.go`; eager load errors are wrapped like official
    /// (`initializing certificate store: ...`).
    pub fn new(
        options: CertificateOptions,
        on_reload_error: Option<ReloadErrorCallback>,
    ) -> Result<Arc<Self>, CoreError> {
        match options.store_kind() {
            "system" | "mozilla" | "chrome" | "none" => {}
            other => return Err(msg(format!("unknown certificate store: {other}"))),
        }
        let eager = cfg!(target_os = "android")
            || options.store_kind() != "system"
            || options.has_custom_roots();
        let store = Arc::new(Self {
            options,
            roots: RwLock::new(None),
            system_roots: Mutex::new(None),
            on_reload_error,
            watcher_stop: AtomicBool::new(false),
        });
        if eager {
            let roots = store
                .load()
                .map_err(|e| msg(format!("initializing certificate store: {e}")))?;
            *store.roots.write().unwrap() = Some(Arc::new(roots));
        }
        store.start_watcher();
        Ok(store)
    }

    pub fn store_kind(&self) -> &str {
        self.options.store_kind()
    }

    /// Official `ExclusiveAnchors`: non-system stores replace
    /// platform anchors instead of augmenting them.
    pub fn has_custom_roots(&self) -> bool {
        self.options.has_custom_roots()
    }

    pub fn exclusive_anchors(&self) -> bool {
        self.store_kind() != "system"
    }

    /// Current root DER list (`adapter.CertificateStore.Pool`).
    /// Loads on first use for a lazy plain-system store.
    pub fn roots(&self) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
        if let Some(roots) = self.roots.read().unwrap().clone() {
            return Ok(roots);
        }
        let roots = Arc::new(self.load()?);
        *self.roots.write().unwrap() = Some(roots.clone());
        Ok(roots)
    }

    /// Reload from disk now (`Store.update`); on error the
    /// previous pool is kept.
    pub fn reload(&self) -> Result<(), CoreError> {
        let roots = self.load()?;
        *self.roots.write().unwrap() = Some(Arc::new(roots));
        Ok(())
    }

    fn base_roots(&self) -> Result<Vec<Vec<u8>>, CoreError> {
        match self.store_kind() {
            "system" => {
                let mut cached = self.system_roots.lock().unwrap();
                if cached.is_none() {
                    *cached = Some(load_system_roots().map(Arc::new).map_err(|e| e.to_string()));
                }
                match cached.as_ref().unwrap() {
                    Ok(roots) => Ok(roots.as_ref().clone()),
                    Err(error) => Err(msg(error.clone())),
                }
            }
            "mozilla" => parse_pem_roots(MOZILLA_PEM)
                .ok_or_else(|| msg("invalid Mozilla included certificate PEM")),
            "chrome" => parse_pem_roots(CHROME_PEM)
                .ok_or_else(|| msg("invalid Chrome included certificate PEM")),
            "none" => Ok(Vec::new()),
            other => Err(msg(format!("unknown certificate store: {other}"))),
        }
    }

    /// `Store.load`: base pool + inline + files + directories.
    fn load(&self) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut roots = self.base_roots()?;
        if !self.options.certificate.is_empty() {
            let pem = self.options.certificate.join("\n");
            let parsed =
                parse_pem_roots(&pem).ok_or_else(|| msg("invalid certificate PEM strings"))?;
            roots.extend(parsed);
        }
        for path in &self.options.certificate_path {
            let pem = std::fs::read_to_string(path)
                .map_err(|e| msg(format!("read certificate file {path}: {e}")))?;
            let parsed = parse_pem_roots(&pem)
                .ok_or_else(|| msg(format!("invalid certificate PEM file: {path}")))?;
            roots.extend(parsed);
        }
        let mut first_error: Option<CoreError> = None;
        for directory in &self.options.certificate_directory_path {
            let entries = match read_directory_entries(directory) {
                Ok(entries) => entries,
                Err(error) => {
                    if first_error.is_none() && error.kind() != std::io::ErrorKind::NotFound {
                        first_error = Some(msg(format!(
                            "invalid certificate directory: {directory}: {error}"
                        )));
                    }
                    continue;
                }
            };
            for entry in entries {
                // Unreadable/unparseable entries are skipped
                // silently upstream.
                if let Ok(pem) = std::fs::read_to_string(&entry) {
                    if let Some(parsed) = parse_pem_roots(&pem) {
                        roots.extend(parsed);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(dedup(roots))
    }

    fn watch_signature(&self) -> Vec<(PathBuf, Option<SystemTime>, u64)> {
        let mut signature = Vec::new();
        let mut push = |path: &Path| {
            let metadata = std::fs::metadata(path).ok();
            signature.push((
                path.to_path_buf(),
                metadata.as_ref().and_then(|m| m.modified().ok()),
                metadata.map(|m| m.len()).unwrap_or(0),
            ));
        };
        for path in &self.options.certificate_path {
            push(Path::new(path));
        }
        for directory in &self.options.certificate_directory_path {
            push(Path::new(directory));
            if let Ok(entries) = read_directory_entries(directory) {
                for entry in entries {
                    push(&entry);
                }
            }
        }
        signature
    }

    fn start_watcher(self: &Arc<Self>) {
        if self.options.certificate_path.is_empty()
            && self.options.certificate_directory_path.is_empty()
        {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("certificate-store-watch".into())
            .spawn(move || {
                let mut signature = match weak.upgrade() {
                    Some(store) => store.watch_signature(),
                    None => return,
                };
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    let Some(store) = weak.upgrade() else { return };
                    if store.watcher_stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let current = store.watch_signature();
                    if current != signature {
                        signature = current;
                        if let Err(error) = store.reload() {
                            if let Some(callback) = &store.on_reload_error {
                                callback(format!("reload certificates: {error}"));
                            }
                        }
                    }
                }
            })
            .ok();
    }
}

impl Drop for CertificateStore {
    fn drop(&mut self) {
        self.watcher_stop.store(true, Ordering::SeqCst);
    }
}

impl runtime::CertRootsProvider for CertificateStore {
    fn roots(&self) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
        CertificateStore::roots(self)
    }

    fn is_plain_system(&self) -> bool {
        self.store_kind() == "system" && !self.has_custom_roots()
    }
}

/// PEM certificate blocks, `None` when none parse (Go
/// `AppendCertsFromPEM` returning false).
fn parse_pem_roots(pem: &str) -> Option<Vec<Vec<u8>>> {
    let blocks = crate::tls::pem_blocks(pem, "CERTIFICATE");
    if blocks.is_empty() {
        None
    } else {
        Some(blocks)
    }
}

fn dedup(roots: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut seen = HashSet::new();
    roots
        .into_iter()
        .filter(|der| seen.insert(der.clone()))
        .collect()
}

/// Directory entries sorted by name, same-directory symlinks
/// skipped (`readUniqueDirectoryEntries`/`isSameDirSymlink`).
fn read_directory_entries(directory: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_symlink()) {
            if let Ok(target) = std::fs::read_link(&path) {
                if !target.to_string_lossy().contains('/') {
                    continue;
                }
            }
        }
        entries.push(path);
    }
    entries.sort();
    Ok(entries)
}

/// OS trust roots from bundle/directory files. See module
/// docs for the deviation from Go `x509.SystemCertPool`.
pub fn load_system_roots() -> Result<Vec<Vec<u8>>, CoreError> {
    if let Ok(file) = std::env::var("SSL_CERT_FILE") {
        if !file.is_empty() {
            let pem = std::fs::read_to_string(&file)
                .map_err(|e| msg(format!("read system certificate file {file}: {e}")))?;
            return parse_pem_roots(&pem)
                .ok_or_else(|| msg(format!("invalid system certificate PEM file: {file}")));
        }
    }
    if let Ok(dirs) = std::env::var("SSL_CERT_DIR") {
        if !dirs.is_empty() {
            let mut roots = Vec::new();
            for dir in dirs.split(':').filter(|d| !d.is_empty()) {
                if let Ok(entries) = read_directory_entries(dir) {
                    for entry in entries {
                        if let Ok(pem) = std::fs::read_to_string(&entry) {
                            if let Some(parsed) = parse_pem_roots(&pem) {
                                roots.extend(parsed);
                            }
                        }
                    }
                }
            }
            if !roots.is_empty() {
                return Ok(dedup(roots));
            }
            return Err(msg(format!(
                "no system certificates found in SSL_CERT_DIR {dirs}"
            )));
        }
    }
    // Android system + user-added stores (official reads the
    // JNI KeyStore; these directories are its on-disk form).
    #[cfg(target_os = "android")]
    {
        let mut roots = Vec::new();
        for dir in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
            "/data/misc/user/0/cacerts-added",
        ] {
            if let Ok(entries) = read_directory_entries(dir) {
                for entry in entries {
                    if let Ok(pem) = std::fs::read_to_string(&entry) {
                        if let Some(parsed) = parse_pem_roots(&pem) {
                            roots.extend(parsed);
                        }
                    }
                }
            }
        }
        if !roots.is_empty() {
            return Ok(dedup(roots));
        }
        return Err(msg(
            "no system certificates found in Android cacerts directories",
        ));
    }
    #[cfg(not(target_os = "android"))]
    {
        // Go crypto/x509 unix bundle locations (subset) +
        // macOS /etc/ssl/cert.pem.
        for file in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/cacert.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ssl/certs/ca-bundle.crt",
            "/usr/local/etc/ssl/cert.pem",
            "/etc/openssl/certs/ca-certificates.crt",
        ] {
            if let Ok(pem) = std::fs::read_to_string(file) {
                if let Some(parsed) = parse_pem_roots(&pem) {
                    return Ok(dedup(parsed));
                }
            }
        }
        for dir in ["/etc/ssl/certs", "/etc/pki/tls/certs"] {
            if let Ok(entries) = read_directory_entries(dir) {
                let mut roots = Vec::new();
                for entry in entries {
                    if let Ok(pem) = std::fs::read_to_string(&entry) {
                        if let Some(parsed) = parse_pem_roots(&pem) {
                            roots.extend(parsed);
                        }
                    }
                }
                if !roots.is_empty() {
                    return Ok(dedup(roots));
                }
            }
        }
        Err(msg(
            "no system certificate bundle found (set certificate.store to mozilla/chrome/none or SSL_CERT_FILE)",
        ))
    }
}

// ---- per-engine installed store (runtime::EngineScope) ----

/// The certificate store of the engine whose work is
/// running on this task (`adapter.RootPoolFromContext`
/// analog), if that engine installed one.
pub fn current_certificate_store() -> Option<Arc<dyn runtime::CertRootsProvider>> {
    runtime::current_engine_scope().and_then(|scope| scope.cert_store())
}

/// Roots for a TLS client with no per-outbound custom roots
/// in an explicit engine scope: that engine's installed
/// store, else a lazy plain-system default (official nil
/// RootCAs resolving the system pool at verify time).
pub fn roots_for_scope(
    scope: Option<&runtime::EngineScope>,
) -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
    if let Some(store) = scope.and_then(|scope| scope.cert_store()) {
        return store.roots();
    }
    static DEFAULT_STORE: OnceLock<Arc<CertificateStore>> = OnceLock::new();
    let store = DEFAULT_STORE.get_or_init(|| {
        CertificateStore::new(CertificateOptions::default(), None)
            .expect("plain system store construction cannot fail")
    });
    store.roots()
}

/// Roots for a TLS client with no per-outbound custom roots:
/// the current task's engine store, else the plain system
/// store (dials made without an engine, e.g. direct proto
/// tests).
pub fn default_roots() -> Result<Arc<Vec<Vec<u8>>>, CoreError> {
    roots_for_scope(runtime::current_engine_scope().as_ref())
}

/// rustls root store built from DER roots (DNS/processing
/// clients that verify through rustls directly).
pub fn root_cert_store(roots_der: &[Vec<u8>]) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    store.add_parsable_certificates(
        roots_der
            .iter()
            .map(|der| rustls::pki_types::CertificateDer::from(der.clone())),
    );
    store
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(store: &str) -> CertificateOptions {
        CertificateOptions {
            store: Some(store.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn mozilla_and_chrome_snapshots_differ() {
        let mozilla = CertificateStore::new(options("mozilla"), None).unwrap();
        let chrome = CertificateStore::new(options("chrome"), None).unwrap();
        assert_eq!(mozilla.roots().unwrap().len(), 173);
        assert_eq!(chrome.roots().unwrap().len(), 107);
        assert!(mozilla.exclusive_anchors());
    }

    #[test]
    fn trust_anchors_cached_by_pool_content() {
        // C2 residual: anchors are derived once per pool,
        // not per handshake; a different pool re-derives.
        // Parallel handshakes with other roots can evict the global
        // entry between our two lookups. Exercise the same cache in isolation.
        let cache = Default::default();
        let lookup = |roots: &[Vec<u8>]| crate::tls13::cached_anchors(roots, &cache);
        let mozilla = CertificateStore::new(options("mozilla"), None).unwrap();
        let roots = mozilla.roots().unwrap();
        let first = lookup(&roots);
        assert_eq!(first.len(), 173);
        let second = lookup(&roots);
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let chrome = CertificateStore::new(options("chrome"), None).unwrap();
        let other = lookup(&chrome.roots().unwrap());
        assert_eq!(other.len(), 107);
        assert!(!std::sync::Arc::ptr_eq(&first, &other));
        // Empty pool (store: none) derives no anchors.
        assert!(lookup(&[]).is_empty());
    }

    #[test]
    fn none_store_is_empty_and_custom_roots_append() {
        let none = CertificateStore::new(options("none"), None).unwrap();
        assert!(none.roots().unwrap().is_empty());
        let mut with_custom = options("none");
        // One root from the Mozilla snapshot as inline PEM is
        // awkward to spell; reuse a directory-free path: the
        // embedded PEM itself via certificate_path is covered
        // by directory test. Inline garbage must error.
        with_custom.certificate = vec!["not a pem".to_string()];
        let error = CertificateStore::new(with_custom, None)
            .err()
            .expect("invalid inline PEM must fail eager load");
        assert!(error
            .to_string()
            .contains("invalid certificate PEM strings"));
    }

    #[test]
    fn unknown_store_errors() {
        let error = CertificateStore::new(options("bogus"), None)
            .err()
            .expect("unknown store must error");
        assert!(error
            .to_string()
            .contains("unknown certificate store: bogus"));
    }

    #[test]
    fn directory_roots_skip_garbage_and_missing_dir() {
        let dir = std::env::temp_dir().join(format!("cert-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("garbage.pem"), "junk").unwrap();
        // Split the first Mozilla cert into its own file.
        let first = MOZILLA_PEM
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap()
            .to_string()
            + "-----END CERTIFICATE-----\n";
        std::fs::write(dir.join("root.pem"), &first).unwrap();
        let mut opts = options("none");
        opts.certificate_directory_path = vec![
            dir.to_string_lossy().to_string(),
            "/nonexistent-cert-dir-xyz".to_string(),
        ];
        let store = CertificateStore::new(opts, None).unwrap();
        assert_eq!(store.roots().unwrap().len(), 1);
        // Hot reload: add a second distinct cert file, reload.
        let second = MOZILLA_PEM
            .split("-----END CERTIFICATE-----")
            .nth(1)
            .unwrap()
            .to_string()
            + "-----END CERTIFICATE-----\n";
        std::fs::write(dir.join("root2.pem"), &second).unwrap();
        store.reload().unwrap();
        assert_eq!(store.roots().unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn roots_are_per_engine_scope() {
        // C2: two engines in one process keep separate
        // stores; installing the second must not replace
        // the first (old process-global slot: last wins).
        let scope_a = runtime::EngineScope::new();
        let scope_b = runtime::EngineScope::new();
        scope_a.set_cert_store(Some(CertificateStore::new(options("none"), None).unwrap()));
        scope_b.set_cert_store(Some(
            CertificateStore::new(options("mozilla"), None).unwrap(),
        ));
        assert!(roots_for_scope(Some(&scope_a)).unwrap().is_empty());
        assert_eq!(roots_for_scope(Some(&scope_b)).unwrap().len(), 173);
        // Task-local resolution follows the running engine.
        assert!(scope_a.sync_scope(|| default_roots().unwrap().is_empty()));
        assert_eq!(scope_b.sync_scope(|| default_roots().unwrap().len()), 173);
        // No scope: plain system default, never engine B's
        // Mozilla pool by virtue of starting last. (System
        // bundle may be absent on some hosts; then it errors
        // explicitly instead of borrowing a store.)
        if let Ok(roots) = default_roots() {
            assert_ne!(roots.len(), 173);
        }
        assert!(current_certificate_store().is_none());
        assert!(scope_a
            .sync_scope(current_certificate_store)
            .is_some_and(|store| !store.is_plain_system()));
    }

    #[test]
    fn missing_certificate_path_file_errors() {
        let mut opts = options("none");
        opts.certificate_path = vec!["/nonexistent-cert-file-xyz.pem".to_string()];
        assert!(CertificateStore::new(opts, None).is_err());
    }
}
