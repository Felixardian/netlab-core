//! Split from `cert_provider.rs` (layout batch 4, pure move).

use super::*;

// ----------------------------------------------------------------
// Storage (data_directory; own layout, see module docs)
// ----------------------------------------------------------------

pub(super) fn default_data_directory() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("sing-box").join("certmagic");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && !cfg!(target_os = "android") {
            return PathBuf::from(home).join(".local/share/sing-box/certmagic");
        }
    }
    PathBuf::from("certmagic")
}

pub(super) fn expand_env(path: &str) -> String {
    // os.ExpandEnv equivalent for $VAR / ${VAR}.
    let mut out = String::new();
    let mut rest = path;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        if let Some(stripped) = tail.strip_prefix('{') {
            if let Some(end) = stripped.find('}') {
                out.push_str(&std::env::var(&stripped[..end]).unwrap_or_default());
                rest = &stripped[end + 1..];
                continue;
            }
        }
        let name_len = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .map(char::len_utf8)
            .sum::<usize>();
        if name_len == 0 {
            out.push('$');
            rest = tail;
        } else {
            out.push_str(&std::env::var(&tail[..name_len]).unwrap_or_default());
            rest = &tail[name_len..];
        }
    }
    out.push_str(rest);
    out
}

pub(super) fn storage_safe(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match c {
            '*' => out.push_str("wildcard_"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => out.push(c),
            _ => out.push('_'),
        }
    }
    out
}

#[doc(hidden)]
pub struct ProviderStorage {
    pub(super) dir: PathBuf,
    pub(super) names_key: String,
}

impl ProviderStorage {
    #[doc(hidden)]
    pub fn new(options: &CertificateProvider) -> ProviderStorage {
        let base = if options.data_directory.is_empty() {
            default_data_directory()
        } else {
            PathBuf::from(expand_env(&options.data_directory))
        };
        let issuer = match options.provider_type.as_str() {
            "cloudflare-origin-ca" => {
                format!("cloudflare-origin-ca-{}", options.request_type)
            }
            _ => format!("acme-{}", storage_safe(&acme_directory_url(options))),
        };
        let mut names = options.domain.clone();
        names.sort();
        ProviderStorage {
            dir: base.join(storage_safe(&issuer)),
            names_key: storage_safe(&names.join("_")),
        }
    }

    pub(super) fn cert_path(&self) -> PathBuf {
        self.dir.join(format!("{}.crt", self.names_key))
    }
    pub(super) fn key_path(&self) -> PathBuf {
        self.dir.join(format!("{}.key", self.names_key))
    }
    pub(super) fn meta_path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.names_key))
    }
    pub(super) fn account_key_path(&self) -> PathBuf {
        self.dir.join("account.key")
    }
    pub(super) fn account_meta_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    pub(super) fn ensure_dir(&self) -> Result<(), CoreError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| msg(format!("create certificate provider data directory: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub(super) fn store(
        &self,
        cert_pem: &str,
        key_pem: &str,
        meta: &Value,
    ) -> Result<(), CoreError> {
        self.ensure_dir()?;
        // Atomic transaction: write the complete new
        // key/cert/meta into a fresh version directory, then
        // switch the current-pointer file with one rename.
        // Any failure before the switch leaves the previous
        // certificate untouched (the old rollback deleted
        // already-overwritten files and destroyed it).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let version = format!(
            "{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let versions_dir = self.dir.join(format!("{}.versions", self.names_key));
        let version_dir = versions_dir.join(&version);
        let write_all = |dir: &Path| -> std::io::Result<()> {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
            write_private(&dir.join("cert.key"), key_pem)?;
            write_private(&dir.join("cert.crt"), cert_pem)?;
            write_private(
                &dir.join("cert.json"),
                &serde_json::to_string_pretty(meta).unwrap_or_default(),
            )?;
            Ok(())
        };
        if let Err(error) = write_all(&version_dir) {
            let _ = std::fs::remove_dir_all(&version_dir);
            return Err(msg(format!(
                "store certificate provider certificate: {error}"
            )));
        }
        let pointer = self.dir.join(format!("{}.current", self.names_key));
        let pointer_tmp = self
            .dir
            .join(format!("{}.current.tmp-{version}", self.names_key));
        let switch = write_private(&pointer_tmp, &version)
            .and_then(|()| std::fs::rename(&pointer_tmp, &pointer));
        if let Err(error) = switch {
            let _ = std::fs::remove_file(&pointer_tmp);
            let _ = std::fs::remove_dir_all(&version_dir);
            return Err(msg(format!(
                "store certificate provider certificate: {error}"
            )));
        }
        // Best-effort legacy flat files for older readers;
        // load() prefers the pointer, so a failure here does
        // not corrupt the committed version.
        let _ = write_private(&self.key_path(), key_pem);
        let _ = write_private(&self.cert_path(), cert_pem);
        let _ = write_private(
            &self.meta_path(),
            &serde_json::to_string_pretty(meta).unwrap_or_default(),
        );
        // Prune old versions, keeping the newest two.
        if let Ok(entries) = std::fs::read_dir(&versions_dir) {
            let mut names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            while names.len() > 2 {
                let old = names.remove(0);
                if old != version {
                    let _ = std::fs::remove_dir_all(versions_dir.join(old));
                }
            }
        }
        Ok(())
    }

    pub(super) fn load(&self) -> Option<(String, String)> {
        // Prefer the atomically switched version directory;
        // fall back to the legacy flat files.
        if let Ok(version) =
            std::fs::read_to_string(self.dir.join(format!("{}.current", self.names_key)))
        {
            let version = version.trim();
            if !version.is_empty() && !version.contains('/') && !version.contains("..") {
                let dir = self
                    .dir
                    .join(format!("{}.versions", self.names_key))
                    .join(version);
                if let (Ok(cert), Ok(key)) = (
                    std::fs::read_to_string(dir.join("cert.crt")),
                    std::fs::read_to_string(dir.join("cert.key")),
                ) {
                    return Some((cert, key));
                }
            }
        }
        let cert = std::fs::read_to_string(self.cert_path()).ok()?;
        let key = std::fs::read_to_string(self.key_path()).ok()?;
        Some((cert, key))
    }
}

pub(super) fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        // Private from creation: no default-umask window.
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        // Tighten a pre-existing wider-mode file before
        // writing secrets into it.
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

/// ACME directory URL for a provider (service/acme
/// NewCertificateProvider provider switch).
pub(super) fn acme_directory_url(options: &CertificateProvider) -> String {
    match options.acme_provider.as_str() {
        "zerossl" => "https://acme.zerossl.com/v2/DV90".to_string(),
        url if url.starts_with("https://") => url.to_string(),
        _ => "https://acme-v02.api.letsencrypt.org/directory".to_string(),
    }
}
