// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- api dashboard download (service/api/dashboard.go) ----

pub(crate) const DEFAULT_DASHBOARD_URL: &str =
    "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";

pub(crate) fn dashboard_dir(service: &option::Service) -> String {
    let path = service
        .dashboard_path
        .clone()
        .unwrap_or_else(|| "dashboard".to_string());
    // os.ExpandEnv subset: $VAR and ${VAR}.
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            let braced = chars.peek() == Some(&'{');
            if braced {
                chars.next();
            }
            let mut name = String::new();
            while let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || next == '_' {
                    name.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if braced && chars.peek() == Some(&'}') {
                chars.next();
            }
            out.push_str(&std::env::var(&name).unwrap_or_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// dashboard loadState: Empty / Managed (.etag present) /
/// UserProvided (files without .etag).
pub(crate) fn dashboard_state(dir: &str) -> (u8, String, Option<std::time::SystemTime>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries.count(),
        Err(_) => return (0, String::new(), None),
    };
    if entries == 0 {
        return (0, String::new(), None);
    }
    let etag_path = std::path::Path::new(dir).join(".etag");
    match std::fs::read_to_string(&etag_path) {
        Ok(etag) => {
            let modified = std::fs::metadata(&etag_path)
                .and_then(|m| m.modified())
                .ok();
            (1, etag.trim().to_string(), modified)
        }
        Err(_) => (2, String::new(), None),
    }
}

pub(crate) async fn dashboard_fetch(
    engine: &Arc<ServiceManager>,
    service: &option::Service,
    dir: &str,
    etag: &str,
) -> Result<String, CoreError> {
    let url = service
        .dashboard_download_url
        .clone()
        .unwrap_or_else(|| DEFAULT_DASHBOARD_URL.to_string());
    engine.log_tagged(
        LogLevel::Info,
        &common::instance_log_tag("service", "api", &service.tag),
        format!("dashboard: updating dashboard from URL: {url}"),
    );
    let client = engine
        .host()
        .resolve_http_client_direct(&service.dashboard_http_client)
        .map_err(|e| msg(format!("create dashboard http client: {e}")))?;
    // Bounded like external UI (300s): no overall HTTP deadline
    // otherwise, and a hung dashboard fetch wedges its caller.
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        engine.host().http_get(&url, None, etag, &client),
    )
    .await
    .map_err(|_| msg("dashboard download timeout"))??;
    match response.status {
        200 => {}
        304 => {
            let _ = std::fs::write(std::path::Path::new(dir).join(".etag"), etag);
            engine.log_tagged(
                LogLevel::Info,
                &common::instance_log_tag("service", "api", &service.tag),
                "dashboard: not modified".to_string(),
            );
            return Ok(etag.to_string());
        }
        other => return Err(msg(format!("unexpected status: {other}"))),
    }
    extract_zip_dir(dir, &response.body, &response.etag, "dashboard")?;
    engine.log_tagged(
        LogLevel::Info,
        &common::instance_log_tag("service", "api", &service.tag),
        "dashboard: updated".to_string(),
    );
    Ok(response.etag)
}

/// Minimal zip extraction (archive/zip): central directory,
/// stored + deflate entries, single-top-directory trim,
/// path traversal rejection, atomic dir swap via .tmp. Shared by
/// the api dashboard (service/api/dashboard.go) and clash_api
/// external UI (experimental/clashapi/server.go) downloads; the
/// extracted `.etag` file marks the directory as managed.
pub(crate) fn extract_zip_dir(
    dir: &str,
    body: &[u8],
    etag: &str,
    label: &str,
) -> Result<(), CoreError> {
    let entries = zip_entries(body, label)?;
    let trim_dir = zip_single_directory(&entries);
    let temp_dir = format!("{dir}.tmp");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir)?;
    let extract = || -> Result<(), CoreError> {
        for entry in &entries {
            if entry.name.ends_with('/') {
                continue;
            }
            let mut parts: Vec<&str> = entry.name.split('/').collect();
            if trim_dir {
                parts.drain(..1);
            }
            if parts.is_empty() {
                continue;
            }
            if parts
                .iter()
                .any(|p| *p == ".." || *p == "." || p.is_empty())
            {
                return Err(msg(format!(
                    "invalid {label} archive entry: {}",
                    entry.name
                )));
            }
            let save_path = std::path::Path::new(&temp_dir).join(parts.join("/"));
            if let Some(parent) = save_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&save_path, zip_entry_data(body, entry, label)?)?;
        }
        std::fs::write(std::path::Path::new(&temp_dir).join(".etag"), etag)?;
        Ok(())
    };
    if let Err(e) = extract() {
        let _ = std::fs::remove_dir_all(&temp_dir);
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(dir);
    std::fs::rename(&temp_dir, dir)?;
    Ok(())
}

pub(crate) struct ZipEntry {
    pub(crate) name: String,
    pub(crate) method: u16,
    pub(crate) compressed_size: usize,
    pub(crate) local_offset: usize,
}

pub(crate) fn zip_entries(body: &[u8], label: &str) -> Result<Vec<ZipEntry>, CoreError> {
    // End of central directory record (scan last 64KiB).
    let scan = body.len().saturating_sub(65_557);
    let mut eocd = None;
    for i in (scan..body.len().saturating_sub(21)).rev() {
        if body[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| msg(format!("{label} archive: not a zip file")))?;
    let count = u16::from_le_bytes(body[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let mut pos = u32::from_le_bytes(body[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    for _ in 0..count {
        if pos + 46 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(msg(format!("{label} archive: bad central directory")));
        }
        let method = u16::from_le_bytes(body[pos + 10..pos + 12].try_into().unwrap());
        let compressed_size =
            u32::from_le_bytes(body[pos + 20..pos + 24].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(body[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(body[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(body[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let local_offset =
            u32::from_le_bytes(body[pos + 42..pos + 46].try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(&body[pos + 46..pos + 46 + name_len]).into_owned();
        entries.push(ZipEntry {
            name,
            method,
            compressed_size,
            local_offset,
        });
        pos += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

pub(crate) fn zip_entry_data(
    body: &[u8],
    entry: &ZipEntry,
    label: &str,
) -> Result<Vec<u8>, CoreError> {
    let pos = entry.local_offset;
    if pos + 30 > body.len() || body[pos..pos + 4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(msg(format!("{label} archive: bad local header")));
    }
    let name_len = u16::from_le_bytes(body[pos + 26..pos + 28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(body[pos + 28..pos + 30].try_into().unwrap()) as usize;
    let start = pos + 30 + name_len + extra_len;
    let end = start + entry.compressed_size;
    if end > body.len() {
        return Err(msg(format!("{label} archive: truncated entry")));
    }
    match entry.method {
        0 => Ok(body[start..end].to_vec()),
        8 => {
            use std::io::Read;
            let mut decoder = flate2::read::DeflateDecoder::new(&body[start..end]);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| msg(format!("{label} archive: inflate: {e}")))?;
            Ok(out)
        }
        other => Err(msg(format!(
            "{label} archive: unsupported compression method {other}"
        ))),
    }
}

pub(crate) fn zip_single_directory(entries: &[ZipEntry]) -> bool {
    let mut dir_name = "";
    for entry in entries {
        if entry.name.ends_with('/') {
            continue;
        }
        let parts: Vec<&str> = entry.name.split('/').collect();
        if parts.len() < 2 {
            return false;
        }
        if dir_name.is_empty() {
            dir_name = parts[0];
        } else if dir_name != parts[0] {
            return false;
        }
    }
    !dir_name.is_empty()
}

/// dashboard start + loopUpdate.
pub(crate) fn start_dashboard(engine: &Arc<ServiceManager>, service: &option::Service) {
    if !service.dashboard_enabled {
        return;
    }
    let dir = dashboard_dir(service);
    let (status, etag, modified) = dashboard_state(&dir);
    if status == 2 {
        engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("service", "api", &service.tag),
            format!("dashboard: serving user-provided files at {dir}, auto-update disabled"),
        );
        return;
    }
    let interval = service
        .dashboard_update_interval
        .as_deref()
        .and_then(option::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_secs(24 * 3600));
    let engine = engine.clone();
    let service = service.clone();
    runtime::spawn_scoped(async move {
        // Host keep-alive: former Arc<Engine> capture
        let _host_keepalive = engine.host();
        let mut etag = etag;
        let mut next_update = if status == 1 {
            modified
                .and_then(|m| m.elapsed().ok())
                .map(|elapsed| std::time::Instant::now() + interval.saturating_sub(elapsed))
                .unwrap_or_else(std::time::Instant::now)
        } else {
            std::time::Instant::now()
        };
        loop {
            let now = std::time::Instant::now();
            if now < next_update {
                tokio::time::sleep(next_update - now).await;
            }
            match dashboard_fetch(&engine, &service, &dir, &etag).await {
                Ok(new_etag) => etag = new_etag,
                Err(e) => engine.log_tagged(
                    LogLevel::Error,
                    &common::instance_log_tag("service", "api", &service.tag),
                    format!("update dashboard: {e}"),
                ),
            }
            next_update = std::time::Instant::now() + interval;
        }
    });
}
