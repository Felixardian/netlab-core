// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
    pub(crate) async fn websocket_upgrade(
        &self,
        stream: &mut TcpStream,
        api: &common::ClashApiOptions,
        request: &Request,
    ) -> Option<bool> {
        if !request.websocket() {
            return Some(false);
        }
        let version = request.headers.get("sec-websocket-version");
        let connection = request.headers.get("connection").is_some_and(|s| {
            s.split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        });
        let key = request
            .headers
            .get("sec-websocket-key")
            .filter(|s| s.len() == 24);
        if !connection
            || key.is_none()
            || !request.headers.contains_key("host")
            || version.is_none()
        {
            self.respond_error(stream, api, 400, "Body invalid").await;
            return None;
        }
        if !version.is_some_and(|v| v == "13") {
            self.respond(
                stream,
                api,
                426,
                "text/plain",
                b"",
                "Sec-WebSocket-Version: 13\r\n",
            )
            .await;
            return None;
        }
        let key = key?;
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n{}\r\n",
            websocket_accept_key(key),
            self.cors_headers(api)
        );
        write_bounded(stream, head.as_bytes()).await.then_some(true)
    }

    /// clashapi/server.go StartStateStarted external UI:
    /// restore etag/lastUpdated from cache_file, synchronous
    /// checkAndDownload before listening (failure only logs),
    /// then the update loop when an interval is set.
    pub(crate) async fn start_external_ui(self: &Arc<Self>, api: &common::ClashApiOptions) {
        let Some(dir) = api.external_ui.clone() else {
            return;
        };
        let url = api
            .external_ui_download_url
            .clone()
            .unwrap_or_else(|| DEFAULT_EXTERNAL_UI_URL.to_string());
        let url_hash = sha256_hash(url.as_bytes());
        let mut force_update = false;
        if let Some(cache) = self.cache_file() {
            if let Some(saved) = cache.load_external_ui("ExternalUI") {
                if !saved.url_hash.is_empty() && saved.url_hash != url_hash {
                    self.log_tagged(
                        LogLevel::Info,
                        "clash-api",
                        "cached external UI was downloaded from another URL, will refetch",
                    );
                    force_update = true;
                } else {
                    let mut state = self.external_ui_state.lock().unwrap();
                    state.last_updated_unix = saved.last_updated_unix;
                    state.last_etag = saved.last_etag;
                }
            }
        }
        if let Err(error) = self
            .check_and_download_external_ui(api, &dir, &url, force_update)
            .await
        {
            self.log_tagged(
                LogLevel::Error,
                "clash-api",
                format!("download external UI error: {error}"),
            );
        }
        // server.go NewServer: interval clamps to >= 1h.
        let interval = api
            .external_ui_update_interval
            .as_deref()
            .and_then(common::parse_duration)
            .filter(|d| !d.is_zero())
            .map(|d| d.max(Duration::from_secs(3600)));
        if let Some(interval) = interval {
            let engine = self.clone();
            let api = api.clone();
            runtime::spawn_scoped(async move {
                // Host keep-alive: former Arc<Engine> capture
                let _host_keepalive = engine.host();
                // loopUpdate: overdue at start updates once
                // immediately, then on the ticker.
                let last_updated = engine.external_ui_state.lock().unwrap().last_updated_unix;
                if unix_now() as i64 - last_updated > interval.as_secs() as i64 {
                    if let Err(error) = engine
                        .check_and_download_external_ui(&api, &dir, &url, true)
                        .await
                    {
                        engine.log_tagged(
                            LogLevel::Error,
                            "clash-api",
                            format!("download external UI error: {error}"),
                        );
                    }
                }
                loop {
                    tokio::time::sleep(interval).await;
                    if let Err(error) = engine
                        .check_and_download_external_ui(&api, &dir, &url, true)
                        .await
                    {
                        engine.log_tagged(
                            LogLevel::Error,
                            "clash-api",
                            format!("download external UI error: {error}"),
                        );
                    }
                }
            });
        }
    }

    /// server_resources.go checkAndDownloadExternalUIContext.
    pub(crate) async fn check_and_download_external_ui(
        self: &Arc<Self>,
        api: &common::ClashApiOptions,
        dir: &str,
        url: &str,
        update: bool,
    ) -> Result<(), CoreError> {
        let _guard = self.external_ui_lock.lock().await;
        let entries = std::fs::read_dir(dir)
            .map(|entries| entries.count())
            .unwrap_or(0);
        if entries == 0 {
            let _ = std::fs::create_dir_all(dir);
        }
        {
            let mut state = self.external_ui_state.lock().unwrap();
            if entries != 0 && state.last_updated_unix == 0 {
                state.last_updated_unix = std::fs::metadata(dir)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
            }
        }
        // No-cache fallback markers: a managed directory
        // fetched from another URL refetches (cache_file
        // urlHash covers this upstream when enabled).
        let url_changed =
            std::fs::read_to_string(std::path::Path::new(dir).join(".external-ui-url"))
                .is_ok_and(|previous| previous.trim() != url);
        if entries == 0 || update || url_changed {
            if entries == 0 {
                self.external_ui_state.lock().unwrap().last_etag.clear();
            }
            self.download_external_ui(api, dir, url).await?;
        }
        Ok(())
    }

    /// server_resources.go downloadExternalUIContext.
    pub(crate) async fn download_external_ui(
        self: &Arc<Self>,
        api: &common::ClashApiOptions,
        dir: &str,
        url: &str,
    ) -> Result<(), CoreError> {
        self.log_tagged(LogLevel::Info, "clash-api", "downloading external UI");
        let client = self.host().resolve_http_client(
            &api.external_ui_http_client,
            api.external_ui_download_detour.as_deref(),
        )?;
        let etag = {
            let state = self.external_ui_state.lock().unwrap();
            if !state.last_etag.is_empty() {
                state.last_etag.clone()
            } else if external_ui_has_content(dir) {
                // No-cache fallback marker.
                std::fs::read_to_string(std::path::Path::new(dir).join(".etag"))
                    .map(|text| text.trim().to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        };
        // No hard cap (upstream downloadExternalUIContext has
        // none): only the opt-in external_ui_download_timeout
        // bounds one download, so a stalled dashboard server
        // cannot hold the synchronous startup download forever
        // when the config sets it (prism.13 stall history).
        let response = match api.external_ui_download_timeout() {
            Some(timeout) => {
                tokio::time::timeout(timeout, self.host().http_get(url, None, &etag, &client))
                    .await
                    .map_err(|_| {
                        msg(format!(
                            "external UI download timeout after {}s",
                            timeout.as_secs()
                        ))
                    })??
            }
            None => self.host().http_get(url, None, &etag, &client).await?,
        };
        let url_hash = sha256_hash(url.as_bytes());
        match response.status {
            200 => {}
            304 => {
                let now = unix_now() as i64;
                self.external_ui_state.lock().unwrap().last_updated_unix = now;
                if let Some(cache) = self.cache_file() {
                    if let Some(mut saved) = cache.load_external_ui("ExternalUI") {
                        saved.last_updated_unix = now;
                        saved.url_hash = url_hash.to_vec();
                        cache.save_external_ui("ExternalUI", &saved);
                    }
                }
                self.log_tagged(
                    LogLevel::Info,
                    "clash-api",
                    "update external UI: not modified",
                );
                return Ok(());
            }
            other => {
                return Err(msg(format!(
                    "download external UI failed: {other} {}",
                    response.reason
                )))
            }
        }
        crate::service_runtime::extract_zip_dir(
            dir,
            &response.body,
            &response.etag,
            "external UI",
        )?;
        let _ = std::fs::write(std::path::Path::new(dir).join(".external-ui-url"), url);
        let now = unix_now() as i64;
        {
            let mut state = self.external_ui_state.lock().unwrap();
            state.last_etag = response.etag.clone();
            state.last_updated_unix = now;
        }
        if let Some(cache) = self.cache_file() {
            cache.save_external_ui(
                "ExternalUI",
                &SavedBinary {
                    hash: [0; 16],
                    content: Vec::new(),
                    last_updated_unix: now,
                    last_etag: response.etag,
                    url_hash: url_hash.to_vec(),
                },
            );
        }
        self.log_tagged(LogLevel::Info, "clash-api", "updated external UI");
        Ok(())
    }

    pub(crate) async fn start_clash_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let api = self
            .options
            .experimental
            .clash_api
            .clone()
            .expect("clash_api present");
        let Some(controller) = api.external_controller.clone() else {
            // Mode manager still runs (default_mode + rules), only
            // the HTTP listener is absent (box.go needClashAPI).
            if api.external_ui.is_some() {
                self.log_tagged(
                    LogLevel::Warn,
                    "clash-api",
                    "experimental.clash_api.external_ui ignored: external_controller is not set",
                );
            }
            return Ok(());
        };
        if api.external_ui.is_some()
            && api.external_ui_http_client.is_some()
            && api.external_ui_download_detour.is_some()
        {
            // server_resources.go resolveExternalUITransport,
            // wrapped by StartStateStart.
            return Err(msg(
                "create external UI http client: external_ui_http_client conflicts with deprecated external_ui_download_detour field",
            ));
        }
        // Upstream server.go Start: synchronous
        // checkAndDownloadExternalUI before listening (failure
        // only logs, in start_external_ui). Stall guard is
        // opt-in via external_ui_download_timeout: with an
        // empty ui directory a stalled download otherwise held
        // the client in "starting" before TUN even opened
        // (prism.13, then bounded by a hard 300s cap); configs
        // that cannot tolerate that set the timeout instead of
        // the kernel deviating to a background download.
        self.start_external_ui(&api).await;
        let listener = net::bind_tcp_listener_str(&controller)
            .await
            .map_err(|e| msg(format!("external controller listen error: {e}")))?;
        let addr = listener.local_addr()?;
        *self.clash_api_addr.lock().unwrap() = Some(addr);
        self.log_tagged(
            LogLevel::Info,
            "clash-api",
            format!("restful api listening at {addr}"),
        );
        let engine = self.clone();
        runtime::spawn_scoped(async move {
            // Host keep-alive: former Arc<Engine> capture
            let _host_keepalive = engine.host();
            // Bounded concurrent connections: panels need a
            // handful of streams; without a cap a LAN-exposed
            // controller accumulates one task per connection
            // without bound (Resource Boundedness P0 residue).
            // Excess connections are dropped immediately.
            let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(128));
            // A single accept error must not kill the API
            // for the rest of the engine's life (the former
            // `while let Ok(..)` exited permanently and left
            // clash_api_addr pointing at a dead listener):
            // transient errors retry, fd exhaustion backs
            // off, only a genuinely broken listener stops —
            // and then the advertised address is cleared.
            let mut backoff = Duration::from_millis(100);
            loop {
                let stream = match listener.accept().await {
                    Ok((stream, _)) => {
                        backoff = Duration::from_millis(100);
                        stream
                    }
                    Err(error) => match classify_accept_error(&error) {
                        AcceptAction::Retry => continue,
                        AcceptAction::Backoff => {
                            engine.log_tagged(
                                LogLevel::Warn,
                                "clash-api",
                                format!(
                                    "accept error (fd exhaustion?), retrying in {}ms: {error}",
                                    backoff.as_millis()
                                ),
                            );
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(1));
                            continue;
                        }
                        AcceptAction::Fatal => {
                            engine.log_tagged(
                                LogLevel::Error,
                                "clash-api",
                                format!("accept failed, clash api listener stopping: {error}"),
                            );
                            // Clear only our own advertisement:
                            // a restarted listener may already
                            // have published a newer address.
                            let mut published = engine.clash_api_addr.lock().unwrap();
                            if *published == Some(addr) {
                                *published = None;
                            }
                            break;
                        }
                    },
                };
                let Ok(permit) = admission.clone().try_acquire_owned() else {
                    engine.log_tagged(
                        LogLevel::Warn,
                        "clash-api",
                        "connection limit reached (128), dropping connection",
                    );
                    drop(stream);
                    continue;
                };
                let engine = engine.clone();
                let api = api.clone();
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    engine.handle_clash_api(stream, &api).await;
                });
            }
        });
        Ok(())
    }
}

/// What the clash_api accept loop does with one accept
/// error. `Retry`: the listener is healthy, the pending
/// connection died or the call was interrupted. `Backoff`:
/// EMFILE/ENFILE — retrying immediately would spin against
/// a full fd table; wait for connections to drain.
/// `Fatal`: anything else (listener closed/broken) stops
/// the loop instead of spinning on a dead socket.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AcceptAction {
    Retry,
    Backoff,
    Fatal,
}

pub(crate) fn classify_accept_error(error: &io::Error) -> AcceptAction {
    // EMFILE (24) / ENFILE (23) on unix, WSAEMFILE (10024)
    // on windows; raw codes are checked directly because
    // io::ErrorKind has no fd-exhaustion variant.
    if matches!(error.raw_os_error(), Some(23 | 24 | 10024)) {
        return AcceptAction::Backoff;
    }
    match error.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::ConnectionAborted => AcceptAction::Retry,
        _ => AcceptAction::Fatal,
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    #[test]
    fn accept_error_classification() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert_eq!(
                classify_accept_error(&io::Error::from(kind)),
                AcceptAction::Retry,
                "{kind:?}"
            );
        }
        for code in [23, 24, 10024] {
            assert_eq!(
                classify_accept_error(&io::Error::from_raw_os_error(code)),
                AcceptAction::Backoff,
                "errno {code}"
            );
        }
        // e.g. EINVAL / a closed listener: stop, do not spin.
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(22)),
            AcceptAction::Fatal
        );
        assert_eq!(
            classify_accept_error(&io::Error::from(io::ErrorKind::InvalidInput)),
            AcceptAction::Fatal
        );
    }
}
