// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- dispatch ----

/// Fields of a configured service this runtime cannot honor;
/// startup fails listing all of them.
///
/// Listen `detour` is deliberately not listed: upstream
/// services take the raw TCP listener from
/// `common/listener.Listener.ListenTCP` and serve HTTP on it
/// directly (service/api, ssmapi, derp, ccm, ocm,
/// protocol/hysteria2 realm, usbip server), so the
/// InboundDetour metadata the listener loop would set is never
/// produced; resolved's handler overwrites the inbound tag and
/// goes to the DNS router without consulting it. A service
/// listen detour is therefore accepted and ignored upstream,
/// and here too.
pub(crate) fn service_unimplemented(
    options: &option::Options,
    service: &option::Service,
) -> Vec<String> {
    let mut bad = Vec::new();
    let label = format!("service {}[{}]", service.service_type, service.tag);
    if service.service_type == "derp" {
        // service/derp/service.go Start validation wording.
        for inbound_tag in &service.verify_client_inbound {
            match options.inbounds.iter().find(|i| &i.tag == inbound_tag) {
                None => bad.push(format!(
                    "verify_client_inbound: inbound not found: {inbound_tag}"
                )),
                Some(inbound) => {
                    let is_tailcat = matches!(
                        &inbound.kind,
                        option::InboundKind::Unimplemented { type_name, .. }
                            if type_name == "tailcat"
                    );
                    if is_tailcat {
                        bad.push(format!(
                            "{label} verify_client_inbound[{inbound_tag}] unimplemented: \
                             tailcat inbound runtime is not ported"
                        ));
                    } else {
                        bad.push(format!(
                            "verify_client_inbound: inbound is not Tailcat: {inbound_tag}"
                        ));
                    }
                }
            }
        }
        for endpoint_tag in &service.verify_client_endpoint {
            match options.endpoints.iter().find(|e| &e.tag == endpoint_tag) {
                None => bad.push(format!(
                    "verify_client_endpoint: endpoint not found: {endpoint_tag}"
                )),
                Some(endpoint) if endpoint.type_name() != "tailscale" => bad.push(format!(
                    "verify_client_endpoint: endpoint is not Tailscale: {endpoint_tag}"
                )),
                // Real tailscale endpoint: admission reads
                // self + netmap peer node keys from the tsnet
                // sidecar at connect time (official
                // derp.Admission Sources / HasNodeKey).
                Some(_) => {}
            }
        }
    }
    bad
}

impl Engine {
    pub(crate) async fn start_service_runtimes(self: &Arc<Self>) -> Result<(), CoreError> {
        // service/resolved/service.go Start: at most one
        // resolved service.
        if self
            .options
            .services
            .iter()
            .filter(|s| s.service_type == "resolved")
            .count()
            > 1
        {
            return Err(msg("multiple resolved service are not supported"));
        }
        for service in self.options.services.clone() {
            match service.service_type.as_str() {
                "api" => start_api(self, &service).await?,
                "resolved" => start_resolved(self, &service).await?,
                "ssm-api" => start_ssm_api(self, &service).await?,
                "derp" => start_derp(self, &service).await?,
                "hysteria-realm" => start_hysteria_realm(self, &service).await?,
                "oom-killer" => start_oom_killer(self, &service)?,
                "usbip-server" => start_usbip_server(self, &service).await?,
                "usbip-client" => start_usbip_client(self, &service).await?,
                "ccm" | "ocm" => start_credential_proxy(self, &service).await?,
                other => {
                    return Err(msg(format!("unknown service type: {other}")));
                }
            }
            self.log_tagged(
                LogLevel::Info,
                &self.service_log_tag(&service.tag),
                format!("service {}[{}] started", service.service_type, service.tag),
            );
        }
        Ok(())
    }

    /// Host/test hook: override a ccm/ocm upstream base URL
    /// (official upstreams are fixed https endpoints).
    pub fn set_credential_proxy_upstream(&self, tag: &str, base: &str) {
        self.service
            .credential_proxy_upstream
            .lock()
            .unwrap()
            .insert(tag.to_string(), base.to_string());
    }

    /// oom-killer pressure state (0 normal, 1 armed, 2 triggered).
    pub fn oom_pressure(&self) -> u8 {
        self.service.oom_state.pressure.load(Ordering::Relaxed)
    }

    /// Host: running under an Apple network extension
    /// (oomkiller policyModeNetworkExtension on iOS).
    pub fn set_under_network_extension(&self, enabled: bool) {
        self.service
            .oom_state
            .under_network_extension
            .store(enabled, Ordering::Relaxed);
    }

    /// Host: enable the OOM recorder at a base path
    /// (oomkiller.NewRecorder). A draft left by a previous
    /// run is promoted to oom_reports/<unix> first
    /// (PromoteDraft), then a fresh draft starts.
    pub fn set_oom_recorder_path(&self, base_path: &str) -> Result<(), CoreError> {
        let base = std::path::PathBuf::from(base_path);
        let draft = base.join("oom_draft");
        if draft.join("timeline.jsonl").exists() {
            let reports = base.join("oom_reports");
            std::fs::create_dir_all(&reports).map_err(|e| msg(format!("oom recorder: {e}")))?;
            let target = reports.join(unix_now().to_string());
            let _ = std::fs::rename(&draft, &target);
        }
        std::fs::create_dir_all(&draft).map_err(|e| msg(format!("oom recorder: {e}")))?;
        let metadata = serde_json::json!({
            "startedAt": unix_to_rfc3339(unix_now() as i64),
        });
        let _ = std::fs::write(
            draft.join("metadata.json"),
            serde_json::to_string_pretty(&metadata).unwrap_or_default(),
        );
        let recorder = Arc::new(OomRecorder {
            base_path: base,
            last_row: Mutex::new(None),
        });
        recorder.event(serde_json::json!({
            "t": "start",
            "at": unix_to_rfc3339(unix_now() as i64),
        }));
        *self.service.oom_state.recorder.lock().unwrap() = Some(recorder);
        Ok(())
    }

    /// Host: copy the current OOM draft into oom_reports
    /// (Recorder.WriteReport); returns the report directory.
    pub fn write_oom_report(&self) -> Result<String, CoreError> {
        let recorder = self.service.oom_state.recorder.lock().unwrap().clone();
        match recorder {
            Some(recorder) => recorder
                .write_report()
                .map(|path| path.to_string_lossy().into_owned()),
            None => Err(msg("oom recorder is not enabled")),
        }
    }

    pub fn started_at_unix(&self) -> u64 {
        self.started_at
    }
}
