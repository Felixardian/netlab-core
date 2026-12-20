// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= compiled program =================

pub(crate) struct CompiledRule<T> {
    pub(crate) options: T,
    pub(crate) pattern: regex::Regex,
    pub(crate) match_: Option<CompiledMatch>,
    pub(crate) label: String,
}

pub(crate) struct CompiledMatch {
    pub(crate) children: Vec<CompiledMatch>,
    pub(crate) any: bool,
    pub(crate) subject: String,
    pub(crate) header: String,
    pub(crate) equals: Option<String>,
    pub(crate) regex: Option<regex::Regex>,
}

pub(crate) fn compile_match(m: &HttpMatch) -> Result<CompiledMatch, CoreError> {
    let compile_group = |group: &Option<Vec<HttpMatch>>| -> Result<Vec<CompiledMatch>, CoreError> {
        group
            .as_ref()
            .map(|items| items.iter().map(compile_match).collect())
            .transpose()
            .map(|v| v.unwrap_or_default())
    };
    Ok(CompiledMatch {
        children: if m.all.is_some() {
            compile_group(&m.all)?
        } else {
            compile_group(&m.any)?
        },
        any: m.any.is_some(),
        subject: m.subject.clone(),
        header: m.header.clone(),
        equals: m.equals.clone(),
        regex: m
            .regex
            .as_ref()
            .map(|pattern| compile_pattern(pattern))
            .transpose()?,
    })
}

pub(crate) fn compile_pattern(pattern: &str) -> Result<regex::Regex, CoreError> {
    regex::Regex::new(pattern).map_err(|e| msg(format!("regular expression processing: {e}")))
}

pub(crate) fn compile_rule<T>(
    options: T,
    match_: &RewriteMatch,
    kind: &str,
    index: usize,
) -> Result<CompiledRule<T>, CoreError> {
    let mut label = format!("{kind}[{index}]");
    if !match_.name.is_empty() {
        label = format!("{label} {}", match_.name);
    }
    let pattern = if match_.pattern.is_empty() {
        "(?s)^.*$"
    } else {
        &match_.pattern
    };
    Ok(CompiledRule {
        pattern: compile_pattern(pattern).map_err(|e| msg(format!("{label}: {e}")))?,
        match_: match_
            .match_
            .as_ref()
            .map(compile_match)
            .transpose()
            .map_err(|e| msg(format!("{label}: match: {e}")))?,
        options,
        label,
    })
}

pub(crate) struct Scope {
    pub(crate) ports: Vec<u16>,
    pub(crate) packages: Vec<String>,
}

impl Scope {
    pub(crate) fn new(ports: &[u16], packages: &[String]) -> Self {
        Self {
            ports: if ports.is_empty() {
                vec![80, 443, 8080, 8443]
            } else {
                ports.to_vec()
            },
            packages: packages.to_vec(),
        }
    }

    pub(crate) fn candidate(&self, port: u16, package: Option<&str>) -> bool {
        if !self.ports.contains(&port) {
            return false;
        }
        if self.packages.is_empty() {
            return true;
        }
        package.is_some_and(|name| self.packages.iter().any(|p| p == name))
    }
}

pub(crate) type QuicSessionKey = (String, std::net::IpAddr, u16, String, u16);

pub struct Processing {
    pub(crate) mitm: Option<MitmOptions>,
    pub(crate) mitm_hosts: Vec<MitmHost>,
    pub(crate) rewrite: Option<RewriteProgram>,
    pub(crate) scripts: Option<ScriptProgram>,
    pub(crate) ca: Mutex<Option<Arc<Authority>>>,
    pub(crate) store: Arc<Mutex<HashMap<String, String>>>,
    pub(crate) store_path: Mutex<Option<std::path::PathBuf>>,
    pub(crate) resources: Arc<ResourceStore>,
    pub(crate) notifications: Mutex<Vec<(String, String, String, String)>>,
    pub(crate) script_notifier: Mutex<Option<ScriptNotifier>>,
    pub(crate) compile_error: Option<String>,
    pub(crate) tls_opened: AtomicI64,
    pub(crate) tls_failed: AtomicI64,
    pub(crate) skipped: AtomicI64,
    pub(crate) parsed_requests: AtomicI64,
    pub(crate) blocked_quic: AtomicI64,
    pub(crate) quic_sessions:
        Mutex<HashMap<QuicSessionKey, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
}

pub(crate) struct RewriteProgram {
    pub(crate) scope: Scope,
    pub(crate) request_limit: i64,
    pub(crate) response_limit: i64,
    pub(crate) headers: Vec<(CompiledRule<HeaderRewrite>, Option<regex::Regex>)>,
    pub(crate) urls: Vec<CompiledRule<UrlRewrite>>,
    pub(crate) remote: Vec<CompiledRule<MapRemote>>,
    pub(crate) bodies: Vec<(CompiledRule<BodyRewrite>, BodyRule)>,
    pub(crate) local: Vec<(CompiledRule<MapLocal>, LocalData)>,
    pub(crate) count: usize,
}

pub(crate) enum BodyRule {
    Regex(regex::Regex),
    Jq(JqRule),
}

/// Compiled jq filter (`rewrite_json.go` gojq equivalent on
/// jaq). A filter that fails to compile does not invalidate the
/// profile: the rule is skipped at runtime with a note, exactly
/// like SBR's warning path.
pub(crate) enum JqRule {
    Ready(Arc<JqFilter>),
    Invalid(String),
}

pub(crate) type JqFilter = jaq_core::Filter<jaq_core::data::JustLut<jaq_json::Val>>;

pub(crate) fn compile_jq(filter: &str) -> JqRule {
    use jaq_core::load::{Arena, File, Loader};
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let loader = Loader::new(defs);
    let arena = Arena::default();
    let modules = match loader.load(
        &arena,
        File {
            path: (),
            code: filter,
        },
    ) {
        Ok(modules) => modules,
        Err(errors) => return JqRule::Invalid(format!("{errors:?}")),
    };
    match jaq_core::Compiler::default()
        .with_funs(funs)
        .compile(modules)
    {
        Ok(filter) => JqRule::Ready(Arc::new(filter)),
        Err(errors) => JqRule::Invalid(format!("{errors:?}")),
    }
}

/// `rewrite_json.go` run: exactly one JSON input value, outputs
/// joined by newlines, zero outputs keep the original body,
/// object keys sorted.
pub(crate) fn run_jq(rule: &JqRule, body: &[u8], limit: i64) -> Result<Option<Vec<u8>>, CoreError> {
    let filter = match rule {
        JqRule::Ready(filter) => filter,
        JqRule::Invalid(error) => return Err(msg(format!("jq compile: {error}"))),
    };
    let input = jaq_json::read::parse_single(body)
        .map_err(|e| msg(format!("jq input is not a single JSON value: {e:?}")))?;
    let ctx = jaq_core::Ctx::<jaq_core::data::JustLut<jaq_json::Val>>::new(
        &filter.lut,
        jaq_core::Vars::new([]),
    );
    let mut outputs: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    for item in filter.id.run((ctx, input)) {
        match item {
            Ok(value) => {
                let mut text = Vec::new();
                let pp = jaq_json::write::Pp {
                    indent: None,
                    sort_keys: true,
                    ..Default::default()
                };
                jaq_json::write::write(&mut text, &pp, 0, &value)
                    .map_err(|e| msg(format!("jq output: {e}")))?;
                total += text.len() + 1;
                if exceeds_limit(total, limit) || total > DECODE_LIMIT {
                    return Err(msg("jq output exceeds max body bytes"));
                }
                outputs.push(text);
            }
            Err(exn) => {
                let exn = match exn.get_halt() {
                    Ok(_) => break,
                    Err(exn) => exn,
                };
                let error = match exn.get_err() {
                    Ok(error) => error.to_string(),
                    Err(_) => "jq halt".to_string(),
                };
                return Err(msg(format!("jq runtime: {error}")));
            }
        }
    }
    if outputs.is_empty() {
        return Ok(None);
    }
    Ok(Some(outputs.join(&b'\n')))
}

pub(crate) struct ScriptProgram {
    pub(crate) scope: Scope,
    #[allow(dead_code)]
    pub(crate) limit: i64,
    pub(crate) http: Vec<CompiledRule<HttpScript>>,
    pub(crate) stream: Vec<CompiledStream>,
    pub(crate) cron: Vec<option::CronScript>,
    pub(crate) event: Vec<option::EventScript>,
    pub(crate) generic: Vec<GenericScript>,
    pub(crate) resources: HashMap<String, RewriteResource>,
}

impl Processing {
    pub fn new(options: &option::Options) -> Arc<Self> {
        let exp = &options.experimental;
        let mut problems: Vec<String> = Vec::new();
        let mitm = exp.mitm.clone().filter(|m| m.active());
        let mut mitm_hosts = Vec::new();
        if let Some(mitm) = &mitm {
            for host in &mitm.hosts {
                match parse_mitm_host(host) {
                    Ok(parsed) => mitm_hosts.push(parsed),
                    Err(e) => problems.push(e.to_string()),
                }
            }
        }
        let rewrite = match exp.http_rewrite.clone().filter(|r| r.enabled) {
            Some(config) => match compile_rewrite(&config) {
                Ok(program) => Some(program),
                Err(e) => {
                    problems.push(e.to_string());
                    None
                }
            },
            None => None,
        };
        let scripts = match exp.scripts.clone().filter(|s| s.enabled) {
            Some(config) => match compile_scripts(&config) {
                Ok(program) => Some(program),
                Err(e) => {
                    problems.push(e.to_string());
                    None
                }
            },
            None => None,
        };
        Arc::new(Self {
            mitm,
            mitm_hosts,
            rewrite,
            scripts,
            ca: Mutex::new(None),
            store: Arc::new(Mutex::new(HashMap::new())),
            store_path: Mutex::new(None),
            resources: Arc::new(ResourceStore::default()),
            notifications: Mutex::new(Vec::new()),
            script_notifier: Mutex::new(None),
            compile_error: if problems.is_empty() {
                None
            } else {
                Some(problems.join("; "))
            },
            tls_opened: AtomicI64::new(0),
            tls_failed: AtomicI64::new(0),
            skipped: AtomicI64::new(0),
            parsed_requests: AtomicI64::new(0),
            blocked_quic: AtomicI64::new(0),
            quic_sessions: Mutex::new(HashMap::new()),
        })
    }

    pub fn active(&self) -> bool {
        self.mitm.is_some() || self.rewrite.is_some() || self.scripts.is_some()
    }

    /// Candidate check before the inbound replies success:
    /// MitM ports/hosts or rewrite/script scope ports.
    pub fn wants_tcp(&self, target: &Target) -> bool {
        if let Some(mitm) = &self.mitm {
            let ports_ok = mitm.ports.is_empty() || mitm.ports.contains(&target.port);
            if ports_ok {
                return true;
            }
        }
        if let Some(rewrite) = &self.rewrite {
            if rewrite.scope.candidate(target.port, None) {
                return true;
            }
        }
        if let Some(scripts) = &self.scripts {
            if scripts.scope.candidate(target.port, None) {
                return true;
            }
        }
        false
    }

    pub fn set_ca(&self, authority: Authority) {
        *self.ca.lock().unwrap() = Some(Arc::new(authority));
    }

    pub fn ca(&self) -> Option<Arc<Authority>> {
        self.ca.lock().unwrap().clone()
    }

    /// Script persistent-store directory
    /// (`processing_manager.go` PrepareProcessing directory).
    pub fn set_store_directory(&self, directory: &str) -> Result<(), CoreError> {
        std::fs::create_dir_all(directory)?;
        let path = std::path::Path::new(directory).join("script-storage.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&text) {
                *self.store.lock().unwrap() = map;
            }
        }
        *self.store_path.lock().unwrap() = Some(path);
        // The processing directory doubles as the profile root
        // for local resources and the remote-resource disk cache
        // (SBR has a separate profile directory; deviation noted
        // in the module docs).
        *self.resources.dir.lock().unwrap() = Some(std::path::PathBuf::from(directory));
        Ok(())
    }

    pub(crate) fn store_flush(&self) {
        if let Some(path) = self.store_path.lock().unwrap().clone() {
            if let Ok(text) = serde_json::to_string(&*self.store.lock().unwrap()) {
                let _ = std::fs::write(path, text);
            }
        }
    }

    pub fn take_notifications(&self) -> Vec<Notification> {
        std::mem::take(&mut *self.notifications.lock().unwrap())
    }

    /// `ui_processing.go` SetUIScriptNotificationHandler: script
    /// `$notification.post()` calls are pushed to the host as they
    /// happen (and still queued for `take_notifications`).
    pub fn set_script_notifier(&self, notifier: Option<ScriptNotifier>) {
        *self.script_notifier.lock().unwrap() = notifier;
    }

    /// `manager.go` Status / `ui_capture.go` ReadUICaptureStatus.
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "backend": if self.mitm.is_some() { "MITM" } else { "HTTP" },
            "active": false,
            "rewriteActive": self.rewrite.is_some(),
            "rewriteRules": self.rewrite.as_ref().map_or(0, |r| r.count),
            "mitmActive": self.mitm.is_some(),
            "scriptsActive": self.scripts.is_some(),
            "scriptRules": self.scripts.as_ref().map_or(0, |s| s.http.len()),
            "streamRules": self.scripts.as_ref().map_or(0, |s| s.stream.len()),
            "cronJobs": self.scripts.as_ref().map_or(0, |s| s.cron.len()),
            "eventJobs": self.scripts.as_ref().map_or(0, |s| s.event.len()),
            "genericJobs": self.scripts.as_ref().map_or(0, |s| s.generic.len()),
            "connections": 0,
            "skipped": self.skipped.load(Ordering::Relaxed),
            "tlsOpened": self.tls_opened.load(Ordering::Relaxed),
            "tlsFailed": self.tls_failed.load(Ordering::Relaxed),
            "tlsNoRequest": 0,
            "blockedQUIC": self.blocked_quic.load(Ordering::Relaxed),
            "plaintextConnections": 0,
            "plaintextBytes": 0,
            "parsedRequests": self.parsed_requests.load(Ordering::Relaxed),
        })
    }

    pub(crate) fn mitm_candidate(&self, target: &Target) -> bool {
        let Some(mitm) = &self.mitm else {
            return false;
        };
        if !mitm.ports.is_empty() && !mitm.ports.contains(&target.port) {
            return false;
        }
        if mitm.packages.is_empty() {
            return true;
        }
        target
            .meta
            .package_name
            .as_ref()
            .is_some_and(|name| mitm.packages.contains(name))
    }

    pub(crate) fn mitm_matches(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        if !option::valid_host(&option::normalize_host(host)) {
            return false;
        }
        for rule in &self.mitm_hosts {
            if rule.matches(host, port, sniffed_sni) {
                return !rule.exclude;
            }
        }
        false
    }

    pub(crate) fn http_candidate(&self, target: &Target) -> bool {
        let package = target.meta.package_name.as_deref();
        self.rewrite
            .as_ref()
            .is_some_and(|r| r.scope.candidate(target.port, package))
            || self
                .scripts
                .as_ref()
                .is_some_and(|s| s.scope.candidate(target.port, package))
    }
}
