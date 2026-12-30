//! Network namespace orchestration (official: box.go
//! construction + StartStateInitialize). Phase 3h: the
//! platform operations (holder spawn/setup, stat checks,
//! ResolvePath publication) live in `platform::netns`;
//! what remains here is engine lifecycle orchestration —
//! construction-error storage surfaced by `check`/start,
//! the Initialize-stage start latch, the holder registry
//! and the created-namespace log lines. The engine
//! constructor is infallible, so a construction error is
//! stored and returned by `check` / the first start,
//! exactly where box.New's error surfaces upstream.

use crate::Engine;
use common::{msg, CoreError, LogLevel};

impl Engine {
    /// box.New construction errors, if any, all listed at
    /// once. `check` / config.check and start surface them
    /// before anything runs (D-02): netns manager, logger and
    /// certificate-store construction (stored because
    /// Engine::new is infallible), inbound constructors
    /// (tls.enabled required and friends), unimplemented
    /// services/experimental sections and certificate
    /// providers (reF1nd service constructors, C4), and the
    /// default http client resolution. Binding, certificate
    /// file loading, provider issuance and endpoint
    /// construction stay start-time.
    pub fn construction_error(&self) -> Option<String> {
        let mut problems = Vec::new();
        if let Some(error) = self.platform.netns_error.lock().unwrap().clone() {
            problems.push(error);
        }
        if let Some(error) = self.logger_error.lock().unwrap().clone() {
            problems.push(error);
        }
        if let Some(error) = self.cert_store_error.lock().unwrap().clone() {
            problems.push(error);
        }
        problems.extend(self.inbound_construction_problems());
        problems.extend(self.outbound_ech_problems());
        for (index, outbound) in self.options.outbounds.iter().enumerate() {
            // common/dialer/{dialer,default}.go: only NewDefault applies
            // the socket mark. A detour builds a different dialer.
            if !cfg!(any(target_os = "linux", target_os = "android"))
                && outbound.dialer.routing_mark != 0
                && outbound.kind.detour().is_none()
            {
                problems.push(format!(
                    "initialize outbound[{index}]: `routing_mark` is only supported on Linux"
                ));
            }
            // protocol/shadowsocks/outbound.go creates SIP003 transports
            // at construction, before any selector can dial a member.
            if let common::OutboundKind::Shadowsocks {
                plugin,
                plugin_opts,
                ..
            } = &outbound.kind
            {
                if !plugin.is_empty() {
                    if let Err(error) = transport::sip003::validate_plugin(plugin, plugin_opts) {
                        problems.push(format!(
                            "initialize outbound[{index}] shadowsocks[{}]: {error}",
                            outbound.tag
                        ));
                    }
                }
            }
            if let Some(params) = proto::outbound::tor::TorParams::from_kind(&outbound.kind) {
                if let Err(error) =
                    proto::outbound::tor::validate_with_dialer(&params, &outbound.dialer)
                {
                    problems.push(format!(
                        "initialize outbound[{index}] tor[{}]: {error}",
                        outbound.tag
                    ));
                }
            }
        }
        problems.extend(self.service.unimplemented_services());
        if let Err(error) = self.start_http_client_manager() {
            problems.push(error.to_string());
        }
        if let Some(error) = self.outbound_dependency_error() {
            problems.push(error);
        }
        (!problems.is_empty()).then(|| problems.join("; "))
    }

    /// Holder command for unshare namespaces
    /// (box.Options.NetworkNamespaceHolderArgs; only
    /// `sing-box run` supplies it: [/proc/self/exe, netns-holder]).
    pub fn set_netns_holder_args(&self, args: Vec<String>) {
        *self.platform.netns_holder_args.lock().unwrap() = args;
    }

    /// Manager Start at the Initialize stage
    /// (manager_linux.go Start).
    pub(crate) fn start_network_namespaces(&self) -> Result<(), CoreError> {
        {
            let mut started = self.platform.netns_started.lock().unwrap();
            if *started {
                return Ok(());
            }
            *started = true;
        }
        let result = self.start_network_namespaces_inner();
        if result.is_err() {
            *self.platform.netns_started.lock().unwrap() = false;
        }
        result
    }

    fn start_network_namespaces_inner(&self) -> Result<(), CoreError> {
        if let Some(error) = self.construction_error() {
            return Err(msg(error));
        }
        for namespace in &self.options.network_namespaces {
            match namespace.ns_type.as_str() {
                "default" => {
                    platform::netns::check_default_namespace(
                        &namespace.tag,
                        namespace.path.as_deref().unwrap_or_default(),
                    )?;
                }
                "unshare" => self.start_unshare_namespace(namespace)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn start_unshare_namespace(
        &self,
        namespace: &option::NetworkNamespace,
    ) -> Result<(), CoreError> {
        let tag = &namespace.tag;
        let holder_args = self.platform.netns_holder_args.lock().unwrap().clone();
        let (pid, owns_user_namespace) = platform::netns::start_unshare_namespace(
            tag,
            &holder_args,
            namespace.pid_file.as_deref(),
            |holder| {
                self.platform.netns_holders.lock().unwrap().push(holder);
            },
        )?;
        self.log_tagged(
            LogLevel::Info,
            "netns",
            format!("created network namespace[{tag}], holder pid: {pid}"),
        );
        if owns_user_namespace {
            self.log_tagged(
                LogLevel::Info,
                "netns",
                format!(
                    "enter network namespace[{tag}] with: nsenter -U --preserve-credentials -n -t {pid}"
                ),
            );
        } else {
            self.log_tagged(
                LogLevel::Info,
                "netns",
                format!("enter network namespace[{tag}] with: nsenter -n -t {pid}"),
            );
        }
        Ok(())
    }
}
