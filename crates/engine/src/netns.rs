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
    /// box.New construction error (netns manager), if any.
    /// `check` and start surface it before anything runs.
    pub fn construction_error(&self) -> Option<String> {
        if let Some(error) = self.platform.netns_error.lock().unwrap().clone() {
            return Some(error);
        }
        // Certificate providers validate at construction
        // (reF1nd service constructors); `check` builds the
        // box, so surface those errors here too (C4).
        let problems = service::cert_provider::provider_problems(&self.options);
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
