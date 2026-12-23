#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::*;

impl ServiceInner {
    /// Engine for snapshots and pre-start selection. A
    /// preview engine is built on first use so groups/
    /// outbounds/status work while stopped, but it must
    /// not probe the host (local_dns_raw) or otherwise act
    /// like a started service (E18): local-DNS installation
    /// is deferred to start, which rebuilds the engine.
    pub(crate) fn ensure_engine(&mut self) -> Result<Arc<Engine>, String> {
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        self.build_engine(true)
    }

    /// Engine for start: a preview engine is dropped and
    /// rebuilt (carrying clash mode and selector choices
    /// over), so the running generation gets fresh hooks,
    /// a fresh host gate, and the local-DNS probe exactly
    /// once at start.
    pub(crate) fn ensure_engine_for_start(&mut self) -> Result<Arc<Engine>, String> {
        if self.engine_preview {
            if let Some(preview) = self.engine.take() {
                let mode = preview.clash_mode();
                let selections: Vec<(String, String)> = preview
                    .groups_info()
                    .into_iter()
                    .filter_map(|group| group.selected.map(|member| (group.tag, member)))
                    .collect();
                if let Some(gate) = &self.host_gate {
                    gate.close();
                }
                drop(preview);
                let engine = self.build_engine(false)?;
                if engine.clash_mode() != mode {
                    engine.set_clash_mode(&mode);
                }
                for (group, member) in selections {
                    let _ = engine.select(&group, &member);
                }
                return Ok(engine);
            }
        }
        if let Some(engine) = &self.engine {
            return Ok(engine.clone());
        }
        self.build_engine(false)
    }

    pub(super) fn build_engine(&mut self, preview: bool) -> Result<Arc<Engine>, String> {
        let options = option::parse(&self.config).map_err(|e| e.to_string())?;
        let engine = Engine::new(options);
        // libbox host: a platform interface is present, so
        // clash API /restart stays unmounted (clashapi
        // server.go PlatformInterface check).
        engine.set_platform_host(true);
        // The hub log surface (events.log / service.logs /
        // clearLogs) reads the observable ring; without a
        // clash_api controller it would stay empty (E23).
        engine.logger().set_observable(true);
        // Fresh host-callback gate for this engine
        // generation (E7); stop closes it after teardown.
        let gate = HostGate::new();
        self.host_gate = Some(gate.clone());
        self.install_hooks(&engine, &gate);
        if !preview {
            self.install_local_dns(&engine, &gate);
        }
        engine.set_host_environment(self.host_environment.clone());
        self.engine = Some(engine.clone());
        self.engine_preview = preview;
        Ok(engine)
    }
}
