//! Box instance orchestration (official: `box.go` Box):
//! owns the engine and drives lifecycle stages.

use common::CoreError;
use engine::Engine;
use option::Options;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

pub struct Instance {
    engine: Arc<Engine>,
}

impl Instance {
    pub fn new(options: Options) -> Self {
        Self {
            engine: Engine::new(options),
        }
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    /// Start providers, endpoints and mixed inbounds
    /// (official Start stages, simplified).
    pub async fn start(&self) -> Result<HashMap<String, SocketAddr>, CoreError> {
        self.engine.start_inbounds().await
    }
}
