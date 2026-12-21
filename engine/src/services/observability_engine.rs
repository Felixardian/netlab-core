// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn start_observability(&self) {
        let Some(options) = &self.options.experimental.observability else {
            return;
        };
        if !options.enabled {
            return;
        }
        let state = Arc::new(ObservabilityState::new(options));
        self.log_tagged(
            LogLevel::Info,
            "observability",
            format!(
                "observability started with {} recent connections in memory",
                state.recent_limit
            ),
        );
        *self.observability.lock().unwrap() = Some(state);
    }

    /// experimental.debug listen server (debug_http.go).
    pub(crate) async fn start_debug_http(self: &Arc<Self>) -> Result<(), CoreError> {
        let Some(debug) = &self.options.experimental.debug else {
            return Ok(());
        };
        // applyDebugOptions: Go runtime knobs have no Rust
        // equivalent; record them in the log instead of
        // pretending they took effect.
        let mut knobs = Vec::new();
        if let Some(value) = debug.gc_percent {
            knobs.push(format!("gc_percent={value}"));
        }
        if let Some(value) = debug.max_stack {
            knobs.push(format!("max_stack={value}"));
        }
        if let Some(value) = debug.max_threads {
            knobs.push(format!("max_threads={value}"));
        }
        if let Some(value) = debug.panic_on_fault {
            knobs.push(format!("panic_on_fault={value}"));
        }
        if let Some(value) = &debug.trace_back {
            knobs.push(format!("trace_back={value}"));
        }
        if let Some(value) = debug.memory_limit {
            knobs.push(format!("memory_limit={value}"));
        }
        if !knobs.is_empty() {
            self.log_tagged(
                LogLevel::Warn,
                "observability",
                format!(
                    "experimental.debug Go runtime options have no effect in this kernel: {}",
                    knobs.join(", ")
                ),
            );
        }
        let Some(listen) = &debug.listen else {
            return Ok(());
        };
        let listener = common::bind_tcp_listener_str(listen)
            .await
            .map_err(|e| msg(format!("listen debug HTTP server: {e}")))?;
        let addr = listener.local_addr()?;
        self.service_addrs
            .lock()
            .unwrap()
            .insert("debug".to_string(), addr);
        self.log_tagged(
            LogLevel::Info,
            "observability",
            format!("debug HTTP server listening at {addr}"),
        );
        let engine = self.clone();
        common::spawn_scoped(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let engine = engine.clone();
                common::spawn_scoped(async move {
                    engine.handle_debug_http(stream).await;
                });
            }
        });
        Ok(())
    }

    pub(crate) async fn handle_debug_http(self: &Arc<Self>, mut stream: TcpStream) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        let respond = |status: u16, content_type: &'static str, body: Vec<u8>| {
            let head = format!(
                "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status_text(status),
                body.len()
            );
            (head, body)
        };
        let (head, body) = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/debug/gc") => {
                tokio::task::spawn_blocking(free_os_memory);
                respond(204, "text/plain", Vec::new())
            }
            ("GET", "/debug/memory") => {
                // debug_http.go: heap/stack/idle formatted
                // memory strings, goroutines, rss. RSS is the
                // only real figure here; heap carries it.
                let rss = process_memory_bytes();
                let body = format!(
                    "{{\n  \"heap\": \"{}\",\n  \"stack\": \"{}\",\n  \"idle\": \"{}\",\n  \"goroutines\": {},\n  \"rss\": \"{}\"\n}}\n",
                    format_memory_bytes(rss),
                    format_memory_bytes(0),
                    format_memory_bytes(0),
                    process_thread_count(),
                    format_memory_bytes(rss),
                );
                respond(200, "application/json", body.into_bytes())
            }
            ("GET", "/debug/pprof") => {
                let head = "HTTP/1.1 301 Moved Permanently\r\nLocation: /debug/pprof/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string();
                (head, Vec::new())
            }
            ("GET", path) if path.starts_with("/debug/pprof/") => {
                let (status, content_type, body) =
                    pprof_response(path.trim_start_matches("/debug/pprof/"));
                respond(status, content_type, body)
            }
            _ => respond(
                404,
                "text/plain; charset=utf-8",
                b"404 page not found\n".to_vec(),
            ),
        };
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.flush().await;
    }
}
