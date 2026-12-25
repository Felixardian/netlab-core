// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl ServiceManager {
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
        // applyDebugOptions approximations (E13): the Go
        // runtime knobs have no Rust equivalent, so each
        // gets the closest real mechanism and the log
        // states the mapping instead of pretending
        // equivalence — memory_limit/gc_percent/max_threads
        // drive an RSS watchdog (malloc_trim, warnings),
        // max_stack sets RLIMIT_STACK, panic_on_fault /
        // trace_back drive the panic hook + RUST_BACKTRACE.
        let applied = apply_debug_knobs(self, debug);
        if !applied.is_empty() {
            self.log_tagged(
                LogLevel::Warn,
                "observability",
                format!(
                    "experimental.debug Go runtime options applied as approximations (not equivalent): {}",
                    applied.join("; ")
                ),
            );
        }
        let Some(listen) = &debug.listen else {
            return Ok(());
        };
        let listener = net::bind_tcp_listener_str(listen)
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
        runtime::spawn_scoped(async move {
            // Host keep-alive: former Arc<Engine> capture
            let _host_keepalive = engine.host();
            while let Ok((stream, _)) = listener.accept().await {
                let engine = engine.clone();
                runtime::spawn_scoped(async move {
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
                spawn_free_os_memory();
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
            (method, path) if path.starts_with("/debug/pprof/") => {
                let (status, content_type, body) = pprof_response(
                    method,
                    path.trim_start_matches("/debug/pprof/"),
                    &request.query,
                    &request.body,
                );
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

/// Apply the experimental.debug knobs as stated
/// approximations; returns one description per knob set.
fn apply_debug_knobs(engine: &Arc<ServiceManager>, debug: &common::DebugOptions) -> Vec<String> {
    let mut applied = Vec::new();
    if let Some(value) = &debug.trace_back {
        // debug.SetTraceback levels -> RUST_BACKTRACE.
        let level = match value.as_str() {
            "none" => "0",
            "single" => "1",
            _ => "full", // all/system/crash
        };
        std::env::set_var("RUST_BACKTRACE", level);
        if value == "crash" {
            install_panic_abort_hook();
        }
        applied.push(format!("trace_back={value} -> RUST_BACKTRACE={level}"));
    }
    if let Some(value) = debug.panic_on_fault {
        if value {
            install_panic_abort_hook();
        }
        applied.push(format!(
            "panic_on_fault={value} -> panic hook {} (faults are not panics here)",
            if value {
                "aborts after printing"
            } else {
                "left default"
            }
        ));
    }
    if let Some(value) = debug.max_stack {
        applied.push(format!("max_stack={value} -> {}", apply_max_stack(value)));
    }
    let memory_limit = debug.memory_limit.unwrap_or(0);
    let gc_percent = debug.gc_percent;
    let max_threads = debug.max_threads;
    if let Some(value) = debug.memory_limit {
        applied.push(format!(
            "memory_limit={value} -> watchdog trims allocator above {} bytes RSS (official soft limit is value/1.5; no GC to pace here)",
            value * 2 / 3
        ));
    }
    if let Some(value) = gc_percent {
        applied.push(format!(
            "gc_percent={value} -> watchdog trims allocator after {value}% RSS growth{}",
            if value <= 0 { " (disabled)" } else { "" }
        ));
    }
    if let Some(value) = max_threads {
        applied.push(format!(
            "max_threads={value} -> watchdog warns above {value} OS threads (cannot cap thread creation)"
        ));
    }
    if memory_limit > 0 || gc_percent.is_some_and(|v| v > 0) || max_threads.is_some() {
        let engine = engine.clone();
        runtime::spawn_scoped(async move {
            // Host keep-alive: former Arc<Engine> capture
            let _host_keepalive = engine.host();
            let soft_limit = memory_limit * 2 / 3;
            let mut baseline = process_memory_bytes();
            let mut last_warn = Instant::now() - Duration::from_secs(60);
            // Detail batch 6: idle backoff 1s -> 10s cap
            // (same shape/cap as the official oom-killer
            // timer) instead of a fixed 1s wakeup for the
            // process lifetime; a threshold hit resets to
            // 1s. Trade-off: worst-case detection latency
            // for a slow RSS climb rises to 10s, matching
            // the oom-killer's own steady cadence.
            let mut backoff =
                common::WakeBackoff::new(Duration::from_secs(1), Duration::from_secs(10));
            loop {
                tokio::time::sleep(backoff.next_idle()).await;
                let rss = process_memory_bytes();
                let over_limit = soft_limit > 0 && rss > soft_limit;
                let over_growth = gc_percent.is_some_and(|percent| {
                    percent > 0 && baseline > 0 && rss > baseline + baseline * percent as u64 / 100
                });
                if over_limit || over_growth {
                    backoff.reset();
                    // debug.FreeOSMemory analogue: the only
                    // lever a Rust allocator exposes.
                    spawn_free_os_memory();
                    baseline = process_memory_bytes();
                    if last_warn.elapsed() >= Duration::from_secs(60) {
                        last_warn = Instant::now();
                        engine.log_tagged(
                            LogLevel::Warn,
                            "observability",
                            format!(
                                "debug watchdog: RSS {rss} over {} threshold, returned free pages to OS",
                                if over_limit { "memory_limit" } else { "gc_percent growth" }
                            ),
                        );
                    }
                }
                if let Some(max) = max_threads {
                    let threads = process_thread_count();
                    if max > 0
                        && threads > max as u64
                        && last_warn.elapsed() >= Duration::from_secs(60)
                    {
                        last_warn = Instant::now();
                        engine.log_tagged(
                            LogLevel::Warn,
                            "observability",
                            format!("debug watchdog: {threads} OS threads over max_threads={max}"),
                        );
                    }
                }
            }
        });
    }
    applied
}

/// panic_on_fault / trace_back=crash approximation: print
/// the panic (with backtrace per RUST_BACKTRACE), then
/// abort instead of unwinding. Installed at most once.
fn install_panic_abort_hook() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            previous(info);
            std::process::abort();
        }));
    });
}

/// max_stack approximation: RLIMIT_STACK soft limit for
/// subsequently created threads (unix), floored at 1MiB
/// and capped by the hard limit. Returns what happened.
fn apply_max_stack(value: i64) -> String {
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Rlimit {
            cur: u64,
            max: u64,
        }
        extern "C" {
            fn getrlimit(resource: i32, limit: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, limit: *const Rlimit) -> i32;
        }
        #[cfg(target_os = "macos")]
        const RLIMIT_STACK: i32 = 4;
        #[cfg(not(target_os = "macos"))]
        const RLIMIT_STACK: i32 = 3;
        if value <= 0 {
            return "ignored (non-positive)".to_string();
        }
        let mut limit = Rlimit { cur: 0, max: 0 };
        // SAFETY: plain libc rlimit calls with a live struct.
        unsafe {
            if getrlimit(RLIMIT_STACK, &mut limit) != 0 {
                return "RLIMIT_STACK unavailable".to_string();
            }
            let want = (value as u64).max(1024 * 1024).min(limit.max);
            let new = Rlimit {
                cur: want,
                max: limit.max,
            };
            if setrlimit(RLIMIT_STACK, &new) == 0 {
                format!("RLIMIT_STACK soft limit {want} bytes for new threads")
            } else {
                "setrlimit(RLIMIT_STACK) failed".to_string()
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = value;
        "no RLIMIT_STACK on this platform, ignored".to_string()
    }
}
