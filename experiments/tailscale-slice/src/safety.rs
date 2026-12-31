//! Live CLI only. An actor may panic without failing Device::shutdown.
//! Never format PanicHookInfo, its payload, absolute paths or thread names.
use futures_util::FutureExt;
use std::{
    io::{self, Write},
    panic::{self, AssertUnwindSafe},
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

static PHASE: AtomicUsize = AtomicUsize::new(0);
const PHASES: [&str; 6] = [
    "probe",
    "shutdown",
    "drain",
    "expire",
    "witness",
    "runtime-drop",
];
const SITES: [&str; 5] = ["kameo:186", "kameo:308", "kameo:305", "cleanup", "other"];
// Preserve the first unknown location per phase as an allowlisted source index
// plus a bounded line number. Never store a path, payload or backtrace.
const SOURCES: &[&str] = &[
    "unlisted",
    "ts_runtime-0.8.1/src/path_discoverer.rs",
    "ts_runtime-0.8.1/src/task.rs",
    "ts_runtime-0.8.1/src/direct.rs",
    "ts_runtime-0.8.1/src/dataplane.rs",
    "ts_runtime-0.8.1/src/control_runner.rs",
    "ts_runtime-0.8.1/src/netmon.rs",
    "ts_runtime-0.8.1/src/registry.rs",
    "ts_runtime-0.8.1/src/env.rs",
    "ts_runtime-0.8.1/src/multiderp/mod.rs",
    "ts_runtime-0.8.1/src/multiderp/uniderp.rs",
    "kameo-0.21.1/src/error.rs",
    "kameo-0.21.1/src/actor/spawn.rs",
    "kameo-0.21.1/src/actor/kind.rs",
    "kameo-0.21.1/src/registry.rs",
    "kameo-0.21.1/src/supervision.rs",
    "kameo-0.21.1/src/reply.rs",
    "kameo-0.21.1/src/request/ask.rs",
    "kameo-0.21.1/src/actor/actor_ref.rs",
    "ts_tunnel-0.8.1/src/ids.rs",
    "ts_time-0.8.1/src/lib.rs",
    "ts_control_noise-0.8.1/src/framed_io.rs",
    "ts_runtime-0.8.1/src/peer_tracker.rs",
    "ts_runtime-0.8.1/src/stunner.rs",
    "ts_dataplane-0.8.1/src/async_tokio.rs",
    "ts_derp-0.8.1/src/dial.rs",
    "ts_derp-0.8.1/src/client.rs",
    "ts_runtime-0.8.1/src/retained_bus.rs",
    "ts_runtime-0.8.1/src/netstack_actor.rs",
    "src/observe.rs",
    "src/probe.rs",
    "ts_runtime-0.8.1/src/disco.rs",
    "ts_runtime-0.8.1/src/derp_latency.rs",
    "ts_http_util-0.8.1/src/http1.rs",
    "ts_http_util-0.8.1/src/http2.rs",
    "src/runtime/task/error.rs",
    "src/runtime/task/harness.rs",
    "src/runtime/context/runtime.rs",
    "src/runtime/blocking/shutdown.rs",
    "src/runtime/io/driver.rs",
    "src/sync/oneshot.rs",
    "src/sync/mpsc/chan.rs",
    "src/sync/mpsc/bounded.rs",
    "src/time/sleep.rs",
    "src/live.rs",
    "src/main.rs",
];
static FIRST_OTHER: [AtomicUsize; PHASES.len()] = [const { AtomicUsize::new(0) }; PHASES.len()];

fn source_code(path: &str, line: u32) -> usize {
    let index = SOURCES
        .iter()
        .skip(1)
        .position(|name| path.ends_with(name))
        .map_or(0, |i| i + 1);
    (index << 16) | line.min(u16::MAX as u32) as usize
}

static PANICS: [[AtomicUsize; SITES.len()]; PHASES.len()] =
    [const { [const { AtomicUsize::new(0) }; SITES.len()] }; PHASES.len()];

#[derive(Clone, Copy)]
pub enum Phase {
    Probe,
    Shutdown,
    Drain,
    Expire,
    Witness,
    RuntimeDrop,
}
pub fn mark(phase: Phase) {
    PHASE.store(phase as usize, SeqCst);
}

fn site(path: &str, line: u32) -> usize {
    if path.ends_with("kameo-0.21.1/src/error.rs") {
        match line {
            186 => 0,
            308 => 1,
            305 => 2,
            _ => 4,
        }
    } else if path.ends_with("src/cleanup.rs") {
        3
    } else {
        4
    }
}

pub fn install() {
    mark(Phase::Probe);
    panic::set_hook(Box::new(|info| {
        let index = info.location().map_or(4, |p| site(p.file(), p.line()));
        // No formatting or lock acquisition in the panic hook.
        let phase = PHASE.load(SeqCst);
        if index == 4
            && let Some(loc) = info.location()
        {
            let code = source_code(loc.file(), loc.line());
            let _ = FIRST_OTHER[phase].compare_exchange(0, code, SeqCst, SeqCst);
        }
        PANICS[phase][index].fetch_add(1, SeqCst);
    }));
}

// An unwind must not skip the next cleanup. Do not poll the failed future again.
pub async fn guarded<T>(future: impl Future<Output = T>) -> crate::Result<T> {
    AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .map_err(|_| "task-panic")
}

pub fn verdict(result: crate::Result) -> crate::Result {
    let mut failed = false;
    for (phase, counts) in PHASES.iter().zip(&PANICS) {
        for (site, counter) in SITES.iter().zip(counts) {
            let count = counter.load(SeqCst);
            if count != 0 {
                failed = true;
                let _ = writeln!(
                    io::stderr().lock(),
                    "panic FAIL {phase} {site} count={count}"
                );
            }
        }
    }
    for (phase, first) in PHASES.iter().zip(&FIRST_OTHER) {
        let code = first.load(SeqCst);
        if code != 0 {
            let source = SOURCES[code >> 16];
            let line = code & 0xffff;
            let _ = writeln!(io::stderr().lock(), "first-other {phase} {source} {line}");
        }
    }
    if failed {
        Err("panic-observed")
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_is_classified_without_exporting_paths() {
        assert_eq!(site("cache/kameo-0.21.1/src/error.rs", 186), 0);
        assert_eq!(site("cache/kameo-0.21.1/src/error.rs", 308), 1);
        assert_eq!(site("cache/kameo-0.21.1/src/error.rs", 305), 2);
        assert_eq!(site("src/cleanup.rs", 1), 3);
        assert_eq!(site("unrecognized", 186), 4);
    }
    #[test]
    fn anonymous_locations_do_not_export_unlisted_names() {
        let code = source_code("private/ts_runtime-0.8.1/src/task.rs", 130);
        assert_eq!(SOURCES[code >> 16], "ts_runtime-0.8.1/src/task.rs");
        assert_eq!(code & 0xffff, 130);
        for name in [
            "kameo-0.21.1/src/actor/kind.rs",
            "kameo-0.21.1/src/actor/spawn.rs",
            "ts_derp-0.8.1/src/client.rs",
            "src/probe.rs",
        ] {
            assert_eq!(SOURCES[source_code(name, 1) >> 16], name);
        }
        assert_eq!(source_code("private/unrecognized.rs", u32::MAX), 65535);
    }
    #[test]
    fn caught_worker_panic_invalidates_success() {
        // Isolate the process-global hook from concurrent tests.
        if std::env::var_os("SLICE_TEST_WORKER").is_some() {
            install();
            let rt = tokio::runtime::Runtime::new().unwrap();
            mark(Phase::Shutdown);
            rt.block_on(async {
                let job = tokio::spawn(async { panic!("private-payload") });
                assert!(job.await.unwrap_err().is_panic());
            });
            drop(rt);
            assert_eq!(verdict(Ok(())), Err("panic-observed"));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "safety::tests::caught_worker_panic_invalidates_success",
                "--nocapture",
            ])
            .env_remove(concat!("TS_", "AUTH", "_", "KEY"))
            .env("SLICE_TEST_WORKER", "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(
            text.starts_with("panic FAIL shutdown other count=1\nfirst-other shutdown unlisted ")
        );
        assert_eq!(text.lines().count(), 2);
        assert!(!text.contains("safety.rs"));
        assert!(!text.contains("private-payload"));
    }
}
