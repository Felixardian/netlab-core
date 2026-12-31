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
        PANICS[PHASE.load(SeqCst)][index].fetch_add(1, SeqCst);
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
            .env_remove("TS_AUTH_KEY")
            .env("SLICE_TEST_WORKER", "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stderr).unwrap();
        assert_eq!(text.trim(), "panic FAIL shutdown other count=1");
        assert!(!text.contains("private-payload"));
    }
}
