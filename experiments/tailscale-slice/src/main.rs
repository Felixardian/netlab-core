//! CLI only. No endpoint, enrollment material file or host echo service.
use tailscale_slice::cleanup;
mod live;
mod observe;
mod safety;
use std::{env, process::ExitCode};
use tailscale_slice::{Result, offline, probe};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let mode = args.next();
    let live = match (mode.as_deref(), args.next()) {
        (None, None) => false,
        (Some(s), None) if s == "--mock" => false,
        (Some(s), None) if s == "--live" => true,
        _ => {
            eprintln!("usage: tailscale-slice [--mock|--live]");
            return ExitCode::from(2);
        }
    };
    if live {
        if cfg!(panic = "abort") {
            eprintln!("unwind-required FAIL");
            return ExitCode::FAILURE;
        }
        safety::install();
    }
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        eprintln!("runtime FAIL");
        return ExitCode::FAILURE;
    };
    let result = if live {
        let result = runtime.block_on(live::run());
        safety::mark(safety::Phase::RuntimeDrop);
        drop(runtime);
        safety::verdict(result)
    } else {
        runtime.block_on(offline())
    };
    match result {
        Ok(()) => {
            if live {
                eprintln!("live PASS");
            } else {
                println!(
                    "MOCK in-memory TCP + UDP passed; Device registration and tailnet skipped"
                );
            }
            ExitCode::SUCCESS
        }
        Err(stage) => {
            eprintln!("{stage} FAIL");
            ExitCode::FAILURE
        }
    }
}
