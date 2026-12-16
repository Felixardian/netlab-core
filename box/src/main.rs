//! Minimal CLI (official: `cmd/sing-box`): `check <config>`
//! validates a config file; `run` is not wired yet and says so.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("check") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: sing-box check <config.json>");
                return ExitCode::from(2);
            };
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("read {path}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match option::parse(&content) {
                Ok(_) => {
                    println!("ok");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("run") => {
            eprintln!("run: not wired yet (host embedding via Instance)");
            ExitCode::from(2)
        }
        _ => {
            eprintln!("usage: sing-box <check <config.json>|run>");
            ExitCode::from(2)
        }
    }
}
