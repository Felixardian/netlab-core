//! CLI entry (official: `cmd/sing-box/main.go`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    singbox::cli::main_entry(args)
}
