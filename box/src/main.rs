//! CLI entry (official: `cmd/sing-box/main.go`).

use std::process::ExitCode;

fn main() -> ExitCode {
    singbox::cli::main_entry(std::env::args().skip(1).collect())
}
