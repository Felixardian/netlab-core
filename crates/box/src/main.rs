//! CLI entry (official: `cmd/sing-box/main.go`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(feature = "with_tailscale")]
    if let Some(code) = endpoint::tailscale::tsnet_cli_entry(&args) {
        return code;
    }
    singbox::cli::main_entry(args)
}
