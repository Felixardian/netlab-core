//! Build-time version injection for clash_api /version and
//! the observability build-info metric.
//!
//! Release builds set SING_BOX_VERSION (e.g. the release tag);
//! otherwise the crate version is used. The value is exposed
//! to the service crate as SING_BOX_BUILD_VERSION so no
//! official-baseline version string is hard-coded in source.
//!
//! SING_BOX_BUILD_RUSTC carries the `rustc --version` of the
//! compiler that built this binary: the observability
//! `go_version` label reports it explicitly (there is no Go
//! runtime in this build to take runtime.Version() from).

fn main() {
    println!("cargo:rerun-if-env-changed=SING_BOX_VERSION");
    println!("cargo:rerun-if-env-changed=RUSTC");
    let version = std::env::var("SING_BOX_VERSION")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=SING_BOX_BUILD_VERSION={version}");
    println!("cargo:rustc-env=SING_BOX_BUILD_RUSTC={}", rustc_version());
}

/// `rustc --version` reduced to the version token
/// ("rustc 1.85.0 (hash date)" -> "1.85.0"); "unknown" when
/// the compiler cannot be queried at build time.
fn rustc_version() -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let Ok(output) = std::process::Command::new(rustc).arg("--version").output() else {
        return "unknown".to_string();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .nth(1)
        .filter(|token| token.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or("unknown")
        .to_string()
}
