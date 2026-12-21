//! Build-time version injection for clash_api /version.
//!
//! Release builds set SING_BOX_VERSION (e.g. the release tag);
//! otherwise the crate version is used. The value is exposed
//! to the engine crate as SING_BOX_BUILD_VERSION so no
//! official-baseline version string is hard-coded in source.

fn main() {
    println!("cargo:rerun-if-env-changed=SING_BOX_VERSION");
    let version = std::env::var("SING_BOX_VERSION")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=SING_BOX_BUILD_VERSION={version}");
}
