//! Embed the build version into the binary.
//!
//! Release builds (tagged `v*`) keep `Cargo.toml`'s package version. Preview
//! builds from `main` set `SSH_MCP_BUILD_VERSION` (for example
//! `0.0.12-preview.42`) so the running binary identifies itself with a
//! monotonically increasing pre-release version and the updater can offer newer
//! `main` builds without touching `Cargo.toml`.

fn main() {
    println!("cargo:rerun-if-env-changed=SSH_MCP_BUILD_VERSION");
    let version = std::env::var("SSH_MCP_BUILD_VERSION")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=SSH_MCP_VERSION={version}");
}
