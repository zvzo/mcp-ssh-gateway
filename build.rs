//! Embed the build version and commit into the binary.
//!
//! Release builds (tagged `v*`) keep `Cargo.toml`'s package version. Preview
//! builds from `main` set `SSH_MCP_BUILD_VERSION` (for example
//! `0.0.12-preview.42`) so the running binary identifies itself with a
//! monotonically increasing pre-release version and the updater can offer newer
//! `main` builds without touching `Cargo.toml`.
//!
//! Both release and preview builds receive `SSH_MCP_BUILD_COMMIT` (the commit
//! SHA) from CI. The updater uses it to recognise that a preview build and the
//! running binary come from the exact same commit, so a preview release created
//! for a commit that is already released (or already installed) is never
//! offered as an upgrade.

fn main() {
    println!("cargo:rerun-if-env-changed=SSH_MCP_BUILD_VERSION");
    let version = std::env::var("SSH_MCP_BUILD_VERSION")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=SSH_MCP_VERSION={version}");

    println!("cargo:rerun-if-env-changed=SSH_MCP_BUILD_COMMIT");
    let commit = std::env::var("SSH_MCP_BUILD_COMMIT")
        .ok()
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    println!("cargo:rustc-env=SSH_MCP_BUILD_COMMIT={commit}");
}
