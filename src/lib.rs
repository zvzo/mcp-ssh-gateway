//! SSH MCP Gateway: a secure, auditable SSH gateway for MCP clients.
//!
//! # Layering
//!
//! The crate is organised in three broad layers with a one-way dependency
//! direction (interfaces -> services -> domain/persistence):
//!
//! 1. **Domain & persistence**: `models`, `crypto`, `audit`, `db`, `policy`,
//!    `sqlguard`. Pure data types, validation, rule evaluation and storage;
//!    no HTTP or presentation dependencies.
//! 2. **Runtime services**: `ssh`, `dbconn`, `gateway`. Connection pools,
//!    approval workflow, shared `AppState`, and the self-update adapter
//!    (`gateway::updater`). They do not know about the embedded web UI or
//!    HTTP routes.
//! 3. **Interfaces**: `http` (shared middleware/extractors), `api` (REST
//!    contract consumed by the web UI or any native client), `mcp` (MCP
//!    protocol, tools and transports), `ui` (embedded static assets), `lan`
//!    (LAN MCP listener) and `server` (primary HTTP server wiring).
//!
//! The web UI is only a client of the REST API (`ui` serves static files);
//! replacing it with a native client only requires implementing the same
//! `/api/*` contract. Adding MCP capabilities only touches
//! `mcp::tools` (tool specification, schema and handler).

/// Product identifier reported by `/healthz` and MCP `serverInfo`.
pub const APP_NAME: &str = "ssh-mcp-gateway";
/// Running binary version (Cargo package version, or the preview build
/// override injected by `build.rs`).
pub const APP_VERSION: &str = env!("SSH_MCP_VERSION");

// Domain & persistence
pub mod audit;
pub mod crypto;
pub mod db;
pub mod models;
pub mod netaccess;
pub mod policy;
pub mod sqlguard;

// Runtime services
pub mod dbconn;
pub mod gateway;
pub mod ssh;

// Interfaces & entry points
pub mod api;
pub mod http;
pub mod lan;
pub mod mcp;
pub mod server;
pub mod ui;
