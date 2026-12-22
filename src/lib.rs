//! SSH MCP Gateway: a secure, auditable SSH gateway for MCP clients.

pub mod api;
pub mod audit;
pub mod crypto;
pub mod db;
pub mod dbconn;
pub mod sqlguard;
pub mod gateway;
pub mod mcp;
pub mod models;
pub mod netaccess;
pub mod policy;
pub mod server;
pub mod ssh;
pub mod ui;
pub mod update;
