//! Shared domain models for hosts, rules, approvals, tokens and database
//! datasources. Each submodule owns one bounded domain; all public types are
//! re-exported here so callers keep using `crate::models::*`.

mod approval;
mod command_preset;
mod datasource;
mod execution;
mod host;
mod rules;
mod token;

pub use approval::*;
pub use command_preset::*;
pub use datasource::*;
pub use execution::*;
pub use host::*;
pub use rules::*;
pub use token::*;

#[cfg(test)]
mod tests;
