#![forbid(unsafe_code)]
//! GOD'S EYE v2.0 — Rust rewrite.
//!
//! Web fingerprinting & security analysis tool. For authorized security testing only.

pub mod app;
pub mod config;
pub mod core;
pub mod http;
pub mod modules;
pub mod net;
pub mod output;
pub mod scope;
pub mod util;

/// Crate version shown in reports, SARIF and the CLI banner.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
