//! Shared, read-only network inspection functionality for DexInspector.
//!
//! This crate exposes structured network snapshots and kernel-backed route
//! lookups. It contains no terminal UI or GTK dependencies.

#![forbid(unsafe_code)]

mod discovery;

/// Public data models returned by the inspection API.
pub mod model;

pub use discovery::{explain_route, inspect};
