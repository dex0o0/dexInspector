//! Stable, frontend-neutral contracts for the interactive inspection core.
//!
//! The facade preserves the original public API paths while implementation
//! details live in focused modules.

mod cancellation;
mod collection;
mod errors;
mod events;
mod request;
mod snapshot;

pub use cancellation::CancellationToken;
pub use collection::{
    CollectionIssue, CollectionIssueSeverity, CollectorResult, CollectorState, Evidence,
    EvidenceSource,
};
pub use errors::InspectionError;
pub use events::{InspectionEvent, InspectionOutcome, InspectionResult};
pub use request::{
    CollectorId, CollectorSelection, InspectionRequest, RequestValidationError, RouteQuery,
    RouteQueryResult, RouteQueryValidationError,
};
pub use snapshot::{
    RunId, Snapshot, SnapshotMetadata, SnapshotScope, SnapshotValidationError,
};

// Retain access to these helpers for the original colocated unit tests while
// keeping them outside the public API.
pub(super) use request::valid_interface_name;
pub(super) use snapshot::is_valid_interface_filter;

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const REPORT_SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_COLLECTOR_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

pub(super) const MIN_TIMEOUT_MS: u64 = 100;
pub(super) const MAX_COLLECTOR_TIMEOUT_MS: u64 = 300_000;
pub(super) const MAX_COMMAND_TIMEOUT_MS: u64 = 120_000;
pub(super) const MIN_COMMAND_OUTPUT_BYTES: usize = 1024;
pub(super) const MAX_COMMAND_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

#[cfg(test)]
#[path = "../../tests/unit/api.rs"]
mod tests;
