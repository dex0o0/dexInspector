//! Shared, read-only network inspection and diagnostics for DexInspector.
//!
//! This crate exposes structured network snapshots, conservative diagnostics,
//! and kernel-backed route lookups. It contains no terminal UI or GTK
//! dependencies.

#![forbid(unsafe_code)]

pub mod api;
mod collectors;
mod comparison;
mod detailed_diagnostics;
mod diagnostics;
mod discovery;
mod engine;
mod platform;

/// Public data models returned by the inspection and diagnostics APIs.
pub mod model;

pub use comparison::{
    compare_snapshots, SnapshotChange, SnapshotChangeKind, SnapshotComparison,
    SnapshotComparisonError, SnapshotComparisonOmission, SnapshotComparisonOmissionReason,
    SnapshotEntity,
    SNAPSHOT_COMPARISON_SCHEMA_VERSION,
};
pub use detailed_diagnostics::{
    diagnose_snapshot_detailed, DetailedFinding, DetailedFindingValidationError, FindingCategory,
    FindingConfidence, FindingEvidenceRef,
};
pub use diagnostics::{diagnose, diagnose_snapshot};
pub use discovery::{explain_route, explain_route_query, inspect};
pub use engine::Inspector;

pub use api::{
    CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult,
    CollectorSelection, CollectorState, Evidence, EvidenceSource, InspectionError, InspectionEvent,
    InspectionOutcome, InspectionRequest, InspectionResult, RequestValidationError, RouteQuery,
    RouteQueryResult, RouteQueryValidationError, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
    SnapshotValidationError, DEFAULT_COLLECTOR_TIMEOUT_MS, DEFAULT_COMMAND_TIMEOUT_MS,
    DEFAULT_MAX_COMMAND_OUTPUT_BYTES, REPORT_SCHEMA_VERSION, SNAPSHOT_SCHEMA_VERSION,
};
