//! Offline analysis of collected network snapshots.

mod comparison;
mod diagnostics;

pub use comparison::{
    compare_snapshots, SnapshotChange, SnapshotChangeKind, SnapshotComparison,
    SnapshotComparisonError, SnapshotComparisonOmission, SnapshotComparisonOmissionReason,
    SnapshotEntity, SNAPSHOT_COMPARISON_SCHEMA_VERSION,
};
pub use diagnostics::{
    diagnose, diagnose_snapshot, diagnose_snapshot_detailed, DetailedFinding,
    DetailedFindingValidationError, FindingCategory, FindingConfidence, FindingEvidenceRef,
};
