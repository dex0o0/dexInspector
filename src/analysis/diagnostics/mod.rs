//! Conservative and evidence-backed diagnosis of collected snapshots.

mod detailed;
mod legacy;

pub use detailed::{
    diagnose_snapshot_detailed, DetailedFinding, DetailedFindingValidationError, FindingCategory,
    FindingConfidence, FindingEvidenceRef,
};
pub use legacy::{diagnose, diagnose_snapshot};
