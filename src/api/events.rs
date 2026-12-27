use super::{CollectionIssue, CollectorId, CollectorResult, RunId, Snapshot};
use serde::{Deserialize, Serialize};

/// Overall result state. Partial and cancelled runs can still contain useful data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionOutcome {
    Complete,
    Partial,
    Cancelled,
}

/// Final result of one inspection run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionResult {
    pub outcome: InspectionOutcome,
    pub snapshot: Snapshot,
}

/// Typed progress and lifecycle notifications for interactive frontends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum InspectionEvent {
    RunStarted {
        run_id: RunId,
        collectors: Vec<CollectorId>,
    },
    CollectorStarted {
        run_id: RunId,
        collector: CollectorId,
    },
    CollectorProgress {
        run_id: RunId,
        collector: CollectorId,
        completed: Option<u64>,
        total: Option<u64>,
        message: Option<String>,
    },
    IssueReported {
        run_id: RunId,
        issue: CollectionIssue,
    },
    CollectorFinished {
        run_id: RunId,
        result: CollectorResult,
    },
    RunFinished {
        run_id: RunId,
        outcome: InspectionOutcome,
    },
}
