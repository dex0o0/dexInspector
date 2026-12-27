use serde::{Deserialize, Serialize};
use super::CollectorId;

/// Status of one collector in an inspection snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Complete,
    Partial,
    Unavailable,
    Unsupported,
    TimedOut,
    Skipped,
    Cancelled,
    Failed,
}

/// Per-collector outcome, retained even when other collectors succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorResult {
    pub collector: CollectorId,
    pub state: CollectorState,
    pub started_at_unix_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    /// None means the collector cannot provide a reliable item count.
    pub items_collected: Option<u64>,
    pub issue_codes: Vec<String>,
}

/// Severity of an issue raised while collecting data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionIssueSeverity {
    Info,
    Warning,
    Error,
}

/// A stable, machine-readable collection issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionIssue {
    pub code: String,
    pub collector: Option<CollectorId>,
    pub severity: CollectionIssueSeverity,
    pub message: String,
}

/// The origin of an evidence item in a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    Sysfs,
    IpRoute2,
    ResolvConf,
    Systemd,
    KernelRouteLookup,
    ImportedSnapshot,
    CollectionIssue,
    Other,
}

/// An observation with provenance, safe to reference from findings and UI details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Unique within its containing snapshot.
    pub id: String,
    pub source: EvidenceSource,
    pub subject: Option<String>,
    pub observed_at_unix_ms: Option<u64>,
    pub description: String,
}
