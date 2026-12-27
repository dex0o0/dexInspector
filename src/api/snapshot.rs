use super::{
    CollectionIssue, CollectorId, CollectorResult, Evidence, InspectionRequest,
    REPORT_SCHEMA_VERSION, SNAPSHOT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Opaque identifier for one inspection run.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(String);

impl RunId {
    pub fn new(value: impl Into<String>) -> Result<Self, SnapshotValidationError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');

        if valid {
            Ok(Self(value))
        } else {
            Err(SnapshotValidationError::InvalidRunId)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Request scope that determines how much of the host a snapshot represents.
///
/// `Some(SnapshotScope { interface_filter: None })` explicitly represents an
/// unfiltered interface view. `None` on the containing snapshot means the
/// scope is unknown, as it is for snapshots created before this field existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SnapshotScope {
    pub interface_filter: Option<String>,
}

impl SnapshotScope {
    pub fn from_request(request: &InspectionRequest) -> Self {
        Self {
            interface_filter: request.interface_filter.clone(),
        }
    }

    /// Whether the snapshot represents all interfaces rather than one filter.
    pub fn is_unfiltered(&self) -> bool {
        self.interface_filter.is_none()
    }

    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        if self
            .interface_filter
            .as_deref()
            .is_some_and(|name| !is_valid_interface_filter(name))
        {
            return Err(SnapshotValidationError::InvalidInterfaceFilter);
        }
        Ok(())
    }
}

fn is_valid_interface_filter(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && !bytes
            .iter()
            .any(|byte| *byte == b'/' || *byte == 0 || byte.is_ascii_whitespace())
}

/// Versioned metadata around one immutable point-in-time report.
///
/// `duration_ms` is measured from a monotonic clock; wall-clock timestamps may
/// shift independently if the system clock is adjusted during collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub schema_version: u32,
    pub run_id: RunId,
    pub started_at_unix_ms: u64,
    pub completed_at_unix_ms: u64,
    pub duration_ms: u64,
}

/// An enriched snapshot. The legacy Report remains embedded unchanged so
/// existing consumers can migrate without a breaking model rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Request scope. Missing on legacy snapshots means the inspected scope is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SnapshotScope>,
    pub metadata: SnapshotMetadata,
    pub report: crate::model::Report,
    pub collectors: Vec<CollectorResult>,
    pub issues: Vec<CollectionIssue>,
    pub evidence: Vec<Evidence>,
}

impl Snapshot {
    /// Validate envelope invariants after construction or deserialization.
    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        RunId::new(self.metadata.run_id.as_str())?;
        if let Some(scope) = &self.scope {
            scope.validate()?;
        }

        if self.metadata.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(SnapshotValidationError::UnsupportedSchemaVersion {
                found: self.metadata.schema_version,
                supported: SNAPSHOT_SCHEMA_VERSION,
            });
        }

        if self.metadata.completed_at_unix_ms < self.metadata.started_at_unix_ms {
            return Err(SnapshotValidationError::CompletionBeforeStart);
        }

        if self.report.schema_version != REPORT_SCHEMA_VERSION {
            return Err(SnapshotValidationError::UnsupportedReportSchemaVersion {
                found: self.report.schema_version,
                supported: REPORT_SCHEMA_VERSION,
            });
        }

        let mut collectors = BTreeSet::new();
        for result in &self.collectors {
            if !collectors.insert(result.collector) {
                return Err(SnapshotValidationError::DuplicateCollector(
                    result.collector,
                ));
            }
        }

        let mut evidence_ids = BTreeSet::new();
        for item in &self.evidence {
            if item.id.is_empty() {
                return Err(SnapshotValidationError::EmptyEvidenceId);
            }
            if !evidence_ids.insert(item.id.as_str()) {
                return Err(SnapshotValidationError::DuplicateEvidenceId(
                    item.id.clone(),
                ));
            }
        }

        Ok(())
    }
}
/// Errors found while validating an imported or newly assembled snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotValidationError {
    InvalidRunId,
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    UnsupportedReportSchemaVersion { found: u32, supported: u32 },
    CompletionBeforeStart,
    InvalidInterfaceFilter,
    DuplicateCollector(CollectorId),
    EmptyEvidenceId,
    DuplicateEvidenceId(String),
}

impl fmt::Display for SnapshotValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRunId => formatter.write_str("run identifier is invalid"),
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                formatter,
                "snapshot schema version {found} is unsupported (current: {supported})"
            ),
            Self::UnsupportedReportSchemaVersion { found, supported } => write!(
                formatter,
                "report schema version {found} is unsupported (current: {supported})"
            ),
            Self::CompletionBeforeStart => {
                formatter.write_str("snapshot completion time precedes its start time")
            }
            Self::InvalidInterfaceFilter => {
                formatter.write_str("snapshot interface filter is invalid")
            }
            Self::DuplicateCollector(collector) => {
                write!(
                    formatter,
                    "snapshot contains duplicate collector '{collector}'"
                )
            }
            Self::EmptyEvidenceId => formatter.write_str("evidence identifier cannot be empty"),
            Self::DuplicateEvidenceId(id) => {
                write!(
                    formatter,
                    "snapshot contains duplicate evidence identifier '{id}'"
                )
            }
        }
    }
}

impl std::error::Error for SnapshotValidationError {}
