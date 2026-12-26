//! Stable, frontend-neutral contracts for the interactive inspection core.
//!
//! These types define requests, outcomes, progress events, cancellation, and
//! snapshot metadata. The orchestrating engine and collector implementations
//! are introduced in later core milestones.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const REPORT_SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_COLLECTOR_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

const MIN_TIMEOUT_MS: u64 = 100;
const MAX_COLLECTOR_TIMEOUT_MS: u64 = 300_000;
const MAX_COMMAND_TIMEOUT_MS: u64 = 120_000;
const MIN_COMMAND_OUTPUT_BYTES: usize = 1024;
const MAX_COMMAND_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// A stable identifier for one independently executed data collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorId {
    Interfaces,
    Addresses,
    Routes,
    PolicyRules,
    DnsConfiguration,
    DnsOwnership,
    NetworkServices,
}

impl CollectorId {
    /// Canonical collector order used for deterministic requests and results.
    pub const ALL: [Self; 7] = [
        Self::Interfaces,
        Self::Addresses,
        Self::Routes,
        Self::PolicyRules,
        Self::DnsConfiguration,
        Self::DnsOwnership,
        Self::NetworkServices,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interfaces => "interfaces",
            Self::Addresses => "addresses",
            Self::Routes => "routes",
            Self::PolicyRules => "policy_rules",
            Self::DnsConfiguration => "dns_configuration",
            Self::DnsOwnership => "dns_ownership",
            Self::NetworkServices => "network_services",
        }
    }
}

impl fmt::Display for CollectorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which collectors an inspection run should execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CollectorSelection {
    /// Run every collector supported by the selected platform.
    #[default]
    All,
    /// Run only the listed collectors.
    Only(BTreeSet<CollectorId>),
}

/// Validated, frontend-neutral input to an inspection run.
///
/// The default request performs a full, read-only inspection. Timeout and
/// output limits are explicit so the engine can enforce resource bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InspectionRequest {
    pub collectors: CollectorSelection,
    pub interface_filter: Option<String>,
    pub collector_timeout_ms: u64,
    pub command_timeout_ms: u64,
    pub max_command_output_bytes: usize,
    pub include_optional_sources: bool,
}

impl Default for InspectionRequest {
    fn default() -> Self {
        Self {
            collectors: CollectorSelection::All,
            interface_filter: None,
            collector_timeout_ms: DEFAULT_COLLECTOR_TIMEOUT_MS,
            command_timeout_ms: DEFAULT_COMMAND_TIMEOUT_MS,
            max_command_output_bytes: DEFAULT_MAX_COMMAND_OUTPUT_BYTES,
            include_optional_sources: true,
        }
    }
}

impl InspectionRequest {
    /// Validate request values before any platform access or process execution.
    pub fn validate(&self) -> Result<(), RequestValidationError> {
        if matches!(
            &self.collectors,
            CollectorSelection::Only(collectors) if collectors.is_empty()
        ) {
            return Err(RequestValidationError::EmptyCollectorSelection);
        }

        if self
            .interface_filter
            .as_deref()
            .is_some_and(|name| !is_valid_interface_filter(name))
        {
            return Err(RequestValidationError::InvalidInterfaceFilter);
        }

        if !(MIN_TIMEOUT_MS..=MAX_COLLECTOR_TIMEOUT_MS).contains(&self.collector_timeout_ms) {
            return Err(RequestValidationError::InvalidCollectorTimeout);
        }

        if !(MIN_TIMEOUT_MS..=MAX_COMMAND_TIMEOUT_MS).contains(&self.command_timeout_ms) {
            return Err(RequestValidationError::InvalidCommandTimeout);
        }

        if self.command_timeout_ms > self.collector_timeout_ms {
            return Err(RequestValidationError::CommandTimeoutExceedsCollectorTimeout);
        }

        if !(MIN_COMMAND_OUTPUT_BYTES..=MAX_COMMAND_OUTPUT_BYTES)
            .contains(&self.max_command_output_bytes)
        {
            return Err(RequestValidationError::InvalidCommandOutputLimit);
        }

        Ok(())
    }

    /// Return selected collectors in canonical order.
    pub fn selected_collectors(&self) -> Vec<CollectorId> {
        match &self.collectors {
            CollectorSelection::All => CollectorId::ALL.to_vec(),
            CollectorSelection::Only(selected) => CollectorId::ALL
                .into_iter()
                .filter(|collector| selected.contains(collector))
                .collect(),
        }
    }
}

/// A read-only kernel route lookup request.
///
/// Selectors map to the corresponding `ip route get` arguments. The destination
/// is mandatory; every additional selector is optional and remains typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteQuery {
    pub destination: IpAddr,
    pub source: Option<IpAddr>,
    pub uid: Option<u32>,
    pub fwmark: Option<u32>,
    pub input_interface: Option<String>,
    pub output_interface: Option<String>,
}

impl RouteQuery {
    pub fn new(destination: IpAddr) -> Self {
        Self {
            destination,
            source: None,
            uid: None,
            fwmark: None,
            input_interface: None,
            output_interface: None,
        }
    }

    /// Reject selectors that cannot describe one coherent kernel lookup.
    pub fn validate(&self) -> Result<(), RouteQueryValidationError> {
        if self
            .source
            .is_some_and(|source| source.is_ipv4() != self.destination.is_ipv4())
        {
            return Err(RouteQueryValidationError::AddressFamilyMismatch);
        }

        if self
            .input_interface
            .as_deref()
            .is_some_and(|name| !valid_interface_name(name))
        {
            return Err(RouteQueryValidationError::InvalidInputInterface);
        }

        if self
            .output_interface
            .as_deref()
            .is_some_and(|name| !valid_interface_name(name))
        {
            return Err(RouteQueryValidationError::InvalidOutputInterface);
        }

        Ok(())
    }
}

fn valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && !bytes
            .iter()
            .any(|byte| *byte == b'/' || *byte == 0 || byte.is_ascii_whitespace())
}

/// Why a route query was rejected before running a kernel lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteQueryValidationError {
    AddressFamilyMismatch,
    InvalidInputInterface,
    InvalidOutputInterface,
}

impl fmt::Display for RouteQueryValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AddressFamilyMismatch => {
                "source and destination addresses must use the same IP family"
            }
            Self::InvalidInputInterface => "input interface name is invalid",
            Self::InvalidOutputInterface => "output interface name is invalid",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for RouteQueryValidationError {}

/// The validated query together with the kernel's read-only lookup result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteQueryResult {
    pub query: RouteQuery,
    pub lookup: crate::model::RouteLookup,
}

/// Why an inspection request was rejected before execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestValidationError {
    EmptyCollectorSelection,
    InvalidInterfaceFilter,
    InvalidCollectorTimeout,
    InvalidCommandTimeout,
    CommandTimeoutExceedsCollectorTimeout,
    InvalidCommandOutputLimit,
}

impl fmt::Display for RequestValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyCollectorSelection => "collector selection cannot be empty",
            Self::InvalidInterfaceFilter => {
                "interface filter must be a valid Linux interface name (1–15 bytes)"
            }
            Self::InvalidCollectorTimeout => "collector timeout is outside the allowed range",
            Self::InvalidCommandTimeout => "command timeout is outside the allowed range",
            Self::CommandTimeoutExceedsCollectorTimeout => {
                "command timeout cannot exceed the collector timeout"
            }
            Self::InvalidCommandOutputLimit => {
                "maximum command output size is outside the allowed range"
            }
        };

        formatter.write_str(message)
    }
}

impl std::error::Error for RequestValidationError {}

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

/// Cloneable cooperative cancellation signal shared with an inspection worker.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    parent_cancelled: Option<Arc<AtomicBool>>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a child signal that is cancelled when either token is cancelled.
    pub(crate) fn child_token(&self) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent_cancelled: Some(Arc::clone(&self.cancelled)),
        }
    }

    /// Request cancellation. Collectors must check this between bounded steps.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self
                .parent_cancelled
                .as_ref()
                .is_some_and(|parent| parent.load(Ordering::Acquire))
    }
}

/// Fatal errors that prevent a usable inspection result from being produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionError {
    InvalidRequest(RequestValidationError),
    PlatformUnavailable {
        platform: String,
        reason: String,
    },
    RequiredCollectorFailed {
        collector: CollectorId,
        message: String,
    },
    Internal {
        message: String,
    },
}

impl fmt::Display for InspectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(error) => write!(formatter, "invalid inspection request: {error}"),
            Self::PlatformUnavailable { platform, reason } => {
                write!(formatter, "platform '{platform}' is unavailable: {reason}")
            }
            Self::RequiredCollectorFailed { collector, message } => {
                write!(
                    formatter,
                    "required collector '{collector}' failed: {message}"
                )
            }
            Self::Internal { message } => write!(formatter, "inspection failed: {message}"),
        }
    }
}

impl std::error::Error for InspectionError {}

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

#[cfg(test)]
mod tests {
    use super::{
        CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId,
        CollectorSelection, CollectorState, Evidence, EvidenceSource, InspectionEvent,
        InspectionOutcome, InspectionRequest, RequestValidationError, RouteQuery,
        RouteQueryValidationError, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
        SNAPSHOT_SCHEMA_VERSION,
    };
    use crate::model::{DnsConfig, DnsOwnership, NetworkServices, Report};
    use std::collections::BTreeSet;

    fn empty_report() -> Report {
        Report {
            schema_version: 1,
            generated_at_unix: 1,
            interfaces: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
            network_services: NetworkServices {
                service_manager: "unknown".into(),
                network_managers: Vec::new(),
                routing_helpers: Vec::new(),
                resolver_services: Vec::new(),
            },
            dns_ownership: DnsOwnership {
                resolver_file: "/etc/resolv.conf".into(),
                is_symlink: false,
                symlink_target: None,
                resolved_target: None,
                owner_hint: None,
                confidence: "unknown".into(),
                evidence: "fixture".into(),
            },
            dns: DnsConfig {
                source: "/etc/resolv.conf".into(),
                nameservers: Vec::new(),
                search_domains: Vec::new(),
                options: Vec::new(),
            },
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn default_request_is_valid_and_selects_all_collectors_in_order() {
        let request = InspectionRequest::default();

        assert_eq!(request.validate(), Ok(()));
        assert_eq!(request.selected_collectors(), CollectorId::ALL.to_vec());
    }

    #[test]
    fn selected_collectors_are_returned_in_canonical_order() {
        let request = InspectionRequest {
            collectors: CollectorSelection::Only(BTreeSet::from([
                CollectorId::Routes,
                CollectorId::Interfaces,
            ])),
            ..InspectionRequest::default()
        };

        assert_eq!(
            request.selected_collectors(),
            vec![CollectorId::Interfaces, CollectorId::Routes]
        );
    }

    #[test]
    fn rejects_empty_collector_selection() {
        let request = InspectionRequest {
            collectors: CollectorSelection::Only(BTreeSet::new()),
            ..InspectionRequest::default()
        };

        assert_eq!(
            request.validate(),
            Err(RequestValidationError::EmptyCollectorSelection)
        );
    }

    #[test]
    fn rejects_invalid_interface_filter() {
        let request = InspectionRequest {
            interface_filter: Some("invalid/interface".into()),
            ..InspectionRequest::default()
        };

        assert_eq!(
            request.validate(),
            Err(RequestValidationError::InvalidInterfaceFilter)
        );
    }

    #[test]
    fn rejects_command_timeout_larger_than_collector_timeout() {
        let request = InspectionRequest {
            collector_timeout_ms: 1_000,
            command_timeout_ms: 2_000,
            ..InspectionRequest::default()
        };

        assert_eq!(
            request.validate(),
            Err(RequestValidationError::CommandTimeoutExceedsCollectorTimeout)
        );
    }

    #[test]
    fn route_query_accepts_matching_address_families_and_typed_selectors() {
        let query = RouteQuery {
            source: Some("192.0.2.10".parse().unwrap()),
            uid: Some(1000),
            fwmark: Some(0x42),
            input_interface: Some("eth0".into()),
            output_interface: Some("wg0".into()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };

        assert_eq!(query.validate(), Ok(()));
    }

    #[test]
    fn route_query_rejects_mixed_address_families() {
        let query = RouteQuery {
            source: Some("2001:db8::1".parse().unwrap()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };

        assert_eq!(
            query.validate(),
            Err(RouteQueryValidationError::AddressFamilyMismatch)
        );
    }

    #[test]
    fn route_query_rejects_invalid_interface_selectors() {
        let input_query = RouteQuery {
            input_interface: Some("bad/name".into()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };
        let output_query = RouteQuery {
            output_interface: Some("".into()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };

        assert_eq!(
            input_query.validate(),
            Err(RouteQueryValidationError::InvalidInputInterface)
        );
        assert_eq!(
            output_query.validate(),
            Err(RouteQueryValidationError::InvalidOutputInterface)
        );
    }

    #[test]
    fn route_query_round_trips_as_structured_json() {
        let query = RouteQuery {
            source: Some("192.0.2.10".parse().unwrap()),
            uid: Some(1000),
            fwmark: Some(7),
            input_interface: Some("eth0".into()),
            output_interface: None,
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };

        let encoded = serde_json::to_string(&query).unwrap();
        let decoded: RouteQuery = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded, query);
        assert_eq!(decoded.validate(), Ok(()));
    }

    #[test]
    fn cancellation_is_shared_between_token_clones() {
        let token = CancellationToken::new();
        let worker_token = token.clone();

        assert!(!worker_token.is_cancelled());
        token.cancel();
        assert!(worker_token.is_cancelled());
    }

    #[test]
    fn snapshot_round_trips_through_json_and_validates() {
        let snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("test-run_01").unwrap(),
                started_at_unix_ms: 1_000,
                completed_at_unix_ms: 1_250,
                duration_ms: 260,
            },
            report: empty_report(),
            collectors: vec![super::CollectorResult {
                collector: CollectorId::Interfaces,
                state: CollectorState::Complete,
                started_at_unix_ms: Some(1_000),
                duration_ms: Some(12),
                items_collected: Some(2),
                issue_codes: vec!["IFACE001".into()],
            }],
            issues: vec![CollectionIssue {
                code: "IFACE001".into(),
                collector: Some(CollectorId::Interfaces),
                severity: CollectionIssueSeverity::Warning,
                message: "one interface attribute could not be read".into(),
            }],
            evidence: vec![Evidence {
                id: "ev-iface-1".into(),
                source: EvidenceSource::Sysfs,
                subject: Some("enp4s0".into()),
                observed_at_unix_ms: Some(1_010),
                description: "interface metadata read from sysfs".into(),
            }],
        };

        snapshot.validate().unwrap();
        let encoded = serde_json::to_string(&snapshot).unwrap();
        let decoded: Snapshot = serde_json::from_str(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.metadata.run_id.as_str(), "test-run_01");

        let mut invalid_report = decoded.clone();
        invalid_report.report.schema_version += 1;
        assert!(matches!(
            invalid_report.validate(),
            Err(super::SnapshotValidationError::UnsupportedReportSchemaVersion { .. })
        ));
    }

    #[test]
    fn older_snapshot_json_without_scope_remains_readable_as_unknown_scope() {
        let snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("legacy-scope").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report: empty_report(),
            collectors: Vec::new(),
            issues: Vec::new(),
            evidence: Vec::new(),
        };

        let mut value = serde_json::to_value(snapshot).unwrap();
        value.as_object_mut().unwrap().remove("scope");
        let decoded: Snapshot = serde_json::from_value(value).unwrap();

        assert_eq!(decoded.scope, None);
        decoded.validate().unwrap();
    }

    #[test]
    fn snapshot_scope_rejects_invalid_interface_filters() {
        let mut snapshot = Snapshot {
            scope: Some(SnapshotScope {
                interface_filter: Some("invalid/interface".into()),
            }),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("invalid-scope").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report: empty_report(),
            collectors: Vec::new(),
            issues: Vec::new(),
            evidence: Vec::new(),
        };

        assert!(matches!(
            snapshot.validate(),
            Err(super::SnapshotValidationError::InvalidInterfaceFilter)
        ));

        snapshot.scope = Some(SnapshotScope::default());
        snapshot.validate().unwrap();
    }

    #[test]
    fn rejects_duplicate_evidence_identifiers() {
        let mut snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("evidence-check").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report: empty_report(),
            collectors: Vec::new(),
            issues: Vec::new(),
            evidence: vec![
                Evidence {
                    id: "ev-1".into(),
                    source: EvidenceSource::Sysfs,
                    subject: None,
                    observed_at_unix_ms: None,
                    description: "first".into(),
                },
                Evidence {
                    id: "ev-1".into(),
                    source: EvidenceSource::Sysfs,
                    subject: None,
                    observed_at_unix_ms: None,
                    description: "duplicate".into(),
                },
            ],
        };

        assert!(matches!(
            snapshot.validate(),
            Err(super::SnapshotValidationError::DuplicateEvidenceId(id)) if id == "ev-1"
        ));

        snapshot.evidence.pop();
        snapshot.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_run_identifiers() {
        assert!(RunId::new("run id with spaces").is_err());
        assert!(RunId::new("").is_err());
    }

    #[test]
    fn rejects_duplicate_collectors_in_snapshot() {
        let snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("duplicate-check").unwrap(),
                started_at_unix_ms: 10,
                completed_at_unix_ms: 20,
                duration_ms: 10,
            },
            report: empty_report(),
            collectors: vec![
                super::CollectorResult {
                    collector: CollectorId::Interfaces,
                    state: CollectorState::Complete,
                    started_at_unix_ms: None,
                    duration_ms: None,
                    items_collected: None,
                    issue_codes: Vec::new(),
                },
                super::CollectorResult {
                    collector: CollectorId::Interfaces,
                    state: CollectorState::Skipped,
                    started_at_unix_ms: None,
                    duration_ms: None,
                    items_collected: None,
                    issue_codes: Vec::new(),
                },
            ],
            issues: Vec::new(),
            evidence: Vec::new(),
        };

        assert!(matches!(
            snapshot.validate(),
            Err(super::SnapshotValidationError::DuplicateCollector(
                CollectorId::Interfaces
            ))
        ));
    }

    #[test]
    fn progress_events_are_machine_readable() {
        let event = InspectionEvent::RunFinished {
            run_id: RunId::new("run-123").unwrap(),
            outcome: InspectionOutcome::Partial,
        };

        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["event"], "run_finished");
        assert_eq!(value["outcome"], "partial");
    }
}
