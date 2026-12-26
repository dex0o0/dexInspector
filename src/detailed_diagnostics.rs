//! Structured, snapshot-scoped diagnostic findings.
//!
//! Detailed rules run offline and fail closed when request scope, collector
//! coverage, issue metadata, or provenance is insufficient.

use crate::api::{
    CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorState, Evidence,
    EvidenceSource, RunId, Snapshot, SnapshotValidationError,
};
use crate::model::{FindingSeverity, InterfaceAddress};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Confidence in the observation expressed by a finding.
///
/// Confidence is independent from severity: a low-impact observation can be
/// highly certain, while a potentially serious observation can remain uncertain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingConfidence {
    Low,
    Medium,
    High,
}

/// Domain of a detailed diagnostic rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Dns,
    Routing,
    CollectionQuality,
}

/// A field-level value that supports a finding and points back to provenance
/// retained by the containing snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingEvidenceRef {
    /// Identifier of an item in Snapshot::evidence.
    pub evidence_id: String,
    /// Collector responsible for the observation.
    pub collector: CollectorId,
    /// Stable path to the value in the snapshot report or issue list.
    pub field_path: String,
    /// Human-readable representation of the observed value.
    pub observed_value: String,
}

/// An additive diagnostic model with machine-readable evidence references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedFinding {
    /// Run identifier of the exact snapshot this finding was derived from.
    pub snapshot_run_id: RunId,
    /// Stable identifier for consumers that want to handle a specific rule.
    pub code: String,
    pub category: FindingCategory,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<FindingEvidenceRef>,
    pub recommendation: String,
}

/// Errors found while resolving a detailed finding against its source snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailedFindingValidationError {
    InvalidSnapshot(SnapshotValidationError),
    SourceSnapshotMismatch,
    EmptyEvidenceReferences,
    EmptyEvidenceFieldPath,
    DanglingEvidenceReference(String),
    EvidenceCollectorMismatch(String),
    EvidenceValueMismatch(String),
}

impl fmt::Display for DetailedFindingValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshot(error) => write!(formatter, "invalid source snapshot: {error}"),
            Self::SourceSnapshotMismatch => {
                formatter.write_str("detailed finding belongs to a different snapshot run")
            }
            Self::EmptyEvidenceReferences => {
                formatter.write_str("detailed finding has no evidence references")
            }
            Self::EmptyEvidenceFieldPath => {
                formatter.write_str("detailed finding contains an empty evidence field path")
            }
            Self::DanglingEvidenceReference(id) => {
                write!(
                    formatter,
                    "detailed finding references missing evidence '{id}'"
                )
            }
            Self::EvidenceCollectorMismatch(id) => write!(
                formatter,
                "detailed finding evidence '{id}' does not belong to its declared collector"
            ),
            Self::EvidenceValueMismatch(path) => write!(
                formatter,
                "detailed finding value does not match snapshot field '{path}'"
            ),
        }
    }
}

impl std::error::Error for DetailedFindingValidationError {}

impl DetailedFinding {
    /// Verify that every reference resolves to provenance in this exact snapshot.
    ///
    /// Collector summaries must match their collector identity. Collection-issue
    /// evidence must identify the same collector in its subject. This prevents a
    /// finding from accidentally linking to an unrelated source record.
    pub fn validate_against(
        &self,
        snapshot: &Snapshot,
    ) -> Result<(), DetailedFindingValidationError> {
        snapshot
            .validate()
            .map_err(DetailedFindingValidationError::InvalidSnapshot)?;

        if self.snapshot_run_id != snapshot.metadata.run_id {
            return Err(DetailedFindingValidationError::SourceSnapshotMismatch);
        }

        if self.evidence.is_empty() {
            return Err(DetailedFindingValidationError::EmptyEvidenceReferences);
        }

        for reference in &self.evidence {
            if reference.field_path.trim().is_empty() {
                return Err(DetailedFindingValidationError::EmptyEvidenceFieldPath);
            }

            let Some(item) = snapshot
                .evidence
                .iter()
                .find(|item| item.id == reference.evidence_id)
            else {
                return Err(DetailedFindingValidationError::DanglingEvidenceReference(
                    reference.evidence_id.clone(),
                ));
            };

            if !evidence_belongs_to_collector(item, reference.collector)
                || !evidence_source_matches_path(item, reference)
            {
                return Err(DetailedFindingValidationError::EvidenceCollectorMismatch(
                    reference.evidence_id.clone(),
                ));
            }

            if !evidence_value_matches(snapshot, reference) {
                return Err(DetailedFindingValidationError::EvidenceValueMismatch(
                    reference.field_path.clone(),
                ));
            }
        }

        Ok(())
    }
}

/// Diagnose a validated snapshot and return findings with structured evidence.
///
/// The current detailed rules are DNS001, ROUTE001-IPV4, ROUTE001-IPV6, and
/// INSPECT001. Route-absence rules require an explicitly unfiltered request
/// scope; old snapshots with unknown scope cannot produce those findings.
/// The function is offline and performs no system calls.
pub fn diagnose_snapshot_detailed(
    snapshot: &Snapshot,
) -> Result<Vec<DetailedFinding>, SnapshotValidationError> {
    snapshot.validate()?;

    let mut findings = Vec::new();

    let mut represented_issue_indices = BTreeSet::new();
    if let Some(finding) = diagnose_dns(snapshot) {
        for reference in &finding.evidence {
            if let Some(index) = reference
                .field_path
                .strip_prefix("issues[")
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<usize>().ok())
            {
                represented_issue_indices.insert(index);
            }
        }
        findings.push(finding);
    }

    if snapshot
        .scope
        .as_ref()
        .is_some_and(|scope| scope.is_unfiltered())
    {
        for family in ["ipv4", "ipv6"] {
            if let Some(finding) = diagnose_missing_default_route(snapshot, family) {
                findings.push(finding);
            }
        }
    }

    if let Some(finding) = diagnose_collection_quality(snapshot, &represented_issue_indices) {
        findings.push(finding);
    }

    findings.sort_by(|left, right| left.code.cmp(&right.code));
    Ok(findings)
}

fn diagnose_dns(snapshot: &Snapshot) -> Option<DetailedFinding> {
    if !snapshot.report.dns.nameservers.is_empty()
        || snapshot
            .issues
            .iter()
            .any(|issue| issue.collector.is_none())
    {
        return None;
    }

    let collector = collector_result(snapshot, CollectorId::DnsConfiguration)?;
    if collector.items_collected != Some(0) {
        return None;
    }

    let dns_issues: Vec<_> = snapshot
        .issues
        .iter()
        .filter(|issue| {
            issue.collector == Some(CollectorId::DnsConfiguration) || issue.code.starts_with("DNS_")
        })
        .collect();

    let confidence = match collector.state {
        CollectorState::Complete if collector.issue_codes.is_empty() && dns_issues.is_empty() => {
            FindingConfidence::High
        }
        CollectorState::Partial
            if collector.issue_codes.len() == 1
                && collector.issue_codes[0] == "DNS_NAMESERVERS_EMPTY"
                && dns_issues.len() == 1
                && dns_issues[0].code == "DNS_NAMESERVERS_EMPTY"
                && dns_issues[0].collector == Some(CollectorId::DnsConfiguration)
                && dns_issues[0].severity == CollectionIssueSeverity::Warning =>
        {
            FindingConfidence::Medium
        }
        _ => return None,
    };

    let source = snapshot.report.dns.source.trim();
    if source.is_empty() {
        return None;
    }

    let provenance = collector_evidence(
        snapshot,
        CollectorId::DnsConfiguration,
        EvidenceSource::ResolvConf,
    )?;
    let mut evidence = vec![
        evidence_ref(
            provenance,
            CollectorId::DnsConfiguration,
            "report.dns.source",
            &snapshot.report.dns.source,
        ),
        evidence_ref(
            provenance,
            CollectorId::DnsConfiguration,
            "report.dns.nameservers",
            "[]",
        ),
    ];

    if confidence == FindingConfidence::Medium {
        let issue = dns_issues.first()?;
        let issue_index = snapshot
            .issues
            .iter()
            .position(|candidate| std::ptr::eq(candidate, *issue))?;
        let issue_provenance = issue_evidence(snapshot, issue, issue_index)?;
        evidence.push(evidence_ref(
            issue_provenance,
            CollectorId::DnsConfiguration,
            &format!("issues[{issue_index}]"),
            &format!(
                "{} ({}): {}",
                issue.code,
                issue_severity_label(issue.severity),
                issue.message
            ),
        ));
    }

    Some(DetailedFinding {
        snapshot_run_id: snapshot.metadata.run_id.clone(),
        code: "DNS001".into(),
        category: FindingCategory::Dns,
        severity: FindingSeverity::Info,
        confidence,
        title: "No nameserver entries were observed".into(),
        summary: format!(
            "The resolver source '{source}' was read, but no nameserver entries were found in its contents."
        ),
        evidence,
        recommendation: "This is an observation about the resolver source, not proof that DNS resolution is unavailable. Check whether a local resolver or another configuration source is active before drawing that conclusion.".into(),
    })
}

fn diagnose_missing_default_route(snapshot: &Snapshot, family: &str) -> Option<DetailedFinding> {
    let (label, code) = match family {
        "ipv4" => ("IPv4", "ROUTE001-IPV4"),
        "ipv6" => ("IPv6", "ROUTE001-IPV6"),
        _ => return None,
    };

    let addresses_result = collector_result(snapshot, CollectorId::Addresses)?;
    let observed_address_count: usize = snapshot
        .report
        .interfaces
        .iter()
        .map(|interface| interface.addresses.len())
        .sum();
    if addresses_result.state != CollectorState::Complete
        || !addresses_result.issue_codes.is_empty()
        || addresses_result.items_collected != Some(observed_address_count as u64)
        || has_collector_issues(snapshot, CollectorId::Addresses)
    {
        return None;
    }

    if !route_family_coverage_is_complete(snapshot, family) {
        return None;
    }

    let address_evidence =
        collector_evidence(snapshot, CollectorId::Addresses, EvidenceSource::IpRoute2)?;
    let route_evidence =
        collector_evidence(snapshot, CollectorId::Routes, EvidenceSource::IpRoute2)?;

    let global_addresses: Vec<_> = snapshot
        .report
        .interfaces
        .iter()
        .enumerate()
        .flat_map(|(interface_index, interface)| {
            interface
                .addresses
                .iter()
                .enumerate()
                .filter(move |(_, address)| {
                    address_is_family(address, family) && address.scope.as_deref() == Some("global")
                })
                .map(move |(address_index, address)| {
                    (
                        interface_index,
                        interface.name.as_str(),
                        address_index,
                        address,
                    )
                })
        })
        .collect();

    if global_addresses.is_empty() {
        return None;
    }

    if snapshot.report.routes.iter().any(|route| {
        route.family == family && is_default_route_destination(family, &route.destination)
    }) {
        return None;
    }

    let mut evidence = Vec::with_capacity(global_addresses.len() + 1);
    for (interface_index, interface_name, address_index, address) in &global_addresses {
        evidence.push(evidence_ref(
            address_evidence,
            CollectorId::Addresses,
            &format!("report.interfaces[{interface_index}].addresses[{address_index}]"),
            &format!(
                "{interface_name}: {}/{} ({})",
                address.local,
                address.prefix_len,
                address.scope.as_deref().unwrap_or("unknown")
            ),
        ));
    }

    evidence.push(evidence_ref(
        route_evidence,
        CollectorId::Routes,
        &format!("report.routes[family={family}].default_route"),
        "absent",
    ));

    Some(DetailedFinding {
        snapshot_run_id: snapshot.metadata.run_id.clone(),
        code: code.into(),
        category: FindingCategory::Routing,
        severity: FindingSeverity::Info,
        confidence: FindingConfidence::High,
        title: format!("No {label} default route was observed"),
        summary: format!(
            "A global {label} address is configured, but no {label} default route was found in the collected routing tables."
        ),
        evidence,
        recommendation: "This can be intentional on LAN-only or policy-routed systems. If this host is expected to reach destinations outside its directly connected networks, review the routing tables and policy rules with your network manager before changing anything.".into(),
    })
}

fn diagnose_collection_quality(
    snapshot: &Snapshot,
    represented_issue_indices: &BTreeSet<usize>,
) -> Option<DetailedFinding> {
    // Do not repeat an issue already represented by a rule-specific finding.
    // If that rule was suppressed because its prerequisites were inconsistent,
    // retain the issue here as an inspection-quality observation.
    let quality_issues: Vec<_> = snapshot
        .issues
        .iter()
        .enumerate()
        .filter(|(index, _)| !represented_issue_indices.contains(index))
        .collect();
    if quality_issues.is_empty() {
        return None;
    }

    let mut evidence = Vec::with_capacity(quality_issues.len());
    for (index, issue) in &quality_issues {
        let collector = issue.collector?;
        let provenance = issue_evidence(snapshot, issue, *index)?;
        evidence.push(evidence_ref(
            provenance,
            collector,
            &format!("issues[{index}]"),
            &format!(
                "{} ({}): {}",
                issue.code,
                issue_severity_label(issue.severity),
                issue.message
            ),
        ));
    }

    let warning_count = quality_issues
        .iter()
        .filter(|(_, issue)| issue.severity != CollectionIssueSeverity::Info)
        .count();
    let severity = if warning_count > 0 {
        FindingSeverity::Warning
    } else {
        FindingSeverity::Info
    };

    Some(DetailedFinding {
        snapshot_run_id: snapshot.metadata.run_id.clone(),
        code: "INSPECT001".into(),
        category: FindingCategory::CollectionQuality,
        severity,
        confidence: FindingConfidence::High,
        title: "Some inspection data may be incomplete".into(),
        summary: format!(
            "{} structured collection-quality issue(s) were reported while collecting the snapshot.",
            quality_issues.len()
        ),
        evidence,
        recommendation: "Review the linked collection issues. Findings that depend on unavailable or partially read sources may be incomplete; do not install or enable anything automatically just to silence an inspection warning.".into(),
    })
}

fn collector_result(
    snapshot: &Snapshot,
    collector: CollectorId,
) -> Option<&crate::api::CollectorResult> {
    snapshot
        .collectors
        .iter()
        .find(|result| result.collector == collector)
}

fn has_collector_issues(snapshot: &Snapshot, collector: CollectorId) -> bool {
    snapshot
        .issues
        .iter()
        .any(|issue| issue.collector == Some(collector))
}

fn route_family_coverage_is_complete(snapshot: &Snapshot, family: &str) -> bool {
    if !matches!(family, "ipv4" | "ipv6") {
        return false;
    }

    let Some(result) = collector_result(snapshot, CollectorId::Routes) else {
        return false;
    };

    if snapshot
        .issues
        .iter()
        .any(|issue| issue.collector.is_none())
    {
        return false;
    }

    let route_issues: Vec<_> = snapshot
        .issues
        .iter()
        .enumerate()
        .filter(|(_, issue)| {
            issue.collector == Some(CollectorId::Routes) || issue.code.starts_with("ROUTES_")
        })
        .collect();
    let result_issue_codes: Vec<_> = result.issue_codes.iter().map(String::as_str).collect();
    let snapshot_issue_codes: Vec<_> = route_issues
        .iter()
        .map(|(_, issue)| issue.code.as_str())
        .collect();

    if result_issue_codes != snapshot_issue_codes
        || result.items_collected != Some(snapshot.report.routes.len() as u64)
        || route_issues.iter().any(|(index, issue)| {
            issue.collector != Some(CollectorId::Routes)
                || issue_evidence(snapshot, issue, *index).is_none()
        })
    {
        return false;
    }

    match result.state {
        CollectorState::Complete => {
            result.issue_codes.is_empty() && snapshot_issue_codes.is_empty()
        }
        CollectorState::Partial => {
            if result.issue_codes.len() != 1 {
                return false;
            }

            result.issue_codes.iter().all(|code| match family {
                "ipv4" => matches!(
                    code.as_str(),
                    "ROUTES_IPV6_QUERY_FAILED" | "ROUTES_IPV6_PARSE_FAILED"
                ),
                "ipv6" => matches!(
                    code.as_str(),
                    "ROUTES_IPV4_QUERY_FAILED" | "ROUTES_IPV4_PARSE_FAILED"
                ),
                _ => false,
            })
        }
        _ => false,
    }
}

fn collector_evidence(
    snapshot: &Snapshot,
    collector: CollectorId,
    source: EvidenceSource,
) -> Option<&Evidence> {
    let legacy_id = format!("collector-{}", collector.as_str());
    snapshot.evidence.iter().find(|item| {
        item.source == source
            && (item.subject.as_deref() == Some(collector.as_str())
                || (item.subject.is_none() && item.id == legacy_id))
    })
}

fn issue_evidence<'a>(
    snapshot: &'a Snapshot,
    issue: &CollectionIssue,
    issue_index: usize,
) -> Option<&'a Evidence> {
    let collector = issue.collector?;
    let expected_id = format!("issue-{}-{issue_index}", collector.as_str());
    let subject = format!("{}:{}", collector.as_str(), issue.code);
    snapshot.evidence.iter().find(|item| {
        item.id == expected_id
            && item.source == EvidenceSource::CollectionIssue
            && item.subject.as_deref() == Some(subject.as_str())
            && item.description == issue.message
    })
}

fn evidence_ref(
    evidence: &Evidence,
    collector: CollectorId,
    field_path: &str,
    observed_value: &str,
) -> FindingEvidenceRef {
    FindingEvidenceRef {
        evidence_id: evidence.id.clone(),
        collector,
        field_path: field_path.into(),
        observed_value: observed_value.into(),
    }
}

fn evidence_source_matches_path(evidence: &Evidence, reference: &FindingEvidenceRef) -> bool {
    match reference.field_path.as_str() {
        "report.dns.source" | "report.dns.nameservers" => {
            reference.collector == CollectorId::DnsConfiguration
                && evidence.source == EvidenceSource::ResolvConf
        }
        path if path.starts_with("report.interfaces[") => {
            reference.collector == CollectorId::Addresses
                && evidence.source == EvidenceSource::IpRoute2
        }
        path if path.starts_with("report.routes[family=") => {
            reference.collector == CollectorId::Routes
                && evidence.source == EvidenceSource::IpRoute2
        }
        path if path.starts_with("issues[") => evidence.source == EvidenceSource::CollectionIssue,
        _ => false,
    }
}

fn evidence_value_matches(snapshot: &Snapshot, reference: &FindingEvidenceRef) -> bool {
    let path = reference.field_path.as_str();

    if path == "report.dns.source" {
        return reference.collector == CollectorId::DnsConfiguration
            && snapshot.report.dns.source == reference.observed_value;
    }

    if path == "report.dns.nameservers" {
        return reference.collector == CollectorId::DnsConfiguration
            && serde_json::to_string(&snapshot.report.dns.nameservers)
                .is_ok_and(|value| value == reference.observed_value);
    }

    if let Some(rest) = path.strip_prefix("report.interfaces[") {
        if reference.collector != CollectorId::Addresses {
            return false;
        }
        let Some((interface_index, rest)) = rest.split_once("].addresses[") else {
            return false;
        };
        let Some((address_index, suffix)) = rest.split_once(']') else {
            return false;
        };
        if !suffix.is_empty() {
            return false;
        }
        let (Ok(interface_index), Ok(address_index)) = (
            interface_index.parse::<usize>(),
            address_index.parse::<usize>(),
        ) else {
            return false;
        };
        let Some(interface) = snapshot.report.interfaces.get(interface_index) else {
            return false;
        };
        let Some(address) = interface.addresses.get(address_index) else {
            return false;
        };
        return format!(
            "{}: {}/{} ({})",
            interface.name,
            address.local,
            address.prefix_len,
            address.scope.as_deref().unwrap_or("unknown")
        ) == reference.observed_value;
    }

    if let Some(family) = path
        .strip_prefix("report.routes[family=")
        .and_then(|value| value.strip_suffix("].default_route"))
    {
        return reference.collector == CollectorId::Routes
            && reference.observed_value == "absent"
            && snapshot
                .scope
                .as_ref()
                .is_some_and(|scope| scope.is_unfiltered())
            && route_family_coverage_is_complete(snapshot, family)
            && !snapshot.report.routes.iter().any(|route| {
                route.family == family && is_default_route_destination(family, &route.destination)
            });
    }

    if let Some(index) = path
        .strip_prefix("issues[")
        .and_then(|value| value.strip_suffix(']'))
        .and_then(|value| value.parse::<usize>().ok())
    {
        let Some(issue) = snapshot.issues.get(index) else {
            return false;
        };
        let expected_subject = issue
            .collector
            .map(|collector| format!("{}:{}", collector.as_str(), issue.code));
        let Some(provenance) = snapshot
            .evidence
            .iter()
            .find(|item| item.id == reference.evidence_id)
        else {
            return false;
        };
        let expected_id = issue
            .collector
            .map(|collector| format!("issue-{}-{index}", collector.as_str()));
        if provenance.source != EvidenceSource::CollectionIssue
            || provenance.id != expected_id.unwrap_or_default()
            || provenance.subject != expected_subject
            || provenance.description != issue.message
            || issue.collector != Some(reference.collector)
        {
            return false;
        }
        return format!(
            "{} ({}): {}",
            issue.code,
            issue_severity_label(issue.severity),
            issue.message
        ) == reference.observed_value;
    }

    false
}

fn evidence_belongs_to_collector(evidence: &Evidence, collector: CollectorId) -> bool {
    let legacy_id = format!("collector-{}", collector.as_str());
    match evidence.source {
        EvidenceSource::CollectionIssue => evidence.subject.as_deref().is_some_and(|subject| {
            subject
                .split_once(':')
                .is_some_and(|(owner, code)| owner == collector.as_str() && !code.is_empty())
        }),
        _ => {
            evidence.subject.as_deref() == Some(collector.as_str())
                || (evidence.subject.is_none() && evidence.id == legacy_id)
        }
    }
}

fn address_is_family(address: &InterfaceAddress, family: &str) -> bool {
    match family {
        "ipv4" => matches!(address.family.as_str(), "ipv4" | "inet"),
        "ipv6" => matches!(address.family.as_str(), "ipv6" | "inet6"),
        _ => false,
    }
}

fn is_default_route_destination(family: &str, destination: &str) -> bool {
    match family {
        "ipv4" => matches!(destination, "default" | "0.0.0.0/0"),
        "ipv6" => matches!(destination, "default" | "::/0" | "0:0:0:0:0:0:0:0/0"),
        _ => false,
    }
}

fn issue_severity_label(severity: CollectionIssueSeverity) -> &'static str {
    match severity {
        CollectionIssueSeverity::Info => "info",
        CollectionIssueSeverity::Warning => "warning",
        CollectionIssueSeverity::Error => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        diagnose_snapshot_detailed, DetailedFindingValidationError, FindingCategory,
        FindingConfidence,
    };
    use crate::api::{
        CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult, CollectorState,
        Evidence, EvidenceSource, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
        REPORT_SCHEMA_VERSION, SNAPSHOT_SCHEMA_VERSION,
    };
    use crate::model::{
        DnsConfig, DnsOwnership, FindingSeverity, InterfaceAddress, NetworkInterface,
        NetworkServices, Report, Route,
    };

    fn fixture_snapshot() -> Snapshot {
        let report = Report {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at_unix: 0,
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
                evidence: "test fixture".into(),
            },
            dns: DnsConfig {
                source: "/etc/resolv.conf".into(),
                nameservers: vec!["192.0.2.53".into()],
                search_domains: Vec::new(),
                options: Vec::new(),
            },
            diagnostics: Vec::new(),
        };

        Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("detailed-dns-test").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report,
            collectors: CollectorId::ALL
                .into_iter()
                .map(|collector| CollectorResult {
                    collector,
                    state: CollectorState::Complete,
                    started_at_unix_ms: Some(1),
                    duration_ms: Some(1),
                    items_collected: Some(0),
                    issue_codes: Vec::new(),
                })
                .collect(),
            issues: Vec::new(),
            evidence: CollectorId::ALL
                .into_iter()
                .map(|collector| Evidence {
                    id: format!("collector-{}", collector.as_str()),
                    source: match collector {
                        CollectorId::Interfaces => EvidenceSource::Sysfs,
                        CollectorId::Addresses | CollectorId::Routes | CollectorId::PolicyRules => {
                            EvidenceSource::IpRoute2
                        }
                        CollectorId::DnsConfiguration | CollectorId::DnsOwnership => {
                            EvidenceSource::ResolvConf
                        }
                        CollectorId::NetworkServices => EvidenceSource::Systemd,
                    },
                    subject: Some(collector.as_str().to_owned()),
                    observed_at_unix_ms: Some(2),
                    description: "fixture collector summary".into(),
                })
                .collect(),
        }
    }

    fn add_global_address(snapshot: &mut Snapshot, name: &str, family: &str, local: &str) {
        let prefix_len = if family == "ipv4" { 24 } else { 64 };
        let interface = NetworkInterface {
            name: name.into(),
            index: Some(2),
            mac_address: None,
            mtu: Some(1500),
            oper_state: Some("up".into()),
            carrier: Some(true),
            addresses: vec![InterfaceAddress {
                family: family.into(),
                local: local.into(),
                prefix_len,
                scope: Some("global".into()),
                label: None,
            }],
        };
        snapshot.report.interfaces.push(interface);
        let result = snapshot
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::Addresses)
            .unwrap();
        result.items_collected = Some(1);
    }

    fn add_collection_issue(
        snapshot: &mut Snapshot,
        collector: CollectorId,
        code: &str,
        severity: CollectionIssueSeverity,
        message: &str,
    ) {
        snapshot.issues.push(CollectionIssue {
            code: code.into(),
            collector: Some(collector),
            severity,
            message: message.into(),
        });
        snapshot.evidence.push(Evidence {
            id: format!("issue-{}-{}", collector.as_str(), snapshot.issues.len() - 1),
            source: EvidenceSource::CollectionIssue,
            subject: Some(format!("{}:{code}", collector.as_str())),
            observed_at_unix_ms: Some(2),
            description: message.into(),
        });
    }

    fn find_by_code<'a>(
        findings: &'a [super::DetailedFinding],
        code: &str,
    ) -> Option<&'a super::DetailedFinding> {
        findings.iter().find(|finding| finding.code == code)
    }

    #[test]
    fn detailed_finding_is_bound_to_its_source_snapshot_run() {
        let mut source = fixture_snapshot();
        add_global_address(&mut source, "enp4s0", "ipv4", "192.0.2.10");
        let finding = diagnose_snapshot_detailed(&source)
            .unwrap()
            .into_iter()
            .find(|finding| finding.code == "ROUTE001-IPV4")
            .unwrap();

        finding.validate_against(&source).unwrap();

        let mut other_run = source.clone();
        other_run.metadata.run_id = RunId::new("different-snapshot-run").unwrap();
        assert!(matches!(
            finding.validate_against(&other_run),
            Err(DetailedFindingValidationError::SourceSnapshotMismatch)
        ));
    }

    #[test]
    fn dns_finding_references_validated_evidence_and_exposes_medium_confidence() {
        let mut snapshot = fixture_snapshot();
        snapshot.report.dns.nameservers.clear();
        let collector = snapshot
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::DnsConfiguration)
            .unwrap();
        collector.state = CollectorState::Partial;
        collector.issue_codes = vec!["DNS_NAMESERVERS_EMPTY".into()];
        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_NAMESERVERS_EMPTY",
            CollectionIssueSeverity::Warning,
            "no nameserver entries were found in /etc/resolv.conf",
        );

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        let dns_finding = find_by_code(&findings, "DNS001").unwrap();
        assert_eq!(dns_finding.category, FindingCategory::Dns);
        assert_eq!(dns_finding.severity, FindingSeverity::Info);
        assert_eq!(dns_finding.confidence, FindingConfidence::Medium);
        assert_eq!(dns_finding.evidence.len(), 3);
        assert!(dns_finding.evidence.iter().any(|reference| {
            reference.field_path == "issues[0]"
                && reference.observed_value.contains("DNS_NAMESERVERS_EMPTY")
        }));
        dns_finding.validate_against(&snapshot).unwrap();
        assert!(find_by_code(&findings, "INSPECT001").is_none());
    }

    #[test]
    fn complete_empty_resolver_is_high_confidence_only_with_consistent_issue_metadata() {
        let mut snapshot = fixture_snapshot();
        snapshot.report.dns.nameservers.clear();

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        let dns_finding = find_by_code(&findings, "DNS001").unwrap();
        assert_eq!(dns_finding.confidence, FindingConfidence::High);

        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_CONFIG_NOT_FOUND",
            CollectionIssueSeverity::Warning,
            "resolver file was unavailable",
        );
        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        assert!(find_by_code(&findings, "DNS001").is_none());
        assert!(find_by_code(&findings, "INSPECT001").is_some());
    }

    #[test]
    fn dns_finding_is_suppressed_for_unavailable_unselected_or_ambiguous_sources() {
        let mut unavailable = fixture_snapshot();
        unavailable.report.dns.nameservers.clear();
        let result = unavailable
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::DnsConfiguration)
            .unwrap();
        result.state = CollectorState::Unavailable;
        result.items_collected = Some(0);
        result.issue_codes = vec!["DNS_CONFIG_NOT_FOUND".into()];
        add_collection_issue(
            &mut unavailable,
            CollectorId::DnsConfiguration,
            "DNS_CONFIG_NOT_FOUND",
            CollectionIssueSeverity::Warning,
            "resolver file missing",
        );
        assert!(
            find_by_code(&diagnose_snapshot_detailed(&unavailable).unwrap(), "DNS001").is_none()
        );

        let mut unselected = fixture_snapshot();
        unselected.report.dns.nameservers.clear();
        unselected
            .collectors
            .retain(|item| item.collector != CollectorId::DnsConfiguration);
        assert!(
            find_by_code(&diagnose_snapshot_detailed(&unselected).unwrap(), "DNS001").is_none()
        );

        let mut ambiguous = fixture_snapshot();
        ambiguous.report.dns.nameservers.clear();
        let result = ambiguous
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::DnsConfiguration)
            .unwrap();
        result.state = CollectorState::Partial;
        result.issue_codes = vec!["DNS_NAMESERVERS_EMPTY".into(), "DNS_SOURCE_WARNING".into()];
        add_collection_issue(
            &mut ambiguous,
            CollectorId::DnsConfiguration,
            "DNS_NAMESERVERS_EMPTY",
            CollectionIssueSeverity::Warning,
            "empty",
        );
        add_collection_issue(
            &mut ambiguous,
            CollectorId::DnsConfiguration,
            "DNS_SOURCE_WARNING",
            CollectionIssueSeverity::Warning,
            "another warning",
        );
        assert!(find_by_code(&diagnose_snapshot_detailed(&ambiguous).unwrap(), "DNS001").is_none());
    }

    #[test]
    fn route_absence_requires_unfiltered_scope_and_complete_source_coverage() {
        let mut snapshot = fixture_snapshot();
        add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        let route_finding = find_by_code(&findings, "ROUTE001-IPV4").unwrap();
        assert_eq!(route_finding.category, FindingCategory::Routing);
        assert_eq!(route_finding.confidence, FindingConfidence::High);
        route_finding.validate_against(&snapshot).unwrap();

        snapshot.scope.as_mut().unwrap().interface_filter = Some("enp4s0".into());
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&snapshot).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());

        snapshot.scope = None;
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&snapshot).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());
    }

    #[test]
    fn route_absence_requires_global_address_and_no_observed_default_route() {
        let no_address = fixture_snapshot();
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&no_address).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());

        let mut has_default = fixture_snapshot();
        add_global_address(&mut has_default, "enp4s0", "ipv4", "192.0.2.10");
        has_default.report.routes.push(Route {
            family: "ipv4".into(),
            destination: "default".into(),
            gateway: Some("192.0.2.1".into()),
            device: Some("enp4s0".into()),
            protocol: Some("static".into()),
            scope: None,
            table: Some("main".into()),
            metric: Some(100),
            route_type: None,
        });
        has_default
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::Routes)
            .unwrap()
            .items_collected = Some(1);
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&has_default).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());
    }

    #[test]
    fn route_family_partial_coverage_only_allows_the_other_successful_family() {
        let mut snapshot = fixture_snapshot();
        add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");
        let route_result = snapshot
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::Routes)
            .unwrap();
        route_result.state = CollectorState::Partial;
        route_result.issue_codes = vec!["ROUTES_IPV6_QUERY_FAILED".into()];
        add_collection_issue(
            &mut snapshot,
            CollectorId::Routes,
            "ROUTES_IPV6_QUERY_FAILED",
            CollectionIssueSeverity::Warning,
            "IPv6 query unavailable",
        );

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        assert!(find_by_code(&findings, "ROUTE001-IPV4").is_some());
        assert!(find_by_code(&findings, "ROUTE001-IPV6").is_none());

        let mut failed_family = fixture_snapshot();
        add_global_address(&mut failed_family, "enp4s0", "ipv4", "192.0.2.10");
        let route_result = failed_family
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::Routes)
            .unwrap();
        route_result.state = CollectorState::Partial;
        route_result.issue_codes = vec!["ROUTES_IPV4_PARSE_FAILED".into()];
        add_collection_issue(
            &mut failed_family,
            CollectorId::Routes,
            "ROUTES_IPV4_PARSE_FAILED",
            CollectionIssueSeverity::Warning,
            "IPv4 routes could not be parsed",
        );
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&failed_family).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());
    }

    #[test]
    fn ipv6_route_absence_is_checked_independently() {
        let mut snapshot = fixture_snapshot();
        add_global_address(&mut snapshot, "enp4s0", "ipv6", "2001:db8::10");

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        assert!(find_by_code(&findings, "ROUTE001-IPV6").is_some());
        assert!(find_by_code(&findings, "ROUTE001-IPV4").is_none());
    }

    #[test]
    fn route_family_partial_coverage_requires_owned_issue_provenance() {
        let mut unknown_owner = fixture_snapshot();
        add_global_address(&mut unknown_owner, "enp4s0", "ipv4", "192.0.2.10");
        let route_result = unknown_owner
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::Routes)
            .unwrap();
        route_result.state = CollectorState::Partial;
        route_result.issue_codes = vec!["ROUTES_IPV6_QUERY_FAILED".into()];
        add_collection_issue(
            &mut unknown_owner,
            CollectorId::Routes,
            "ROUTES_IPV6_QUERY_FAILED",
            CollectionIssueSeverity::Warning,
            "IPv6 route query unavailable",
        );
        unknown_owner.issues[0].collector = None;
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&unknown_owner).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());

        let mut missing_provenance = fixture_snapshot();
        add_global_address(&mut missing_provenance, "enp4s0", "ipv4", "192.0.2.10");
        let route_result = missing_provenance
            .collectors
            .iter_mut()
            .find(|item| item.collector == CollectorId::Routes)
            .unwrap();
        route_result.state = CollectorState::Partial;
        route_result.issue_codes = vec!["ROUTES_IPV6_QUERY_FAILED".into()];
        add_collection_issue(
            &mut missing_provenance,
            CollectorId::Routes,
            "ROUTES_IPV6_QUERY_FAILED",
            CollectionIssueSeverity::Warning,
            "IPv6 route query unavailable",
        );
        missing_provenance
            .evidence
            .retain(|item| item.source != EvidenceSource::CollectionIssue);
        assert!(find_by_code(
            &diagnose_snapshot_detailed(&missing_provenance).unwrap(),
            "ROUTE001-IPV4"
        )
        .is_none());
    }

    #[test]
    fn dns_empty_nameserver_observation_is_not_repeated_as_inspection_failure() {
        let mut snapshot = fixture_snapshot();
        snapshot.report.dns.nameservers.clear();
        let dns = snapshot
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::DnsConfiguration)
            .unwrap();
        dns.state = CollectorState::Partial;
        dns.items_collected = Some(0);
        dns.issue_codes = vec!["DNS_NAMESERVERS_EMPTY".into()];
        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_NAMESERVERS_EMPTY",
            CollectionIssueSeverity::Warning,
            "no nameserver entries were found",
        );

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        assert!(find_by_code(&findings, "DNS001").is_some());
        assert!(find_by_code(&findings, "INSPECT001").is_none());
    }

    #[test]
    fn collection_quality_finding_links_every_structured_issue() {
        let mut snapshot = fixture_snapshot();
        add_collection_issue(
            &mut snapshot,
            CollectorId::Addresses,
            "ADDRESS_SOURCE_WARNING",
            CollectionIssueSeverity::Warning,
            "one address record was not available",
        );
        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_CONFIG_NOT_FOUND",
            CollectionIssueSeverity::Error,
            "resolver file was unavailable",
        );

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
        let inspection_finding = find_by_code(&findings, "INSPECT001").unwrap();
        assert_eq!(
            inspection_finding.category,
            FindingCategory::CollectionQuality
        );
        assert_eq!(inspection_finding.severity, FindingSeverity::Warning);
        assert_eq!(inspection_finding.confidence, FindingConfidence::High);
        assert_eq!(inspection_finding.evidence.len(), 2);
        inspection_finding.validate_against(&snapshot).unwrap();
    }

    #[test]
    fn collection_quality_finding_is_suppressed_without_issue_provenance() {
        let mut snapshot = fixture_snapshot();
        snapshot.issues.push(CollectionIssue {
            code: "ADDRESS_SOURCE_WARNING".into(),
            collector: Some(CollectorId::Addresses),
            severity: CollectionIssueSeverity::Warning,
            message: "unlinked issue".into(),
        });

        assert!(find_by_code(
            &diagnose_snapshot_detailed(&snapshot).unwrap(),
            "INSPECT001"
        )
        .is_none());
    }

    #[test]
    fn duplicate_issue_records_keep_distinct_provenance_ids() {
        let mut snapshot = fixture_snapshot();
        for _ in 0..2 {
            add_collection_issue(
                &mut snapshot,
                CollectorId::Addresses,
                "ADDRESS_SOURCE_WARNING",
                CollectionIssueSeverity::Warning,
                "the same issue was observed twice",
            );
        }

        let inspection_finding = diagnose_snapshot_detailed(&snapshot)
            .unwrap()
            .into_iter()
            .find(|finding| finding.code == "INSPECT001")
            .unwrap();
        let issue_references: Vec<_> = inspection_finding
            .evidence
            .iter()
            .filter(|reference| reference.field_path.starts_with("issues["))
            .collect();

        assert_eq!(issue_references.len(), 2);
        assert_ne!(
            issue_references[0].evidence_id,
            issue_references[1].evidence_id
        );
        inspection_finding.validate_against(&snapshot).unwrap();

        let mut mismatched = inspection_finding;
        mismatched.evidence[1].evidence_id = mismatched.evidence[0].evidence_id.clone();
        assert!(matches!(
            mismatched.validate_against(&snapshot),
            Err(DetailedFindingValidationError::EvidenceValueMismatch(_))
        ));
    }

    #[test]
    fn evidence_validation_rejects_issue_provenance_from_another_issue() {
        let mut snapshot = fixture_snapshot();
        add_collection_issue(
            &mut snapshot,
            CollectorId::Addresses,
            "ADDRESS_SOURCE_WARNING",
            CollectionIssueSeverity::Warning,
            "address metadata was partially unavailable",
        );
        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_CONFIG_NOT_FOUND",
            CollectionIssueSeverity::Warning,
            "resolver source was unavailable",
        );

        let mut inspection_finding = diagnose_snapshot_detailed(&snapshot)
            .unwrap()
            .into_iter()
            .find(|finding| finding.code == "INSPECT001")
            .unwrap();
        let first_issue_evidence = inspection_finding.evidence[0].evidence_id.clone();
        inspection_finding.evidence[1].evidence_id = first_issue_evidence;

        assert!(matches!(
            inspection_finding.validate_against(&snapshot),
            Err(DetailedFindingValidationError::EvidenceCollectorMismatch(_))
                | Err(DetailedFindingValidationError::EvidenceValueMismatch(_))
        ));
    }

    #[test]
    fn evidence_validation_rejects_unknown_route_family_paths() {
        let mut snapshot = fixture_snapshot();
        add_global_address(&mut snapshot, "eth0", "ipv4", "192.0.2.10");
        let mut detailed = diagnose_snapshot_detailed(&snapshot)
            .unwrap()
            .into_iter()
            .find(|finding| finding.code == "ROUTE001-IPV4")
            .unwrap();
        let route_reference = detailed
            .evidence
            .iter_mut()
            .find(|reference| reference.field_path.starts_with("report.routes["))
            .unwrap();
        route_reference.field_path = "report.routes[family=unknown].default_route".into();

        assert!(matches!(
            detailed.validate_against(&snapshot),
            Err(DetailedFindingValidationError::EvidenceValueMismatch(_))
        ));
    }

    #[test]
    fn evidence_validation_rejects_wrong_source_kind_for_a_valid_collector() {
        let mut snapshot = fixture_snapshot();
        snapshot.report.dns.nameservers.clear();
        let dns_result = snapshot
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::DnsConfiguration)
            .unwrap();
        dns_result.state = CollectorState::Partial;
        dns_result.items_collected = Some(0);
        dns_result.issue_codes = vec!["DNS_NAMESERVERS_EMPTY".into()];
        add_collection_issue(
            &mut snapshot,
            CollectorId::DnsConfiguration,
            "DNS_NAMESERVERS_EMPTY",
            CollectionIssueSeverity::Warning,
            "empty resolver list",
        );

        let mut detailed = diagnose_snapshot_detailed(&snapshot)
            .unwrap()
            .into_iter()
            .find(|finding| finding.code == "DNS001")
            .unwrap();
        let issue_evidence_id = snapshot.evidence.last().unwrap().id.clone();
        detailed.evidence[0].evidence_id = issue_evidence_id;

        assert!(matches!(
            detailed.validate_against(&snapshot),
            Err(DetailedFindingValidationError::EvidenceCollectorMismatch(_))
        ));
    }

    #[test]
    fn evidence_validation_rejects_dangling_and_wrong_collector_references() {
        let mut dns_snapshot = fixture_snapshot();
        dns_snapshot.report.dns.nameservers.clear();
        let mut detailed = diagnose_snapshot_detailed(&dns_snapshot)
            .unwrap()
            .into_iter()
            .find(|item| item.code == "DNS001")
            .unwrap();

        detailed.evidence[0].evidence_id = "missing-evidence".into();
        assert!(matches!(
            detailed.validate_against(&dns_snapshot),
            Err(DetailedFindingValidationError::DanglingEvidenceReference(_))
        ));

        let mut detailed = diagnose_snapshot_detailed(&dns_snapshot)
            .unwrap()
            .into_iter()
            .find(|item| item.code == "DNS001")
            .unwrap();
        detailed.evidence[0].collector = CollectorId::Routes;
        assert!(matches!(
            detailed.validate_against(&dns_snapshot),
            Err(DetailedFindingValidationError::EvidenceCollectorMismatch(_))
        ));

        let mut detailed = diagnose_snapshot_detailed(&dns_snapshot)
            .unwrap()
            .into_iter()
            .find(|item| item.code == "DNS001")
            .unwrap();
        detailed.evidence[1].observed_value = "[\"192.0.2.53\"]".into();
        assert!(matches!(
            detailed.validate_against(&dns_snapshot),
            Err(DetailedFindingValidationError::EvidenceValueMismatch(_))
        ));
    }
}
