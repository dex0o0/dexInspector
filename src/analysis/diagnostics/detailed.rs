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
#[path = "../../../tests/unit/detailed_diagnostics.rs"]
mod tests;
