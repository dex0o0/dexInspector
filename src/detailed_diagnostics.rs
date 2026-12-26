//! Structured, snapshot-scoped diagnostic findings.
//!
//! This first Core D slice adds evidence references and explicit confidence
//! without changing the legacy `Finding` model or serialized report schema.
//! Rules are emitted only when their exact source coverage can be established.

use crate::api::{
    CollectionIssueSeverity, CollectorId, CollectorState, Evidence, EvidenceSource, Snapshot,
    SnapshotScope, SnapshotValidationError,
};
use crate::model::FindingSeverity;
use serde::{Deserialize, Serialize};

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

/// A field-level value that supports a finding and points back to provenance
/// retained by the containing snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingEvidenceRef {
    /// Identifier of an item in `Snapshot::evidence`.
    pub evidence_id: String,
    /// Collector responsible for the observation.
    pub collector: CollectorId,
    /// Stable path to the value in the snapshot report.
    pub field_path: String,
    /// Human-readable representation of the observed value.
    pub observed_value: String,
}

/// An additive diagnostic model with machine-readable evidence references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedFinding {
    /// Stable identifier for consumers that want to handle a specific rule.
    pub code: String,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<FindingEvidenceRef>,
    pub recommendation: String,
}

/// Diagnose a validated snapshot and return findings with structured evidence.
///
/// This initial implementation deliberately covers only `DNS001`. Route
/// absence rules remain in the legacy API until snapshots retain enough
/// request-scope metadata to distinguish a complete view from an
/// interface-filtered view. The function is offline and performs no system
/// calls.
///
/// A resolver collector that completed successfully supports a high-confidence
/// observation. The expected `DNS_NAMESERVERS_EMPTY` partial outcome supports
/// the same narrow observation with medium confidence, because the resolver
/// file was read but the collector reports an empty nameserver list as a
/// collection warning. Other partial or unavailable outcomes are not treated
/// as evidence of absence.
pub fn diagnose_snapshot_detailed(
    snapshot: &Snapshot,
) -> Result<Vec<DetailedFinding>, SnapshotValidationError> {
    snapshot.validate()?;

    if !snapshot.report.dns.nameservers.is_empty() {
        return Ok(Vec::new());
    }

    let Some(collector_result) = snapshot
        .collectors
        .iter()
        .find(|result| result.collector == CollectorId::DnsConfiguration)
    else {
        return Ok(Vec::new());
    };

    let dns_issues: Vec<_> = snapshot
        .issues
        .iter()
        .filter(|issue| {
            issue.collector == Some(CollectorId::DnsConfiguration) || issue.code.starts_with("DNS_")
        })
        .collect();

    if collector_result.items_collected != Some(0) {
        return Ok(Vec::new());
    }

    let confidence = match collector_result.state {
        CollectorState::Complete
            if collector_result.issue_codes.is_empty() && dns_issues.is_empty() =>
        {
            FindingConfidence::High
        }
        CollectorState::Partial
            if collector_result.issue_codes.len() == 1
                && collector_result.issue_codes[0] == "DNS_NAMESERVERS_EMPTY"
                && dns_issues.len() == 1
                && dns_issues[0].code == "DNS_NAMESERVERS_EMPTY"
                && dns_issues[0].collector == Some(CollectorId::DnsConfiguration)
                && dns_issues[0].severity == CollectionIssueSeverity::Warning =>
        {
            FindingConfidence::Medium
        }
        _ => return Ok(Vec::new()),
    };

    let Some(source_evidence) = resolver_evidence(snapshot) else {
        // A finding without a resolvable provenance record is not detailed.
        return Ok(Vec::new());
    };

    let evidence_id = source_evidence.id.clone();
    let source = snapshot.report.dns.source.clone();
    if source.trim().is_empty() {
        return Ok(Vec::new());
    }

    Ok(vec![DetailedFinding {
        code: "DNS001".into(),
        severity: FindingSeverity::Info,
        confidence,
        title: "No nameserver entries were observed".into(),
        summary: format!(
            "The resolver source '{source}' was read, but no nameserver entries were found in its contents."
        ),
        evidence: vec![
            FindingEvidenceRef {
                evidence_id: evidence_id.clone(),
                collector: CollectorId::DnsConfiguration,
                field_path: "report.dns.source".into(),
                observed_value: source,
            },
            FindingEvidenceRef {
                evidence_id,
                collector: CollectorId::DnsConfiguration,
                field_path: "report.dns.nameservers".into(),
                observed_value: "[]".into(),
            },
        ],
        recommendation: "This is an observation about the resolver source, not proof that DNS resolution is unavailable. Check whether a local resolver or another configuration source is active before drawing that conclusion.".into(),
    }])
}

fn resolver_evidence(snapshot: &Snapshot) -> Option<&Evidence> {
    let collector = CollectorId::DnsConfiguration;
    let legacy_id = format!("collector-{}", collector.as_str());

    snapshot.evidence.iter().find(|item| {
        item.source == EvidenceSource::ResolvConf
            && (item.subject.as_deref() == Some(collector.as_str())
                || (item.subject.is_none() && item.id == legacy_id))
    })
}

#[cfg(test)]
mod tests {
    use super::{diagnose_snapshot_detailed, FindingConfidence};
    use crate::api::{
        CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult, CollectorState,
        Evidence, EvidenceSource, RunId, Snapshot, SnapshotMetadata, REPORT_SCHEMA_VERSION,
        SNAPSHOT_SCHEMA_VERSION,
    };
    use crate::model::{DnsConfig, DnsOwnership, FindingSeverity, NetworkServices, Report};

    fn snapshot(
        state: CollectorState,
        issue_codes: &[&str],
        nameservers: &[&str],
        include_evidence: bool,
    ) -> Snapshot {
        let source = "/etc/resolv.conf".to_owned();
        let issues = issue_codes
            .iter()
            .map(|code| CollectionIssue {
                code: (*code).to_owned(),
                collector: Some(CollectorId::DnsConfiguration),
                severity: CollectionIssueSeverity::Warning,
                message: format!("fixture issue: {code}"),
            })
            .collect();

        Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("detailed-dns-test").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report: Report {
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
                    resolver_file: source.clone(),
                    is_symlink: false,
                    symlink_target: None,
                    resolved_target: None,
                    owner_hint: None,
                    confidence: "unknown".into(),
                    evidence: "test fixture".into(),
                },
                dns: DnsConfig {
                    source,
                    nameservers: nameservers.iter().map(|value| (*value).into()).collect(),
                    search_domains: Vec::new(),
                    options: Vec::new(),
                },
                diagnostics: Vec::new(),
            },
            collectors: vec![CollectorResult {
                collector: CollectorId::DnsConfiguration,
                state,
                started_at_unix_ms: Some(1),
                duration_ms: Some(1),
                items_collected: Some(nameservers.len() as u64),
                issue_codes: issue_codes.iter().map(|code| (*code).into()).collect(),
            }],
            issues,
            evidence: if include_evidence {
                vec![Evidence {
                    id: "collector-dns_configuration".into(),
                    source: EvidenceSource::ResolvConf,
                    subject: None,
                    observed_at_unix_ms: Some(2),
                    description: "legacy-format collector summary".into(),
                }]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn detailed_dns_finding_links_report_fields_to_snapshot_evidence() {
        let snapshot = snapshot(
            CollectorState::Partial,
            &["DNS_NAMESERVERS_EMPTY"],
            &[],
            true,
        );

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.code, "DNS001");
        assert_eq!(finding.severity, FindingSeverity::Info);
        assert_eq!(finding.confidence, FindingConfidence::Medium);
        assert_eq!(finding.evidence.len(), 2);
        assert!(finding.evidence.iter().all(|reference| {
            snapshot
                .evidence
                .iter()
                .any(|item| item.id == reference.evidence_id)
        }));
        assert!(finding
            .evidence
            .iter()
            .any(|reference| reference.field_path == "report.dns.nameservers"
                && reference.observed_value == "[]"));
    }

    #[test]
    fn complete_resolver_source_can_produce_high_confidence_observation() {
        let snapshot = snapshot(CollectorState::Complete, &[], &[], true);

        let findings = diagnose_snapshot_detailed(&snapshot).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, FindingConfidence::High);
    }

    #[test]
    fn unavailable_or_unselected_resolver_source_never_means_empty_nameservers() {
        let unavailable = snapshot(
            CollectorState::Unavailable,
            &["DNS_CONFIG_NOT_FOUND"],
            &[],
            false,
        );
        assert!(diagnose_snapshot_detailed(&unavailable).unwrap().is_empty());

        let mut unselected = snapshot(CollectorState::Complete, &[], &[], true);
        unselected.collectors.clear();
        assert!(diagnose_snapshot_detailed(&unselected).unwrap().is_empty());
    }

    #[test]
    fn ambiguous_partial_resolver_outcome_is_suppressed() {
        let snapshot = snapshot(
            CollectorState::Partial,
            &["DNS_NAMESERVERS_EMPTY", "DNS_SOURCE_WARNING"],
            &[],
            true,
        );

        assert!(diagnose_snapshot_detailed(&snapshot).unwrap().is_empty());
    }

    #[test]
    fn missing_provenance_suppresses_detailed_finding() {
        let snapshot = snapshot(
            CollectorState::Partial,
            &["DNS_NAMESERVERS_EMPTY"],
            &[],
            false,
        );

        assert!(diagnose_snapshot_detailed(&snapshot).unwrap().is_empty());
    }

    #[test]
    fn non_empty_nameserver_list_does_not_create_dns_finding() {
        let snapshot = snapshot(CollectorState::Complete, &[], &["192.0.2.53"], true);

        assert!(diagnose_snapshot_detailed(&snapshot).unwrap().is_empty());
    }

    #[test]
    fn suppresses_findings_when_collector_and_issue_metadata_disagree() {
        let mut falsely_complete = snapshot(CollectorState::Complete, &[], &[], true);
        falsely_complete.issues.push(CollectionIssue {
            code: "DNS_CONFIG_NOT_FOUND".into(),
            collector: Some(CollectorId::DnsConfiguration),
            severity: CollectionIssueSeverity::Warning,
            message: "resolver file was not available".into(),
        });
        assert!(diagnose_snapshot_detailed(&falsely_complete)
            .unwrap()
            .is_empty());

        let mut missing_issue = snapshot(
            CollectorState::Partial,
            &["DNS_NAMESERVERS_EMPTY"],
            &[],
            true,
        );
        missing_issue.issues.clear();
        assert!(diagnose_snapshot_detailed(&missing_issue)
            .unwrap()
            .is_empty());

        let mut unknown_issue_source = snapshot(
            CollectorState::Partial,
            &["DNS_NAMESERVERS_EMPTY"],
            &[],
            true,
        );
        unknown_issue_source.issues[0].collector = None;
        assert!(diagnose_snapshot_detailed(&unknown_issue_source)
            .unwrap()
            .is_empty());

        let mut missing_count = snapshot(CollectorState::Complete, &[], &[], true);
        missing_count.collectors[0].items_collected = None;
        assert!(diagnose_snapshot_detailed(&missing_count)
            .unwrap()
            .is_empty());
    }
}
