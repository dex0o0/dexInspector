use super::{
    diagnose_snapshot_detailed, DetailedFindingValidationError, FindingCategory, FindingConfidence,
};
use crate::api::{
    CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult, CollectorState,
    Evidence, EvidenceSource, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
    REPORT_SCHEMA_VERSION, SNAPSHOT_SCHEMA_VERSION,
};
use crate::model::{
    DnsConfig, DnsOwnership, FindingSeverity, InterfaceAddress, NetworkInterface, NetworkServices,
    Report, Route,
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
    assert!(find_by_code(&diagnose_snapshot_detailed(&unavailable).unwrap(), "DNS001").is_none());

    let mut unselected = fixture_snapshot();
    unselected.report.dns.nameservers.clear();
    unselected
        .collectors
        .retain(|item| item.collector != CollectorId::DnsConfiguration);
    assert!(find_by_code(&diagnose_snapshot_detailed(&unselected).unwrap(), "DNS001").is_none());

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

#[test]
fn imported_legacy_snapshot_without_scope_suppresses_host_wide_route_findings() {
    let mut snapshot = fixture_snapshot();
    add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");
    snapshot.report.dns.nameservers.clear();

    let mut legacy_json = serde_json::to_value(&snapshot).unwrap();
    legacy_json.as_object_mut().unwrap().remove("scope");

    let imported: Snapshot = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(imported.scope, None);
    imported.validate().unwrap();

    let findings = diagnose_snapshot_detailed(&imported).unwrap();
    let dns_finding = find_by_code(&findings, "DNS001").unwrap();
    assert_eq!(dns_finding.confidence, FindingConfidence::High);
    assert!(find_by_code(&findings, "ROUTE001-IPV4").is_none());

    for finding in &findings {
        finding.validate_against(&imported).unwrap();
    }
}

#[test]
fn detailed_findings_round_trip_through_json_with_valid_evidence_references() {
    let mut snapshot = fixture_snapshot();
    add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");
    snapshot.report.dns.nameservers.clear();

    let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
    assert!(find_by_code(&findings, "DNS001").is_some());
    assert!(find_by_code(&findings, "ROUTE001-IPV4").is_some());

    let encoded = serde_json::to_vec(&findings).unwrap();
    let decoded: Vec<super::DetailedFinding> = serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded, findings);
    for finding in &decoded {
        finding.validate_against(&snapshot).unwrap();
    }
}


#[test]
fn route_absence_is_suppressed_when_collector_metadata_conflicts_with_issue_records() {
    let mut snapshot = fixture_snapshot();
    add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");

    let routes = snapshot
        .collectors
        .iter_mut()
        .find(|result| result.collector == CollectorId::Routes)
        .unwrap();
    routes.state = CollectorState::Partial;
    routes.issue_codes = vec!["ROUTES_IPV6_QUERY_FAILED".into()];

    let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
    assert!(find_by_code(&findings, "ROUTE001-IPV4").is_none());
    assert!(find_by_code(&findings, "ROUTE001-IPV6").is_none());
}

#[test]
fn route_absence_is_suppressed_when_address_item_count_conflicts_with_report() {
    let mut snapshot = fixture_snapshot();
    add_global_address(&mut snapshot, "enp4s0", "ipv4", "192.0.2.10");

    let addresses = snapshot
        .collectors
        .iter_mut()
        .find(|result| result.collector == CollectorId::Addresses)
        .unwrap();
    addresses.items_collected = Some(0);

    let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
    assert!(find_by_code(&findings, "ROUTE001-IPV4").is_none());
}

#[test]
fn dns_observation_is_suppressed_when_complete_collector_has_partial_issue_metadata() {
    let mut snapshot = fixture_snapshot();
    snapshot.report.dns.nameservers.clear();

    let dns = snapshot
        .collectors
        .iter_mut()
        .find(|result| result.collector == CollectorId::DnsConfiguration)
        .unwrap();
    dns.state = CollectorState::Complete;
    dns.items_collected = Some(0);
    dns.issue_codes = vec!["DNS_NAMESERVERS_EMPTY".into()];

    let findings = diagnose_snapshot_detailed(&snapshot).unwrap();
    assert!(find_by_code(&findings, "DNS001").is_none());
}

#[test]
fn imported_snapshots_with_invalid_envelopes_are_rejected_after_deserialization() {
    let snapshot = fixture_snapshot();
    let base = serde_json::to_value(&snapshot).unwrap();

    let import_and_validate = |value: serde_json::Value| {
        let imported: Snapshot = serde_json::from_value(value).unwrap();
        imported.validate()
    };

    let mut invalid_run_id = base.clone();
    invalid_run_id["metadata"]["run_id"] = serde_json::json!("invalid run id");
    assert!(matches!(
        import_and_validate(invalid_run_id),
        Err(crate::api::SnapshotValidationError::InvalidRunId)
    ));

    let mut invalid_timestamps = base.clone();
    invalid_timestamps["metadata"]["started_at_unix_ms"] = serde_json::json!(10);
    invalid_timestamps["metadata"]["completed_at_unix_ms"] = serde_json::json!(9);
    assert!(matches!(
        import_and_validate(invalid_timestamps),
        Err(crate::api::SnapshotValidationError::CompletionBeforeStart)
    ));

    let mut unsupported_snapshot_version = base.clone();
    unsupported_snapshot_version["metadata"]["schema_version"] = serde_json::json!(u32::MAX);
    assert!(matches!(
        import_and_validate(unsupported_snapshot_version),
        Err(crate::api::SnapshotValidationError::UnsupportedSchemaVersion { .. })
    ));

    let mut unsupported_report_version = base.clone();
    unsupported_report_version["report"]["schema_version"] = serde_json::json!(u32::MAX);
    assert!(matches!(
        import_and_validate(unsupported_report_version),
        Err(crate::api::SnapshotValidationError::UnsupportedReportSchemaVersion { .. })
    ));

    let mut invalid_scope = base.clone();
    invalid_scope["scope"]["interface_filter"] = serde_json::json!("invalid/interface");
    assert!(matches!(
        import_and_validate(invalid_scope),
        Err(crate::api::SnapshotValidationError::InvalidInterfaceFilter)
    ));

    let mut duplicate_collectors = base.clone();
    let first_collector = duplicate_collectors["collectors"][0].clone();
    duplicate_collectors["collectors"]
        .as_array_mut()
        .unwrap()
        .push(first_collector);
    assert!(matches!(
        import_and_validate(duplicate_collectors),
        Err(crate::api::SnapshotValidationError::DuplicateCollector(_))
    ));

    let mut duplicate_evidence = base;
    let first_evidence = duplicate_evidence["evidence"][0].clone();
    duplicate_evidence["evidence"]
        .as_array_mut()
        .unwrap()
        .push(first_evidence);
    assert!(matches!(
        import_and_validate(duplicate_evidence),
        Err(crate::api::SnapshotValidationError::DuplicateEvidenceId(_))
    ));
}
