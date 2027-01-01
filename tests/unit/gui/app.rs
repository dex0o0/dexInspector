use super::{
    actions::{collector_selection_label, progress_fraction, request_for_collectors},
    format_finding, format_snapshot_comparison, format_snapshot_metadata,
    views::{
        collector_summary, filter_detailed_findings, format_collector_status,
        format_detailed_finding, format_interface_details, format_interface_summary,
        format_route_details, format_route_summary, DiagnosticFilters,
    },
};
use dex_inspector::{
    model::{Finding, FindingSeverity, InterfaceAddress, NetworkInterface, Route},
    CollectorId, CollectorResult, CollectorSelection, CollectorState, DetailedFinding, Evidence,
    EvidenceSource, FindingCategory, FindingConfidence, FindingEvidenceRef, RequestValidationError,
    RunId, SnapshotChange, SnapshotChangeKind, SnapshotComparison, SnapshotComparisonOmission,
    SnapshotComparisonOmissionReason, SnapshotEntity, SnapshotMetadata, SnapshotScope,
};
use std::collections::BTreeSet;


#[test]
fn formats_interface_summary_and_expandable_details() {
    let interface = NetworkInterface {
        name: "wlan0".into(),
        index: Some(3),
        mac_address: Some("02:00:00:00:00:01".into()),
        mtu: Some(1500),
        oper_state: Some("up".into()),
        carrier: Some(true),
        addresses: vec![InterfaceAddress {
            family: "inet".into(),
            local: "192.0.2.10".into(),
            prefix_len: 24,
            scope: Some("global".into()),
            label: Some("wlan0".into()),
        }],
    };

    let summary = format_interface_summary(&interface);
    let details = format_interface_details(&interface);

    assert_eq!(summary, "wlan0 · state: up · 1 address(es)");
    assert!(details.contains("MAC address: 02:00:00:00:00:01"));
    assert!(details.contains("Index: 3"));
    assert!(details.contains("MTU: 1500"));
    assert!(details.contains("Carrier: present"));
    assert!(details.contains("inet 192.0.2.10/24"));
    assert!(details.contains("scope: global"));
    assert!(details.contains("label: wlan0"));
}

#[test]
fn formats_route_summary_and_expandable_details() {
    let route = Route {
        family: "ipv4".into(),
        destination: "default".into(),
        gateway: Some("192.0.2.1".into()),
        device: Some("eth0".into()),
        protocol: Some("static".into()),
        scope: Some("global".into()),
        table: Some("main".into()),
        metric: Some(100),
        route_type: Some("unicast".into()),
    };

    let summary = format_route_summary(&route);
    let details = format_route_details(&route);

    assert_eq!(summary, "ipv4 default · via 192.0.2.1 · dev eth0");
    assert!(details.contains("Table: main"));
    assert!(details.contains("Metric: 100"));
    assert!(details.contains("Type: unicast"));
    assert!(details.contains("Protocol: static"));
    assert!(details.contains("Scope: global"));
}

#[test]
fn formats_finding_code_severity_evidence_and_recommendation() {
    let finding = Finding {
        code: "DNS001".into(),
        severity: FindingSeverity::Info,
        title: "No nameserver entries were observed".into(),
        summary: "The resolver source contains no nameserver entries.".into(),
        evidence: vec!["Collected nameserver entries: 0".into()],
        recommendation: "Review the active resolver manager.".into(),
    };

    let rendered = format_finding(&finding);

    assert!(rendered.contains("[INFO] DNS001"));
    assert!(rendered.contains("No nameserver entries were observed"));
    assert!(rendered.contains("Collected nameserver entries: 0"));
    assert!(rendered.contains("Review the active resolver manager."));
}

#[test]
fn formats_snapshot_metadata_without_inventing_unknown_scope() {
    let metadata = SnapshotMetadata {
        schema_version: 1,
        run_id: RunId::new("run-test-1").expect("test run ID is valid"),
        started_at_unix_ms: 1_000,
        completed_at_unix_ms: 1_250,
        duration_ms: 250,
    };

    let unknown_scope = format_snapshot_metadata(&metadata, None);
    assert!(unknown_scope.contains("run-test-1"));
    assert!(unknown_scope.contains("250 ms"));
    assert!(unknown_scope.contains("unknown legacy scope"));

    let unfiltered_scope = format_snapshot_metadata(
        &metadata,
        Some(&SnapshotScope {
            interface_filter: None,
        }),
    );
    assert!(unfiltered_scope.contains("all interfaces"));
}

#[test]
fn builds_valid_all_and_selective_collector_requests() {
    let all = CollectorId::ALL.into_iter().collect::<BTreeSet<_>>();
    let all_request = request_for_collectors(&all);

    assert_eq!(all_request.collectors, CollectorSelection::All);
    assert!(all_request.validate().is_ok());
    assert_eq!(collector_selection_label(all.len()), "All collectors");

    let selected = [CollectorId::Routes, CollectorId::DnsOwnership]
        .into_iter()
        .collect::<BTreeSet<_>>();
    let selected_request = request_for_collectors(&selected);

    assert_eq!(
        selected_request.collectors,
        CollectorSelection::Only(selected.clone())
    );
    assert!(selected_request.validate().is_ok());
    assert_eq!(
        collector_selection_label(selected.len()),
        "2 of 7 collectors"
    );

    let empty_request = request_for_collectors(&BTreeSet::new());
    assert_eq!(
        empty_request.validate(),
        Err(RequestValidationError::EmptyCollectorSelection)
    );
}

#[test]
fn distinguishes_uncollected_unavailable_and_empty_sources() {
    let selected_and_empty = [CollectorResult {
        collector: CollectorId::Routes,
        state: CollectorState::Complete,
        started_at_unix_ms: None,
        duration_ms: Some(1),
        items_collected: Some(0),
        issue_codes: Vec::new(),
    }];
    let failed = [CollectorResult {
        collector: CollectorId::Routes,
        state: CollectorState::Failed,
        started_at_unix_ms: None,
        duration_ms: None,
        items_collected: None,
        issue_codes: vec!["ROUTES_FAILED".into()],
    }];

    assert_eq!(
        collector_summary(&selected_and_empty, &[CollectorId::Routes], 0),
        "0"
    );
    assert_eq!(
        collector_summary(&failed, &[CollectorId::Routes], 0),
        "unavailable"
    );
    assert_eq!(
        collector_summary(&[], &[CollectorId::Routes], 0),
        "not collected"
    );
}

#[test]
fn maps_collector_progress_to_a_bounded_fraction() {
    assert_eq!(progress_fraction(Some(1), Some(4)), Some(0.25));
    assert_eq!(progress_fraction(Some(8), Some(4)), Some(1.0));
    assert_eq!(progress_fraction(Some(0), Some(0)), None);
    assert_eq!(progress_fraction(None, Some(4)), None);
}

#[test]
fn formats_detailed_findings_with_resolved_evidence_provenance() {
    let finding = DetailedFinding {
        snapshot_run_id: RunId::new("evidence-drilldown-test").unwrap(),
        code: "DNS001".into(),
        category: FindingCategory::Dns,
        severity: FindingSeverity::Info,
        confidence: FindingConfidence::Medium,
        title: "No nameserver entries were observed".into(),
        summary: "The resolver source was read but contained no nameserver entries.".into(),
        evidence: vec![FindingEvidenceRef {
            evidence_id: "dns-config-record".into(),
            collector: CollectorId::DnsConfiguration,
            field_path: "report.dns.nameservers".into(),
            observed_value: "[]".into(),
        }],
        recommendation: "Review the active resolver manager.".into(),
    };
    let evidence = [Evidence {
        id: "dns-config-record".into(),
        source: EvidenceSource::ResolvConf,
        subject: Some("dns_configuration".into()),
        observed_at_unix_ms: Some(1_234),
        description: "Resolver configuration was read from /etc/resolv.conf.".into(),
    }];

    let rendered = format_detailed_finding(&finding, &evidence);

    assert!(rendered.contains("Finding: DNS001"));
    assert!(rendered.contains("Category: DNS"));
    assert!(rendered.contains("Severity: Info"));
    assert!(rendered.contains("Confidence: Medium"));
    assert!(rendered.contains("Snapshot run: evidence-drilldown-test"));
    assert!(rendered.contains("Evidence ID: dns-config-record"));
    assert!(rendered.contains("Collector: dns_configuration"));
    assert!(rendered.contains("Field path: report.dns.nameservers"));
    assert!(rendered.contains("Observed value: []"));
    assert!(rendered.contains("Source: ResolvConf"));
    assert!(rendered.contains("Observed at (Unix ms): 1234"));
    assert!(rendered.contains("Resolver configuration was read from /etc/resolv.conf."));
    assert!(rendered.contains("Review the active resolver manager."));
}

#[test]
fn reports_unresolved_evidence_records_without_inventing_provenance() {
    let finding = DetailedFinding {
        snapshot_run_id: RunId::new("missing-evidence-test").unwrap(),
        code: "INSPECT001".into(),
        category: FindingCategory::CollectionQuality,
        severity: FindingSeverity::Warning,
        confidence: FindingConfidence::High,
        title: "Some inspection data may be incomplete".into(),
        summary: "One collection-quality issue was reported.".into(),
        evidence: vec![FindingEvidenceRef {
            evidence_id: "missing-record".into(),
            collector: CollectorId::Routes,
            field_path: "issues[0]".into(),
            observed_value: "ROUTES_FAILED".into(),
        }],
        recommendation: "Review the collection issue.".into(),
    };

    let rendered = format_detailed_finding(&finding, &[]);

    assert!(rendered.contains("Evidence ID: missing-record"));
    assert!(rendered.contains("Source: unresolved"));
    assert!(rendered.contains("Referenced evidence record was not found in this snapshot."));
}

#[test]
fn formats_snapshot_comparison_changes_and_omitted_coverage() {
    let comparison = SnapshotComparison {
        schema_version: 1,
        before_run_id: RunId::new("before-run").unwrap(),
        after_run_id: RunId::new("after-run").unwrap(),
        changes: vec![SnapshotChange {
            entity: SnapshotEntity::Route,
            key: "ipv4|default|main|eth0".into(),
            kind: SnapshotChangeKind::Modified,
            before: None,
            after: None,
            before_evidence: vec!["collector-routes".into()],
            after_evidence: vec!["collector-routes".into()],
        }],
        omitted_collectors: vec![SnapshotComparisonOmission {
            collector: CollectorId::Interfaces,
            before_state: Some(CollectorState::Complete),
            after_state: Some(CollectorState::Complete),
            reason: Some(SnapshotComparisonOmissionReason::RequestScopeMismatch),
        }],
    };

    let rendered = format_snapshot_comparison(&comparison);

    assert!(rendered.contains("Before run: before-run"));
    assert!(rendered.contains("After run: after-run"));
    assert!(rendered.contains("Changes: 1 total (0 added, 0 removed, 1 modified)"));
    assert!(rendered.contains("Modified Route"));
    assert!(rendered.contains("collector-routes"));
    assert!(rendered.contains("interfaces"));
    assert!(rendered.contains("Reason: request scopes differ"));
}

fn detailed_finding(
    code: &str,
    category: FindingCategory,
    severity: FindingSeverity,
) -> DetailedFinding {
    DetailedFinding {
        snapshot_run_id: RunId::new("filter-test-run").unwrap(),
        code: code.into(),
        category,
        severity,
        confidence: FindingConfidence::High,
        title: format!("{code} test finding"),
        summary: "A synthetic finding used by the GUI filter test.".into(),
        evidence: Vec::new(),
        recommendation: "No action required.".into(),
    }
}

#[test]
fn filters_detailed_findings_by_severity_and_category() {
    let findings = vec![
        detailed_finding("DNS001", FindingCategory::Dns, FindingSeverity::Info),
        detailed_finding(
            "ROUTE001",
            FindingCategory::Routing,
            FindingSeverity::Warning,
        ),
        detailed_finding(
            "INSPECT001",
            FindingCategory::CollectionQuality,
            FindingSeverity::Warning,
        ),
    ];

    assert_eq!(
        filter_detailed_findings(&findings, DiagnosticFilters::default()).len(),
        3
    );

    let warnings_only = DiagnosticFilters {
        info: false,
        ..DiagnosticFilters::default()
    };
    let warnings = filter_detailed_findings(&findings, warnings_only);
    assert_eq!(
        warnings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>(),
        vec!["ROUTE001", "INSPECT001"]
    );

    let routing_only = DiagnosticFilters {
        dns: false,
        collection_quality: false,
        ..DiagnosticFilters::default()
    };
    let routing = filter_detailed_findings(&findings, routing_only);
    assert_eq!(routing.len(), 1);
    assert_eq!(routing[0].code, "ROUTE001");

    let no_categories = DiagnosticFilters {
        dns: false,
        routing: false,
        collection_quality: false,
        ..DiagnosticFilters::default()
    };
    assert!(filter_detailed_findings(&findings, no_categories).is_empty());
}

#[test]
fn formats_collector_coverage_without_assuming_missing_results_were_requested() {
    let partial = CollectorResult {
        collector: CollectorId::DnsConfiguration,
        state: CollectorState::Partial,
        started_at_unix_ms: None,
        duration_ms: Some(12),
        items_collected: Some(2),
        issue_codes: vec!["DNS_NAMESERVERS_EMPTY".into()],
    };
    let partial_status = format_collector_status(CollectorId::DnsConfiguration, Some(&partial));
    assert!(partial_status.contains("dns_configuration: partial"));
    assert!(partial_status.contains("2 item(s)"));
    assert!(partial_status.contains("12 ms"));
    assert!(partial_status.contains("DNS_NAMESERVERS_EMPTY"));

    assert_eq!(
        format_collector_status(CollectorId::Routes, None),
        "routes: no result recorded"
    );

    let failed = CollectorResult {
        collector: CollectorId::Routes,
        state: CollectorState::Failed,
        started_at_unix_ms: None,
        duration_ms: None,
        items_collected: None,
        issue_codes: vec!["ROUTES_FAILED".into()],
    };
    let failed_status = format_collector_status(CollectorId::Routes, Some(&failed));
    assert!(failed_status.contains("routes: failed"));
    assert!(failed_status.contains("item count unavailable"));
}
