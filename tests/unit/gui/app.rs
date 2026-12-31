use super::{
    actions::{collector_selection_label, progress_fraction, request_for_collectors},
    format_finding, format_snapshot_metadata,
    views::collector_summary,
};
use dex_inspector::{
    model::{Finding, FindingSeverity},
    CollectorId, CollectorResult, CollectorSelection, CollectorState, RequestValidationError,
    RunId, SnapshotMetadata, SnapshotScope,
};
use std::collections::BTreeSet;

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
