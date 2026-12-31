use super::{actions::progress_fraction, format_finding, format_snapshot_metadata};
use dex_inspector::{
    model::{Finding, FindingSeverity},
    RunId, SnapshotMetadata, SnapshotScope,
};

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
fn maps_collector_progress_to_a_bounded_fraction() {
    assert_eq!(progress_fraction(Some(1), Some(4)), Some(0.25));
    assert_eq!(progress_fraction(Some(8), Some(4)), Some(1.0));
    assert_eq!(progress_fraction(Some(0), Some(0)), None);
    assert_eq!(progress_fraction(None, Some(4)), None);
}
