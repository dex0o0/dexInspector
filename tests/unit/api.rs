use super::{
    CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorSelection,
    CollectorState, Evidence, EvidenceSource, InspectionEvent, InspectionOutcome,
    InspectionRequest, RequestValidationError, RouteQuery, RouteQueryValidationError, RunId,
    Snapshot, SnapshotMetadata, SnapshotScope, SNAPSHOT_SCHEMA_VERSION,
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

    let mut invalid_snapshot_schema = decoded.clone();
    invalid_snapshot_schema.metadata.schema_version += 1;
    assert!(matches!(
        invalid_snapshot_schema.validate(),
        Err(super::SnapshotValidationError::UnsupportedSchemaVersion { .. })
    ));
}

#[test]
fn older_snapshot_json_without_scope_remains_readable_as_unknown_scope() {
    let encoded = include_str!("../fixtures/snapshots/v1_without_scope.json");
    let decoded: Snapshot = serde_json::from_str(encoded).unwrap();

    assert_eq!(decoded.metadata.schema_version, SNAPSHOT_SCHEMA_VERSION);
    assert_eq!(decoded.scope, None);
    decoded.validate().unwrap();

    let round_tripped: Snapshot =
        serde_json::from_slice(&serde_json::to_vec(&decoded).unwrap()).unwrap();
    assert_eq!(round_tripped, decoded);
    assert_eq!(round_tripped.scope, None);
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
fn generated_valid_identifiers_and_scopes_round_trip_through_snapshot_json() {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

    for length in 1..=128 {
        let run_id: String = (0..length)
            .map(|index| ALPHABET[(index * 37 + length * 11) % ALPHABET.len()] as char)
            .collect();
        let interface_filter = if length % 2 == 0 {
            let filter_len = (length % 15) + 1;
            Some(
                (0..filter_len)
                    .map(|index| ALPHABET[(index * 13 + length) % 26] as char)
                    .collect(),
            )
        } else {
            None
        };

        let snapshot = Snapshot {
            scope: Some(SnapshotScope { interface_filter }),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new(run_id).unwrap(),
                started_at_unix_ms: length as u64,
                completed_at_unix_ms: length as u64 + 1,
                duration_ms: 1,
            },
            report: empty_report(),
            collectors: Vec::new(),
            issues: Vec::new(),
            evidence: Vec::new(),
        };

        snapshot.validate().unwrap();
        let encoded = serde_json::to_vec(&snapshot).unwrap();
        let decoded: Snapshot = serde_json::from_slice(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded, snapshot);
    }
}

#[test]
fn generated_run_id_and_interface_filter_boundaries_are_rejected_consistently() {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

    for length in 0..=132 {
        let candidate: String = (0..length)
            .map(|index| ALPHABET[(index * 19 + length) % ALPHABET.len()] as char)
            .collect();
        assert_eq!(
            RunId::new(candidate).is_ok(),
            (1..=128).contains(&length),
            "unexpected RunId acceptance for length {length}"
        );
    }

    for length in 0..=17 {
        let scope = SnapshotScope {
            interface_filter: Some("a".repeat(length)),
        };
        assert_eq!(
            scope.validate().is_ok(),
            (1..=15).contains(&length),
            "unexpected interface-filter acceptance for length {length}"
        );
    }

    for invalid in ["bad/name", "bad name", "bad\tname", "bad\0name"] {
        assert!(
            SnapshotScope {
                interface_filter: Some(invalid.into()),
            }
            .validate()
            .is_err(),
            "invalid interface filter was accepted: {invalid:?}"
        );
    }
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
