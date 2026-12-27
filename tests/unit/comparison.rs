use super::{compare_snapshots, SnapshotChangeKind, SnapshotEntity};
    use crate::api::{
        CollectorId, CollectorResult, CollectorState, Evidence, EvidenceSource, RunId, Snapshot,
        SnapshotMetadata, SnapshotScope, SNAPSHOT_SCHEMA_VERSION,
    };
    use crate::model::{
        DnsConfig, DnsOwnership, NetworkInterface, NetworkServices, Report, Route,
        SystemdUnitStatus,
    };

    fn report() -> Report {
        Report {
            schema_version: 1,
            generated_at_unix: 1,
            interfaces: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
            network_services: NetworkServices {
                service_manager: "systemd".into(),
                network_managers: Vec::new(),
                routing_helpers: Vec::new(),
                resolver_services: Vec::new(),
            },
            dns_ownership: DnsOwnership {
                resolver_file: "/etc/resolv.conf".into(),
                is_symlink: false,
                symlink_target: None,
                resolved_target: Some("/etc/resolv.conf".into()),
                owner_hint: None,
                confidence: "unknown".into(),
                evidence: "regular resolver file".into(),
            },
            dns: DnsConfig {
                source: "/etc/resolv.conf".into(),
                nameservers: vec!["192.0.2.53".into()],
                search_domains: Vec::new(),
                options: Vec::new(),
            },
            diagnostics: Vec::new(),
        }
    }

    fn complete_snapshot(run_id: &str, report: Report) -> Snapshot {
        Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new(run_id).unwrap(),
                started_at_unix_ms: 1_000,
                completed_at_unix_ms: 1_100,
                duration_ms: 100,
            },
            report,
            collectors: CollectorId::ALL
                .into_iter()
                .map(|collector| CollectorResult {
                    collector,
                    state: CollectorState::Complete,
                    started_at_unix_ms: Some(1_000),
                    duration_ms: Some(10),
                    items_collected: Some(1),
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
                    subject: None,
                    observed_at_unix_ms: Some(1_100),
                    description: "fixture".into(),
                })
                .collect(),
        }
    }

    fn interface(mtu: u32) -> NetworkInterface {
        NetworkInterface {
            name: "eth0".into(),
            index: Some(2),
            mac_address: Some("02:00:00:00:00:01".into()),
            mtu: Some(mtu),
            oper_state: Some("up".into()),
            carrier: Some(true),
            addresses: Vec::new(),
        }
    }

    fn default_route(gateway: &str) -> Route {
        Route {
            family: "ipv4".into(),
            destination: "default".into(),
            gateway: Some(gateway.into()),
            device: Some("eth0".into()),
            protocol: Some("static".into()),
            scope: None,
            table: Some("main".into()),
            metric: Some(100),
            route_type: None,
        }
    }

    #[test]
    fn identical_complete_snapshots_have_no_changes() {
        let before = complete_snapshot("before-run", report());
        let after = complete_snapshot("after-run", report());

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.changes.is_empty());
        assert!(result.omitted_collectors.is_empty());
        assert_eq!(result.before_run_id.as_str(), "before-run");
        assert_eq!(result.after_run_id.as_str(), "after-run");
    }

    #[test]
    fn reports_added_removed_and_modified_entities_with_provenance() {
        let mut before_report = report();
        before_report.interfaces.push(interface(1500));
        before_report.routes.push(default_route("192.0.2.1"));

        let mut after_report = report();
        after_report.interfaces.push(interface(1400));
        after_report.routes.push(default_route("192.0.2.2"));
        after_report.dns.nameservers.push("192.0.2.54".into());
        after_report
            .network_services
            .network_managers
            .push(SystemdUnitStatus {
                unit: "NetworkManager.service".into(),
                load_state: Some("loaded".into()),
                active_state: Some("active".into()),
                sub_state: Some("running".into()),
            });

        let before = complete_snapshot("before", before_report);
        let after = complete_snapshot("after", after_report);
        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Interface
                && change.key == "eth0"
                && change.kind == SnapshotChangeKind::Modified
                && change.before_evidence == ["collector-interfaces"]
                && change.after_evidence == ["collector-interfaces"]
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Route && change.kind == SnapshotChangeKind::Modified
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::DnsNameserver
                && change.key == "192.0.2.54"
                && change.kind == SnapshotChangeKind::Added
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::NetworkManager
                && change.kind == SnapshotChangeKind::Added
        }));
    }

    #[test]
    fn incomplete_collector_never_turns_missing_data_into_removals() {
        let mut before_report = report();
        before_report.dns.nameservers = vec!["192.0.2.53".into()];
        let mut after_report = report();
        after_report.dns.nameservers.clear();

        let before = complete_snapshot("before", before_report);
        let mut after = complete_snapshot("after", after_report);
        let dns_result = after
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::DnsConfiguration)
            .unwrap();
        dns_result.state = CollectorState::Partial;

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(!result
            .changes
            .iter()
            .any(|change| change.entity == SnapshotEntity::DnsNameserver));
        assert!(result.omitted_collectors.iter().any(|omission| {
            omission.collector == CollectorId::DnsConfiguration
                && omission.before_state == Some(CollectorState::Complete)
                && omission.after_state == Some(CollectorState::Partial)
        }));
    }

    #[test]
    fn uncollected_sources_are_reported_as_omitted_coverage() {
        let before = complete_snapshot("before", report());
        let mut after = complete_snapshot("after", report());
        after
            .collectors
            .retain(|result| result.collector != CollectorId::Routes);

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.omitted_collectors.iter().any(|omission| {
            omission.collector == CollectorId::Routes
                && omission.before_state == Some(CollectorState::Complete)
                && omission.after_state.is_none()
        }));
    }

    #[test]
    fn scope_sensitive_collectors_are_omitted_when_request_scope_differs() {
        let mut before_report = report();
        before_report.interfaces.push(interface(1500));
        before_report.routes.push(default_route("192.0.2.1"));
        let mut after_report = report();
        after_report.interfaces.push(interface(1400));
        after_report.routes.push(default_route("192.0.2.2"));

        let before = complete_snapshot("before-scope", before_report);
        let mut after = complete_snapshot("after-scope", after_report);
        after.scope.as_mut().unwrap().interface_filter = Some("eth0".into());

        let result = compare_snapshots(&before, &after).unwrap();

        for collector in [
            CollectorId::Interfaces,
            CollectorId::Addresses,
            CollectorId::Routes,
        ] {
            assert!(result.omitted_collectors.iter().any(|omission| {
                omission.collector == collector
                    && omission.before_state == Some(CollectorState::Complete)
                    && omission.after_state == Some(CollectorState::Complete)
                    && omission.reason
                        == Some(super::SnapshotComparisonOmissionReason::RequestScopeMismatch)
            }));
        }
        assert!(!result.changes.iter().any(|change| matches!(
            change.entity,
            SnapshotEntity::Interface | SnapshotEntity::InterfaceAddress | SnapshotEntity::Route
        )));
        assert!(!result.omitted_collectors.iter().any(|omission| {
            matches!(
                omission.collector,
                CollectorId::DnsConfiguration | CollectorId::NetworkServices
            )
        }));
    }

    #[test]
    fn unknown_legacy_scope_suppresses_scope_sensitive_snapshot_comparison() {
        let mut before = complete_snapshot("before-unknown-scope", report());
        let after = complete_snapshot("after-known-scope", report());
        before.scope = None;

        let result = compare_snapshots(&before, &after).unwrap();

        assert_eq!(
            result
                .omitted_collectors
                .iter()
                .filter(|omission| omission.reason
                    == Some(super::SnapshotComparisonOmissionReason::RequestScopeUnknown))
                .count(),
            3
        );
        assert!(result
            .omitted_collectors
            .iter()
            .any(|omission| omission.collector == CollectorId::Routes));
    }

    #[test]
    fn identical_filtered_scope_remains_comparable() {
        let mut before = complete_snapshot("before-filtered", report());
        let mut after = complete_snapshot("after-filtered", report());
        before.scope.as_mut().unwrap().interface_filter = Some("eth0".into());
        after.scope.as_mut().unwrap().interface_filter = Some("eth0".into());

        let mut before_report = before.report.clone();
        before_report.interfaces.push(interface(1500));
        before.report = before_report;
        let mut after_report = after.report.clone();
        after_report.interfaces.push(interface(1400));
        after.report = after_report;

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.omitted_collectors.iter().all(|omission| {
            !matches!(
                omission.collector,
                CollectorId::Interfaces | CollectorId::Addresses | CollectorId::Routes
            )
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Interface
                && change.kind == SnapshotChangeKind::Modified
        }));
    }

    #[test]
    fn rejects_invalid_snapshots_before_comparison() {
        let mut before = complete_snapshot("before", report());
        before.metadata.completed_at_unix_ms = 0;
        let after = complete_snapshot("after", report());

        assert!(matches!(
            compare_snapshots(&before, &after),
            Err(super::SnapshotComparisonError::BeforeSnapshotInvalid(_))
        ));
    }

    #[test]
    fn comparison_result_round_trips_through_json() {
        let before = complete_snapshot("before", report());
        let mut after_report = report();
        after_report.interfaces.push(interface(1500));
        let after = complete_snapshot("after", after_report);

        let comparison = compare_snapshots(&before, &after).unwrap();
        let encoded = serde_json::to_string(&comparison).unwrap();
        let decoded: super::SnapshotComparison = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded, comparison);
    }
