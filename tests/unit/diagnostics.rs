use super::diagnose;
    use crate::model::{
        Diagnostic, DiagnosticSeverity, DnsConfig, DnsOwnership, FindingSeverity, InterfaceAddress,
        NetworkInterface, NetworkServices, Report, Route,
    };

    fn sample_report() -> Report {
        Report {
            schema_version: 1,
            generated_at_unix: 0,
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
                resolved_target: None,
                owner_hint: None,
                confidence: "unknown".into(),
                evidence: "test fixture".into(),
            },
            dns: DnsConfig {
                source: "/etc/resolv.conf".into(),
                nameservers: vec!["127.0.0.53".into()],
                search_domains: Vec::new(),
                options: Vec::new(),
            },
            diagnostics: Vec::new(),
        }
    }

    fn global_interface(name: &str, family: &str, address: &str) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            index: Some(2),
            mac_address: None,
            mtu: Some(1500),
            oper_state: Some("up".into()),
            carrier: Some(true),
            addresses: vec![InterfaceAddress {
                family: family.into(),
                local: address.into(),
                prefix_len: if family == "ipv4" { 24 } else { 64 },
                scope: Some("global".into()),
                label: None,
            }],
        }
    }

    fn default_route(family: &str, destination: &str, table: &str) -> Route {
        Route {
            family: family.into(),
            destination: destination.into(),
            gateway: None,
            device: Some("eth0".into()),
            protocol: Some("static".into()),
            scope: None,
            table: Some(table.into()),
            metric: Some(100),
            route_type: None,
        }
    }

    fn warning(component: &str, message: &str) -> Diagnostic {
        Diagnostic {
            severity: DiagnosticSeverity::Warning,
            component: component.into(),
            message: message.into(),
        }
    }

    #[test]
    fn diagnoses_imported_snapshot_issues_without_live_collection() {
        use crate::api::{
            CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult, CollectorState,
            Evidence, EvidenceSource, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
            SNAPSHOT_SCHEMA_VERSION,
        };

        let mut report = sample_report();
        report.dns.nameservers.clear();
        let snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("offline-diagnostic").unwrap(),
                started_at_unix_ms: 1,
                completed_at_unix_ms: 2,
                duration_ms: 1,
            },
            report,
            collectors: vec![CollectorResult {
                collector: CollectorId::DnsConfiguration,
                state: CollectorState::Unavailable,
                started_at_unix_ms: None,
                duration_ms: None,
                items_collected: Some(0),
                issue_codes: vec!["DNS_CONFIG_NOT_FOUND".into()],
            }],
            issues: vec![CollectionIssue {
                code: "DNS_CONFIG_NOT_FOUND".into(),
                collector: Some(CollectorId::DnsConfiguration),
                severity: CollectionIssueSeverity::Warning,
                message: "resolver file was unavailable".into(),
            }],
            evidence: vec![Evidence {
                id: "imported-dns".into(),
                source: EvidenceSource::ImportedSnapshot,
                subject: None,
                observed_at_unix_ms: None,
                description: "offline fixture".into(),
            }],
        };

        let findings = super::diagnose_snapshot(&snapshot).unwrap();

        assert!(findings.iter().any(|finding| finding.code == "INSPECT001"));
        assert!(!findings.iter().any(|finding| finding.code == "DNS001"));
    }

    #[test]
    fn rejects_invalid_snapshot_before_offline_diagnosis() {
        use crate::api::{
            RunId, Snapshot, SnapshotMetadata, SnapshotScope, SNAPSHOT_SCHEMA_VERSION,
        };

        let invalid = sample_report();
        let snapshot = Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new("invalid-offline").unwrap(),
                started_at_unix_ms: 10,
                completed_at_unix_ms: 9,
                duration_ms: 1,
            },
            report: invalid,
            collectors: Vec::new(),
            issues: Vec::new(),
            evidence: Vec::new(),
        };

        assert!(super::diagnose_snapshot(&snapshot).is_err());
    }

    #[test]
    fn reports_no_nameserver_entries_without_claiming_dns_is_down() {
        let mut report = sample_report();
        report.dns.nameservers.clear();
        report.diagnostics.push(warning(
            "dns",
            "no nameserver entries were found in /etc/resolv.conf",
        ));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "DNS001");
        assert!(matches!(findings[0].severity, FindingSeverity::Info));
        assert!(findings[0].summary.contains("no nameserver entries"));
    }

    #[test]
    fn does_not_infer_missing_nameservers_when_resolver_file_cannot_be_read() {
        let mut report = sample_report();
        report.dns.nameservers.clear();
        report.diagnostics.push(warning(
            "dns",
            "cannot read /etc/resolv.conf: permission denied",
        ));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "INSPECT001");
    }

    #[test]
    fn reports_missing_default_route_only_when_global_address_exists() {
        let mut report = sample_report();
        report
            .interfaces
            .push(global_interface("enp4s0", "ipv4", "192.0.2.10"));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "ROUTE001-IPV4");
        assert!(matches!(findings[0].severity, FindingSeverity::Info));
        assert!(findings[0]
            .evidence
            .iter()
            .any(|item| item.contains("enp4s0")));
    }

    #[test]
    fn does_not_infer_missing_default_route_when_route_discovery_failed() {
        let mut report = sample_report();
        report
            .interfaces
            .push(global_interface("enp4s0", "ipv4", "192.0.2.10"));
        report
            .diagnostics
            .push(warning("routes_ipv4", "ip route query failed"));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "INSPECT001");
    }

    #[test]
    fn does_not_flag_default_route_in_an_alternate_table_as_missing() {
        let mut report = sample_report();
        report
            .interfaces
            .push(global_interface("enp4s0", "ipv4", "192.0.2.10"));
        report.routes.push(default_route("ipv4", "default", "100"));

        let findings = diagnose(&report);

        assert!(findings.is_empty());
    }

    #[test]
    fn reports_ipv6_default_route_independently() {
        let mut report = sample_report();
        report
            .interfaces
            .push(global_interface("enp4s0", "ipv6", "2001:db8::10"));
        report.routes.push(default_route("ipv4", "default", "main"));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "ROUTE001-IPV6");
    }

    #[test]
    fn includes_partial_inspection_warnings_as_evidence() {
        let mut report = sample_report();
        report
            .diagnostics
            .push(warning("routes_ipv6", "ip command unavailable"));

        let findings = diagnose(&report);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "INSPECT001");
        assert!(matches!(findings[0].severity, FindingSeverity::Warning));
        assert!(findings[0].evidence[0].contains("routes_ipv6"));
    }
