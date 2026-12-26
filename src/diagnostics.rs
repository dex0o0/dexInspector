//! Evidence-based analysis of an already collected network snapshot.
//!
//! This module performs no system calls and never changes network state. Rules
//! intentionally prefer informational observations when the available evidence
//! cannot prove that a configuration is broken.

use crate::api::{CollectionIssue, CollectorId, Snapshot, SnapshotValidationError};
use crate::model::{Diagnostic, DiagnosticSeverity, Finding, FindingSeverity, Report};

/// Analyze a collected report and return deterministic, evidence-backed findings.
///
/// The function only examines the supplied snapshot. It does not refresh data,
/// probe remote hosts, or attempt repairs.
pub fn diagnose(report: &Report) -> Vec<Finding> {
    let mut findings = Vec::new();

    let dns_source_unavailable = report.diagnostics.iter().any(|diagnostic| {
        diagnostic.component == "dns"
            && !diagnostic
                .message
                .starts_with("no nameserver entries were found")
    });

    if report.dns.nameservers.is_empty() && !dns_source_unavailable {
        findings.push(Finding {
            code: "DNS001".into(),
            severity: FindingSeverity::Info,
            title: "No nameserver entries were observed".into(),
            summary: format!(
                "The resolver source '{}' contains no nameserver entries in this snapshot.",
                report.dns.source
            ),
            evidence: vec![
                format!("Resolver source: {}", report.dns.source),
                "Collected nameserver entries: 0".into(),
            ],
            recommendation: "Check the active resolver manager and the source file reported above. Some systems provide resolver configuration through a local service or a different file, so this observation alone does not prove that DNS resolution is unavailable.".into(),
        });
    }

    let addresses_unavailable = report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.component == "addresses");

    for (family, label) in [("ipv4", "IPv4"), ("ipv6", "IPv6")] {
        let route_component = format!("routes_{family}");
        let route_data_unavailable = report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.component == route_component);

        if addresses_unavailable || route_data_unavailable {
            continue;
        }

        let configured_interfaces: Vec<&str> = report
            .interfaces
            .iter()
            .filter(|interface| {
                interface.addresses.iter().any(|address| {
                    let family_matches = address.family == family
                        || matches!(
                            (family, address.family.as_str()),
                            ("ipv4", "inet") | ("ipv6", "inet6")
                        );
                    family_matches && address.scope.as_deref() == Some("global")
                })
            })
            .map(|interface| interface.name.as_str())
            .collect();

        if configured_interfaces.is_empty() {
            continue;
        }

        let has_default_route = report.routes.iter().any(|route| {
            route.family == family && is_default_route_destination(family, &route.destination)
        });

        if !has_default_route {
            let family_route_count = report
                .routes
                .iter()
                .filter(|route| route.family == family)
                .count();

            findings.push(Finding {
                code: format!("ROUTE001-{}", family.to_ascii_uppercase()),
                severity: FindingSeverity::Info,
                title: format!("No {label} default route was observed"),
                summary: format!(
                    "A global {label} address is configured, but no {label} default route was found in the collected routing tables."
                ),
                evidence: vec![
                    format!(
                        "Interfaces with global {label} addresses: {}",
                        configured_interfaces.join(", ")
                    ),
                    format!("Collected {label} routes: {family_route_count}"),
                    "Route discovery queried all routing tables.".into(),
                ],
                recommendation: "This can be intentional on LAN-only or policy-routed systems. If this host is expected to reach destinations outside its directly connected networks, review the routing tables and policy rules with your network manager before changing anything.".into(),
            });
        }
    }

    let incomplete_diagnostics: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            !(diagnostic.component == "dns"
                && diagnostic
                    .message
                    .starts_with("no nameserver entries were found"))
        })
        .collect();

    if !incomplete_diagnostics.is_empty() {
        let evidence = incomplete_diagnostics
            .iter()
            .map(|diagnostic| format!("{}: {}", diagnostic.component, diagnostic.message))
            .collect();

        findings.push(Finding {
            code: "INSPECT001".into(),
            severity: FindingSeverity::Warning,
            title: "Some inspection data may be incomplete".into(),
            summary: format!(
                "{} data-source warning(s) were reported while collecting the snapshot.",
                incomplete_diagnostics.len()
            ),
            evidence,
            recommendation: "Review the evidence below. Findings based on unavailable or partially read sources may be incomplete; install or enable nothing automatically just to silence this warning.".into(),
        });
    }

    findings.sort_by(|left, right| left.code.cmp(&right.code));
    findings
}

/// Analyze a validated snapshot entirely offline, including its structured
/// collection issues. Deserializing a snapshot and calling this function never
/// triggers a refresh or any platform access.
pub fn diagnose_snapshot(snapshot: &Snapshot) -> Result<Vec<Finding>, SnapshotValidationError> {
    snapshot.validate()?;

    let mut report = snapshot.report.clone();
    for issue in &snapshot.issues {
        let (component, message) = snapshot_issue_diagnostic(issue);
        if !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.component == component && diagnostic.message == message)
        {
            report.diagnostics.push(Diagnostic {
                severity: DiagnosticSeverity::Warning,
                component,
                message,
            });
        }
    }

    Ok(diagnose(&report))
}

fn snapshot_issue_diagnostic(issue: &CollectionIssue) -> (String, String) {
    let component = match issue.code.as_str() {
        "DNS_CONFIG_NOT_FOUND" | "DNS_NAMESERVERS_EMPTY" => "dns",
        "ROUTES_IPV4_QUERY_FAILED" | "ROUTES_IPV4_PARSE_FAILED" => "routes_ipv4",
        "ROUTES_IPV6_QUERY_FAILED" | "ROUTES_IPV6_PARSE_FAILED" => "routes_ipv6",
        "RULES_IPV4_QUERY_FAILED" | "RULES_IPV4_PARSE_FAILED" => "rules_ipv4",
        "RULES_IPV6_QUERY_FAILED" | "RULES_IPV6_PARSE_FAILED" => "rules_ipv6",
        _ => issue
            .collector
            .map(CollectorId::as_str)
            .unwrap_or("inspection"),
    }
    .to_owned();

    let message = if issue.code == "DNS_NAMESERVERS_EMPTY" {
        issue.message.clone()
    } else {
        format!("{}: {}", issue.code, issue.message)
    };

    (component, message)
}

fn is_default_route_destination(family: &str, destination: &str) -> bool {
    match family {
        "ipv4" => matches!(destination, "default" | "0.0.0.0/0"),
        "ipv6" => matches!(destination, "default" | "::/0" | "0:0:0:0:0:0:0:0/0"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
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
}
