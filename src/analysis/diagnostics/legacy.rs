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
#[path = "../../../tests/unit/diagnostics.rs"]
mod tests;
