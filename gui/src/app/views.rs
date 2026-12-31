#[cfg(test)]
use dex_inspector::model::Finding;

use super::*;

pub(super) fn format_snapshot_metadata(
    metadata: &SnapshotMetadata,
    scope: Option<&SnapshotScope>,
) -> String {
    let scope_label = match scope {
        Some(scope) => scope
            .interface_filter
            .as_deref()
            .map(|interface| format!("interface {interface}"))
            .unwrap_or_else(|| "all interfaces".into()),
        None => "unknown legacy scope".into(),
    };

    format!(
        "Run ID: {}\nSnapshot schema: {}\nDuration: {} ms\nScope: {}",
        metadata.run_id.as_str(),
        metadata.schema_version,
        metadata.duration_ms,
        scope_label
    )
}



fn comparison_entity_label(entity: SnapshotEntity) -> &'static str {
    match entity {
        SnapshotEntity::Interface => "Interface",
        SnapshotEntity::InterfaceAddress => "Interface address",
        SnapshotEntity::Route => "Route",
        SnapshotEntity::PolicyRule => "Policy rule",
        SnapshotEntity::DnsNameserver => "DNS nameserver",
        SnapshotEntity::DnsSearchDomain => "DNS search domain",
        SnapshotEntity::DnsOption => "DNS option",
        SnapshotEntity::DnsOwnership => "DNS ownership",
        SnapshotEntity::NetworkManager => "Network manager",
        SnapshotEntity::RoutingHelper => "Routing helper",
        SnapshotEntity::ResolverService => "Resolver service",
    }
}

fn comparison_change_kind_label(kind: SnapshotChangeKind) -> &'static str {
    match kind {
        SnapshotChangeKind::Added => "Added",
        SnapshotChangeKind::Removed => "Removed",
        SnapshotChangeKind::Modified => "Modified",
    }
}

fn comparison_omission_reason_label(
    reason: Option<SnapshotComparisonOmissionReason>,
) -> &'static str {
    match reason {
        Some(SnapshotComparisonOmissionReason::RequestScopeUnknown) => {
            "request scope is unknown"
        }
        Some(SnapshotComparisonOmissionReason::RequestScopeMismatch) => {
            "request scopes differ"
        }
        None => "collector did not complete in both snapshots",
    }
}

fn comparison_value(value: Option<&serde_json::Value>) -> String {
    value.map(ToString::to_string).unwrap_or_else(|| "—".into())
}

/// Format a comparison without hiding changes or incomplete collector coverage.
pub(super) fn format_snapshot_comparison(comparison: &SnapshotComparison) -> String {
    let added = comparison
        .changes
        .iter()
        .filter(|change| change.kind == SnapshotChangeKind::Added)
        .count();
    let removed = comparison
        .changes
        .iter()
        .filter(|change| change.kind == SnapshotChangeKind::Removed)
        .count();
    let modified = comparison
        .changes
        .iter()
        .filter(|change| change.kind == SnapshotChangeKind::Modified)
        .count();

    let mut sections = vec![format!(
        "Before run: {}\\nAfter run: {}\\nChanges: {} total ({} added, {} removed, {} modified)\\nOmitted collectors: {}",
        comparison.before_run_id.as_str(),
        comparison.after_run_id.as_str(),
        comparison.changes.len(),
        added,
        removed,
        modified,
        comparison.omitted_collectors.len()
    )];

    if comparison.changes.is_empty() {
        sections.push("No entity changes were observed in the comparable collector coverage.".into());
    } else {
        sections.push("Changes:".into());
        sections.extend(comparison.changes.iter().map(|change| {
            format!(
                "{} {} — {}\\nBefore: {}\\nAfter: {}\\nBefore evidence: {}\\nAfter evidence: {}",
                comparison_change_kind_label(change.kind),
                comparison_entity_label(change.entity),
                change.key,
                comparison_value(change.before.as_ref()),
                comparison_value(change.after.as_ref()),
                if change.before_evidence.is_empty() {
                    "—".into()
                } else {
                    change.before_evidence.join(", ")
                },
                if change.after_evidence.is_empty() {
                    "—".into()
                } else {
                    change.after_evidence.join(", ")
                }
            )
        }));
    }

    if comparison.omitted_collectors.is_empty() {
        sections.push("Omitted coverage: none.".into());
    } else {
        sections.push("Omitted coverage:".into());
        sections.extend(comparison.omitted_collectors.iter().map(|omission| {
            format!(
                "{}\\nBefore state: {}\\nAfter state: {}\\nReason: {}",
                omission.collector.as_str(),
                omission
                    .before_state
                    .map(|state| format!("{state:?}"))
                    .unwrap_or_else(|| "not collected".into()),
                omission
                    .after_state
                    .map(|state| format!("{state:?}"))
                    .unwrap_or_else(|| "not collected".into()),
                comparison_omission_reason_label(omission.reason)
            )
        }));
    }

    sections.join("\\n\\n")
}

/// Compare only the two snapshots retained by the GTK application.
pub(super) fn render_snapshot_comparison(state: &mut UiState) {
    clear(&state.views.comparison);
    append_heading(&state.views.comparison, "Snapshot comparison");
    append_body(
        &state.views.comparison,
        "Compares the two most recent snapshots retained in memory. Refresh again to create a new comparison; history is not persisted.",
    );

    let (Some(before), Some(after)) = (
        state.previous_snapshot.as_ref(),
        state.snapshot.as_ref(),
    ) else {
        append_empty(
            &state.views.comparison,
            "A second snapshot is required. Refresh once more after the first inspection completes.",
        );
        return;
    };

    match compare_snapshots(before, after) {
        Ok(comparison) => append_body(
            &state.views.comparison,
            &format_snapshot_comparison(&comparison),
        ),
        Err(error) => append_empty(
            &state.views.comparison,
            &format!("Snapshots could not be compared: {error}"),
        ),
    }
}

fn finding_category_label(category: FindingCategory) -> &'static str {
    match category {
        FindingCategory::Dns => "DNS",
        FindingCategory::Routing => "Routing",
        FindingCategory::CollectionQuality => "Collection quality",
    }
}

fn finding_severity_label(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Info => "Info",
        FindingSeverity::Warning => "Warning",
    }
}

fn finding_confidence_label(confidence: FindingConfidence) -> &'static str {
    match confidence {
        FindingConfidence::Low => "Low",
        FindingConfidence::Medium => "Medium",
        FindingConfidence::High => "High",
    }
}

/// Render a detailed finding together with the provenance records it references.
/// Missing records are reported explicitly rather than replaced with inferred data.
pub(super) fn format_detailed_finding(
    finding: &DetailedFinding,
    evidence_records: &[Evidence],
) -> String {
    let evidence_details = finding
        .evidence
        .iter()
        .map(|reference| {
            let provenance = evidence_records
                .iter()
                .find(|record| record.id == reference.evidence_id);

            let (source, subject, observed_at, description) = match provenance {
                Some(record) => (
                    format!("{:?}", record.source),
                    record.subject.as_deref().unwrap_or("—").to_owned(),
                    record
                        .observed_at_unix_ms
                        .map(|timestamp| timestamp.to_string())
                        .unwrap_or_else(|| "not recorded".into()),
                    record.description.as_str().to_owned(),
                ),
                None => (
                    "unresolved".into(),
                    "—".into(),
                    "not recorded".into(),
                    "Referenced evidence record was not found in this snapshot.".into(),
                ),
            };

            format!(
                "Evidence ID: {}\nCollector: {}\nField path: {}\nObserved value: {}\nSource: {}\nSubject: {}\nObserved at (Unix ms): {}\nDescription: {}",
                reference.evidence_id,
                reference.collector.as_str(),
                reference.field_path,
                reference.observed_value,
                source,
                subject,
                observed_at,
                description
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");

    format!(
        "Finding: {}\nCategory: {}\nSeverity: {}\nConfidence: {}\nSnapshot run: {}\n\nSummary:\n{}\n\nEvidence ({}):\n{}\n\nRecommended next step:\n{}",
        finding.code,
        finding_category_label(finding.category),
        finding_severity_label(finding.severity),
        finding_confidence_label(finding.confidence),
        finding.snapshot_run_id.as_str(),
        finding.summary,
        finding.evidence.len(),
        if evidence_details.is_empty() {
            "No evidence references were provided."
        } else {
            &evidence_details
        },
        finding.recommendation
    )
}

pub(super) fn collector_summary(
    results: &[CollectorResult],
    collectors: &[CollectorId],
    item_count: usize,
) -> String {
    let states = results
        .iter()
        .filter(|result| collectors.contains(&result.collector))
        .map(|result| result.state)
        .collect::<Vec<_>>();

    if states
        .iter()
        .any(|state| matches!(state, CollectorState::Complete | CollectorState::Partial))
    {
        item_count.to_string()
    } else if states.is_empty() {
        "not collected".into()
    } else {
        "unavailable".into()
    }
}

fn collector_state(snapshot: &Snapshot, collector: CollectorId) -> Option<CollectorState> {
    snapshot
        .collectors
        .iter()
        .find(|result| result.collector == collector)
        .map(|result| result.state)
}

fn collector_has_data(snapshot: &Snapshot, collector: CollectorId) -> bool {
    matches!(
        collector_state(snapshot, collector),
        Some(CollectorState::Complete | CollectorState::Partial)
    )
}

fn collector_notice(snapshot: &Snapshot, collector: CollectorId, section: &str) -> String {
    match collector_state(snapshot, collector) {
        None => format!("{section}: not collected in this inspection."),
        Some(state) => format!("{section}: unavailable (collector state: {state:?})."),
    }
}

pub(super) fn render_snapshot(state: &mut UiState, snapshot: &Snapshot) {
    let report = &snapshot.report;
    let findings = diagnose_snapshot_detailed(snapshot);
    let interfaces_collected = collector_has_data(snapshot, CollectorId::Interfaces);
    let addresses_collected = collector_has_data(snapshot, CollectorId::Addresses);
    let routes_collected = collector_has_data(snapshot, CollectorId::Routes);
    let policy_rules_collected = collector_has_data(snapshot, CollectorId::PolicyRules);
    let dns_configuration_collected = collector_has_data(snapshot, CollectorId::DnsConfiguration);
    let dns_ownership_collected = collector_has_data(snapshot, CollectorId::DnsOwnership);
    let network_services_collected = collector_has_data(snapshot, CollectorId::NetworkServices);
    for container in [
        &state.views.overview,
        &state.views.interfaces,
        &state.views.routes,
        &state.views.policy_rules,
        &state.views.services,
        &state.views.diagnostics_findings,
        &state.views.diagnostics_detail,
        &state.views.diagnostics_collection,
    ] {
        clear(container);
    }

    append_heading(&state.views.overview, "Current network snapshot");
    append_body(
        &state.views.overview,
        &format!(
            "{}\nCollectors: {}\nStructured collection issues: {}\nEvidence records: {}\nInterfaces: {}\nRoutes: {}\nPolicy rules: {}",
            format_snapshot_metadata(&snapshot.metadata, snapshot.scope.as_ref()),
            snapshot.collectors.len(),
            snapshot.issues.len(),
            snapshot.evidence.len(),
            collector_summary(
                &snapshot.collectors,
                &[CollectorId::Interfaces, CollectorId::Addresses],
                report.interfaces.len(),
            ),
            collector_summary(
                &snapshot.collectors,
                &[CollectorId::Routes],
                report.routes.len(),
            ),
            collector_summary(
                &snapshot.collectors,
                &[CollectorId::PolicyRules],
                report.policy_rules.len(),
            )
        ),
    );
    append_heading(&state.views.overview, "DNS ownership");
    if dns_ownership_collected {
        append_body(
            &state.views.overview,
            &format!(
                "Owner hint: {}\nConfidence: {}\nEvidence: {}",
                optional(report.dns_ownership.owner_hint.as_deref()),
                report.dns_ownership.confidence,
                report.dns_ownership.evidence
            ),
        );
    } else {
        append_empty(
            &state.views.overview,
            &collector_notice(snapshot, CollectorId::DnsOwnership, "DNS ownership"),
        );
    }

    append_heading(&state.views.interfaces, "Network interfaces");
    if !interfaces_collected && !addresses_collected {
        append_empty(
            &state.views.interfaces,
            &format!(
                "{}; {}.",
                collector_notice(snapshot, CollectorId::Interfaces, "Interface inventory"),
                collector_notice(snapshot, CollectorId::Addresses, "Address data")
            ),
        );
    } else {
        if !interfaces_collected {
            append_empty(
                &state.views.interfaces,
                &collector_notice(snapshot, CollectorId::Interfaces, "Link metadata"),
            );
        }
        if !addresses_collected {
            append_empty(
                &state.views.interfaces,
                &collector_notice(snapshot, CollectorId::Addresses, "Address data"),
            );
        }
        if report.interfaces.is_empty() {
            append_empty(&state.views.interfaces, "No interfaces were reported.");
        }
    }
    for interface in &report.interfaces {
        let mut lines = vec![format!(
            "{}  ·  state: {}  ·  carrier: {}  ·  MTU: {}",
            interface.name,
            optional(interface.oper_state.as_deref()),
            interface
                .carrier
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".into()),
            interface
                .mtu
                .map(|value| value.to_string())
                .unwrap_or_else(|| "—".into())
        )];
        lines.push(format!(
            "MAC: {}  ·  index: {}",
            optional(interface.mac_address.as_deref()),
            interface
                .index
                .map(|value| value.to_string())
                .unwrap_or_else(|| "—".into())
        ));
        for address in &interface.addresses {
            lines.push(format!(
                "{} {}/{}{}",
                address.family,
                address.local,
                address.prefix_len,
                address
                    .scope
                    .as_deref()
                    .map(|scope| format!("  ·  scope: {scope}"))
                    .unwrap_or_default()
            ));
        }
        append_body(&state.views.interfaces, &lines.join("\n"));
    }

    append_heading(&state.views.routes, "Routing table");
    if !routes_collected {
        append_empty(
            &state.views.routes,
            &collector_notice(snapshot, CollectorId::Routes, "Routes"),
        );
    } else if report.routes.is_empty() {
        append_empty(&state.views.routes, "No routes were reported.");
    }
    for route in &report.routes {
        append_body(
            &state.views.routes,
            &format!(
                "{} {}  ·  via {}  ·  dev {}  ·  table {}  ·  metric {}  ·  type {}",
                route.family,
                route.destination,
                optional(route.gateway.as_deref()),
                optional(route.device.as_deref()),
                optional(route.table.as_deref()),
                route
                    .metric
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
                optional(route.route_type.as_deref())
            ),
        );
    }

    append_heading(&state.views.policy_rules, "Policy routing rules");
    if !policy_rules_collected {
        append_empty(
            &state.views.policy_rules,
            &collector_notice(snapshot, CollectorId::PolicyRules, "Policy rules"),
        );
    } else if report.policy_rules.is_empty() {
        append_empty(&state.views.policy_rules, "No policy rules were reported.");
    }
    for rule in &report.policy_rules {
        append_body(
            &state.views.policy_rules,
            &format!(
                "{}  ·  priority {}  ·  from {}  ·  to {}  ·  table {}  ·  action {}  ·  fwmark {}  ·  iif {}  ·  oif {}",
                rule.family,
                rule.priority
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
                optional(rule.source.as_deref()),
                optional(rule.destination.as_deref()),
                optional(rule.table.as_deref()),
                optional(rule.action.as_deref()),
                optional(rule.fwmark.as_deref()),
                optional(rule.input_interface.as_deref()),
                optional(rule.output_interface.as_deref())
            ),
        );
    }

    append_heading(&state.views.services, "Network services");
    if network_services_collected {
        append_body(
            &state.views.services,
            &format!(
                "Service manager: {}",
                report.network_services.service_manager
            ),
        );
        append_service_group(
            &state.views.services,
            "Network managers",
            &report.network_services.network_managers,
        );
        append_service_group(
            &state.views.services,
            "Routing helpers",
            &report.network_services.routing_helpers,
        );
        append_service_group(
            &state.views.services,
            "Resolver services",
            &report.network_services.resolver_services,
        );
    } else {
        append_empty(
            &state.views.services,
            &collector_notice(
                snapshot,
                CollectorId::NetworkServices,
                "Network service state",
            ),
        );
    }

    append_heading(&state.views.services, "DNS configuration");
    if dns_configuration_collected {
        append_body(
            &state.views.services,
            &format!(
                "Source: {}\nNameservers: {}\nSearch domains: {}\nOptions: {}",
                report.dns.source,
                if report.dns.nameservers.is_empty() {
                    "—".into()
                } else {
                    report.dns.nameservers.join(", ")
                },
                if report.dns.search_domains.is_empty() {
                    "—".into()
                } else {
                    report.dns.search_domains.join(", ")
                },
                if report.dns.options.is_empty() {
                    "—".into()
                } else {
                    report.dns.options.join(", ")
                }
            ),
        );
    } else {
        append_empty(
            &state.views.services,
            &collector_notice(snapshot, CollectorId::DnsConfiguration, "DNS configuration"),
        );
    }

    append_heading(&state.views.services, "Resolver ownership evidence");
    if dns_ownership_collected {
        append_body(
            &state.views.services,
            &format!(
                "Resolver file: {}\nSymlink: {}\nLink target: {}\nResolved target: {}\nOwner hint: {}\nConfidence: {}\nEvidence: {}",
                report.dns_ownership.resolver_file,
                report.dns_ownership.is_symlink,
                optional(report.dns_ownership.symlink_target.as_deref()),
                optional(report.dns_ownership.resolved_target.as_deref()),
                optional(report.dns_ownership.owner_hint.as_deref()),
                report.dns_ownership.confidence,
                report.dns_ownership.evidence
            ),
        );
    } else {
        append_empty(
            &state.views.services,
            &collector_notice(
                snapshot,
                CollectorId::DnsOwnership,
                "DNS ownership evidence",
            ),
        );
    }

    append_heading(&state.views.diagnostics_findings, "Network findings");
    append_heading(&state.views.diagnostics_detail, "Finding details");
    append_empty(
        &state.views.diagnostics_detail,
        "Select a finding to inspect its validated evidence and provenance.",
    );

    match findings {
        Ok(findings) if findings.is_empty() => append_empty(
            &state.views.diagnostics_findings,
            "No network findings were produced from the available evidence. This does not guarantee that every network path or service is working.",
        ),
        Ok(findings) => {
            for finding in findings {
                if let Err(error) = finding.validate_against(snapshot) {
                    append_empty(
                        &state.views.diagnostics_findings,
                        &format!(
                            "{} was not displayed because its evidence failed validation: {error}",
                            finding.code
                        ),
                    );
                    continue;
                }

                let button = Button::with_label(&format!(
                    "[{}] {} — {}",
                    finding_severity_label(finding.severity),
                    finding.code,
                    finding.title
                ));
                button.set_hexpand(true);

                let detail_container = state.views.diagnostics_detail.clone();
                let selected_finding = finding.clone();
                let evidence_records = snapshot.evidence.clone();
                button.connect_clicked(move |_| {
                    clear(&detail_container);
                    append_heading(
                        &detail_container,
                        &format!("{} — {}", selected_finding.code, selected_finding.title),
                    );
                    append_body(
                        &detail_container,
                        &format_detailed_finding(&selected_finding, &evidence_records),
                    );
                });

                state.views.diagnostics_findings.append(&button);
            }
        }
        Err(error) => append_empty(
            &state.views.diagnostics_findings,
            &format!("Snapshot validation prevented diagnostics: {error}"),
        ),
    }

    append_heading(
        &state.views.diagnostics_collection,
        "Collection diagnostics",
    );
    if report.diagnostics.is_empty() {
        append_empty(
            &state.views.diagnostics_collection,
            "No collection warnings were reported by the available inspection sources.",
        );
    }
    for diagnostic in &report.diagnostics {
        append_body(
            &state.views.diagnostics_collection,
            &format!(
                "{:?}  ·  {}\n{}",
                diagnostic.severity, diagnostic.component, diagnostic.message
            ),
        );
    }
}

#[cfg(test)]
pub(super) fn format_finding(finding: &Finding) -> String {
    let severity = match finding.severity {
        FindingSeverity::Info => "INFO",
        FindingSeverity::Warning => "WARNING",
    };
    let evidence = if finding.evidence.is_empty() {
        "—".to_string()
    } else {
        finding
            .evidence
            .iter()
            .map(|item| format!("• {item}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    format!(
        "[{severity}] {} — {}\n{}\nEvidence:\n{}\nRecommended next step:\n{}",
        finding.code, finding.title, finding.summary, evidence, finding.recommendation
    )
}

fn append_service_group(
    container: &GtkBox,
    title: &str,
    services: &[dex_inspector::model::SystemdUnitStatus],
) {
    append_heading(container, title);
    if services.is_empty() {
        append_empty(container, "No matching units were reported.");
        return;
    }

    for service in services {
        append_body(
            container,
            &format!(
                "{}  ·  load: {}  ·  active: {}  ·  sub: {}",
                service.unit,
                optional(service.load_state.as_deref()),
                optional(service.active_state.as_deref()),
                optional(service.sub_state.as_deref())
            ),
        );
    }
}
