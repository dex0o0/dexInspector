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
        Some(SnapshotComparisonOmissionReason::RequestScopeUnknown) => "request scope is unknown",
        Some(SnapshotComparisonOmissionReason::RequestScopeMismatch) => "request scopes differ",
        None => "collector did not complete in both snapshots",
    }
}

fn comparison_value<T: ToString>(value: Option<&T>) -> String {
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
        "Before run: {}\nAfter run: {}\nChanges: {} total ({} added, {} removed, {} modified)\nOmitted collectors: {}",
        comparison.before_run_id.as_str(),
        comparison.after_run_id.as_str(),
        comparison.changes.len(),
        added,
        removed,
        modified,
        comparison.omitted_collectors.len()
    )];

    if comparison.changes.is_empty() {
        sections
            .push("No entity changes were observed in the comparable collector coverage.".into());
    } else {
        sections.push("Changes:".into());
        sections.extend(comparison.changes.iter().map(|change| {
            format!(
                "{} {} — {}\nBefore: {}\nAfter: {}\nBefore evidence: {}\nAfter evidence: {}",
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
                "{}\nBefore state: {}\nAfter state: {}\nReason: {}",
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

    sections.join("\n\n")
}

/// Compare only the two snapshots retained by the GTK application.
pub(super) fn render_snapshot_comparison(state: &mut UiState) {
    clear(&state.views.comparison);
    append_heading(&state.views.comparison, "Snapshot comparison");
    append_body(
        &state.views.comparison,
        "Compares the two most recent snapshots retained in memory. Refresh again to create a new comparison; history is not persisted.",
    );

    let (Some(before), Some(after)) = (state.previous_snapshot.as_ref(), state.snapshot.as_ref())
    else {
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
    collector_result(snapshot, collector).map(|result| result.state)
}

fn collector_result(snapshot: &Snapshot, collector: CollectorId) -> Option<&CollectorResult> {
    snapshot
        .collectors
        .iter()
        .find(|result| result.collector == collector)
}

pub(super) fn format_collector_status(
    collector: CollectorId,
    result: Option<&CollectorResult>,
) -> String {
    let Some(result) = result else {
        return format!("{}: no result recorded", collector.as_str());
    };
    let state = format!("{:?}", result.state).to_lowercase();
    let items = result
        .items_collected
        .map(|count| format!("{count} item(s)"))
        .unwrap_or_else(|| "item count unavailable".into());
    let duration = result
        .duration_ms
        .map(|duration| format!(" · {duration} ms"))
        .unwrap_or_default();
    let issues = if result.issue_codes.is_empty() {
        String::new()
    } else {
        format!(" · issue codes: {}", result.issue_codes.join(", "))
    };
    format!(
        "{}: {state} · {items}{duration}{issues}",
        collector.as_str()
    )
}

fn format_collector_coverage(snapshot: &Snapshot) -> String {
    let mut complete = 0;
    let mut partial = 0;
    let mut other_states = 0;
    let mut missing = 0;
    for collector in CollectorId::ALL {
        match collector_result(snapshot, collector).map(|result| result.state) {
            Some(CollectorState::Complete) => complete += 1,
            Some(CollectorState::Partial) => partial += 1,
            Some(_) => other_states += 1,
            None => missing += 1,
        }
    }
    let mut lines = vec![format!(
        "Complete: {complete} · Partial: {partial} · Other states: {other_states} · No result recorded: {missing}"
    )];
    lines.push("Per-collector status:".into());
    lines.extend(CollectorId::ALL.into_iter().map(|collector| {
        format_collector_status(collector, collector_result(snapshot, collector))
    }));
    lines.join("\n")
}

fn append_partial_collector_notice(
    container: &GtkBox,
    snapshot: &Snapshot,
    collector: CollectorId,
    section: &str,
) {
    let Some(result) = collector_result(snapshot, collector)
        .filter(|result| result.state == CollectorState::Partial)
    else {
        return;
    };
    let items = result
        .items_collected
        .map(|count| format!("{count} item(s) collected"))
        .unwrap_or_else(|| "the item count is unavailable".into());
    let issues = if result.issue_codes.is_empty() {
        "no issue codes were recorded".into()
    } else {
        format!("issue codes: {}", result.issue_codes.join(", "))
    };
    append_empty(
        container,
        &format!("Partial data — {section}: {items}; {issues}."),
    );
}

#[derive(Debug, Clone, Copy)]
pub(super) struct DiagnosticFilters {
    pub(super) info: bool,
    pub(super) warning: bool,
    pub(super) dns: bool,
    pub(super) routing: bool,
    pub(super) collection_quality: bool,
}

impl Default for DiagnosticFilters {
    fn default() -> Self {
        Self {
            info: true,
            warning: true,
            dns: true,
            routing: true,
            collection_quality: true,
        }
    }
}

pub(super) fn filter_detailed_findings(
    findings: &[DetailedFinding],
    filters: DiagnosticFilters,
) -> Vec<&DetailedFinding> {
    findings
        .iter()
        .filter(|finding| {
            let severity_matches = match finding.severity {
                FindingSeverity::Info => filters.info,
                FindingSeverity::Warning => filters.warning,
            };
            let category_matches = match finding.category {
                FindingCategory::Dns => filters.dns,
                FindingCategory::Routing => filters.routing,
                FindingCategory::CollectionQuality => filters.collection_quality,
            };
            severity_matches && category_matches
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum DiagnosticFilterKind {
    Info,
    Warning,
    Dns,
    Routing,
    CollectionQuality,
}

fn update_diagnostic_filter(
    filters: &mut DiagnosticFilters,
    kind: DiagnosticFilterKind,
    active: bool,
) {
    match kind {
        DiagnosticFilterKind::Info => filters.info = active,
        DiagnosticFilterKind::Warning => filters.warning = active,
        DiagnosticFilterKind::Dns => filters.dns = active,
        DiagnosticFilterKind::Routing => filters.routing = active,
        DiagnosticFilterKind::CollectionQuality => filters.collection_quality = active,
    }
}

#[derive(Clone)]
struct DiagnosticFilterContext {
    filters: Rc<RefCell<DiagnosticFilters>>,
    findings: Rc<Vec<DetailedFinding>>,
    validation_errors: Rc<Vec<String>>,
    results_container: GtkBox,
    detail_container: GtkBox,
    evidence_records: Rc<Vec<Evidence>>,
}

fn connect_diagnostic_filter(
    check: &CheckButton,
    kind: DiagnosticFilterKind,
    context: DiagnosticFilterContext,
) {
    check.connect_toggled(move |check| {
        update_diagnostic_filter(&mut context.filters.borrow_mut(), kind, check.is_active());
        render_diagnostic_findings(
            &context.results_container,
            &context.detail_container,
            context.findings.as_ref(),
            context.validation_errors.as_ref(),
            *context.filters.borrow(),
            context.evidence_records.as_ref(),
        );
    });
}

fn render_diagnostic_findings(
    results_container: &GtkBox,
    detail_container: &GtkBox,
    findings: &[DetailedFinding],
    validation_errors: &[String],
    filters: DiagnosticFilters,
    evidence_records: &[Evidence],
) {
    clear(results_container);
    clear(detail_container);
    append_heading(results_container, "Network findings");
    append_heading(detail_container, "Finding details");
    append_empty(
        detail_container,
        "Select a finding to inspect its validated evidence and provenance.",
    );

    let visible = filter_detailed_findings(findings, filters);
    append_body(
        results_container,
        &format!(
            "Showing {} of {} validated finding(s).",
            visible.len(),
            findings.len()
        ),
    );
    if findings.is_empty() && validation_errors.is_empty() {
        append_empty(
            results_container,
            "No network findings were produced from the available evidence. This does not guarantee that every network path or service is working.",
        );
    } else if visible.is_empty() && !findings.is_empty() {
        append_empty(
            results_container,
            "No findings match the selected severity and category filters.",
        );
    }

    for finding in visible {
        let button = Button::with_label(&format!(
            "[{}] {} — {}",
            finding_severity_label(finding.severity),
            finding.code,
            finding.title
        ));
        button.set_hexpand(true);
        let detail_container = detail_container.clone();
        let selected_finding = finding.clone();
        let evidence_records = evidence_records.to_vec();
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
        results_container.append(&button);
    }
    for error in validation_errors {
        append_empty(results_container, error);
    }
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


pub(super) fn format_interface_summary(
    interface: &dex_inspector::model::NetworkInterface,
) -> String {
    format!(
        "{} · state: {} · {} address(es)",
        interface.name,
        optional(interface.oper_state.as_deref()),
        interface.addresses.len()
    )
}

pub(super) fn format_interface_details(
    interface: &dex_inspector::model::NetworkInterface,
) -> String {
    let addresses = if interface.addresses.is_empty() {
        "No addresses reported.".into()
    } else {
        interface
            .addresses
            .iter()
            .map(|address| {
                let mut attributes = Vec::new();
                if let Some(scope) = address.scope.as_deref() {
                    attributes.push(format!("scope: {scope}"));
                }
                if let Some(label) = address.label.as_deref() {
                    attributes.push(format!("label: {label}"));
                }
                let suffix = if attributes.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", attributes.join(" · "))
                };
                format!(
                    "{} {}/{}{}",
                    address.family, address.local, address.prefix_len, suffix
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let carrier = match interface.carrier {
        Some(true) => "present",
        Some(false) => "absent",
        None => "unknown",
    };

    format!(
        "MAC address: {}\nIndex: {}\nMTU: {}\nCarrier: {carrier}\n\nAddresses:\n{addresses}",
        optional(interface.mac_address.as_deref()),
        interface
            .index
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".into()),
        interface
            .mtu
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".into())
    )
}

pub(super) fn format_route_summary(route: &dex_inspector::model::Route) -> String {
    format!(
        "{} {} · via {} · dev {}",
        route.family,
        route.destination,
        optional(route.gateway.as_deref()),
        optional(route.device.as_deref())
    )
}

pub(super) fn format_route_details(route: &dex_inspector::model::Route) -> String {
    format!(
        "Table: {}\nMetric: {}\nType: {}\nProtocol: {}\nScope: {}",
        optional(route.table.as_deref()),
        route
            .metric
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".into()),
        optional(route.route_type.as_deref()),
        optional(route.protocol.as_deref()),
        optional(route.scope.as_deref())
    )
}

fn append_expander(container: &GtkBox, title: &str, details: &str) {
    let expander = Expander::new(Some(title));
    expander.set_expanded(false);

    let details_box = GtkBox::new(Orientation::Vertical, 4);
    details_box.set_margin_top(6);
    details_box.set_margin_start(18);
    append_body(&details_box, details);
    expander.set_child(Some(&details_box));
    container.append(&expander);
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
        &state.views.diagnostics_filters,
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
    append_heading(&state.views.overview, "Collection coverage");
    append_body(&state.views.overview, &format_collector_coverage(snapshot));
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
    append_partial_collector_notice(
        &state.views.interfaces,
        snapshot,
        CollectorId::Interfaces,
        "interface inventory",
    );
    append_partial_collector_notice(
        &state.views.interfaces,
        snapshot,
        CollectorId::Addresses,
        "address data",
    );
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
        append_expander(
            &state.views.interfaces,
            &format_interface_summary(interface),
            &format_interface_details(interface),
        );
    }

    append_heading(&state.views.routes, "Routing table");
    append_partial_collector_notice(&state.views.routes, snapshot, CollectorId::Routes, "routes");
    if !routes_collected {
        append_empty(
            &state.views.routes,
            &collector_notice(snapshot, CollectorId::Routes, "Routes"),
        );
    } else if report.routes.is_empty() {
        append_empty(&state.views.routes, "No routes were reported.");
    }
    for route in &report.routes {
        append_expander(
            &state.views.routes,
            &format_route_summary(route),
            &format_route_details(route),
        );
    }

    append_heading(&state.views.policy_rules, "Policy routing rules");
    append_partial_collector_notice(
        &state.views.policy_rules,
        snapshot,
        CollectorId::PolicyRules,
        "policy rules",
    );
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
    append_partial_collector_notice(
        &state.views.services,
        snapshot,
        CollectorId::NetworkServices,
        "network services",
    );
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
    append_partial_collector_notice(
        &state.views.services,
        snapshot,
        CollectorId::DnsConfiguration,
        "DNS configuration",
    );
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
    append_partial_collector_notice(
        &state.views.services,
        snapshot,
        CollectorId::DnsOwnership,
        "resolver ownership evidence",
    );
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

    let mut valid_findings = Vec::new();
    let mut validation_errors = Vec::new();
    match findings {
        Ok(findings) => {
            for finding in findings {
                if let Err(error) = finding.validate_against(snapshot) {
                    validation_errors.push(format!(
                        "{} was not displayed because its evidence failed validation: {error}",
                        finding.code
                    ));
                } else {
                    valid_findings.push(finding);
                }
            }
        }
        Err(error) => validation_errors.push(format!(
            "Snapshot validation prevented diagnostics: {error}"
        )),
    }

    let filter_state = Rc::new(RefCell::new(DiagnosticFilters::default()));
    let findings = Rc::new(valid_findings);
    let validation_errors = Rc::new(validation_errors);
    let evidence_records = Rc::new(snapshot.evidence.clone());

    let severity_row = GtkBox::new(Orientation::Horizontal, 6);
    let severity_label = Label::new(Some("Severity:"));
    severity_label.set_xalign(0.0);
    severity_row.append(&severity_label);
    for (label, kind) in [
        ("Info", DiagnosticFilterKind::Info),
        ("Warning", DiagnosticFilterKind::Warning),
    ] {
        let check = CheckButton::with_label(label);
        check.set_active(true);
        severity_row.append(&check);
        connect_diagnostic_filter(
            &check,
            kind,
            DiagnosticFilterContext {
                filters: Rc::clone(&filter_state),
                findings: Rc::clone(&findings),
                validation_errors: Rc::clone(&validation_errors),
                results_container: state.views.diagnostics_findings.clone(),
                detail_container: state.views.diagnostics_detail.clone(),
                evidence_records: Rc::clone(&evidence_records),
            },
        );
    }
    state.views.diagnostics_filters.append(&severity_row);

    let category_row = GtkBox::new(Orientation::Horizontal, 6);
    let category_label = Label::new(Some("Category:"));
    category_label.set_xalign(0.0);
    category_row.append(&category_label);
    for (label, kind) in [
        ("DNS", DiagnosticFilterKind::Dns),
        ("Routing", DiagnosticFilterKind::Routing),
        (
            "Collection quality",
            DiagnosticFilterKind::CollectionQuality,
        ),
    ] {
        let check = CheckButton::with_label(label);
        check.set_active(true);
        category_row.append(&check);
        connect_diagnostic_filter(
            &check,
            kind,
            DiagnosticFilterContext {
                filters: Rc::clone(&filter_state),
                findings: Rc::clone(&findings),
                validation_errors: Rc::clone(&validation_errors),
                results_container: state.views.diagnostics_findings.clone(),
                detail_container: state.views.diagnostics_detail.clone(),
                evidence_records: Rc::clone(&evidence_records),
            },
        );
    }
    state.views.diagnostics_filters.append(&category_row);

    render_diagnostic_findings(
        &state.views.diagnostics_findings,
        &state.views.diagnostics_detail,
        findings.as_ref(),
        validation_errors.as_ref(),
        *filter_state.borrow(),
        evidence_records.as_ref(),
    );

    append_heading(
        &state.views.diagnostics_collection,
        "Structured collection issues",
    );
    if snapshot.issues.is_empty() {
        append_empty(
            &state.views.diagnostics_collection,
            "No structured collection issues were reported.",
        );
    }
    for issue in &snapshot.issues {
        let collector = issue
            .collector
            .map(|collector| collector.as_str())
            .unwrap_or("unattributed");
        let subject = format!("{collector}:{}", issue.code);
        let evidence_id = snapshot
            .evidence
            .iter()
            .find(|item| {
                item.source == dex_inspector::EvidenceSource::CollectionIssue
                    && item.subject.as_deref() == Some(subject.as_str())
                    && item.description == issue.message
            })
            .map(|item| item.id.as_str())
            .unwrap_or("no linked evidence record");
        append_body(
            &state.views.diagnostics_collection,
            &format!(
                "{:?} · {} · {}\n{}\nEvidence: {}",
                issue.severity, collector, issue.code, issue.message, evidence_id
            ),
        );
    }

    append_heading(
        &state.views.diagnostics_collection,
        "Legacy report diagnostics",
    );
    if report.diagnostics.is_empty() {
        append_empty(
            &state.views.diagnostics_collection,
            "No legacy report diagnostics were reported.",
        );
    }
    for diagnostic in &report.diagnostics {
        append_body(
            &state.views.diagnostics_collection,
            &format!(
                "{:?} · {}\n{}",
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
