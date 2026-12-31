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

pub(super) fn render_snapshot(state: &mut UiState, snapshot: &Snapshot) {
    let report = &snapshot.report;
    let findings = diagnose_snapshot(snapshot);
    for container in [
        &state.views.overview,
        &state.views.interfaces,
        &state.views.routes,
        &state.views.policy_rules,
        &state.views.services,
        &state.views.diagnostics,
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
            report.interfaces.len(),
            report.routes.len(),
            report.policy_rules.len()
        ),
    );
    append_heading(&state.views.overview, "DNS ownership");
    append_body(
        &state.views.overview,
        &format!(
            "Owner hint: {}\nConfidence: {}\nEvidence: {}",
            optional(report.dns_ownership.owner_hint.as_deref()),
            report.dns_ownership.confidence,
            report.dns_ownership.evidence
        ),
    );

    append_heading(&state.views.interfaces, "Network interfaces");
    if report.interfaces.is_empty() {
        append_empty(&state.views.interfaces, "No interfaces were reported.");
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
    if report.routes.is_empty() {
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
    if report.policy_rules.is_empty() {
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

    append_heading(&state.views.services, "DNS configuration");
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

    append_heading(&state.views.services, "Resolver ownership evidence");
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

    append_heading(&state.views.diagnostics, "Network findings");
    match findings {
        Ok(findings) if findings.is_empty() => append_empty(
            &state.views.diagnostics,
            "No network findings were produced from the available evidence. This does not guarantee that every network path or service is working.",
        ),
        Ok(findings) => {
            for finding in &findings {
                append_body(&state.views.diagnostics, &format_finding(finding));
            }
        }
        Err(error) => append_empty(
            &state.views.diagnostics,
            &format!("Snapshot validation prevented diagnostics: {error}"),
        ),
    }

    append_heading(&state.views.diagnostics, "Collection diagnostics");
    if report.diagnostics.is_empty() {
        append_empty(
            &state.views.diagnostics,
            "No collection warnings were reported by the available inspection sources.",
        );
    }
    for diagnostic in &report.diagnostics {
        append_body(
            &state.views.diagnostics,
            &format!(
                "{:?}  ·  {}\n{}",
                diagnostic.severity, diagnostic.component, diagnostic.message
            ),
        );
    }
}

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
