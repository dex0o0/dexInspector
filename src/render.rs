use dex_inspector::model::{
    DiagnosticSeverity, DnsOwnership, Finding, FindingSeverity, NetworkServices, PolicyRule,
    Report, RouteLookup, RouteLookupStatus, SystemdUnitStatus,
};

pub fn print_report(report: &Report) {
    println!("DexInspector — Linux network report");
    println!(
        "Schema: {} | Generated: Unix {}",
        report.schema_version, report.generated_at_unix
    );

    println!("\nINTERFACES ({})", report.interfaces.len());
    for interface in &report.interfaces {
        let state = interface.oper_state.as_deref().unwrap_or("unknown");
        let carrier = match interface.carrier {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };

        println!("  {}", interface.name);
        println!(
            "    state: {state} | carrier: {carrier} | index: {} | MTU: {}",
            display_option(interface.index),
            display_option(interface.mtu)
        );

        if let Some(mac) = &interface.mac_address {
            println!("    MAC: {mac}");
        }

        if interface.addresses.is_empty() {
            println!("    addresses: none reported");
        } else {
            for address in &interface.addresses {
                println!(
                    "    {} {}/{}{}",
                    address.family,
                    address.local,
                    address.prefix_len,
                    address
                        .scope
                        .as_deref()
                        .map(|scope| format!(" ({scope})"))
                        .unwrap_or_default()
                );
            }
        }
    }

    println!("\nROUTES ({})", report.routes.len());
    if report.routes.is_empty() {
        println!("  no routes reported");
    }
    for route in &report.routes {
        let mut details = Vec::new();
        if let Some(gateway) = &route.gateway {
            details.push(format!("via {gateway}"));
        }
        if let Some(device) = &route.device {
            details.push(format!("dev {device}"));
        }
        if let Some(metric) = route.metric {
            details.push(format!("metric {metric}"));
        }
        if let Some(table) = &route.table {
            details.push(format!("table {table}"));
        }
        println!(
            "  {} {}{}",
            route.family,
            route.destination,
            if details.is_empty() {
                String::new()
            } else {
                format!(" ({})", details.join(", "))
            }
        );
    }

    println!("\nPOLICY RULES ({})", report.policy_rules.len());
    if report.policy_rules.is_empty() {
        println!("  no policy rules reported");
    }
    for rule in &report.policy_rules {
        println!("  {}", format_policy_rule(rule));
    }

    print_network_services(&report.network_services);

    println!("\nDNS ({})", report.dns.source);
    print_values("nameservers", &report.dns.nameservers);
    print_values("search domains", &report.dns.search_domains);
    print_values("options", &report.dns.options);
    print_dns_ownership(&report.dns_ownership);

    if !report.diagnostics.is_empty() {
        println!("\nDIAGNOSTICS ({})", report.diagnostics.len());
        for diagnostic in &report.diagnostics {
            let severity = match &diagnostic.severity {
                DiagnosticSeverity::Warning => "warning",
            };
            println!(
                "  [{severity}] {}: {}",
                diagnostic.component, diagnostic.message
            );
        }
    }

    println!("\nRead-only inspection: no network settings were changed.");
}

fn print_network_services(services: &NetworkServices) {
    println!(
        "\nNETWORK SERVICES (service manager: {})",
        services.service_manager
    );
    print_service_group("network managers", &services.network_managers);
    print_service_group("routing helpers", &services.routing_helpers);
    print_service_group("resolver services", &services.resolver_services);
}

fn print_service_group(label: &str, services: &[SystemdUnitStatus]) {
    println!("  {label}:");
    if services.is_empty() {
        println!("    no known service units loaded");
        return;
    }

    for service in services {
        println!(
            "    {}: {} (load: {}, sub: {})",
            service.unit,
            service.active_state.as_deref().unwrap_or("unknown"),
            service.load_state.as_deref().unwrap_or("unknown"),
            service.sub_state.as_deref().unwrap_or("unknown")
        );
    }
}

fn print_dns_ownership(ownership: &DnsOwnership) {
    println!("\nDNS OWNERSHIP ({})", ownership.resolver_file);
    println!(
        "  symlink: {}",
        if ownership.is_symlink { "yes" } else { "no" }
    );
    if let Some(target) = &ownership.symlink_target {
        println!("  link target: {target}");
    }
    if let Some(target) = &ownership.resolved_target {
        println!("  resolved target: {target}");
    }
    println!(
        "  owner hint: {} (confidence: {})",
        ownership.owner_hint.as_deref().unwrap_or("unknown"),
        ownership.confidence
    );
    println!("  evidence: {}", ownership.evidence);
}

pub fn print_route_explanation(result: &RouteLookup) {
    println!("DexInspector — route lookup");
    println!("Destination: {}", result.queried_destination);

    if matches!(result.status, RouteLookupStatus::Unreachable) {
        println!("Status: unreachable");
        println!("\nReason: The kernel has no usable route to this destination.");
        if let Some(error) = &result.error {
            println!("Kernel error: {error}");
        }
        println!("\nRead-only inspection: no network settings were changed.");
        return;
    }

    println!("Status: resolved");

    if let Some(destination) = &result.resolved_destination {
        println!("  resolved destination: {destination}");
    }
    if let Some(device) = &result.device {
        println!("  device: {device}");
    }
    if let Some(gateway) = &result.gateway {
        println!("  gateway: {gateway}");
    }
    if let Some(source) = &result.preferred_source {
        println!("  preferred source: {source}");
    }
    if let Some(table) = &result.table {
        println!("  table: {table}");
    }
    if let Some(route_type) = &result.route_type {
        println!("  route type: {route_type}");
    }
    if let Some(uid) = result.uid {
        println!("  lookup UID: {uid}");
    }

    println!("\nThis is the kernel's result for a destination-only route lookup.");
    println!("Read-only inspection: no network settings were changed.");
}

pub fn print_findings(findings: &[Finding]) {
    println!("DexInspector — read-only network diagnostics");

    if findings.is_empty() {
        println!("\nNo findings were produced from the available evidence.");
        println!("This does not guarantee that every network path or service is working.");
        println!("\nRead-only analysis: no network settings were changed.");
        return;
    }

    println!("\nFINDINGS ({})", findings.len());
    for finding in findings {
        let severity = match finding.severity {
            FindingSeverity::Info => "info",
            FindingSeverity::Warning => "warning",
        };

        println!("\n[{}] {} — {}", severity, finding.code, finding.title);
        println!("  {}", finding.summary);

        for evidence in &finding.evidence {
            println!("  evidence: {evidence}");
        }

        println!("  next step: {}", finding.recommendation);
    }

    println!("\nThese are evidence-based observations, not automatic repair instructions.");
    println!("Read-only analysis: no network settings were changed.");
}

fn format_policy_rule(rule: &PolicyRule) -> String {
    let mut details = Vec::new();

    if let Some(source) = &rule.source {
        details.push(format!("from {source}"));
    }
    if let Some(destination) = &rule.destination {
        details.push(format!("to {destination}"));
    }
    if let Some(mark) = &rule.fwmark {
        let mark = match &rule.fwmask {
            Some(mask) => format!("{mark}/{mask}"),
            None => mark.clone(),
        };
        details.push(format!("fwmark {mark}"));
    }
    if let Some(interface) = &rule.input_interface {
        details.push(format!("iif {interface}"));
    }
    if let Some(interface) = &rule.output_interface {
        details.push(format!("oif {interface}"));
    }
    if let (Some(start), Some(end)) = (rule.uid_start, rule.uid_end) {
        details.push(format!("uidrange {start}-{end}"));
    }
    if let Some(protocol) = &rule.ip_protocol {
        details.push(format!("ipproto {protocol}"));
    }
    if let Some(table) = &rule.table {
        details.push(format!("lookup {table}"));
    }
    if let Some(action) = &rule.action {
        details.push(format!("action {action}"));
    }
    if let Some(target) = rule.goto {
        details.push(format!("goto {target}"));
    }
    if let Some(prefixlen) = rule.suppress_prefixlen {
        details.push(format!("suppress-prefixlen {prefixlen}"));
    }
    if let Some(protocol) = &rule.protocol {
        details.push(format!("protocol {protocol}"));
    }

    if details.is_empty() {
        details.push("no selectors or action fields reported".into());
    }

    format!(
        "{} priority {}: {}",
        rule.family,
        display_option(rule.priority),
        details.join(" ")
    )
}

fn print_values(label: &str, values: &[String]) {
    if values.is_empty() {
        println!("  {label}: none reported");
    } else {
        println!("  {label}: {}", values.join(", "));
    }
}

fn display_option<T: ToString>(value: Option<T>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::format_policy_rule;
    use dex_inspector::model::PolicyRule;

    #[test]
    fn formats_policy_rule_with_lookup_selectors() {
        let rule = PolicyRule {
            family: "ipv4".into(),
            priority: Some(100),
            source: Some("192.0.2.0/24".into()),
            destination: None,
            fwmark: Some("7".into()),
            fwmask: Some("255".into()),
            input_interface: Some("eth0".into()),
            output_interface: None,
            uid_start: Some(1000),
            uid_end: Some(1099),
            ip_protocol: Some("tcp".into()),
            table: Some("100".into()),
            action: None,
            goto: None,
            suppress_prefixlen: None,
            protocol: None,
        };

        let rendered = format_policy_rule(&rule);
        assert!(rendered.contains("priority 100"));
        assert!(rendered.contains("from 192.0.2.0/24"));
        assert!(rendered.contains("fwmark 7/255"));
        assert!(rendered.contains("lookup 100"));
    }
}
