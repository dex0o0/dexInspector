use crate::model::{DiagnosticSeverity, Report};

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

    println!("\nDNS ({})", report.dns.source);
    print_values("nameservers", &report.dns.nameservers);
    print_values("search domains", &report.dns.search_domains);
    print_values("options", &report.dns.options);

    if !report.diagnostics.is_empty() {
        println!("\nDIAGNOSTICS ({})", report.diagnostics.len());
        for diagnostic in &report.diagnostics {
            let severity = match &diagnostic.severity {
                DiagnosticSeverity::Warning => "warning",
                DiagnosticSeverity::Error => "error",
            };
            println!(
                "  [{severity}] {}: {}",
                diagnostic.component, diagnostic.message
            );
        }
    }

    println!("\nRead-only inspection: no network settings were changed.");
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
