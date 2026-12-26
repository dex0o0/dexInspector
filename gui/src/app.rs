use std::{
    cell::RefCell,
    net::IpAddr,
    rc::Rc,
    sync::mpsc::{self, TryRecvError},
    thread,
    time::Duration,
};

use dex_inspector::{
    diagnose, explain_route,
    model::{Finding, FindingSeverity, Report},
    inspect,
};
use gtk::{
    glib, prelude::*, Application, ApplicationWindow, Box as GtkBox, Button, Entry, HeaderBar,
    Label, Orientation, ScrolledWindow, Stack, StackSidebar,
};

struct ReportViews {
    overview: GtkBox,
    interfaces: GtkBox,
    routes: GtkBox,
    policy_rules: GtkBox,
    services: GtkBox,
    diagnostics: GtkBox,
}

struct UiState {
    status: Label,
    views: ReportViews,
    route_entry: Entry,
    route_result: Label,
}

pub fn activate(application: &Application) {
    let window = ApplicationWindow::builder()
        .application(application)
        .title("DexInspector")
        .default_width(1100)
        .default_height(760)
        .build();

    let root = GtkBox::new(Orientation::Vertical, 0);
    let header = HeaderBar::new();
    header.set_title_widget(Some(&Label::new(Some("DexInspector"))));

    let refresh_button = Button::with_label("Refresh");
    refresh_button.set_tooltip_text(Some("Collect a new read-only network snapshot"));
    header.pack_end(&refresh_button);
    window.set_titlebar(Some(&header));

    let content = GtkBox::new(Orientation::Horizontal, 12);
    content.set_margin_top(12);
    content.set_margin_bottom(12);
    content.set_margin_start(12);
    content.set_margin_end(12);

    let stack = Stack::new();
    stack.set_hexpand(true);
    stack.set_vexpand(true);
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);

    let sidebar = StackSidebar::new();
    sidebar.set_stack(&stack);
    sidebar.set_size_request(190, -1);

    let overview = page(&stack, "overview", "Overview");
    let interfaces = page(&stack, "interfaces", "Interfaces");

    let route_page = GtkBox::new(Orientation::Vertical, 10);
    route_page.set_margin_top(16);
    route_page.set_margin_bottom(16);
    route_page.set_margin_start(18);
    route_page.set_margin_end(18);

    append_heading(&route_page, "Routes");
    append_body(
        &route_page,
        "Routes reported by the kernel. Use the lookup below to ask the kernel about a destination IP.",
    );

    let lookup_row = GtkBox::new(Orientation::Horizontal, 8);
    let route_entry = Entry::new();
    route_entry.set_hexpand(true);
    route_entry.set_placeholder_text(Some("Destination IPv4 or IPv6 address"));
    route_entry.set_text("8.8.8.8");

    let route_button = Button::with_label("Explain route");
    lookup_row.append(&route_entry);
    lookup_row.append(&route_button);
    route_page.append(&lookup_row);

    let route_result = Label::new(Some("Enter an IP address and select Explain route."));
    route_result.set_xalign(0.0);
    route_result.set_wrap(true);
    route_result.set_selectable(true);
    route_page.append(&route_result);

    let route_list = GtkBox::new(Orientation::Vertical, 8);
    route_page.append(&route_list);
    add_page(&stack, "routes", "Routes", &route_page);

    let policy_rules = page(&stack, "policy-rules", "Policy Rules");
    let services = page(&stack, "services", "Services & DNS");
    let diagnostics = page(&stack, "diagnostics", "Diagnostics");

    content.append(&sidebar);
    content.append(&stack);
    content.set_vexpand(true);
    root.append(&content);

    let footer = GtkBox::new(Orientation::Horizontal, 8);
    footer.set_margin_top(6);
    footer.set_margin_bottom(10);
    footer.set_margin_start(16);
    footer.set_margin_end(16);

    let status = Label::new(Some("Ready — no snapshot loaded yet."));
    status.set_xalign(0.0);
    status.set_hexpand(true);
    footer.append(&status);
    root.append(&footer);

    window.set_child(Some(&root));
    window.present();

    let state = Rc::new(RefCell::new(UiState {
        status,
        views: ReportViews {
            overview,
            interfaces,
            routes: route_list,
            policy_rules,
            services,
            diagnostics,
        },
        route_entry,
        route_result,
    }));

    let refresh_state = Rc::clone(&state);
    refresh_button.connect_clicked(move |button| {
        refresh_snapshot(Rc::clone(&refresh_state), button.clone());
    });

    let route_state = Rc::clone(&state);
    route_button.connect_clicked(move |button| {
        explain_destination(Rc::clone(&route_state), button.clone());
    });

    refresh_snapshot(state, refresh_button);
}

fn page(stack: &Stack, name: &str, title: &str) -> GtkBox {
    let content = GtkBox::new(Orientation::Vertical, 10);
    content.set_margin_top(18);
    content.set_margin_bottom(18);
    content.set_margin_start(20);
    content.set_margin_end(20);
    add_page(stack, name, title, &content);
    content
}

fn add_page(stack: &Stack, name: &str, title: &str, content: &GtkBox) {
    let scrolled = ScrolledWindow::new();
    scrolled.set_child(Some(content));
    scrolled.set_hexpand(true);
    scrolled.set_vexpand(true);
    stack.add_titled(&scrolled, Some(name), title);
}

fn append_heading(container: &GtkBox, text: &str) {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.add_css_class("title-2");
    container.append(&label);
}

fn append_body(container: &GtkBox, text: &str) {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_selectable(true);
    container.append(&label);
}

fn clear(container: &GtkBox) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

fn append_empty(container: &GtkBox, message: &str) {
    append_body(container, message);
}

fn optional(value: Option<&str>) -> &str {
    value.unwrap_or("—")
}

fn render_report(state: &mut UiState, report: &Report) {
    let findings = diagnose(report);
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
            "Generated at Unix time {}\nInterfaces: {}\nRoutes: {}\nPolicy rules: {}\nCollection warnings: {}\nNetwork findings: {}",
            report.generated_at_unix,
            report.interfaces.len(),
            report.routes.len(),
            report.policy_rules.len(),
            report.diagnostics.len(),
            findings.len()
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
    if findings.is_empty() {
        append_empty(
            &state.views.diagnostics,
            "No network findings were produced from the available evidence. This does not guarantee that every network path or service is working.",
        );
    }
    for finding in &findings {
        append_body(&state.views.diagnostics, &format_finding(finding));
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

fn format_finding(finding: &Finding) -> String {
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

fn refresh_snapshot(state: Rc<RefCell<UiState>>, button: Button) {
    button.set_sensitive(false);
    state.borrow().status.set_text("Inspecting network state…");

    let (sender, receiver) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("dex-inspector-refresh".into())
        .spawn(move || {
            let _ = sender.send(inspect(None));
        });

    if let Err(error) = worker {
        button.set_sensitive(true);
        state
            .borrow()
            .status
            .set_text(&format!("Could not start inspection worker: {error}"));
        return;
    }

    glib::timeout_add_local(Duration::from_millis(80), move || {
        match receiver.try_recv() {
            Ok(Ok(report)) => {
                let mut ui = state.borrow_mut();
                render_report(&mut ui, &report);
                ui.status.set_text(&format!(
                    "Snapshot updated — schema {} — Unix time {}",
                    report.schema_version, report.generated_at_unix
                ));
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
            Ok(Err(error)) => {
                let ui = state.borrow();
                for container in [
                    &ui.views.overview,
                    &ui.views.interfaces,
                    &ui.views.routes,
                    &ui.views.policy_rules,
                    &ui.views.services,
                    &ui.views.diagnostics,
                ] {
                    clear(container);
                }
                append_heading(&ui.views.overview, "Inspection failed");
                append_body(&ui.views.overview, &error);
                append_body(&ui.views.diagnostics, &error);
                ui.status.set_text("Inspection failed.");
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
            Err(TryRecvError::Empty) => glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => {
                state
                    .borrow()
                    .status
                    .set_text("Inspection worker stopped unexpectedly.");
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
        }
    });
}

fn explain_destination(state: Rc<RefCell<UiState>>, button: Button) {
    let destination_text = state.borrow().route_entry.text().to_string();
    let destination = match destination_text.parse::<IpAddr>() {
        Ok(destination) => destination,
        Err(_) => {
            state
                .borrow()
                .route_result
                .set_text("Invalid destination. Enter a valid IPv4 or IPv6 address.");
            return;
        }
    };

    button.set_sensitive(false);
    state
        .borrow()
        .route_result
        .set_text("Asking the kernel to resolve this destination…");

    let (sender, receiver) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("dex-inspector-route-lookup".into())
        .spawn(move || {
            let _ = sender.send(explain_route(destination));
        });

    if let Err(error) = worker {
        button.set_sensitive(true);
        state
            .borrow()
            .route_result
            .set_text(&format!("Could not start route lookup: {error}"));
        return;
    }

    glib::timeout_add_local(Duration::from_millis(80), move || {
        match receiver.try_recv() {
            Ok(Ok(result)) => {
                let details = format!(
                    "Queried: {}\nStatus: {:?}\nResolved destination: {}\nDevice: {}\nGateway: {}\nPreferred source: {}\nTable: {}\nRoute type: {}\nUID: {}{}",
                    result.queried_destination,
                    result.status,
                    optional(result.resolved_destination.as_deref()),
                    optional(result.device.as_deref()),
                    optional(result.gateway.as_deref()),
                    optional(result.preferred_source.as_deref()),
                    optional(result.table.as_deref()),
                    optional(result.route_type.as_deref()),
                    result
                        .uid
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "—".into()),
                    result
                        .error
                        .as_deref()
                        .map(|error| format!("\nKernel message: {error}"))
                        .unwrap_or_default()
                );
                state.borrow().route_result.set_text(&details);
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
            Ok(Err(error)) => {
                state
                    .borrow()
                    .route_result
                    .set_text(&format!("Route lookup failed: {error}"));
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
            Err(TryRecvError::Empty) => glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => {
                state
                    .borrow()
                    .route_result
                    .set_text("Route lookup worker stopped unexpectedly.");
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
        }
    });
}


#[cfg(test)]
mod tests {
    use super::format_finding;
    use dex_inspector::model::{Finding, FindingSeverity};

    #[test]
    fn formats_finding_code_severity_evidence_and_recommendation() {
        let finding = Finding {
            code: "DNS001".into(),
            severity: FindingSeverity::Info,
            title: "No nameserver entries were observed".into(),
            summary: "The resolver source contains no nameserver entries.".into(),
            evidence: vec!["Collected nameserver entries: 0".into()],
            recommendation: "Review the active resolver manager.".into(),
        };

        let rendered = format_finding(&finding);

        assert!(rendered.contains("[INFO] DNS001"));
        assert!(rendered.contains("No nameserver entries were observed"));
        assert!(rendered.contains("Collected nameserver entries: 0"));
        assert!(rendered.contains("Review the active resolver manager."));
    }
}
