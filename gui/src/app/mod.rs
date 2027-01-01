use std::{
    cell::RefCell,
    collections::BTreeSet,
    net::IpAddr,
    rc::Rc,
    sync::mpsc::{self, TryRecvError},
    thread,
    time::Duration,
};

use dex_inspector::{
    compare_snapshots, diagnose_snapshot_detailed, explain_route, model::FindingSeverity,
    CancellationToken, CollectorId, CollectorResult, CollectorSelection, CollectorState,
    DetailedFinding, Evidence, FindingCategory, FindingConfidence, InspectionError,
    InspectionEvent, InspectionOutcome, InspectionRequest, InspectionResult, Inspector, Snapshot,
    SnapshotChangeKind, SnapshotComparison, SnapshotComparisonOmissionReason, SnapshotEntity,
    SnapshotMetadata, SnapshotScope,
};
use gtk::{
    glib, prelude::*, Application, ApplicationWindow, Box as GtkBox, Button, CheckButton, Entry,
    Expander, HeaderBar, Label, MenuButton, Orientation, Popover, ProgressBar, ScrolledWindow, Stack,
    StackSidebar,
};

mod actions;
mod state;
mod views;
mod widgets;

use actions::{cancel_snapshot, collector_selection_label, explain_destination, refresh_snapshot};
use state::{ReportViews, UiState};
#[cfg(test)]
use views::{format_finding, format_snapshot_comparison, format_snapshot_metadata};
use views::{render_snapshot, render_snapshot_comparison};
use widgets::{add_page, append_body, append_empty, append_heading, clear, optional, page};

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

    let collector_menu = MenuButton::new();
    collector_menu.set_label("All collectors");
    collector_menu.set_tooltip_text(Some("Choose which read-only collectors to run"));

    let collector_popover = Popover::new();
    let collector_panel = GtkBox::new(Orientation::Vertical, 6);
    collector_panel.set_margin_top(8);
    collector_panel.set_margin_bottom(8);
    collector_panel.set_margin_start(8);
    collector_panel.set_margin_end(8);

    let select_all_button = Button::with_label("Select all");
    collector_panel.append(&select_all_button);

    let collector_checks = [
        (CollectorId::Interfaces, "Interfaces"),
        (CollectorId::Addresses, "Addresses"),
        (CollectorId::Routes, "Routes"),
        (CollectorId::PolicyRules, "Policy rules"),
        (CollectorId::DnsConfiguration, "DNS configuration"),
        (CollectorId::DnsOwnership, "DNS ownership"),
        (CollectorId::NetworkServices, "Network services"),
    ]
    .into_iter()
    .map(|(collector, label)| {
        let check = CheckButton::with_label(label);
        check.set_active(true);
        collector_panel.append(&check);
        (collector, check)
    })
    .collect::<Vec<_>>();

    collector_popover.set_child(Some(&collector_panel));
    collector_menu.set_popover(Some(&collector_popover));
    header.pack_start(&collector_menu);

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
    let comparison = page(&stack, "comparison", "Comparison");
    let diagnostics = page(&stack, "diagnostics", "Diagnostics");
    let diagnostics_workspace = GtkBox::new(Orientation::Horizontal, 12);
    let diagnostics_panel = GtkBox::new(Orientation::Vertical, 8);
    diagnostics_panel.set_size_request(340, -1);
    let diagnostics_filters = GtkBox::new(Orientation::Vertical, 6);
    let diagnostics_findings = GtkBox::new(Orientation::Vertical, 8);
    diagnostics_panel.append(&diagnostics_filters);
    diagnostics_panel.append(&diagnostics_findings);
    let diagnostics_detail = GtkBox::new(Orientation::Vertical, 8);
    diagnostics_detail.set_hexpand(true);
    diagnostics_workspace.append(&diagnostics_panel);
    diagnostics_workspace.append(&diagnostics_detail);
    diagnostics.append(&diagnostics_workspace);

    let diagnostics_collection = GtkBox::new(Orientation::Vertical, 8);
    diagnostics.append(&diagnostics_collection);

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

    let progress_label = Label::new(Some("Idle"));
    progress_label.set_xalign(1.0);
    progress_label.set_visible(false);

    let progress = ProgressBar::new();
    progress.set_width_request(160);
    progress.set_show_text(true);
    progress.set_visible(false);

    let cancel_button = Button::with_label("Cancel");
    cancel_button.set_visible(false);

    footer.append(&status);
    footer.append(&progress_label);
    footer.append(&progress);
    footer.append(&cancel_button);
    root.append(&footer);

    window.set_child(Some(&root));
    window.present();

    let state = Rc::new(RefCell::new(UiState {
        status,
        snapshot: None,
        previous_snapshot: None,
        selected_collectors: CollectorId::ALL.into_iter().collect(),
        collector_menu: collector_menu.clone(),
        active_cancellation: None,
        progress,
        progress_label,
        cancel_button: cancel_button.clone(),
        views: ReportViews {
            overview,
            interfaces,
            routes: route_list,
            policy_rules,
            services,
            comparison,
            diagnostics_filters,
            diagnostics_findings,
            diagnostics_detail,
            diagnostics_collection,
        },
        route_entry,
        route_result,
    }));

    for (collector, check) in &collector_checks {
        let selection_state = Rc::clone(&state);
        let collector_menu = collector_menu.clone();
        let collector = *collector;
        check.connect_toggled(move |check| {
            let mut ui = selection_state.borrow_mut();
            if check.is_active() {
                ui.selected_collectors.insert(collector);
            } else if ui.selected_collectors.len() > 1 {
                ui.selected_collectors.remove(&collector);
            } else {
                drop(ui);
                check.set_active(true);
                return;
            }

            collector_menu.set_label(&collector_selection_label(ui.selected_collectors.len()));
        });
    }

    let all_checks = collector_checks
        .iter()
        .map(|(_, check)| check.clone())
        .collect::<Vec<_>>();
    let all_selection_state = Rc::clone(&state);
    let all_collector_menu = collector_menu.clone();
    select_all_button.connect_clicked(move |_| {
        for check in &all_checks {
            check.set_active(true);
        }

        let selected_count = all_selection_state.borrow().selected_collectors.len();
        all_collector_menu.set_label(&collector_selection_label(selected_count));
    });

    let refresh_state = Rc::clone(&state);
    refresh_button.connect_clicked(move |button| {
        refresh_snapshot(Rc::clone(&refresh_state), button.clone());
    });

    let route_state = Rc::clone(&state);
    route_button.connect_clicked(move |button| {
        explain_destination(Rc::clone(&route_state), button.clone());
    });

    let cancel_state = Rc::clone(&state);
    cancel_button.connect_clicked(move |_| {
        cancel_snapshot(Rc::clone(&cancel_state));
    });

    refresh_snapshot(state, refresh_button);
}

#[cfg(test)]
#[path = "../../../tests/unit/gui/app.rs"]
mod tests;
