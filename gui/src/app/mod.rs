use std::{
    cell::RefCell,
    net::IpAddr,
    rc::Rc,
    sync::mpsc::{self, TryRecvError},
    thread,
    time::Duration,
};

use dex_inspector::{
    diagnose_snapshot, explain_route,
    model::{Finding, FindingSeverity},
    CancellationToken, InspectionError, InspectionEvent, InspectionOutcome, InspectionRequest,
    InspectionResult, Inspector, Snapshot, SnapshotMetadata, SnapshotScope,
};
use gtk::{
    glib, prelude::*, Application, ApplicationWindow, Box as GtkBox, Button, Entry, HeaderBar,
    Label, Orientation, ProgressBar, ScrolledWindow, Stack, StackSidebar,
};

mod actions;
mod state;
mod views;
mod widgets;

use actions::{cancel_snapshot, explain_destination, refresh_snapshot};
use state::{ReportViews, UiState};
use views::render_snapshot;
#[cfg(test)]
use views::{format_finding, format_snapshot_metadata};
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

    let progress_label = Label::new(Some("Idle"));
    progress_label.set_xalign(1.0);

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

    let cancel_state = Rc::clone(&state);
    cancel_button.connect_clicked(move |_| {
        cancel_snapshot(Rc::clone(&cancel_state));
    });

    refresh_snapshot(state, refresh_button);
}

#[cfg(test)]
#[path = "../../../tests/unit/gui/app.rs"]
mod tests;
