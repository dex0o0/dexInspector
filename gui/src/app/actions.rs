use super::*;

pub(super) fn refresh_snapshot(state: Rc<RefCell<UiState>>, button: Button) {
    button.set_sensitive(false);
    state.borrow().status.set_text("Inspecting network state…");

    let (sender, receiver) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("dex-inspector-refresh".into())
        .spawn(move || {
            let result = Inspector::linux()
                .and_then(|inspector| inspector.run(InspectionRequest::default()));
            let _ = sender.send(result);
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
            Ok(Ok(result)) => {
                let outcome = result.outcome;
                let snapshot = result.snapshot;
                let schema_version = snapshot.metadata.schema_version;
                let duration_ms = snapshot.metadata.duration_ms;
                let mut ui = state.borrow_mut();
                render_snapshot(&mut ui, &snapshot);
                ui.snapshot = Some(snapshot);
                let run_id = ui
                    .snapshot
                    .as_ref()
                    .map(|current| current.metadata.run_id.as_str())
                    .unwrap_or("unknown");
                ui.status.set_text(&format!(
                    "Snapshot updated — {outcome:?} — schema {schema_version} — run {run_id} — {duration_ms} ms"
                ));
                button.set_sensitive(true);
                glib::ControlFlow::Break
            }
            Ok(Err(error)) => {
                let mut ui = state.borrow_mut();
                ui.snapshot = None;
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
                let message = error.to_string();
                append_body(&ui.views.overview, &message);
                append_body(&ui.views.diagnostics, &message);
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

pub(super) fn explain_destination(state: Rc<RefCell<UiState>>, button: Button) {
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
