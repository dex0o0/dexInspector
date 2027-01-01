use super::*;

enum InspectionMessage {
    Event(InspectionEvent),
    Finished(Box<Result<InspectionResult, InspectionError>>),
}

pub(super) fn request_for_collectors(selected: &BTreeSet<CollectorId>) -> InspectionRequest {
    let collectors = if CollectorId::ALL
        .iter()
        .all(|collector| selected.contains(collector))
    {
        CollectorSelection::All
    } else {
        CollectorSelection::Only(selected.clone())
    };

    InspectionRequest {
        collectors,
        ..InspectionRequest::default()
    }
}

pub(super) fn collector_selection_label(selected_count: usize) -> String {
    if selected_count == CollectorId::ALL.len() {
        "All collectors".into()
    } else {
        format!("{selected_count} of {} collectors", CollectorId::ALL.len())
    }
}

pub(super) fn refresh_snapshot(state: Rc<RefCell<UiState>>, button: Button) {
    let cancellation = CancellationToken::new();
    let request = {
        let mut ui = state.borrow_mut();
        if ui.active_cancellation.is_some() {
            return;
        }

        button.set_sensitive(false);
        ui.collector_menu.set_sensitive(false);
        ui.active_cancellation = Some(cancellation.clone());
        ui.progress.set_fraction(0.0);
        ui.progress.set_text(Some("0"));
        ui.progress.set_visible(true);
        ui.progress_label.set_visible(true);
        ui.progress_label.set_text("Starting inspection…");
        ui.cancel_button.set_label("Cancel");
        ui.cancel_button.set_sensitive(true);
        ui.cancel_button.set_visible(true);
        ui.status.set_text("Inspecting network state…");
        request_for_collectors(&ui.selected_collectors)
    };

    let (sender, receiver) = mpsc::channel();
    let worker_cancellation = cancellation.clone();
    let worker = thread::Builder::new()
        .name("dex-inspector-refresh".into())
        .spawn(move || {
            let result = Inspector::linux().and_then(|inspector| {
                inspector.run_with_observer(request, &worker_cancellation, |event| {
                    let _ = sender.send(InspectionMessage::Event(event));
                })
            });
            let _ = sender.send(InspectionMessage::Finished(Box::new(result)));
        });

    if let Err(error) = worker {
        let mut ui = state.borrow_mut();
        ui.active_cancellation = None;
        ui.collector_menu.set_sensitive(true);
        ui.cancel_button.set_visible(false);
        ui.cancel_button.set_sensitive(true);
        ui.progress.set_visible(false);
        ui.progress_label.set_visible(false);
        ui.progress_label.set_text("Idle");
        button.set_sensitive(true);
        ui.status
            .set_text(&format!("Could not start inspection worker: {error}"));
        return;
    }

    glib::timeout_add_local(Duration::from_millis(50), move || loop {
        match receiver.try_recv() {
            Ok(InspectionMessage::Event(event)) => {
                handle_inspection_event(&state, event);
            }
            Ok(InspectionMessage::Finished(result)) => {
                finish_inspection(&state, &button, *result);
                return glib::ControlFlow::Break;
            }
            Err(TryRecvError::Empty) => return glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => {
                finish_inspection(
                    &state,
                    &button,
                    Err(InspectionError::Internal {
                        message: "inspection worker stopped without returning a result".into(),
                    }),
                );
                return glib::ControlFlow::Break;
            }
        }
    });
}

pub(super) fn cancel_snapshot(state: Rc<RefCell<UiState>>) {
    let ui = state.borrow_mut();
    if let Some(cancellation) = ui.active_cancellation.clone() {
        cancellation.cancel();
        ui.cancel_button.set_sensitive(false);
        ui.cancel_button.set_label("Cancelling…");
        ui.progress_label
            .set_text("Cancellation requested; stopping the active collector…");
        ui.status.set_text("Cancellation requested…");
    }
}

pub(super) fn progress_fraction(completed: Option<u64>, total: Option<u64>) -> Option<f64> {
    let (Some(completed), Some(total)) = (completed, total) else {
        return None;
    };
    if total == 0 {
        return None;
    }

    Some((completed.min(total) as f64 / total as f64).clamp(0.0, 1.0))
}

fn handle_inspection_event(state: &Rc<RefCell<UiState>>, event: InspectionEvent) {
    let ui = state.borrow_mut();
    match event {
        InspectionEvent::RunStarted { collectors, .. } => {
            ui.progress.set_fraction(0.0);
            ui.progress
                .set_text(Some(&format!("0/{}", collectors.len())));
            ui.progress_label
                .set_text(&format!("Preparing {} collectors…", collectors.len()));
        }
        InspectionEvent::CollectorStarted { collector, .. } => {
            ui.progress_label
                .set_text(&format!("Collecting {}…", collector.as_str()));
        }
        InspectionEvent::CollectorProgress {
            completed, total, ..
        } => {
            if let Some(fraction) = progress_fraction(completed, total) {
                ui.progress.set_fraction(fraction);
            }
            let progress_text = match (completed, total) {
                (Some(completed), Some(total)) => format!("{completed}/{total}"),
                _ => "—".into(),
            };
            ui.progress.set_text(Some(&progress_text));
            ui.progress_label
                .set_text(&format!("{progress_text} collectors processed"));
        }
        InspectionEvent::IssueReported { issue, .. } => {
            ui.progress_label
                .set_text(&format!("{}: {}", issue.code, issue.message));
        }
        InspectionEvent::CollectorFinished { result, .. } => {
            ui.progress_label.set_text(&format!(
                "{}: {:?}",
                result.collector.as_str(),
                result.state
            ));
        }
        InspectionEvent::RunFinished { outcome, .. } => {
            ui.status
                .set_text(&format!("Finalizing inspection — {outcome:?}…"));
        }
    }
}

fn finish_inspection(
    state: &Rc<RefCell<UiState>>,
    button: &Button,
    result: Result<InspectionResult, InspectionError>,
) {
    let mut ui = state.borrow_mut();
    ui.active_cancellation = None;
    ui.collector_menu.set_sensitive(true);
    ui.cancel_button.set_visible(false);
    ui.cancel_button.set_sensitive(true);
    ui.cancel_button.set_label("Cancel");
    button.set_sensitive(true);
    ui.progress.set_visible(false);
    ui.progress_label.set_visible(false);

    match result {
        Ok(result) => {
            let outcome = result.outcome;
            let snapshot = result.snapshot;
            let schema_version = snapshot.metadata.schema_version;
            let duration_ms = snapshot.metadata.duration_ms;
            let run_id = snapshot.metadata.run_id.as_str().to_owned();

            ui.previous_snapshot = ui.snapshot.take();
            render_snapshot(&mut ui, &snapshot);
            ui.snapshot = Some(snapshot);
            render_snapshot_comparison(&mut ui);
            ui.progress.set_fraction(1.0);

            let status = match outcome {
                InspectionOutcome::Complete => "Snapshot updated",
                InspectionOutcome::Partial => "Snapshot updated with partial data",
                InspectionOutcome::Cancelled => "Inspection cancelled — partial snapshot retained",
            };
            ui.status.set_text(&format!(
                "{status} — schema {schema_version} — run {run_id} — {duration_ms} ms"
            ));
            ui.progress_label.set_text(match outcome {
                InspectionOutcome::Complete => "Inspection complete",
                InspectionOutcome::Partial => "Inspection complete with issues",
                InspectionOutcome::Cancelled => "Cancelled; partial snapshot retained",
            });
        }
        Err(error) => {
            ui.snapshot = None;
            ui.previous_snapshot = None;
            for container in [
                &ui.views.overview,
                &ui.views.interfaces,
                &ui.views.routes,
                &ui.views.policy_rules,
                &ui.views.services,
                &ui.views.comparison,
                &ui.views.diagnostics_findings,
                &ui.views.diagnostics_detail,
                &ui.views.diagnostics_collection,
            ] {
                clear(container);
            }
            append_heading(&ui.views.overview, "Inspection failed");
            let message = error.to_string();
            append_body(&ui.views.overview, &message);
            append_heading(&ui.views.diagnostics_collection, "Inspection failed");
            append_body(&ui.views.diagnostics_collection, &message);
            ui.status.set_text("Inspection failed.");
            ui.progress_label.set_text("Inspection failed");
        }
    }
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
