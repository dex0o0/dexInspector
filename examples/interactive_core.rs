//! Non-GUI walkthrough of the interactive core contract.
//!
//! Press Enter while the first inspection is running to request cancellation.
//! The example then inspects the partial result, analyzes it offline, performs
//! a second read-only run, and compares the two snapshots.

use dex_inspector::{
    compare_snapshots, diagnose_snapshot, CancellationToken, InspectionEvent, InspectionOutcome,
    InspectionRequest, InspectionResult, Inspector,
};
use std::error::Error;
use std::io;
use std::sync::{mpsc, Arc};
use std::thread;

enum Message {
    Event(InspectionEvent),
    Finished(Result<InspectionResult, dex_inspector::InspectionError>),
}

fn main() -> Result<(), Box<dyn Error>> {
    let inspector = Arc::new(Inspector::linux()?);
    let cancellation = CancellationToken::new();
    let worker_cancellation = cancellation.clone();
    let worker_inspector = Arc::clone(&inspector);
    let (sender, receiver) = mpsc::channel();

    let event_sender = sender.clone();
    let result_sender = sender.clone();
    thread::spawn(move || {
        let result = worker_inspector.run_with_observer(
            InspectionRequest::default(),
            &worker_cancellation,
            |event| {
                let _ = event_sender.send(Message::Event(event));
            },
        );
        let _ = result_sender.send(Message::Finished(result));
    });

    let input_cancellation = cancellation.clone();
    thread::spawn(move || {
        println!("Press Enter to cancel the active inspection.");
        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            input_cancellation.cancel();
        }
    });

    let first = loop {
        match receiver.recv()? {
            Message::Event(event) => print_event(event),
            Message::Finished(result) => break result?,
        }
    };

    println!("\nFirst inspection: {:?}", first.outcome);
    for collector in &first.snapshot.collectors {
        println!(
            "  {:<20} {:?} ({} ms)",
            collector.collector,
            collector.state,
            collector.duration_ms.unwrap_or_default()
        );
    }
    println!(
        "  collected issues: {}",
        first.snapshot.issues.len()
    );

    let findings = diagnose_snapshot(&first.snapshot)?;
    println!("  offline findings: {}", findings.len());
    for finding in findings {
        println!("    {} — {}", finding.code, finding.title);
    }

    println!("\nRunning a second read-only inspection for comparison...");
    let second = inspector.run(InspectionRequest::default())?;
    println!("Second inspection: {:?}", second.outcome);

    let comparison = compare_snapshots(&first.snapshot, &second.snapshot)?;
    println!(
        "Snapshot comparison: {} change(s), {} collector(s) omitted due to incomplete coverage",
        comparison.changes.len(),
        comparison.omitted_collectors.len()
    );

    for change in comparison.changes {
        println!(
            "  {:?} {:?}: {}",
            change.kind, change.entity, change.key
        );
    }
    for omission in comparison.omitted_collectors {
        println!(
            "  omitted {:?}: before={:?}, after={:?}",
            omission.collector, omission.before_state, omission.after_state
        );
    }

    if first.outcome == InspectionOutcome::Cancelled {
        println!("The first run was cancelled; incomplete sources were not treated as removals.");
    }

    Ok(())
}

fn print_event(event: InspectionEvent) {
    match event {
        InspectionEvent::RunStarted { collectors, .. } => {
            println!("Inspection started ({} collector(s))", collectors.len());
        }
        InspectionEvent::CollectorStarted { collector, .. } => {
            println!("  collecting {collector}...");
        }
        InspectionEvent::CollectorProgress {
            collector,
            completed,
            total,
            message,
            ..
        } => {
            println!(
                "  {collector}: {completed:?}/{total:?} {}",
                message.unwrap_or_default()
            );
        }
        InspectionEvent::IssueReported { issue, .. } => {
            eprintln!("  issue {}: {}", issue.code, issue.message);
        }
        InspectionEvent::CollectorFinished { result, .. } => {
            println!(
                "  finished {}: {:?}",
                result.collector, result.state
            );
        }
        InspectionEvent::RunFinished { outcome, .. } => {
            println!("Inspection finished: {outcome:?}");
        }
    }
}
