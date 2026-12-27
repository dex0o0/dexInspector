//! Inspection orchestration shared by every frontend.
//!
//! The engine runs independent collectors in deterministic order, retains
//! partial results, emits typed lifecycle events, and enforces per-collector
//! deadlines using cooperative cancellation.

use crate::api::{
    CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorResult,
    CollectorState, Evidence, EvidenceSource, InspectionError, InspectionEvent, InspectionOutcome,
    InspectionRequest, InspectionResult, RunId, Snapshot, SnapshotMetadata, SnapshotScope,
    SNAPSHOT_SCHEMA_VERSION,
};
use crate::collectors::{built_in_collectors, Collector, CollectorContext, CollectorExecution};
use crate::model::{
    Diagnostic, DiagnosticSeverity, DnsConfig, DnsOwnership, NetworkServices, Report,
};
use crate::platform::{LinuxPlatform, Platform};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);
const COLLECTOR_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// A reusable inspection engine. It is independent of GTK and terminal UI.
pub struct Inspector {
    platform: Arc<dyn Platform>,
}

impl Inspector {
    /// Construct the Linux implementation. Other platforms receive a typed error.
    pub fn linux() -> Result<Self, InspectionError> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                platform: Arc::new(LinuxPlatform),
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(InspectionError::PlatformUnavailable {
                platform: std::env::consts::OS.to_owned(),
                reason: "the current build only provides Linux collectors".into(),
            })
        }
    }

    /// Execute a full inspection with no progress observer.
    pub fn run(&self, request: InspectionRequest) -> Result<InspectionResult, InspectionError> {
        let cancellation = CancellationToken::new();
        self.run_with_observer(request, &cancellation, |_| {})
    }

    /// Execute an inspection and emit typed lifecycle events as work progresses.
    ///
    /// Observer callbacks run on the calling thread. Frontends should forward
    /// events to their own event loop and must not perform long-running work in
    /// the callback.
    pub fn run_with_observer<F>(
        &self,
        request: InspectionRequest,
        cancellation: &CancellationToken,
        mut observer: F,
    ) -> Result<InspectionResult, InspectionError>
    where
        F: FnMut(InspectionEvent),
    {
        request
            .validate()
            .map_err(InspectionError::InvalidRequest)?;

        let selected = request.selected_collectors();
        let selected_set: BTreeSet<_> = selected.iter().copied().collect();
        let started_at_unix_ms = self.platform.unix_time_ms();
        let started = Instant::now();
        let run_id = RunId::new(format!(
            "run-{}-{}-{}",
            started_at_unix_ms,
            std::process::id(),
            NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed)
        ))
        .map_err(|error| InspectionError::Internal {
            message: error.to_string(),
        })?;

        observer(InspectionEvent::RunStarted {
            run_id: run_id.clone(),
            collectors: selected.clone(),
        });

        let mut report = empty_report(started_at_unix_ms / 1_000);
        let mut collector_results = Vec::with_capacity(selected.len());
        let mut collection_issues = Vec::new();
        let mut evidence = Vec::new();

        for collector in built_in_collectors() {
            let collector_id = collector.id();
            if !selected_set.contains(&collector_id) {
                continue;
            }

            observer(InspectionEvent::CollectorStarted {
                run_id: run_id.clone(),
                collector: collector_id,
            });

            let collector_started_at_unix_ms = self.platform.unix_time_ms();
            let collector_started = Instant::now();

            let (execution, updated_report) = if cancellation.is_cancelled() {
                (cancelled_execution(collector_id), None)
            } else {
                self.run_collector(collector, &request, cancellation, &report)
            };
            if let Some(updated_report) = updated_report {
                report = updated_report;
            }

            let duration_ms = collector_started
                .elapsed()
                .as_millis()
                .min(u64::MAX as u128) as u64;
            let finished_at_unix_ms = self.platform.unix_time_ms();

            for issue in &execution.issues {
                observer(InspectionEvent::IssueReported {
                    run_id: run_id.clone(),
                    issue: issue.clone(),
                });
                let component = match issue.code.as_str() {
                    "DNS_CONFIG_NOT_FOUND" | "DNS_NAMESERVERS_EMPTY" => "dns",
                    "ROUTES_IPV4_QUERY_FAILED" | "ROUTES_IPV4_PARSE_FAILED" => "routes_ipv4",
                    "ROUTES_IPV6_QUERY_FAILED" | "ROUTES_IPV6_PARSE_FAILED" => "routes_ipv6",
                    "RULES_IPV4_QUERY_FAILED" | "RULES_IPV4_PARSE_FAILED" => "rules_ipv4",
                    "RULES_IPV6_QUERY_FAILED" | "RULES_IPV6_PARSE_FAILED" => "rules_ipv6",
                    _ => issue
                        .collector
                        .map(|id| id.as_str())
                        .unwrap_or("inspection"),
                };
                let message = if issue.code == "DNS_NAMESERVERS_EMPTY" {
                    issue.message.clone()
                } else {
                    format!("{}: {}", issue.code, issue.message)
                };
                report.diagnostics.push(Diagnostic {
                    severity: DiagnosticSeverity::Warning,
                    component: component.into(),
                    message,
                });
            }

            let issue_offset = collection_issues.len();
            collection_issues.extend(execution.issues.iter().cloned());
            let result = CollectorResult {
                collector: collector_id,
                state: execution.state,
                started_at_unix_ms: Some(collector_started_at_unix_ms),
                duration_ms: Some(duration_ms),
                items_collected: execution.items_collected,
                issue_codes: execution
                    .issues
                    .iter()
                    .map(|issue| issue.code.clone())
                    .collect(),
            };

            for (issue_index, issue) in execution.issues.iter().enumerate() {
                evidence.push(Evidence {
                    id: format!(
                        "issue-{}-{}",
                        collector_id.as_str(),
                        issue_offset + issue_index
                    ),
                    source: EvidenceSource::CollectionIssue,
                    subject: Some(format!("{}:{}", collector_id.as_str(), issue.code)),
                    observed_at_unix_ms: Some(finished_at_unix_ms),
                    description: issue.message.clone(),
                });
            }

            if matches!(
                result.state,
                CollectorState::Complete | CollectorState::Partial
            ) {
                if let Some(count) = result.items_collected {
                    evidence.push(Evidence {
                        id: format!("collector-{}", collector_id.as_str()),
                        source: evidence_source(collector_id),
                        subject: Some(collector_id.as_str().to_owned()),
                        observed_at_unix_ms: Some(finished_at_unix_ms),
                        description: format!(
                            "Collector '{}' produced {count} item(s) in this snapshot",
                            collector_id.as_str()
                        ),
                    });
                }
            }

            collector_results.push(result.clone());

            // Report exact run-level progress before the collector's terminal
            // event. Consumers can update progress, then finalize that
            // collector without observing a post-finish progress notification.
            observer(InspectionEvent::CollectorProgress {
                run_id: run_id.clone(),
                collector: collector_id,
                completed: Some(collector_results.len() as u64),
                total: Some(selected.len() as u64),
                message: Some("inspection collectors completed".into()),
            });

            observer(InspectionEvent::CollectorFinished {
                run_id: run_id.clone(),
                result,
            });
        }

        let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let completed_at_unix_ms = self.platform.unix_time_ms().max(started_at_unix_ms);
        report.generated_at_unix = completed_at_unix_ms / 1_000;

        let outcome = if cancellation.is_cancelled()
            || collector_results
                .iter()
                .any(|result| result.state == CollectorState::Cancelled)
        {
            InspectionOutcome::Cancelled
        } else if collector_results.iter().any(|result| {
            !matches!(
                result.state,
                CollectorState::Complete | CollectorState::Skipped
            )
        }) {
            InspectionOutcome::Partial
        } else {
            InspectionOutcome::Complete
        };

        let snapshot = Snapshot {
            scope: Some(SnapshotScope::from_request(&request)),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: run_id.clone(),
                started_at_unix_ms,
                completed_at_unix_ms,
                duration_ms,
            },
            report,
            collectors: collector_results,
            issues: collection_issues,
            evidence,
        };

        snapshot
            .validate()
            .map_err(|error| InspectionError::Internal {
                message: format!("engine generated an invalid snapshot: {error}"),
            })?;

        observer(InspectionEvent::RunFinished { run_id, outcome });

        Ok(InspectionResult { outcome, snapshot })
    }

    fn run_collector(
        &self,
        collector: Box<dyn Collector>,
        request: &InspectionRequest,
        cancellation: &CancellationToken,
        report: &Report,
    ) -> (CollectorExecution, Option<Report>) {
        let collector_id = collector.id();
        let child_cancellation = cancellation.child_token();
        let worker_cancellation = child_cancellation.clone();
        let request = request.clone();
        let platform = Arc::clone(&self.platform);
        let report = report.clone();
        let timeout = Duration::from_millis(request.collector_timeout_ms);
        let (sender, receiver) = mpsc::sync_channel(1);

        let _worker = thread::spawn(move || {
            let context = CollectorContext {
                request: &request,
                platform: platform.as_ref(),
                cancellation: &worker_cancellation,
            };
            let mut report = report;
            let execution = collector.collect(&context, &mut report);
            let _ = sender.send((execution, report));
        });

        let wait_started = Instant::now();

        loop {
            if cancellation.is_cancelled() {
                // The linked child token tells the platform adapter to terminate
                // any active subprocess. Do not hold up the frontend waiting for it.
                child_cancellation.cancel();
                return (cancelled_execution(collector_id), None);
            }

            match receiver.recv_timeout(COLLECTOR_POLL_INTERVAL) {
                Ok((execution, updated_report)) => return (execution, Some(updated_report)),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return (worker_failed_execution(collector_id), None);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if wait_started.elapsed() >= timeout {
                        child_cancellation.cancel();
                        return (timed_out_execution(collector_id, timeout), None);
                    }
                }
            }
        }
    }
}

fn empty_report(generated_at_unix: u64) -> Report {
    Report {
        schema_version: crate::api::REPORT_SCHEMA_VERSION,
        generated_at_unix,
        interfaces: Vec::new(),
        routes: Vec::new(),
        policy_rules: Vec::new(),
        network_services: NetworkServices {
            service_manager: "unknown".into(),
            network_managers: Vec::new(),
            routing_helpers: Vec::new(),
            resolver_services: Vec::new(),
        },
        dns_ownership: DnsOwnership {
            resolver_file: "/etc/resolv.conf".into(),
            is_symlink: false,
            symlink_target: None,
            resolved_target: None,
            owner_hint: None,
            confidence: "unknown".into(),
            evidence: "resolver ownership was not collected".into(),
        },
        dns: DnsConfig {
            source: "/etc/resolv.conf".into(),
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            options: Vec::new(),
        },
        diagnostics: Vec::new(),
    }
}

fn cancelled_execution(collector: CollectorId) -> CollectorExecution {
    CollectorExecution {
        state: CollectorState::Cancelled,
        items_collected: Some(0),
        issues: vec![CollectionIssue {
            code: "COLLECTION_CANCELLED".into(),
            collector: Some(collector),
            severity: CollectionIssueSeverity::Warning,
            message: "collector was not run because cancellation was requested".into(),
        }],
    }
}

fn timed_out_execution(collector: CollectorId, timeout: Duration) -> CollectorExecution {
    CollectorExecution {
        state: CollectorState::TimedOut,
        items_collected: None,
        issues: vec![CollectionIssue {
            code: "COLLECTOR_TIMEOUT".into(),
            collector: Some(collector),
            severity: CollectionIssueSeverity::Warning,
            message: format!("collector exceeded its {} ms deadline", timeout.as_millis()),
        }],
    }
}

fn worker_failed_execution(collector: CollectorId) -> CollectorExecution {
    CollectorExecution {
        state: CollectorState::Failed,
        items_collected: None,
        issues: vec![CollectionIssue {
            code: "COLLECTOR_WORKER_FAILED".into(),
            collector: Some(collector),
            severity: CollectionIssueSeverity::Error,
            message: "collector worker exited without returning a result".into(),
        }],
    }
}

fn evidence_source(collector: CollectorId) -> EvidenceSource {
    match collector {
        CollectorId::Interfaces => EvidenceSource::Sysfs,
        CollectorId::Addresses | CollectorId::Routes | CollectorId::PolicyRules => {
            EvidenceSource::IpRoute2
        }
        CollectorId::DnsConfiguration | CollectorId::DnsOwnership => EvidenceSource::ResolvConf,
        CollectorId::NetworkServices => EvidenceSource::Systemd,
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine.rs"]
mod tests;
