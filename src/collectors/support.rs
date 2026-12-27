use super::*;

pub(super) fn collect_service_group(
    context: &CollectorContext<'_>,
    collector: CollectorId,
    units: &[ServiceUnit],
    issues: &mut Vec<CollectionIssue>,
) -> (Vec<SystemdUnitStatus>, usize) {
    let mut services = Vec::new();

    for unit in units {
        if context.cancellation.is_cancelled() {
            break;
        }

        match execute(context, PlatformCommand::SystemdShow(*unit), collector) {
            Ok(output) => {
                if let Some(status) = parse_systemd_service_status(&output, unit.unit_name()) {
                    services.push(status);
                }
            }
            Err(error) => issues.push(platform_issue(collector, error)),
        }
    }

    let count = services.len();
    (services, count)
}

pub(super) fn execute(
    context: &CollectorContext<'_>,
    command: PlatformCommand,
    collector: CollectorId,
) -> Result<String, PlatformError> {
    if context.cancellation.is_cancelled() {
        return Err(PlatformError::Cancelled {
            program: format!("collector {collector}"),
        });
    }

    let timeout = Duration::from_millis(context.request.command_timeout_ms);
    let output = context.platform.run_command(
        command,
        timeout,
        context.request.max_command_output_bytes,
        context.cancellation,
    )?;
    Ok(output.stdout)
}

pub(super) fn optional_text(
    context: &CollectorContext<'_>,
    path: &str,
    collector: CollectorId,
    issues: &mut Vec<CollectionIssue>,
) -> Option<String> {
    match context.platform.read_text(path) {
        Ok(value) => value
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty()),
        Err(error) => {
            issues.push(platform_issue(collector, error));
            None
        }
    }
}

pub(super) fn source_failure(collector: CollectorId, error: PlatformError) -> CollectorExecution {
    let state = if error.is_cancelled() {
        CollectorState::Cancelled
    } else if matches!(error, PlatformError::TimedOut { .. }) {
        CollectorState::TimedOut
    } else if error.is_unavailable() {
        CollectorState::Unavailable
    } else {
        CollectorState::Failed
    };
    CollectorExecution::from_issues(vec![platform_issue(collector, error)], 0, state)
}

pub(super) fn parse_failure(
    collector: CollectorId,
    message: impl Into<String>,
) -> CollectorExecution {
    CollectorExecution::from_issues(
        vec![issue(collector, "COLLECTOR_PARSE_FAILED", message)],
        0,
        CollectorState::Failed,
    )
}

pub(super) fn cancelled(collector: CollectorId, message: impl Into<String>) -> CollectorExecution {
    CollectorExecution::from_issues(
        vec![issue(collector, "COLLECTION_CANCELLED", message)],
        0,
        CollectorState::Cancelled,
    )
}

pub(super) fn issue(
    collector: CollectorId,
    code: &'static str,
    message: impl Into<String>,
) -> CollectionIssue {
    CollectionIssue {
        code: code.into(),
        collector: Some(collector),
        severity: CollectionIssueSeverity::Warning,
        message: message.into(),
    }
}

pub(super) fn platform_issue(collector: CollectorId, error: PlatformError) -> CollectionIssue {
    issue(collector, error.stable_code(), error.to_string())
}

pub(super) fn empty_interface(name: String) -> NetworkInterface {
    NetworkInterface {
        name,
        index: None,
        mac_address: None,
        mtu: None,
        oper_state: None,
        carrier: None,
        addresses: Vec::new(),
    }
}
