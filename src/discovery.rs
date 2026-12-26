//! Compatibility wrappers over the interactive inspection engine.

use crate::api::{
    CancellationToken, CollectorId, CollectorState, InspectionRequest, RouteQuery,
    RouteQueryResult,
};
use crate::engine::Inspector;
use crate::model::{Report, RouteLookup, RouteLookupStatus};
use crate::platform::{LinuxPlatform, Platform, PlatformCommand, PlatformError};
use std::net::IpAddr;
use std::time::Duration;

/// Collect the current host snapshot through the shared inspection engine.
///
/// This compatibility function retains the original `Result<Report, String>`
/// signature. Optional collector failures are retained in `Report::diagnostics`;
/// failure to enumerate interfaces remains a top-level error.
pub fn inspect(interface_filter: Option<&str>) -> Result<Report, String> {
    let inspector = Inspector::linux().map_err(|error| error.to_string())?;
    let request = InspectionRequest {
        interface_filter: interface_filter.map(str::to_owned),
        ..InspectionRequest::default()
    };
    let result = inspector.run(request).map_err(|error| error.to_string())?;

    let interface_result = result
        .snapshot
        .collectors
        .iter()
        .find(|item| item.collector == CollectorId::Interfaces);

    if let Some(item) = interface_result {
        if matches!(
            item.state,
            CollectorState::Unavailable | CollectorState::Failed | CollectorState::TimedOut
        ) {
            let message = result
                .snapshot
                .issues
                .iter()
                .find(|issue| issue.collector == Some(CollectorId::Interfaces))
                .map(|issue| issue.message.clone())
                .unwrap_or_else(|| "interface discovery failed".into());
            return Err(message);
        }
    }

    if let Some(name) = interface_filter {
        if !result
            .snapshot
            .report
            .interfaces
            .iter()
            .any(|interface| interface.name == name)
        {
            return Err(format!(
                "interface '{name}' was not found under /sys/class/net"
            ));
        }
    } else if result.snapshot.report.interfaces.is_empty() {
        return Err("no network interfaces were found under /sys/class/net".into());
    }

    Ok(result.snapshot.report)
}

/// Ask the kernel for a destination-only route lookup using a bounded command.
pub fn explain_route(destination: IpAddr) -> Result<RouteLookup, String> {
    explain_route_query(RouteQuery::new(destination)).map(|result| result.lookup)
}

/// Ask the kernel for a route using validated, typed packet selectors.
pub fn explain_route_query(query: RouteQuery) -> Result<RouteQueryResult, String> {
    query.validate().map_err(|error| error.to_string())?;

    let destination = query.destination;
    let platform = LinuxPlatform;
    let cancellation = CancellationToken::new();
    let output = match platform.run_command(
        PlatformCommand::IpRouteGet(query.clone()),
        Duration::from_millis(crate::api::DEFAULT_COMMAND_TIMEOUT_MS),
        crate::api::DEFAULT_MAX_COMMAND_OUTPUT_BYTES,
        &cancellation,
    ) {
        Ok(output) => output.stdout,
        Err(error) => {
            if let PlatformError::CommandFailed { stderr, .. } = &error {
                if let Some(message) = unreachable_route_error(stderr) {
                    return Ok(RouteQueryResult {
                        query,
                        lookup: unreachable_route_lookup(&destination.to_string(), message),
                    });
                }
            }
            return Err(error.to_string());
        }
    };

    let lookup = parse_route_lookup(&output, &destination.to_string())?;
    Ok(RouteQueryResult { query, lookup })
}

fn unreachable_route_error(stderr: &str) -> Option<String> {
    let detail = stderr
        .split_once("RTNETLINK answers:")
        .map(|(_, detail)| detail.trim())
        .unwrap_or(stderr.trim());

    match detail {
        "Network is unreachable" | "No route to host" => Some(detail.to_owned()),
        _ => None,
    }
}

fn unreachable_route_lookup(destination: &str, message: String) -> RouteLookup {
    RouteLookup {
        schema_version: 1,
        queried_destination: destination.to_owned(),
        status: RouteLookupStatus::Unreachable,
        error: Some(message),
        resolved_destination: None,
        gateway: None,
        device: None,
        preferred_source: None,
        table: None,
        route_type: None,
        uid: None,
    }
}

fn parse_route_lookup(input: &str, destination: &str) -> Result<RouteLookup, String> {
    let document: serde_json::Value = serde_json::from_str(input)
        .map_err(|error| format!("invalid 'ip route get' JSON: {error}"))?;
    let entries = document
        .as_array()
        .ok_or_else(|| "'ip route get' JSON did not contain an array".to_owned())?;
    let entry = entries
        .first()
        .ok_or_else(|| format!("the kernel returned no route for {destination}"))?;

    Ok(RouteLookup {
        schema_version: 1,
        queried_destination: destination.to_owned(),
        status: RouteLookupStatus::Resolved,
        error: None,
        resolved_destination: entry.get("dst").and_then(value_as_string),
        gateway: entry
            .get("gateway")
            .or_else(|| entry.get("via"))
            .and_then(value_as_string),
        device: entry
            .get("dev")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        preferred_source: entry
            .get("prefsrc")
            .or_else(|| entry.get("src"))
            .and_then(value_as_string),
        table: entry.get("table").and_then(value_as_string),
        route_type: entry.get("type").and_then(value_as_string),
        uid: entry
            .get("uid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok()),
    })
}

fn value_as_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_route_lookup, unreachable_route_error, unreachable_route_lookup};
    use crate::model::RouteLookupStatus;

    #[test]
    fn parses_resolved_kernel_route_lookup() {
        let output = r#"[{"dst":"203.0.113.1","gateway":"192.0.2.1","dev":"eth0","prefsrc":"192.0.2.10","uid":1000}]"#;
        let result = parse_route_lookup(output, "203.0.113.1").unwrap();

        assert!(matches!(result.status, RouteLookupStatus::Resolved));
        assert_eq!(result.gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(result.device.as_deref(), Some("eth0"));
        assert_eq!(result.uid, Some(1000));
    }

    #[test]
    fn recognizes_only_kernel_unreachable_errors() {
        assert_eq!(
            unreachable_route_error("RTNETLINK answers: Network is unreachable").as_deref(),
            Some("Network is unreachable")
        );
        assert_eq!(
            unreachable_route_error("RTNETLINK answers: Invalid argument"),
            None
        );
    }

    #[test]
    fn represents_unreachable_route_as_a_normal_result() {
        let result = unreachable_route_lookup("2001:db8::1", "Network is unreachable".into());
        assert!(matches!(result.status, RouteLookupStatus::Unreachable));
        assert_eq!(result.error.as_deref(), Some("Network is unreachable"));
    }
}
