//! Opt-in live validation for Linux distribution and resolver-manager behavior.
//!
//! Run on a target host with:
//! DEX_INSPECTOR_LIVE_VALIDATION=1 DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=systemd \
//!   cargo test --test platform_live -- --nocapture
//!
//! Set DEX_INSPECTOR_EXPECT_DNS_OWNER to one of the observed owner hints
//! (for example "systemd-resolved", "NetworkManager", "ConnMan",
//! "resolvconf/openresolv", or "unknown") to make resolver ownership an
//! assertion instead of a recorded observation. This test is read-only.

use dex_inspector::{
    api::{CollectorId, CollectorState, InspectionRequest},
    diagnose_snapshot_detailed, Inspector,
};
use std::env;
use std::process::Command;

const ENABLE_ENV: &str = "DEX_INSPECTOR_LIVE_VALIDATION";
const EXPECT_MANAGER_ENV: &str = "DEX_INSPECTOR_EXPECT_SERVICE_MANAGER";
const EXPECT_DNS_OWNER_ENV: &str = "DEX_INSPECTOR_EXPECT_DNS_OWNER";
const EXPECT_NETWORK_MANAGER_UNIT_ENV: &str = "DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_UNIT";
const EXPECT_NETWORK_MANAGER_STATE_ENV: &str = "DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_STATE";
const EXPECT_INIT_SYSTEM_ENV: &str = "DEX_INSPECTOR_EXPECT_INIT_SYSTEM";

fn os_release_name() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|contents| {
            contents.lines().find_map(|line| {
                line.strip_prefix("PRETTY_NAME=")
                    .map(|value| value.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

fn kernel_release() -> String {
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn init_system() -> &'static str {
    if std::path::Path::new("/run/openrc").exists()
        && std::path::Path::new("/sbin/openrc").is_file()
    {
        "openrc"
    } else if std::path::Path::new("/run/systemd/system").exists() {
        "systemd"
    } else {
        "unknown"
    }
}

#[test]
fn records_live_platform_and_resolver_behavior() {
    if env::var(ENABLE_ENV).ok().as_deref() != Some("1") {
        eprintln!("skipping live platform validation: set {ENABLE_ENV}=1 to opt in");
        return;
    }

    let inspector = Inspector::linux().expect("Linux inspector should initialize");
    let result = inspector
        .run(InspectionRequest::default())
        .expect("read-only Linux inspection should produce a snapshot");
    result
        .snapshot
        .validate()
        .expect("live snapshot should satisfy the public snapshot contract");

    let snapshot = &result.snapshot;
    let manager = &snapshot.report.network_services.service_manager;
    let manager_result = snapshot
        .collectors
        .iter()
        .find(|item| item.collector == CollectorId::NetworkServices)
        .expect("network-services collector result should be present");

    if let Ok(expected) = env::var(EXPECT_MANAGER_ENV) {
        assert_eq!(
            manager,
            &expected,
            "unexpected service-manager detection on {}",
            os_release_name()
        );
        match expected.as_str() {
            "systemd" => assert_ne!(
                manager_result.state,
                CollectorState::Unsupported,
                "systemd was detected but service discovery was marked unsupported"
            ),
            "not_detected" => {
                assert_eq!(manager_result.state, CollectorState::Unsupported);
                assert!(manager_result
                    .issue_codes
                    .iter()
                    .any(|code| code == "SERVICE_MANAGER_UNAVAILABLE"));
            }
            _ => {
                panic!("unsupported expected manager '{expected}'; use 'systemd' or 'not_detected'")
            }
        }
    }

    if let Some(expected_unit) = env::var(EXPECT_NETWORK_MANAGER_UNIT_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        let expected_state =
            env::var(EXPECT_NETWORK_MANAGER_STATE_ENV).unwrap_or_else(|_| "active".to_owned());
        let manager_unit = snapshot
            .report
            .network_services
            .network_managers
            .iter()
            .find(|unit| unit.unit == expected_unit)
            .unwrap_or_else(|| {
                panic!(
                    "expected network-manager unit '{}' was not reported on {}",
                    expected_unit,
                    os_release_name()
                )
            });
        assert_eq!(
            manager_unit.active_state.as_deref().unwrap_or("unknown"),
            expected_state,
            "unexpected active state for {} on {}",
            expected_unit,
            os_release_name()
        );
    }

    let observed_init_system = init_system();
    if let Some(expected) = env::var(EXPECT_INIT_SYSTEM_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        assert_eq!(
            observed_init_system,
            expected,
            "unexpected init system on {}",
            os_release_name()
        );
    }

    let dns = &snapshot.report.dns_ownership;
    let observed_owner = dns.owner_hint.as_deref().unwrap_or("unknown");
    if let Ok(expected) = env::var(EXPECT_DNS_OWNER_ENV) {
        assert_eq!(
            observed_owner,
            expected,
            "resolver owner mismatch for {} (symlink target: {:?}, resolved target: {:?})",
            os_release_name(),
            dns.symlink_target,
            dns.resolved_target
        );
    }

    let detailed_findings = diagnose_snapshot_detailed(snapshot)
        .expect("live snapshot should satisfy the detailed diagnostic input contract");
    for finding in &detailed_findings {
        finding.validate_against(snapshot).unwrap_or_else(|error| {
            panic!(
                "live detailed finding '{}' did not validate against its source snapshot: {}",
                finding.code, error
            )
        });
    }

    let output = serde_json::json!({
        "distribution": os_release_name(),
        "kernel": kernel_release(),
        "init_system": observed_init_system,
        "service_manager": manager,
        "network_services_collector": {
            "state": format!("{:?}", manager_result.state),
            "issue_codes": manager_result.issue_codes,
        },
        "network_services": snapshot.report.network_services,
        "resolver": {
            "source": snapshot.report.dns.source,
            "is_symlink": dns.is_symlink,
            "symlink_target": dns.symlink_target,
            "resolved_target": dns.resolved_target,
            "owner_hint": observed_owner,
            "confidence": dns.confidence,
            "evidence": dns.evidence,
            "nameservers": snapshot.report.dns.nameservers,
        },
        "collector_results": snapshot.collectors,
        "collection_issues": snapshot.issues,
        "detailed_findings": detailed_findings,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&output).expect("validation summary should serialize")
    );
}
