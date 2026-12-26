//! Opt-in integration coverage against a disposable Linux network namespace.
//!
//! Run with:
//! DEX_INSPECTOR_NETNS_TESTS=1 cargo test --test netns -- --nocapture
//!
//! All topology changes are confined to a temporary namespace. The host's
//! addresses, routes, resolver configuration, firewall, and services are not
//! modified.

use dex_inspector::{
    api::{CollectorId, CollectorSelection, InspectionOutcome, InspectionRequest, RouteQuery},
    diagnose_snapshot_detailed, FindingConfidence, Inspector,
};
use std::collections::BTreeSet;
use std::env;
use std::process::{Command, Output};

const ENABLE_ENV: &str = "DEX_INSPECTOR_NETNS_TESTS";
const CHILD_ENV: &str = "DEX_INSPECTOR_NETNS_CHILD";

fn sudo_ip(args: &[&str]) -> Output {
    Command::new("sudo")
        .arg("-n")
        .arg("ip")
        .args(args)
        .output()
        .expect("failed to execute sudo/ip")
}

fn report_skip(reason: &str) {
    eprintln!("skipping disposable network namespace test: {reason}");
}

fn run_setup(args: &[&str]) {
    let output = sudo_ip(args);
    assert!(
        output.status.success(),
        "namespace setup command failed: sudo -n ip {}\nstdout: {}\nstderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct NamespaceGuard {
    name: String,
}

impl Drop for NamespaceGuard {
    fn drop(&mut self) {
        let output = sudo_ip(&["netns", "del", &self.name]);
        if !output.status.success() {
            eprintln!(
                "warning: failed to remove disposable namespace '{}': {}",
                self.name,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn inspector_reads_a_disposable_network_namespace() {
    if env::var_os(CHILD_ENV).is_some() {
        let inspector = Inspector::linux().expect("Linux inspector should initialize in namespace");
        let collectors = [
            CollectorId::Interfaces,
            CollectorId::Addresses,
            CollectorId::Routes,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(collectors),
                include_optional_sources: false,
                ..InspectionRequest::default()
            })
            .expect("inspection inside the disposable namespace should succeed");

        assert_eq!(result.outcome, InspectionOutcome::Complete);
        result.snapshot.validate().unwrap();
        assert!(result.snapshot.scope.as_ref().unwrap().is_unfiltered());

        let interface = result
            .snapshot
            .report
            .interfaces
            .iter()
            .find(|interface| interface.name == "di0")
            .expect("the namespace-only dummy interface should be visible");
        assert!(interface.addresses.iter().any(|address| {
            address.local == "192.0.2.10"
                && address.prefix_len == 24
                && address.scope.as_deref() == Some("global")
        }));

        assert!(result.snapshot.report.routes.iter().any(|route| {
            route.family == "ipv4"
                && route.destination == "default"
                && route.device.as_deref() == Some("di0")
        }));

        let route_lookup =
            dex_inspector::explain_route_query(RouteQuery::new("198.51.100.1".parse().unwrap()))
                .expect("kernel route lookup should use the namespace-only default route");
        assert_eq!(route_lookup.lookup.device.as_deref(), Some("di0"));
        assert_eq!(route_lookup.lookup.gateway.as_deref(), Some("192.0.2.1"));

        // Remove the route only inside this disposable namespace, then verify
        // that the detailed offline rule explains the observed absence.
        let removed = Command::new("ip")
            .args(["-4", "route", "del", "default", "dev", "di0"])
            .status()
            .expect("failed to remove the test-only route inside the namespace");
        assert!(
            removed.success(),
            "could not remove the namespace-only default route"
        );

        let without_default = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [
                        CollectorId::Interfaces,
                        CollectorId::Addresses,
                        CollectorId::Routes,
                    ]
                    .into_iter()
                    .collect(),
                ),
                include_optional_sources: false,
                ..InspectionRequest::default()
            })
            .expect("inspection without the namespace-only default route should succeed");
        assert_eq!(without_default.outcome, InspectionOutcome::Complete);

        let findings = diagnose_snapshot_detailed(&without_default.snapshot).unwrap();
        let route_finding = findings
            .iter()
            .find(|finding| finding.code == "ROUTE001-IPV4")
            .expect("the global IPv4 address without a default route should be diagnosed");
        assert_eq!(route_finding.confidence, FindingConfidence::High);
        route_finding
            .validate_against(&without_default.snapshot)
            .expect("route-absence evidence should resolve to this namespace snapshot");
        return;
    }

    if env::var(ENABLE_ENV).ok().as_deref() != Some("1") {
        report_skip(&format!("set {ENABLE_ENV}=1 to opt in"));
        return;
    }

    let ip_available = Command::new("ip").arg("-Version").output().is_ok();
    if !ip_available {
        report_skip("iproute2 is not installed");
        return;
    }

    let sudo_available = Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .is_ok_and(|status| status.success());
    if !sudo_available {
        report_skip("non-interactive sudo is unavailable");
        return;
    }

    let namespace_name = format!("dexd-{}", std::process::id());
    let created = sudo_ip(&["netns", "add", &namespace_name]);
    if !created.status.success() {
        report_skip(&format!(
            "the runner cannot create network namespaces: {}",
            String::from_utf8_lossy(&created.stderr).trim()
        ));
        return;
    }
    let _namespace = NamespaceGuard {
        name: namespace_name.clone(),
    };

    run_setup(&["-n", &namespace_name, "link", "set", "lo", "up"]);
    run_setup(&["-n", &namespace_name, "link", "add", "di0", "type", "dummy"]);
    run_setup(&[
        "-n",
        &namespace_name,
        "addr",
        "add",
        "192.0.2.10/24",
        "dev",
        "di0",
    ]);
    run_setup(&["-n", &namespace_name, "link", "set", "di0", "up"]);
    run_setup(&[
        "-n",
        &namespace_name,
        "route",
        "add",
        "default",
        "via",
        "192.0.2.1",
        "dev",
        "di0",
    ]);

    let executable = env::current_exe().expect("test executable path should be available");
    let output = Command::new("sudo")
        .args(["-n", "ip", "netns", "exec", &namespace_name, "env"])
        .arg(format!("{CHILD_ENV}=1"))
        .arg(executable)
        .args([
            "--exact",
            "inspector_reads_a_disposable_network_namespace",
            "--nocapture",
        ])
        .output()
        .expect("failed to execute the integration-test child in the namespace");

    assert!(
        output.status.success(),
        "inspection in the disposable namespace failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
