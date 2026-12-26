//! Pure, offline comparison of two validated network snapshots.
//!
//! A collector's entities are compared only when that collector completed in
//! both snapshots. Missing, partial, skipped, or failed data is surfaced as
//! omitted coverage rather than being mistaken for entity removals.

use crate::api::{
    CollectorId, CollectorState, RunId, Snapshot, SnapshotValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SNAPSHOT_COMPARISON_SCHEMA_VERSION: u32 = 1;

/// Domain represented by one comparison change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotEntity {
    Interface,
    InterfaceAddress,
    Route,
    PolicyRule,
    DnsNameserver,
    DnsSearchDomain,
    DnsOption,
    DnsOwnership,
    NetworkManager,
    RoutingHelper,
    ResolverService,
}

/// How an entity differs between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeKind {
    Added,
    Removed,
    Modified,
}

/// One deterministic entity-level difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChange {
    pub entity: SnapshotEntity,
    /// Stable identity within the entity type, such as an interface name.
    pub key: String,
    pub kind: SnapshotChangeKind,
    pub before: Option<Value>,
    pub after: Option<Value>,
    /// Evidence identifiers from the corresponding source snapshots.
    pub before_evidence: Vec<String>,
    pub after_evidence: Vec<String>,
}

/// Coverage omitted because source completeness or request scope was insufficient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotComparisonOmission {
    pub collector: CollectorId,
    pub before_state: Option<CollectorState>,
    pub after_state: Option<CollectorState>,
    /// Why complete collectors were not compared, when scope made comparison unsafe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SnapshotComparisonOmissionReason>,
}

/// Why scope-sensitive data was omitted from a snapshot comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotComparisonOmissionReason {
    RequestScopeUnknown,
    RequestScopeMismatch,
}

/// Result of comparing two point-in-time observations.
///
/// The run identifiers and evidence references preserve provenance. Changes
/// describe observed differences only; they do not establish causality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotComparison {
    pub schema_version: u32,
    pub before_run_id: RunId,
    pub after_run_id: RunId,
    pub changes: Vec<SnapshotChange>,
    pub omitted_collectors: Vec<SnapshotComparisonOmission>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotComparisonError {
    BeforeSnapshotInvalid(SnapshotValidationError),
    AfterSnapshotInvalid(SnapshotValidationError),
    EntitySerialization(String),
}

impl fmt::Display for SnapshotComparisonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeSnapshotInvalid(error) => {
                write!(formatter, "before snapshot is invalid: {error}")
            }
            Self::AfterSnapshotInvalid(error) => {
                write!(formatter, "after snapshot is invalid: {error}")
            }
            Self::EntitySerialization(message) => {
                write!(formatter, "could not serialize snapshot entity: {message}")
            }
        }
    }
}

impl std::error::Error for SnapshotComparisonError {}

/// Compare two snapshots without touching the host or performing live I/O.
///
/// Entity additions, removals, and modifications are emitted only for
/// collectors that are Complete in both snapshots. Interface, address, and
/// route data must also have identical, known request scope. This prevents
/// partial, uncollected, or differently filtered data from being reported as removals.
pub fn compare_snapshots(
    before: &Snapshot,
    after: &Snapshot,
) -> Result<SnapshotComparison, SnapshotComparisonError> {
    before
        .validate()
        .map_err(SnapshotComparisonError::BeforeSnapshotInvalid)?;
    after
        .validate()
        .map_err(SnapshotComparisonError::AfterSnapshotInvalid)?;

    let mut changes = Vec::new();
    let mut omitted_collectors = Vec::new();

    for collector in CollectorId::ALL {
        let before_state = collector_state(before, collector);
        let after_state = collector_state(after, collector);

        if before_state != Some(CollectorState::Complete)
            || after_state != Some(CollectorState::Complete)
        {
            omitted_collectors.push(SnapshotComparisonOmission {
                collector,
                before_state,
                after_state,
                reason: None,
            });
            continue;
        }

        if is_request_scope_sensitive(collector) {
            if let Some(reason) = request_scope_omission_reason(before, after) {
                omitted_collectors.push(SnapshotComparisonOmission {
                    collector,
                    before_state,
                    after_state,
                    reason: Some(reason),
                });
                continue;
            }
        }

        let before_evidence = collector_evidence(before, collector);
        let after_evidence = collector_evidence(after, collector);

        match collector {
            CollectorId::Interfaces => {
                compare_maps(
                    SnapshotEntity::Interface,
                    interface_entries(before)?,
                    interface_entries(after)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::Addresses => {
                compare_maps(
                    SnapshotEntity::InterfaceAddress,
                    address_entries(before)?,
                    address_entries(after)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::Routes => {
                compare_maps(
                    SnapshotEntity::Route,
                    route_entries(before)?,
                    route_entries(after)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::PolicyRules => {
                compare_maps(
                    SnapshotEntity::PolicyRule,
                    policy_rule_entries(before)?,
                    policy_rule_entries(after)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::DnsConfiguration => {
                compare_maps(
                    SnapshotEntity::DnsNameserver,
                    string_entries(&before.report.dns.nameservers)?,
                    string_entries(&after.report.dns.nameservers)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
                compare_maps(
                    SnapshotEntity::DnsSearchDomain,
                    string_entries(&before.report.dns.search_domains)?,
                    string_entries(&after.report.dns.search_domains)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
                compare_maps(
                    SnapshotEntity::DnsOption,
                    string_entries(&before.report.dns.options)?,
                    string_entries(&after.report.dns.options)?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::DnsOwnership => {
                compare_maps(
                    SnapshotEntity::DnsOwnership,
                    singleton_entry(
                        &before.report.dns_ownership.resolver_file,
                        &before.report.dns_ownership,
                    )?,
                    singleton_entry(
                        &after.report.dns_ownership.resolver_file,
                        &after.report.dns_ownership,
                    )?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
            CollectorId::NetworkServices => {
                compare_maps(
                    SnapshotEntity::NetworkManager,
                    service_entries(&before.report.network_services.network_managers, "manager")?,
                    service_entries(&after.report.network_services.network_managers, "manager")?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
                compare_maps(
                    SnapshotEntity::RoutingHelper,
                    service_entries(
                        &before.report.network_services.routing_helpers,
                        "routing-helper",
                    )?,
                    service_entries(
                        &after.report.network_services.routing_helpers,
                        "routing-helper",
                    )?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
                compare_maps(
                    SnapshotEntity::ResolverService,
                    service_entries(
                        &before.report.network_services.resolver_services,
                        "resolver",
                    )?,
                    service_entries(&after.report.network_services.resolver_services, "resolver")?,
                    &before_evidence,
                    &after_evidence,
                    &mut changes,
                );
            }
        }
    }

    changes.sort_by(|left, right| {
        left.entity
            .cmp(&right.entity)
            .then_with(|| left.key.cmp(&right.key))
            .then_with(|| left.kind.cmp(&right.kind))
    });

    Ok(SnapshotComparison {
        schema_version: SNAPSHOT_COMPARISON_SCHEMA_VERSION,
        before_run_id: before.metadata.run_id.clone(),
        after_run_id: after.metadata.run_id.clone(),
        changes,
        omitted_collectors,
    })
}

fn is_request_scope_sensitive(collector: CollectorId) -> bool {
    matches!(
        collector,
        CollectorId::Interfaces | CollectorId::Addresses | CollectorId::Routes
    )
}

fn request_scope_omission_reason(
    before: &Snapshot,
    after: &Snapshot,
) -> Option<SnapshotComparisonOmissionReason> {
    match (&before.scope, &after.scope) {
        (Some(before), Some(after)) if before == after => None,
        (None, _) | (_, None) => Some(SnapshotComparisonOmissionReason::RequestScopeUnknown),
        (Some(_), Some(_)) => Some(SnapshotComparisonOmissionReason::RequestScopeMismatch),
    }
}

fn collector_state(snapshot: &Snapshot, collector: CollectorId) -> Option<CollectorState> {
    snapshot
        .collectors
        .iter()
        .find(|result| result.collector == collector)
        .map(|result| result.state)
}

fn collector_evidence(snapshot: &Snapshot, collector: CollectorId) -> Vec<String> {
    let expected_id = format!("collector-{}", collector.as_str());
    snapshot
        .evidence
        .iter()
        .filter(|item| item.id == expected_id)
        .map(|item| item.id.clone())
        .collect()
}

fn serialize_entries<T: Serialize>(
    entries: impl IntoIterator<Item = (String, T)>,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    let mut serialized = entries
        .into_iter()
        .map(|(key, value)| {
            serde_json::to_value(value)
                .map(|value| (key, value))
                .map_err(|error| SnapshotComparisonError::EntitySerialization(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Sorting duplicate identities by their serialized value makes suffixes
    // deterministic regardless of source collection ordering.
    serialized.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.to_string().cmp(&right.1.to_string()))
    });

    let mut result = BTreeMap::new();
    let mut occurrence = BTreeMap::<String, usize>::new();
    for (key, value) in serialized {
        let count = occurrence.entry(key.clone()).or_default();
        let unique_key = if *count == 0 {
            key
        } else {
            format!("{key}#{}", *count)
        };
        *count += 1;
        result.insert(unique_key, value);
    }

    Ok(result)
}

fn interface_entries(
    snapshot: &Snapshot,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(snapshot.report.interfaces.iter().map(|interface| {
        let mut interface = interface.clone();
        interface.addresses.clear();
        (interface.name.clone(), interface)
    }))
}

fn address_entries(
    snapshot: &Snapshot,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(snapshot.report.interfaces.iter().flat_map(|interface| {
        interface.addresses.iter().map(|address| {
            let key = format!(
                "{}|{}|{}|{}",
                interface.name, address.family, address.local, address.prefix_len
            );
            (key, address)
        })
    }))
}

fn route_entries(snapshot: &Snapshot) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(snapshot.report.routes.iter().map(|route| {
        let key = format!(
            "{}|{}|{}|{}",
            route.family,
            route.destination,
            route.table.as_deref().unwrap_or(""),
            route.device.as_deref().unwrap_or("")
        );
        (key, route)
    }))
}

fn policy_rule_entries(
    snapshot: &Snapshot,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(snapshot.report.policy_rules.iter().map(|rule| {
        let key = match rule.priority {
            Some(priority) => format!("{}|{priority}", rule.family),
            None => format!("{}|unprioritized", rule.family),
        };
        (key, rule)
    }))
}

fn string_entries(values: &[String]) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(values.iter().map(|value| (value.clone(), value)))
}

fn singleton_entry<T: Serialize>(
    key: &str,
    value: &T,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries([(key.to_owned(), value)])
}

fn service_entries(
    services: &[crate::model::SystemdUnitStatus],
    group: &str,
) -> Result<BTreeMap<String, Value>, SnapshotComparisonError> {
    serialize_entries(
        services
            .iter()
            .map(|service| (format!("{group}|{}", service.unit), service)),
    )
}

fn compare_maps(
    entity: SnapshotEntity,
    before: BTreeMap<String, Value>,
    after: BTreeMap<String, Value>,
    before_evidence: &[String],
    after_evidence: &[String],
    changes: &mut Vec<SnapshotChange>,
) {
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();

    for key in keys {
        let before_value = before.get(&key);
        let after_value = after.get(&key);
        let kind = match (before_value, after_value) {
            (None, Some(_)) => SnapshotChangeKind::Added,
            (Some(_), None) => SnapshotChangeKind::Removed,
            (Some(left), Some(right)) if left != right => SnapshotChangeKind::Modified,
            _ => continue,
        };

        changes.push(SnapshotChange {
            entity,
            key,
            kind,
            before: before_value.cloned(),
            after: after_value.cloned(),
            before_evidence: before_evidence.to_vec(),
            after_evidence: after_evidence.to_vec(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{compare_snapshots, SnapshotChangeKind, SnapshotEntity};
    use crate::api::{
        CollectorId, CollectorResult, CollectorState, Evidence, EvidenceSource, RunId, Snapshot,
        SnapshotMetadata, SnapshotScope, SNAPSHOT_SCHEMA_VERSION,
    };
    use crate::model::{
        DnsConfig, DnsOwnership, NetworkInterface, NetworkServices, Report, Route,
        SystemdUnitStatus,
    };

    fn report() -> Report {
        Report {
            schema_version: 1,
            generated_at_unix: 1,
            interfaces: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
            network_services: NetworkServices {
                service_manager: "systemd".into(),
                network_managers: Vec::new(),
                routing_helpers: Vec::new(),
                resolver_services: Vec::new(),
            },
            dns_ownership: DnsOwnership {
                resolver_file: "/etc/resolv.conf".into(),
                is_symlink: false,
                symlink_target: None,
                resolved_target: Some("/etc/resolv.conf".into()),
                owner_hint: None,
                confidence: "unknown".into(),
                evidence: "regular resolver file".into(),
            },
            dns: DnsConfig {
                source: "/etc/resolv.conf".into(),
                nameservers: vec!["192.0.2.53".into()],
                search_domains: Vec::new(),
                options: Vec::new(),
            },
            diagnostics: Vec::new(),
        }
    }

    fn complete_snapshot(run_id: &str, report: Report) -> Snapshot {
        Snapshot {
            scope: Some(SnapshotScope::default()),
            metadata: SnapshotMetadata {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                run_id: RunId::new(run_id).unwrap(),
                started_at_unix_ms: 1_000,
                completed_at_unix_ms: 1_100,
                duration_ms: 100,
            },
            report,
            collectors: CollectorId::ALL
                .into_iter()
                .map(|collector| CollectorResult {
                    collector,
                    state: CollectorState::Complete,
                    started_at_unix_ms: Some(1_000),
                    duration_ms: Some(10),
                    items_collected: Some(1),
                    issue_codes: Vec::new(),
                })
                .collect(),
            issues: Vec::new(),
            evidence: CollectorId::ALL
                .into_iter()
                .map(|collector| Evidence {
                    id: format!("collector-{}", collector.as_str()),
                    source: match collector {
                        CollectorId::Interfaces => EvidenceSource::Sysfs,
                        CollectorId::Addresses | CollectorId::Routes | CollectorId::PolicyRules => {
                            EvidenceSource::IpRoute2
                        }
                        CollectorId::DnsConfiguration | CollectorId::DnsOwnership => {
                            EvidenceSource::ResolvConf
                        }
                        CollectorId::NetworkServices => EvidenceSource::Systemd,
                    },
                    subject: None,
                    observed_at_unix_ms: Some(1_100),
                    description: "fixture".into(),
                })
                .collect(),
        }
    }

    fn interface(mtu: u32) -> NetworkInterface {
        NetworkInterface {
            name: "eth0".into(),
            index: Some(2),
            mac_address: Some("02:00:00:00:00:01".into()),
            mtu: Some(mtu),
            oper_state: Some("up".into()),
            carrier: Some(true),
            addresses: Vec::new(),
        }
    }

    fn default_route(gateway: &str) -> Route {
        Route {
            family: "ipv4".into(),
            destination: "default".into(),
            gateway: Some(gateway.into()),
            device: Some("eth0".into()),
            protocol: Some("static".into()),
            scope: None,
            table: Some("main".into()),
            metric: Some(100),
            route_type: None,
        }
    }

    #[test]
    fn identical_complete_snapshots_have_no_changes() {
        let before = complete_snapshot("before-run", report());
        let after = complete_snapshot("after-run", report());

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.changes.is_empty());
        assert!(result.omitted_collectors.is_empty());
        assert_eq!(result.before_run_id.as_str(), "before-run");
        assert_eq!(result.after_run_id.as_str(), "after-run");
    }

    #[test]
    fn reports_added_removed_and_modified_entities_with_provenance() {
        let mut before_report = report();
        before_report.interfaces.push(interface(1500));
        before_report.routes.push(default_route("192.0.2.1"));

        let mut after_report = report();
        after_report.interfaces.push(interface(1400));
        after_report.routes.push(default_route("192.0.2.2"));
        after_report.dns.nameservers.push("192.0.2.54".into());
        after_report
            .network_services
            .network_managers
            .push(SystemdUnitStatus {
                unit: "NetworkManager.service".into(),
                load_state: Some("loaded".into()),
                active_state: Some("active".into()),
                sub_state: Some("running".into()),
            });

        let before = complete_snapshot("before", before_report);
        let after = complete_snapshot("after", after_report);
        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Interface
                && change.key == "eth0"
                && change.kind == SnapshotChangeKind::Modified
                && change.before_evidence == ["collector-interfaces"]
                && change.after_evidence == ["collector-interfaces"]
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Route && change.kind == SnapshotChangeKind::Modified
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::DnsNameserver
                && change.key == "192.0.2.54"
                && change.kind == SnapshotChangeKind::Added
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::NetworkManager
                && change.kind == SnapshotChangeKind::Added
        }));
    }

    #[test]
    fn incomplete_collector_never_turns_missing_data_into_removals() {
        let mut before_report = report();
        before_report.dns.nameservers = vec!["192.0.2.53".into()];
        let mut after_report = report();
        after_report.dns.nameservers.clear();

        let before = complete_snapshot("before", before_report);
        let mut after = complete_snapshot("after", after_report);
        let dns_result = after
            .collectors
            .iter_mut()
            .find(|result| result.collector == CollectorId::DnsConfiguration)
            .unwrap();
        dns_result.state = CollectorState::Partial;

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(!result
            .changes
            .iter()
            .any(|change| change.entity == SnapshotEntity::DnsNameserver));
        assert!(result.omitted_collectors.iter().any(|omission| {
            omission.collector == CollectorId::DnsConfiguration
                && omission.before_state == Some(CollectorState::Complete)
                && omission.after_state == Some(CollectorState::Partial)
        }));
    }

    #[test]
    fn uncollected_sources_are_reported_as_omitted_coverage() {
        let before = complete_snapshot("before", report());
        let mut after = complete_snapshot("after", report());
        after
            .collectors
            .retain(|result| result.collector != CollectorId::Routes);

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.omitted_collectors.iter().any(|omission| {
            omission.collector == CollectorId::Routes
                && omission.before_state == Some(CollectorState::Complete)
                && omission.after_state.is_none()
        }));
    }

    #[test]
    fn scope_sensitive_collectors_are_omitted_when_request_scope_differs() {
        let mut before_report = report();
        before_report.interfaces.push(interface(1500));
        before_report.routes.push(default_route("192.0.2.1"));
        let mut after_report = report();
        after_report.interfaces.push(interface(1400));
        after_report.routes.push(default_route("192.0.2.2"));

        let before = complete_snapshot("before-scope", before_report);
        let mut after = complete_snapshot("after-scope", after_report);
        after.scope.as_mut().unwrap().interface_filter = Some("eth0".into());

        let result = compare_snapshots(&before, &after).unwrap();

        for collector in [
            CollectorId::Interfaces,
            CollectorId::Addresses,
            CollectorId::Routes,
        ] {
            assert!(result.omitted_collectors.iter().any(|omission| {
                omission.collector == collector
                    && omission.before_state == Some(CollectorState::Complete)
                    && omission.after_state == Some(CollectorState::Complete)
                    && omission.reason
                        == Some(super::SnapshotComparisonOmissionReason::RequestScopeMismatch)
            }));
        }
        assert!(!result
            .changes
            .iter()
            .any(|change| matches!(
                change.entity,
                SnapshotEntity::Interface | SnapshotEntity::InterfaceAddress | SnapshotEntity::Route
            )));
        assert!(!result.omitted_collectors.iter().any(|omission| {
            matches!(
                omission.collector,
                CollectorId::DnsConfiguration | CollectorId::NetworkServices
            )
        }));
    }

    #[test]
    fn unknown_legacy_scope_suppresses_scope_sensitive_snapshot_comparison() {
        let before = complete_snapshot("before-unknown-scope", report());
        let after = complete_snapshot("after-known-scope", report());
        let mut before = before;
        before.scope = None;

        let result = compare_snapshots(&before, &after).unwrap();

        assert_eq!(
            result
                .omitted_collectors
                .iter()
                .filter(|omission| omission.reason
                    == Some(super::SnapshotComparisonOmissionReason::RequestScopeUnknown))
                .count(),
            3
        );
        assert!(result
            .omitted_collectors
            .iter()
            .any(|omission| omission.collector == CollectorId::Routes));
    }

    #[test]
    fn identical_filtered_scope_remains_comparable() {
        let mut before = complete_snapshot("before-filtered", report());
        let mut after = complete_snapshot("after-filtered", report());
        before.scope.as_mut().unwrap().interface_filter = Some("eth0".into());
        after.scope.as_mut().unwrap().interface_filter = Some("eth0".into());

        let mut before_report = before.report.clone();
        before_report.interfaces.push(interface(1500));
        before.report = before_report;
        let mut after_report = after.report.clone();
        after_report.interfaces.push(interface(1400));
        after.report = after_report;

        let result = compare_snapshots(&before, &after).unwrap();

        assert!(result.omitted_collectors.iter().all(|omission| {
            !matches!(
                omission.collector,
                CollectorId::Interfaces | CollectorId::Addresses | CollectorId::Routes
            )
        }));
        assert!(result.changes.iter().any(|change| {
            change.entity == SnapshotEntity::Interface
                && change.kind == SnapshotChangeKind::Modified
        }));
    }

    #[test]
    fn rejects_invalid_snapshots_before_comparison() {
        let mut before = complete_snapshot("before", report());
        before.metadata.completed_at_unix_ms = 0;
        let after = complete_snapshot("after", report());

        assert!(matches!(
            compare_snapshots(&before, &after),
            Err(super::SnapshotComparisonError::BeforeSnapshotInvalid(_))
        ));
    }

    #[test]
    fn comparison_result_round_trips_through_json() {
        let before = complete_snapshot("before", report());
        let mut after_report = report();
        after_report.interfaces.push(interface(1500));
        let after = complete_snapshot("after", after_report);

        let comparison = compare_snapshots(&before, &after).unwrap();
        let encoded = serde_json::to_string(&comparison).unwrap();
        let decoded: super::SnapshotComparison = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded, comparison);
    }
}
