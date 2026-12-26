//! Independent Linux collectors.
//!
//! Each collector owns one bounded source family and updates only its
//! corresponding report section. Failures are returned as structured issues;
//! the inspection engine decides whether the overall snapshot is partial.

use crate::api::{
    CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorState,
    InspectionRequest,
};
use crate::model::{
    DnsConfig, DnsOwnership, InterfaceAddress, NetworkInterface, NetworkServices, PolicyRule,
    Report, Route, SystemdUnitStatus,
};
use crate::platform::{AddressFamily, Platform, PlatformCommand, PlatformError, ServiceUnit};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SYSFS_NET: &str = "/sys/class/net";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";

#[derive(Debug, Clone)]
pub(crate) struct CollectorExecution {
    pub state: CollectorState,
    pub items_collected: Option<u64>,
    pub issues: Vec<CollectionIssue>,
}

impl CollectorExecution {
    fn complete(items: usize) -> Self {
        Self {
            state: CollectorState::Complete,
            items_collected: Some(items as u64),
            issues: Vec::new(),
        }
    }

    fn from_issues(issues: Vec<CollectionIssue>, items: usize, state: CollectorState) -> Self {
        Self {
            state,
            items_collected: Some(items as u64),
            issues,
        }
    }
}

pub(crate) struct CollectorContext<'a> {
    pub request: &'a InspectionRequest,
    pub platform: &'a dyn Platform,
    pub cancellation: &'a CancellationToken,
}

pub(crate) trait Collector: Send + Sync {
    fn id(&self) -> CollectorId;
    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution;
}

pub(crate) struct InterfacesCollector;
pub(crate) struct AddressesCollector;
pub(crate) struct RoutesCollector;
pub(crate) struct PolicyRulesCollector;
pub(crate) struct DnsConfigurationCollector;
pub(crate) struct DnsOwnershipCollector;
pub(crate) struct NetworkServicesCollector;

pub(crate) fn built_in_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(InterfacesCollector),
        Box::new(AddressesCollector),
        Box::new(RoutesCollector),
        Box::new(PolicyRulesCollector),
        Box::new(DnsConfigurationCollector),
        Box::new(DnsOwnershipCollector),
        Box::new(NetworkServicesCollector),
    ]
}

impl Collector for InterfacesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Interfaces
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        if context.cancellation.is_cancelled() {
            return cancelled(self.id(), "interface discovery was cancelled");
        }

        let names = match context.platform.read_dir_names(SYSFS_NET) {
            Ok(names) => names,
            Err(error) => return source_failure(self.id(), error),
        };

        let mut issues = Vec::new();
        let mut interfaces = Vec::new();
        let mut interrupted = false;

        for name in names {
            if context.cancellation.is_cancelled() {
                interrupted = true;
                break;
            }
            if context
                .request
                .interface_filter
                .as_deref()
                .is_some_and(|filter| filter != name)
            {
                continue;
            }

            let base = format!("{SYSFS_NET}/{name}");
            let index = optional_text(context, &format!("{base}/ifindex"), self.id(), &mut issues)
                .and_then(|value| value.parse().ok());
            let mac_address =
                optional_text(context, &format!("{base}/address"), self.id(), &mut issues);
            let mtu = optional_text(context, &format!("{base}/mtu"), self.id(), &mut issues)
                .and_then(|value| value.parse().ok());
            let oper_state = optional_text(
                context,
                &format!("{base}/operstate"),
                self.id(),
                &mut issues,
            );
            let carrier =
                optional_text(context, &format!("{base}/carrier"), self.id(), &mut issues)
                    .and_then(|value| match value.as_str() {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    });

            interfaces.push(NetworkInterface {
                name,
                index,
                mac_address,
                mtu,
                oper_state,
                carrier,
                addresses: Vec::new(),
            });
        }

        interfaces.sort_by(|left, right| left.name.cmp(&right.name));
        let count = interfaces.len();
        report.interfaces = interfaces;

        if interrupted {
            issues.push(issue(
                self.id(),
                "COLLECTION_CANCELLED",
                "interface discovery stopped after cancellation was requested",
            ));
            CollectorExecution::from_issues(issues, count, CollectorState::Cancelled)
        } else if !issues.is_empty() {
            CollectorExecution::from_issues(issues, count, CollectorState::Partial)
        } else {
            CollectorExecution::complete(count)
        }
    }
}

impl Collector for AddressesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Addresses
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let output = match execute(context, PlatformCommand::IpAddressShow, self.id()) {
            Ok(output) => output,
            Err(error) => return source_failure(self.id(), error),
        };

        let addresses = match parse_ip_addresses(&output) {
            Ok(addresses) => addresses,
            Err(message) => {
                return parse_failure(self.id(), message);
            }
        };

        let mut collected = 0usize;
        for (name, found) in addresses {
            if context
                .request
                .interface_filter
                .as_deref()
                .is_some_and(|filter| filter != name)
            {
                continue;
            }

            let interface = match report.interfaces.iter_mut().find(|item| item.name == name) {
                Some(interface) => interface,
                None => {
                    report.interfaces.push(empty_interface(name.clone()));
                    report
                        .interfaces
                        .last_mut()
                        .expect("interface was just inserted")
                }
            };
            collected += found.len();
            interface.addresses = found;
        }

        report
            .interfaces
            .sort_by(|left, right| left.name.cmp(&right.name));
        CollectorExecution::complete(collected)
    }
}

impl Collector for RoutesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Routes
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let mut issues = Vec::new();
        let mut successful_families = 0usize;
        let mut failed_families = 0usize;
        let mut routes = Vec::new();

        for (family, label) in [(AddressFamily::Ipv4, "ipv4"), (AddressFamily::Ipv6, "ipv6")] {
            if context.cancellation.is_cancelled() {
                issues.push(issue(
                    self.id(),
                    "COLLECTION_CANCELLED",
                    "route discovery stopped after cancellation was requested",
                ));
                break;
            }

            match execute(context, PlatformCommand::IpRouteShow(family), self.id()) {
                Ok(output) => match parse_routes(&output, label) {
                    Ok(mut found) => {
                        successful_families += 1;
                        if let Some(filter) = context.request.interface_filter.as_deref() {
                            found.retain(|route| route.device.as_deref() == Some(filter));
                        }
                        routes.append(&mut found);
                    }
                    Err(message) => {
                        failed_families += 1;
                        issues.push(issue(
                            self.id(),
                            if label == "ipv4" {
                                "ROUTES_IPV4_PARSE_FAILED"
                            } else {
                                "ROUTES_IPV6_PARSE_FAILED"
                            },
                            message,
                        ));
                    }
                },
                Err(error) => {
                    failed_families += 1;
                    issues.push(issue(
                        self.id(),
                        if label == "ipv4" {
                            "ROUTES_IPV4_QUERY_FAILED"
                        } else {
                            "ROUTES_IPV6_QUERY_FAILED"
                        },
                        error.to_string(),
                    ));
                }
            }
        }

        sort_routes(&mut routes);
        let count = routes.len();
        report.routes = routes;

        let state = if context.cancellation.is_cancelled() {
            CollectorState::Cancelled
        } else if successful_families == 0 {
            CollectorState::Unavailable
        } else if failed_families > 0 {
            CollectorState::Partial
        } else {
            CollectorState::Complete
        };

        if state == CollectorState::Complete {
            CollectorExecution::complete(count)
        } else {
            CollectorExecution::from_issues(issues, count, state)
        }
    }
}

impl Collector for PolicyRulesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::PolicyRules
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let mut issues = Vec::new();
        let mut successful_families = 0usize;
        let mut failed_families = 0usize;
        let mut rules = Vec::new();

        for (family, label) in [(AddressFamily::Ipv4, "ipv4"), (AddressFamily::Ipv6, "ipv6")] {
            if context.cancellation.is_cancelled() {
                issues.push(issue(
                    self.id(),
                    "COLLECTION_CANCELLED",
                    "policy-rule discovery stopped after cancellation was requested",
                ));
                break;
            }

            match execute(context, PlatformCommand::IpRuleShow(family), self.id()) {
                Ok(output) => match parse_policy_rules(&output, label) {
                    Ok(mut found) => {
                        successful_families += 1;
                        rules.append(&mut found);
                    }
                    Err(message) => {
                        failed_families += 1;
                        issues.push(issue(
                            self.id(),
                            if label == "ipv4" {
                                "RULES_IPV4_PARSE_FAILED"
                            } else {
                                "RULES_IPV6_PARSE_FAILED"
                            },
                            message,
                        ));
                    }
                },
                Err(error) => {
                    failed_families += 1;
                    issues.push(issue(
                        self.id(),
                        if label == "ipv4" {
                            "RULES_IPV4_QUERY_FAILED"
                        } else {
                            "RULES_IPV6_QUERY_FAILED"
                        },
                        error.to_string(),
                    ));
                }
            }
        }

        rules.sort_by(|left, right| {
            left.family
                .cmp(&right.family)
                .then_with(|| left.priority.cmp(&right.priority))
        });
        let count = rules.len();
        report.policy_rules = rules;

        let state = if context.cancellation.is_cancelled() {
            CollectorState::Cancelled
        } else if successful_families == 0 {
            CollectorState::Unavailable
        } else if failed_families > 0 {
            CollectorState::Partial
        } else {
            CollectorState::Complete
        };

        if state == CollectorState::Complete {
            CollectorExecution::complete(count)
        } else {
            CollectorExecution::from_issues(issues, count, state)
        }
    }
}

impl Collector for DnsConfigurationCollector {
    fn id(&self) -> CollectorId {
        CollectorId::DnsConfiguration
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let content = match context.platform.read_text(RESOLV_CONF) {
            Ok(Some(content)) => content,
            Ok(None) => {
                let issue = issue(
                    self.id(),
                    "DNS_CONFIG_NOT_FOUND",
                    format!("{RESOLV_CONF} does not exist"),
                );
                return CollectorExecution::from_issues(
                    vec![issue],
                    0,
                    CollectorState::Unavailable,
                );
            }
            Err(error) => return source_failure(self.id(), error),
        };

        let mut config = DnsConfig {
            source: resolver_source_path(context.platform),
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            options: Vec::new(),
        };

        for line in content.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let line = line.split(';').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let Some(directive) = fields.next() else {
                continue;
            };

            match directive {
                "nameserver" => {
                    if let Some(value) = fields.next() {
                        config.nameservers.push(value.to_owned());
                    }
                }
                "search" => config.search_domains.extend(fields.map(str::to_owned)),
                "domain" => {
                    if let Some(value) = fields.next() {
                        config.search_domains.push(value.to_owned());
                    }
                }
                "options" => config.options.extend(fields.map(str::to_owned)),
                _ => {}
            }
        }

        config.nameservers.sort();
        config.nameservers.dedup();
        config.search_domains.sort();
        config.search_domains.dedup();
        config.options.sort();
        config.options.dedup();

        let mut issues = Vec::new();
        if config.nameservers.is_empty() {
            issues.push(issue(
                self.id(),
                "DNS_NAMESERVERS_EMPTY",
                format!("no nameserver entries were found in {RESOLV_CONF}"),
            ));
        }

        let count = config.nameservers.len();
        report.dns = config;
        if issues.is_empty() {
            CollectorExecution::complete(count)
        } else {
            CollectorExecution::from_issues(issues, count, CollectorState::Partial)
        }
    }
}

impl Collector for DnsOwnershipCollector {
    fn id(&self) -> CollectorId {
        CollectorId::DnsOwnership
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let symlink_target = match context.platform.read_link(RESOLV_CONF) {
            Ok(target) => target,
            Err(error) => return source_failure(self.id(), error),
        };
        let resolved_target = match context.platform.canonicalize(RESOLV_CONF) {
            Ok(target) => target,
            Err(error) => {
                let issue = platform_issue(self.id(), error);
                let detection_target = symlink_target.as_deref().map(absolute_resolver_link_target);
                let (owner_hint, confidence, evidence) =
                    infer_dns_owner(detection_target.as_deref(), &report.dns.nameservers);
                report.dns_ownership = DnsOwnership {
                    resolver_file: RESOLV_CONF.into(),
                    is_symlink: symlink_target.is_some(),
                    symlink_target: symlink_target.map(|path| path.display().to_string()),
                    resolved_target: None,
                    owner_hint,
                    confidence,
                    evidence,
                };
                return CollectorExecution::from_issues(vec![issue], 1, CollectorState::Partial);
            }
        };

        let absolute_link_target = symlink_target.as_deref().map(absolute_resolver_link_target);
        let detection_target = resolved_target
            .as_deref()
            .or(absolute_link_target.as_deref());
        let (owner_hint, confidence, evidence) =
            infer_dns_owner(detection_target, &report.dns.nameservers);

        report.dns_ownership = DnsOwnership {
            resolver_file: RESOLV_CONF.into(),
            is_symlink: symlink_target.is_some(),
            symlink_target: symlink_target.map(|path| path.display().to_string()),
            resolved_target: resolved_target.map(|path| path.display().to_string()),
            owner_hint,
            confidence,
            evidence,
        };

        CollectorExecution::complete(1)
    }
}

impl Collector for NetworkServicesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::NetworkServices
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        if !context.request.include_optional_sources {
            return CollectorExecution {
                state: CollectorState::Skipped,
                items_collected: None,
                issues: Vec::new(),
            };
        }

        if !context.platform.path_exists(SYSTEMD_RUNTIME_DIR) {
            report.network_services = NetworkServices {
                service_manager: "not_detected".into(),
                network_managers: Vec::new(),
                routing_helpers: Vec::new(),
                resolver_services: Vec::new(),
            };
            return CollectorExecution::from_issues(
                vec![issue(
                    self.id(),
                    "SERVICE_MANAGER_UNAVAILABLE",
                    "systemd was not detected; service discovery was skipped",
                )],
                0,
                CollectorState::Unsupported,
            );
        }

        let mut issues = Vec::new();
        let (network_managers, manager_count) = collect_service_group(
            context,
            self.id(),
            &ServiceUnit::NETWORK_MANAGERS,
            &mut issues,
        );
        let (routing_helpers, helper_count) = collect_service_group(
            context,
            self.id(),
            &ServiceUnit::ROUTING_HELPERS,
            &mut issues,
        );
        let (resolver_services, resolver_count) =
            collect_service_group(context, self.id(), &ServiceUnit::RESOLVERS, &mut issues);

        let count = manager_count + helper_count + resolver_count;
        report.network_services = NetworkServices {
            service_manager: "systemd".into(),
            network_managers,
            routing_helpers,
            resolver_services,
        };

        if context.cancellation.is_cancelled() {
            CollectorExecution::from_issues(issues, count, CollectorState::Cancelled)
        } else if !issues.is_empty() {
            let state = if count == 0 {
                CollectorState::Unavailable
            } else {
                CollectorState::Partial
            };
            CollectorExecution::from_issues(issues, count, state)
        } else {
            CollectorExecution::complete(count)
        }
    }
}

fn collect_service_group(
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

fn execute(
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

fn optional_text(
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

fn source_failure(collector: CollectorId, error: PlatformError) -> CollectorExecution {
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

fn parse_failure(collector: CollectorId, message: impl Into<String>) -> CollectorExecution {
    CollectorExecution::from_issues(
        vec![issue(collector, "COLLECTOR_PARSE_FAILED", message)],
        0,
        CollectorState::Failed,
    )
}

fn cancelled(collector: CollectorId, message: impl Into<String>) -> CollectorExecution {
    CollectorExecution::from_issues(
        vec![issue(collector, "COLLECTION_CANCELLED", message)],
        0,
        CollectorState::Cancelled,
    )
}

fn issue(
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

fn platform_issue(collector: CollectorId, error: PlatformError) -> CollectionIssue {
    issue(collector, error.stable_code(), error.to_string())
}

fn empty_interface(name: String) -> NetworkInterface {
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

fn parse_ip_addresses(input: &str) -> Result<BTreeMap<String, Vec<InterfaceAddress>>, String> {
    let document: Value = serde_json::from_str(input)
        .map_err(|error| format!("invalid 'ip address' JSON: {error}"))?;
    let entries = document
        .as_array()
        .ok_or_else(|| "'ip address' JSON did not contain an array".to_owned())?;
    let mut result = BTreeMap::new();

    for entry in entries {
        let Some(name) = entry.get("ifname").and_then(Value::as_str) else {
            continue;
        };
        let mut addresses = Vec::new();

        if let Some(items) = entry.get("addr_info").and_then(Value::as_array) {
            for item in items {
                let Some(local) = item.get("local").and_then(Value::as_str) else {
                    continue;
                };
                let Some(prefix_len) = item
                    .get("prefixlen")
                    .and_then(Value::as_u64)
                    .and_then(|value| u8::try_from(value).ok())
                else {
                    continue;
                };

                addresses.push(InterfaceAddress {
                    family: item
                        .get("family")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned(),
                    local: local.to_owned(),
                    prefix_len,
                    scope: item.get("scope").and_then(Value::as_str).map(str::to_owned),
                    label: item.get("label").and_then(Value::as_str).map(str::to_owned),
                });
            }
        }

        addresses.sort_by(|left, right| {
            left.family
                .cmp(&right.family)
                .then_with(|| left.local.cmp(&right.local))
        });
        result.insert(name.to_owned(), addresses);
    }

    Ok(result)
}

fn parse_routes(input: &str, family: &str) -> Result<Vec<Route>, String> {
    let document: Value =
        serde_json::from_str(input).map_err(|error| format!("invalid 'ip route' JSON: {error}"))?;
    let entries = document
        .as_array()
        .ok_or_else(|| "'ip route' JSON did not contain an array".to_owned())?;

    let mut routes = Vec::new();
    for entry in entries {
        let destination = entry
            .get("dst")
            .and_then(value_as_string)
            .unwrap_or_else(|| "default".to_owned());

        routes.push(Route {
            family: family.to_owned(),
            destination,
            gateway: entry
                .get("gateway")
                .or_else(|| entry.get("via"))
                .and_then(value_as_string),
            device: entry.get("dev").and_then(Value::as_str).map(str::to_owned),
            protocol: entry.get("protocol").and_then(value_as_string),
            scope: entry.get("scope").and_then(value_as_string),
            table: entry.get("table").and_then(value_as_string),
            metric: entry.get("metric").and_then(Value::as_u64),
            route_type: entry.get("type").and_then(value_as_string),
        });
    }

    Ok(routes)
}

fn parse_policy_rules(input: &str, family: &str) -> Result<Vec<PolicyRule>, String> {
    let document: Value =
        serde_json::from_str(input).map_err(|error| format!("invalid 'ip rule' JSON: {error}"))?;
    let entries = document
        .as_array()
        .ok_or_else(|| "'ip rule' JSON did not contain an array".to_owned())?;

    let mut rules = Vec::new();
    for entry in entries {
        rules.push(PolicyRule {
            family: family.to_owned(),
            priority: entry
                .get("priority")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            source: rule_prefix(entry, "src", "srclen"),
            destination: rule_prefix(entry, "dst", "dstlen"),
            fwmark: entry.get("fwmark").and_then(value_as_string),
            fwmask: entry.get("fwmask").and_then(value_as_string),
            input_interface: entry.get("iif").and_then(Value::as_str).map(str::to_owned),
            output_interface: entry.get("oif").and_then(Value::as_str).map(str::to_owned),
            uid_start: entry
                .get("uid_start")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            uid_end: entry
                .get("uid_end")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            ip_protocol: entry.get("ipproto").and_then(value_as_string),
            table: entry.get("table").and_then(value_as_string),
            action: entry
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_owned),
            goto: entry
                .get("goto")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            suppress_prefixlen: entry
                .get("suppress_prefixlen")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            protocol: entry.get("protocol").and_then(value_as_string),
        });
    }

    Ok(rules)
}

fn rule_prefix(entry: &Value, address_key: &str, length_key: &str) -> Option<String> {
    let address = entry.get(address_key).and_then(value_as_string)?;
    match entry.get(length_key).and_then(value_as_string) {
        Some(length) => Some(format!("{address}/{length}")),
        None => Some(address),
    }
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn sort_routes(routes: &mut [Route]) {
    routes.sort_by(|left, right| {
        let left_is_not_default = left.destination != "default";
        let right_is_not_default = right.destination != "default";
        left_is_not_default
            .cmp(&right_is_not_default)
            .then_with(|| left.family.cmp(&right.family))
            .then_with(|| left.destination.cmp(&right.destination))
            .then_with(|| left.device.cmp(&right.device))
            .then_with(|| left.table.cmp(&right.table))
    });
}

fn parse_systemd_service_status(input: &str, unit: &str) -> Option<SystemdUnitStatus> {
    let properties: BTreeMap<&str, &str> = input
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .collect();

    if properties.is_empty() || properties.get("LoadState") == Some(&"not-found") {
        return None;
    }

    Some(SystemdUnitStatus {
        unit: unit.to_owned(),
        load_state: properties.get("LoadState").map(|value| (*value).to_owned()),
        active_state: properties
            .get("ActiveState")
            .map(|value| (*value).to_owned()),
        sub_state: properties.get("SubState").map(|value| (*value).to_owned()),
    })
}

fn absolute_resolver_link_target(target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(RESOLV_CONF)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    }
}

fn resolver_source_path(platform: &dyn Platform) -> String {
    match platform.read_link(RESOLV_CONF) {
        Ok(Some(target)) if target.is_absolute() => target.display().to_string(),
        Ok(Some(target)) => Path::new(RESOLV_CONF)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
            .display()
            .to_string(),
        _ => RESOLV_CONF.to_owned(),
    }
}

fn infer_dns_owner(
    target: Option<&Path>,
    nameservers: &[String],
) -> (Option<String>, String, String) {
    if let Some(target) = target {
        if let Some(owner) = resolver_owner_for_target(target) {
            return (
                Some(owner.to_owned()),
                "high".into(),
                format!("resolv.conf link target matches a known {owner} resolver file"),
            );
        }
    }

    if nameservers
        .iter()
        .any(|server| server == "127.0.0.53" || server == "127.0.0.54")
    {
        return (
            Some("systemd-resolved".into()),
            "medium".into(),
            "resolv.conf contains a systemd-resolved loopback stub nameserver".into(),
        );
    }

    (
        None,
        "unknown".into(),
        "no recognized resolver link target or systemd-resolved stub address was found".into(),
    )
}

fn resolver_owner_for_target(target: &Path) -> Option<&'static str> {
    if target.ends_with("systemd/resolve/stub-resolv.conf")
        || target.ends_with("systemd/resolve/resolv.conf")
        || target.ends_with("systemd/resolv.conf")
    {
        Some("systemd-resolved")
    } else if target.ends_with("NetworkManager/resolv.conf")
        || target.ends_with("NetworkManager/no-stub-resolv.conf")
    {
        Some("NetworkManager")
    } else if target.ends_with("connman/resolv.conf") {
        Some("ConnMan")
    } else if target.ends_with("resolvconf/resolv.conf")
        || target.ends_with("openresolv/resolv.conf")
    {
        Some("resolvconf/openresolv")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        absolute_resolver_link_target, infer_dns_owner, parse_ip_addresses, parse_policy_rules,
        parse_routes, parse_systemd_service_status, resolver_owner_for_target, sort_routes,
    };
    use crate::model::Route;
    use std::path::Path;

    #[test]
    fn parses_ipv4_and_ipv6_interface_addresses() {
        let input = r#"[{
            "ifname":"wlan0",
            "addr_info":[
                {"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"},
                {"family":"inet6","local":"2001:db8::10","prefixlen":64,"scope":"global"}
            ]
        }]"#;
        let parsed = parse_ip_addresses(input).unwrap();
        let addresses = parsed.get("wlan0").unwrap();
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].family, "inet");
        assert_eq!(addresses[1].prefix_len, 64);
    }

    #[test]
    fn rejects_malformed_json_from_iproute2() {
        assert!(parse_ip_addresses("{").is_err());
        assert!(parse_routes("{", "ipv4").is_err());
        assert!(parse_policy_rules("{", "ipv4").is_err());
    }

    #[test]
    fn parses_default_routes_and_policy_rules() {
        let routes = parse_routes(
            r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","metric":50,"table":"main"}]"#,
            "ipv4",
        )
        .unwrap();
        assert_eq!(routes[0].gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(routes[0].metric, Some(50));

        let rules = parse_policy_rules(
            r#"[{"priority":100,"src":"192.0.2.0","srclen":24,"fwmark":7,"table":"100"}]"#,
            "ipv4",
        )
        .unwrap();
        assert_eq!(rules[0].priority, Some(100));
        assert_eq!(rules[0].source.as_deref(), Some("192.0.2.0/24"));
        assert_eq!(rules[0].table.as_deref(), Some("100"));
    }

    #[test]
    fn ignores_uninstalled_systemd_units() {
        assert!(parse_systemd_service_status(
            "LoadState=not-found\nActiveState=inactive\n",
            "missing.service"
        )
        .is_none());
    }

    #[test]
    fn parses_active_inactive_and_incomplete_systemd_unit_states() {
        let active = parse_systemd_service_status(
            "LoadState=loaded\nActiveState=active\nSubState=running\n",
            "NetworkManager.service",
        )
        .unwrap();
        assert_eq!(active.load_state.as_deref(), Some("loaded"));
        assert_eq!(active.active_state.as_deref(), Some("active"));
        assert_eq!(active.sub_state.as_deref(), Some("running"));

        let inactive = parse_systemd_service_status(
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n",
            "systemd-networkd.service",
        )
        .unwrap();
        assert_eq!(inactive.active_state.as_deref(), Some("inactive"));
        assert_eq!(inactive.sub_state.as_deref(), Some("dead"));

        let incomplete =
            parse_systemd_service_status("LoadState=loaded\n", "custom.service").unwrap();
        assert_eq!(incomplete.active_state, None);
        assert_eq!(incomplete.sub_state, None);
    }

    #[test]
    fn recognizes_supported_resolver_manager_target_families() {
        let cases = [
            (
                "/run/systemd/resolve/stub-resolv.conf",
                Some("systemd-resolved"),
            ),
            ("/run/NetworkManager/resolv.conf", Some("NetworkManager")),
            (
                "/run/NetworkManager/no-stub-resolv.conf",
                Some("NetworkManager"),
            ),
            ("/var/run/connman/resolv.conf", Some("ConnMan")),
            ("/run/resolvconf/resolv.conf", Some("resolvconf/openresolv")),
            ("/run/openresolv/resolv.conf", Some("resolvconf/openresolv")),
            ("/run/unrecognized/resolv.conf", None),
        ];

        for (target, expected) in cases {
            assert_eq!(
                resolver_owner_for_target(Path::new(target)),
                expected,
                "{target}"
            );
        }
    }

    #[test]
    fn parses_policy_routing_selectors_used_by_vpn_and_multi_table_setups() {
        let input = r#"[{
            "priority":120,
            "src":"192.0.2.0",
            "srclen":24,
            "dst":"198.51.100.0",
            "dstlen":24,
            "fwmark":"0x42",
            "fwmask":"0xff",
            "iif":"wg0",
            "oif":"tun0",
            "uid_start":1000,
            "uid_end":1099,
            "ipproto":"tcp",
            "table":100,
            "action":"lookup",
            "protocol":"static"
        }]"#;

        let parsed = parse_policy_rules(input, "ipv4").unwrap();
        let rule = &parsed[0];
        assert_eq!(rule.priority, Some(120));
        assert_eq!(rule.source.as_deref(), Some("192.0.2.0/24"));
        assert_eq!(rule.destination.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(rule.fwmark.as_deref(), Some("0x42"));
        assert_eq!(rule.fwmask.as_deref(), Some("0xff"));
        assert_eq!(rule.input_interface.as_deref(), Some("wg0"));
        assert_eq!(rule.output_interface.as_deref(), Some("tun0"));
        assert_eq!((rule.uid_start, rule.uid_end), (Some(1000), Some(1099)));
        assert_eq!(rule.ip_protocol.as_deref(), Some("tcp"));
        assert_eq!(rule.table.as_deref(), Some("100"));
    }

    #[test]
    fn parses_policy_rule_actions_and_ipv6_prefix_selectors() {
        let ipv4 = parse_policy_rules(
            r#"[
                {"priority":90,"action":"unreachable","table":"main"},
                {"priority":100,"action":"goto","goto":200},
                {"priority":200,"action":"lookup","table":100,"fwmark":"0x20/0xff","suppress_prefixlen":0}
            ]"#,
            "ipv4",
        )
        .unwrap();

        assert_eq!(ipv4[0].action.as_deref(), Some("unreachable"));
        assert_eq!(ipv4[1].action.as_deref(), Some("goto"));
        assert_eq!(ipv4[1].goto, Some(200));
        assert_eq!(ipv4[2].action.as_deref(), Some("lookup"));
        assert_eq!(ipv4[2].suppress_prefixlen, Some(0));
        assert_eq!(ipv4[2].fwmark.as_deref(), Some("0x20/0xff"));

        let ipv6 = parse_policy_rules(
            r#"[{
                "priority":150,
                "src":"2001:db8:1::",
                "srclen":64,
                "dst":"2001:db8:2::",
                "dstlen":64,
                "action":"blackhole",
                "table":200,
                "protocol":186
            }]"#,
            "ipv6",
        )
        .unwrap();

        assert_eq!(ipv6[0].family, "ipv6");
        assert_eq!(ipv6[0].source.as_deref(), Some("2001:db8:1::/64"));
        assert_eq!(ipv6[0].destination.as_deref(), Some("2001:db8:2::/64"));
        assert_eq!(ipv6[0].action.as_deref(), Some("blackhole"));
        assert_eq!(ipv6[0].table.as_deref(), Some("200"));
        assert_eq!(ipv6[0].protocol.as_deref(), Some("186"));
    }

    #[test]
    fn parses_tunnel_style_interfaces_and_routes_without_inferring_vpn_ownership() {
        let addresses = parse_ip_addresses(
            r#"[{"ifname":"wg0","addr_info":[{"family":"inet","local":"10.8.0.2","prefixlen":32,"scope":"global"}]},
                {"ifname":"tun0","addr_info":[{"family":"inet6","local":"2001:db8:8::2","prefixlen":64,"scope":"global"}]}]"#,
        )
        .unwrap();
        assert_eq!(addresses["wg0"][0].local, "10.8.0.2");
        assert_eq!(addresses["tun0"][0].local, "2001:db8:8::2");

        let routes = parse_routes(
            r#"[{"dst":"default","dev":"wg0","table":100},{"dst":"10.8.0.0/24","dev":"tun0","table":200}]"#,
            "ipv4",
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().any(|route| {
            route.destination == "default"
                && route.device.as_deref() == Some("wg0")
                && route.table.as_deref() == Some("100")
        }));
        assert!(routes.iter().any(|route| {
            route.destination == "10.8.0.0/24"
                && route.device.as_deref() == Some("tun0")
                && route.table.as_deref() == Some("200")
        }));
    }

    #[test]
    fn records_resolver_owner_only_from_evidence() {
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/systemd/resolve/stub-resolv.conf")),
            Some("systemd-resolved")
        );
        assert_eq!(infer_dns_owner(None, &["127.0.0.53".into()]).1, "medium");
        assert_eq!(infer_dns_owner(None, &["192.0.2.53".into()]).0, None);
        assert_eq!(
            resolver_owner_for_target(&absolute_resolver_link_target(Path::new(
                "../run/systemd/resolve/stub-resolv.conf"
            ))),
            Some("systemd-resolved")
        );
    }

    #[test]
    fn sorts_default_routes_before_specific_routes() {
        let route = |destination: &str| Route {
            family: "ipv4".into(),
            destination: destination.into(),
            gateway: None,
            device: None,
            protocol: None,
            scope: None,
            table: None,
            metric: None,
            route_type: None,
        };
        let mut routes = vec![route("192.0.2.0/24"), route("default")];
        sort_routes(&mut routes);
        assert_eq!(routes[0].destination, "default");
    }
}
