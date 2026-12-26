use crate::model::{
    Diagnostic, DiagnosticSeverity, DnsConfig, DnsOwnership, InterfaceAddress, NetworkInterface,
    NetworkServices, PolicyRule, Report, Route, RouteLookup, RouteLookupStatus, SystemdUnitStatus,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const SYSFS_NET: &str = "/sys/class/net";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";

const NETWORK_MANAGER_UNITS: &[&str] = &[
    "NetworkManager.service",
    "systemd-networkd.service",
    "connman.service",
    "dhcpcd.service",
    "netctl.service",
    "wicked.service",
];

const ROUTING_HELPER_UNITS: &[&str] = &["intermux-watch.service"];

const RESOLVER_SERVICE_UNITS: &[&str] = &[
    "systemd-resolved.service",
    "dnsmasq.service",
    "unbound.service",
    "named.service",
    "knot-resolver.service",
    "dnscrypt-proxy.service",
    "stubby.service",
];

pub fn inspect(interface_filter: Option<&str>) -> Result<Report, String> {
    let mut diagnostics = Vec::new();
    let mut interfaces = discover_interfaces(&mut diagnostics)?;

    match run_command("ip", &["-j", "address", "show"]) {
        Ok(output) => match parse_ip_addresses(&output) {
            Ok(addresses) => {
                for interface in &mut interfaces {
                    if let Some(found) = addresses.get(&interface.name) {
                        interface.addresses = found.clone();
                    }
                }
            }
            Err(error) => diagnostics.push(warning("addresses", error)),
        },
        Err(error) => diagnostics.push(warning("addresses", error)),
    }

    let mut routes = Vec::new();
    for (family_arg, family_name) in [("-4", "ipv4"), ("-6", "ipv6")] {
        match run_command("ip", &["-j", family_arg, "route", "show", "table", "all"]) {
            Ok(output) => match parse_routes(&output, family_name) {
                Ok(mut found) => routes.append(&mut found),
                Err(error) => diagnostics.push(warning(format!("routes_{family_name}"), error)),
            },
            Err(error) => diagnostics.push(warning(format!("routes_{family_name}"), error)),
        }
    }

    let mut policy_rules = Vec::new();
    for (family_arg, family_name) in [("-4", "ipv4"), ("-6", "ipv6")] {
        match run_command("ip", &["-j", family_arg, "rule", "show"]) {
            Ok(output) => match parse_policy_rules(&output, family_name) {
                Ok(mut found) => policy_rules.append(&mut found),
                Err(error) => diagnostics.push(warning(format!("rules_{family_name}"), error)),
            },
            Err(error) => diagnostics.push(warning(format!("rules_{family_name}"), error)),
        }
    }

    let network_services = discover_network_services(&mut diagnostics);

    let dns = match discover_dns(&mut diagnostics) {
        Some(config) => config,
        None => DnsConfig {
            source: RESOLV_CONF.into(),
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            options: Vec::new(),
        },
    };
    let dns_ownership = discover_dns_ownership(&dns);

    if let Some(name) = interface_filter {
        if !interfaces.iter().any(|interface| interface.name == name) {
            return Err(format!(
                "interface '{name}' was not found under {SYSFS_NET}"
            ));
        }
        interfaces.retain(|interface| interface.name == name);
        routes.retain(|route| route.device.as_deref() == Some(name));
    }

    sort_routes(&mut routes);
    policy_rules.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.priority.cmp(&right.priority))
    });

    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();

    Ok(Report {
        schema_version: 1,
        generated_at_unix,
        interfaces,
        routes,
        policy_rules,
        network_services,
        dns_ownership,
        dns,
        diagnostics,
    })
}

pub fn explain_route(destination: IpAddr) -> Result<RouteLookup, String> {
    let destination_text = destination.to_string();
    let family_arg = if destination.is_ipv4() { "-4" } else { "-6" };
    let output = match run_command("ip", &["-j", family_arg, "route", "get", &destination_text]) {
        Ok(output) => output,
        Err(error) => {
            if let Some(kernel_error) = unreachable_route_error(&error) {
                return Ok(unreachable_route_lookup(&destination_text, kernel_error));
            }
            return Err(error);
        }
    };

    parse_route_lookup(&output, &destination_text)
}

fn discover_interfaces(diagnostics: &mut Vec<Diagnostic>) -> Result<Vec<NetworkInterface>, String> {
    let entries =
        fs::read_dir(SYSFS_NET).map_err(|error| format!("cannot read {SYSFS_NET}: {error}"))?;
    let mut interfaces = Vec::new();

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                diagnostics.push(warning(
                    "interfaces",
                    format!("could not read an entry: {error}"),
                ));
                continue;
            }
        };

        let name = entry.file_name().to_string_lossy().into_owned();
        let base = entry.path();

        interfaces.push(NetworkInterface {
            name,
            index: read_number(&base.join("ifindex")),
            mac_address: read_value(&base.join("address")),
            mtu: read_number(&base.join("mtu")),
            oper_state: read_value(&base.join("operstate")),
            carrier: read_value(&base.join("carrier")).and_then(|value| match value.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            }),
            addresses: Vec::new(),
        });
    }

    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    if interfaces.is_empty() {
        return Err(format!(
            "no network interfaces were found under {SYSFS_NET}"
        ));
    }

    Ok(interfaces)
}

fn read_value(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn read_number<T>(path: &Path) -> Option<T>
where
    T: std::str::FromStr,
{
    read_value(path).and_then(|value| value.parse().ok())
}

fn run_command(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program).args(args).output().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("'{program}' was not found; install the package that provides it (iproute2)")
        } else {
            format!("could not run '{program}': {error}")
        }
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if stderr.is_empty() {
            format!("exit status {}", output.status)
        } else {
            stderr
        };
        return Err(format!("'{program} {}' failed: {detail}", args.join(" ")));
    }

    String::from_utf8(output.stdout)
        .map_err(|error| format!("'{program}' returned non-UTF-8 output: {error}"))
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

fn unreachable_route_error(command_error: &str) -> Option<String> {
    let detail = command_error
        .split_once("RTNETLINK answers:")
        .map(|(_, detail)| detail.trim())
        .unwrap_or(command_error.trim());

    match detail {
        "Network is unreachable" | "No route to host" => Some(detail.to_owned()),
        _ => None,
    }
}

fn unreachable_route_lookup(destination: &str, kernel_error: String) -> RouteLookup {
    RouteLookup {
        schema_version: 1,
        queried_destination: destination.to_owned(),
        status: RouteLookupStatus::Unreachable,
        error: Some(kernel_error),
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
    let document: Value = serde_json::from_str(input)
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
        device: entry.get("dev").and_then(Value::as_str).map(str::to_owned),
        preferred_source: entry
            .get("prefsrc")
            .or_else(|| entry.get("src"))
            .and_then(value_as_string),
        table: entry.get("table").and_then(value_as_string),
        route_type: entry.get("type").and_then(value_as_string),
        uid: entry
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok()),
    })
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

fn discover_dns(diagnostics: &mut Vec<Diagnostic>) -> Option<DnsConfig> {
    let content = match fs::read_to_string(RESOLV_CONF) {
        Ok(content) => content,
        Err(error) => {
            diagnostics.push(warning(
                "dns",
                format!("cannot read {RESOLV_CONF}: {error}"),
            ));
            return None;
        }
    };

    let mut config = DnsConfig {
        source: dns_source_path(),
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

    if config.nameservers.is_empty() {
        diagnostics.push(warning(
            "dns",
            format!("no nameserver entries were found in {RESOLV_CONF}"),
        ));
    }

    Some(config)
}

fn discover_network_services(diagnostics: &mut Vec<Diagnostic>) -> NetworkServices {
    if !is_systemd_available(Path::new(SYSTEMD_RUNTIME_DIR)) {
        return NetworkServices {
            service_manager: "not_detected".into(),
            network_managers: Vec::new(),
            routing_helpers: Vec::new(),
            resolver_services: Vec::new(),
        };
    }

    let network_managers =
        discover_service_group(NETWORK_MANAGER_UNITS, diagnostics, "network_managers");
    let routing_helpers =
        discover_service_group(ROUTING_HELPER_UNITS, diagnostics, "routing_helpers");
    let resolver_services =
        discover_service_group(RESOLVER_SERVICE_UNITS, diagnostics, "resolver_services");

    NetworkServices {
        service_manager: "systemd".into(),
        network_managers,
        routing_helpers,
        resolver_services,
    }
}

fn is_systemd_available(runtime_dir: &Path) -> bool {
    runtime_dir.exists()
}

fn discover_service_group(
    units: &[&str],
    diagnostics: &mut Vec<Diagnostic>,
    component: &str,
) -> Vec<SystemdUnitStatus> {
    let mut services = Vec::new();

    for unit in units {
        match run_command(
            "systemctl",
            &[
                "show",
                "--no-pager",
                "--property=LoadState,ActiveState,SubState",
                unit,
            ],
        ) {
            Ok(output) => {
                if let Some(status) = parse_systemd_service_status(&output, unit) {
                    services.push(status);
                }
            }
            Err(error) => {
                diagnostics.push(warning(component, error));
                break;
            }
        }
    }

    services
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

fn discover_dns_ownership(dns: &DnsConfig) -> DnsOwnership {
    let resolver_path = Path::new(RESOLV_CONF);
    let symlink_target = fs::read_link(resolver_path).ok();
    let absolute_link_target = symlink_target.as_ref().map(|target| {
        if target.is_absolute() {
            target.clone()
        } else {
            resolver_path
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(target)
        }
    });
    let resolved_target = symlink_target
        .as_ref()
        .and_then(|_| fs::canonicalize(resolver_path).ok());

    let detection_target = resolved_target
        .as_deref()
        .or(absolute_link_target.as_deref());
    let (owner_hint, confidence, evidence) = infer_dns_owner(detection_target, &dns.nameservers);

    DnsOwnership {
        resolver_file: RESOLV_CONF.to_owned(),
        is_symlink: symlink_target.is_some(),
        symlink_target: symlink_target.map(|target| target.display().to_string()),
        resolved_target: resolved_target.map(|target| target.display().to_string()),
        owner_hint,
        confidence,
        evidence,
    }
}

fn infer_dns_owner(
    symlink_target: Option<&Path>,
    nameservers: &[String],
) -> (Option<String>, String, String) {
    if let Some(target) = symlink_target {
        if let Some(owner) = resolver_owner_for_target(target) {
            return (
                Some(owner.to_owned()),
                "high".into(),
                format!("resolv.conf symlink target matches a known {owner} resolver file"),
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
        "no recognized resolver symlink target or systemd-resolved stub address was found".into(),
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

fn dns_source_path() -> String {
    let path = PathBuf::from(RESOLV_CONF);
    match fs::read_link(&path) {
        Ok(target) if target.is_absolute() => target.display().to_string(),
        Ok(target) => path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
            .display()
            .to_string(),
        Err(_) => RESOLV_CONF.to_owned(),
    }
}

fn warning(component: impl Into<String>, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        severity: DiagnosticSeverity::Warning,
        component: component.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        infer_dns_owner, is_systemd_available, parse_ip_addresses, parse_policy_rules,
        parse_route_lookup, parse_routes, parse_systemd_service_status, resolver_owner_for_target,
        sort_routes, unreachable_route_error, unreachable_route_lookup, RouteLookupStatus,
        NETWORK_MANAGER_UNITS, ROUTING_HELPER_UNITS,
    };
    use crate::model::Route;
    use std::path::Path;

    #[test]
    fn parses_ipv4_and_ipv6_interface_addresses() {
        let input = r#"[{
            "ifname": "wlan0",
            "addr_info": [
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
    fn ignores_malformed_address_entries_without_panicking() {
        let input = r#"[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.1"}]}]"#;
        let parsed = parse_ip_addresses(input).unwrap();
        assert!(parsed.get("eth0").unwrap().is_empty());
    }

    #[test]
    fn parses_default_and_specific_routes() {
        let input = r#"[
            {"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp","metric":100,"table":"main"},
            {"dst":"192.0.2.0/24","dev":"eth0","scope":"link","table":254}
        ]"#;

        let parsed = parse_routes(input, "ipv4").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(parsed[0].metric, Some(100));
        assert_eq!(parsed[1].table.as_deref(), Some("254"));
    }

    #[test]
    fn parses_policy_rule_selectors_and_action() {
        let input = r#"[
            {"priority":100,"src":"192.0.2.0","srclen":24,"fwmark":7,"fwmask":255,"iif":"eth0","uid_start":1000,"uid_end":1099,"ipproto":"tcp","table":"100"},
            {"priority":200,"src":"all","dst":"198.51.100.0","dstlen":24,"action":"blackhole","goto":300,"suppress_prefixlen":0}
        ]"#;

        let parsed = parse_policy_rules(input, "ipv4").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].priority, Some(100));
        assert_eq!(parsed[0].source.as_deref(), Some("192.0.2.0/24"));
        assert_eq!(parsed[0].table.as_deref(), Some("100"));
        assert_eq!(parsed[1].destination.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(parsed[1].action.as_deref(), Some("blackhole"));
        assert_eq!(parsed[1].goto, Some(300));
    }

    #[test]
    fn parses_route_lookup_result() {
        let input = r#"[{
            "dst":"8.8.8.8",
            "gateway":"192.0.2.1",
            "dev":"eth0",
            "prefsrc":"192.0.2.10",
            "table":"main",
            "uid":1000
        }]"#;

        let parsed = parse_route_lookup(input, "8.8.8.8").unwrap();
        assert_eq!(parsed.queried_destination, "8.8.8.8");
        assert!(matches!(parsed.status, RouteLookupStatus::Resolved));
        assert_eq!(parsed.error, None);
        assert_eq!(parsed.gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(parsed.device.as_deref(), Some("eth0"));
        assert_eq!(parsed.preferred_source.as_deref(), Some("192.0.2.10"));
        assert_eq!(parsed.uid, Some(1000));
    }

    #[test]
    fn recognizes_kernel_network_unreachable_result() {
        let error = "'ip -j -6 route get 2001:4860:4860::8888' failed: RTNETLINK answers: Network is unreachable";
        assert_eq!(
            unreachable_route_error(error).as_deref(),
            Some("Network is unreachable")
        );
    }

    #[test]
    fn recognizes_kernel_no_route_to_host_result() {
        let error = "'ip -j -4 route get 203.0.113.1' failed: RTNETLINK answers: No route to host";
        assert_eq!(
            unreachable_route_error(error).as_deref(),
            Some("No route to host")
        );
    }

    #[test]
    fn does_not_hide_unrelated_command_failures() {
        let error = "'ip -j -6 route get 2001:db8::1' failed: RTNETLINK answers: Invalid argument";
        assert_eq!(unreachable_route_error(error), None);
    }

    #[test]
    fn serializes_unreachable_route_as_a_valid_lookup_result() {
        let result =
            unreachable_route_lookup("2001:4860:4860::8888", "Network is unreachable".to_owned());
        let json = serde_json::to_value(result).unwrap();

        assert_eq!(json["status"], "unreachable");
        assert_eq!(json["error"], "Network is unreachable");
        assert_eq!(json["queried_destination"], "2001:4860:4860::8888");
        assert!(json["device"].is_null());
        assert!(json["gateway"].is_null());
    }

    #[test]
    fn systemd_runtime_directory_controls_service_discovery() {
        assert!(is_systemd_available(Path::new("/")));
        assert!(!is_systemd_available(Path::new(
            "/this/path/does/not/exist"
        )));
    }

    #[test]
    fn intermux_watcher_is_a_routing_helper_not_a_network_manager() {
        assert!(ROUTING_HELPER_UNITS.contains(&"intermux-watch.service"));
        assert!(!NETWORK_MANAGER_UNITS.contains(&"intermux-watch.service"));
    }

    #[test]
    fn parses_loaded_systemd_service_properties() {
        let input = "LoadState=loaded\nActiveState=active\nSubState=running\n";
        let parsed = parse_systemd_service_status(input, "NetworkManager.service").unwrap();

        assert_eq!(parsed.unit, "NetworkManager.service");
        assert_eq!(parsed.load_state.as_deref(), Some("loaded"));
        assert_eq!(parsed.active_state.as_deref(), Some("active"));
        assert_eq!(parsed.sub_state.as_deref(), Some("running"));
    }

    #[test]
    fn skips_systemd_units_that_are_not_installed() {
        let input = "LoadState=not-found\nActiveState=inactive\nSubState=dead\n";
        assert!(parse_systemd_service_status(input, "not-installed.service").is_none());
    }

    #[test]
    fn recognizes_systemd_resolved_symlink_targets() {
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/systemd/resolve/stub-resolv.conf")),
            Some("systemd-resolved")
        );
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/systemd/resolve/resolv.conf")),
            Some("systemd-resolved")
        );
        assert_eq!(
            resolver_owner_for_target(Path::new("/usr/lib/systemd/resolv.conf")),
            Some("systemd-resolved")
        );
    }

    #[test]
    fn recognizes_networkmanager_and_connman_resolver_targets() {
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/NetworkManager/resolv.conf")),
            Some("NetworkManager")
        );
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/connman/resolv.conf")),
            Some("ConnMan")
        );
    }

    #[test]
    fn recognizes_resolvconf_targets_and_leaves_unknown_targets_unclassified() {
        assert_eq!(
            resolver_owner_for_target(Path::new("/run/resolvconf/resolv.conf")),
            Some("resolvconf/openresolv")
        );
        assert_eq!(
            resolver_owner_for_target(Path::new("/etc/custom/dns.conf")),
            None
        );
    }

    #[test]
    fn uses_loopback_stub_only_as_medium_confidence_evidence() {
        let nameservers = vec!["127.0.0.53".to_owned()];
        let (owner, confidence, evidence) = infer_dns_owner(None, &nameservers);

        assert_eq!(owner.as_deref(), Some("systemd-resolved"));
        assert_eq!(confidence, "medium");
        assert!(evidence.contains("loopback stub"));
    }

    #[test]
    fn does_not_infer_dns_owner_from_a_regular_file_or_running_service() {
        let nameservers = vec!["192.0.2.53".to_owned()];
        let (owner, confidence, _) = infer_dns_owner(None, &nameservers);

        assert_eq!(owner, None);
        assert_eq!(confidence, "unknown");
    }

    #[test]
    fn prefers_explicit_symlink_evidence_over_stub_inference() {
        let target = Path::new("/run/NetworkManager/resolv.conf");
        let nameservers = vec!["127.0.0.53".to_owned()];
        let (owner, confidence, _) = infer_dns_owner(Some(target), &nameservers);

        assert_eq!(owner.as_deref(), Some("NetworkManager"));
        assert_eq!(confidence, "high");
    }

    #[test]
    fn rejects_empty_route_lookup_results() {
        assert!(parse_route_lookup("[]", "203.0.113.1").is_err());
    }

    #[test]
    fn puts_default_routes_before_specific_routes() {
        let route = |destination: &str, family: &str| Route {
            family: family.to_owned(),
            destination: destination.to_owned(),
            gateway: None,
            device: None,
            protocol: None,
            scope: None,
            table: None,
            metric: None,
            route_type: None,
        };
        let mut routes = vec![
            route("192.0.2.0/24", "ipv4"),
            route("default", "ipv6"),
            route("default", "ipv4"),
        ];

        sort_routes(&mut routes);
        assert_eq!(routes[0].family, "ipv4");
        assert_eq!(routes[0].destination, "default");
        assert_eq!(routes[1].family, "ipv6");
        assert_eq!(routes[2].destination, "192.0.2.0/24");
    }

    #[test]
    fn rejects_non_array_route_json() {
        assert!(parse_routes(r#"{"route":"default"}"#, "ipv4").is_err());
    }

    #[test]
    fn rejects_non_array_policy_rule_json() {
        assert!(parse_policy_rules(r#"{"priority":0}"#, "ipv4").is_err());
    }
}
