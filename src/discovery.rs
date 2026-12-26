use crate::model::{
    Diagnostic, DiagnosticSeverity, DnsConfig, InterfaceAddress, NetworkInterface, Report, Route,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const SYSFS_NET: &str = "/sys/class/net";
const RESOLV_CONF: &str = "/etc/resolv.conf";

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

    let dns = match discover_dns(&mut diagnostics) {
        Some(config) => config,
        None => DnsConfig {
            source: RESOLV_CONF.into(),
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            options: Vec::new(),
        },
    };

    if let Some(name) = interface_filter {
        if !interfaces.iter().any(|interface| interface.name == name) {
            return Err(format!(
                "interface '{name}' was not found under {SYSFS_NET}"
            ));
        }
        interfaces.retain(|interface| interface.name == name);
        routes.retain(|route| route.device.as_deref() == Some(name));
    }

    routes.sort_by(|left, right| {
        left.destination
            .cmp(&right.destination)
            .then_with(|| left.device.cmp(&right.device))
            .then_with(|| left.family.cmp(&right.family))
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
        dns,
        diagnostics,
    })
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

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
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
    use super::{parse_ip_addresses, parse_routes};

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
    fn rejects_non_array_route_json() {
        assert!(parse_routes(r#"{"route":"default"}"#, "ipv4").is_err());
    }
}
