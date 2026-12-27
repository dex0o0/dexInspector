use super::*;

pub(super) fn parse_ip_addresses(
    input: &str,
) -> Result<BTreeMap<String, Vec<InterfaceAddress>>, String> {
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

pub(super) fn parse_routes(input: &str, family: &str) -> Result<Vec<Route>, String> {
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

pub(super) fn parse_policy_rules(input: &str, family: &str) -> Result<Vec<PolicyRule>, String> {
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

pub(super) fn rule_prefix(entry: &Value, address_key: &str, length_key: &str) -> Option<String> {
    let address = entry.get(address_key).and_then(value_as_string)?;
    match entry.get(length_key).and_then(value_as_string) {
        Some(length) => Some(format!("{address}/{length}")),
        None => Some(address),
    }
}

pub(super) fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

pub(super) fn sort_routes(routes: &mut [Route]) {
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

pub(super) fn parse_systemd_service_status(input: &str, unit: &str) -> Option<SystemdUnitStatus> {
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

pub(super) fn absolute_resolver_link_target(target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(RESOLV_CONF)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    }
}

pub(super) fn resolver_source_path(platform: &dyn Platform) -> String {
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

pub(super) fn infer_dns_owner(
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

pub(super) fn resolver_owner_for_target(target: &Path) -> Option<&'static str> {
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
