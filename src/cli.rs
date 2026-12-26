use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq)]
pub enum CliCommand {
    Inspect {
        json: bool,
        interface: Option<String>,
    },
    Diagnose {
        json: bool,
    },
    RouteExplain {
        destination: IpAddr,
        json: bool,
    },
    Help,
}

pub fn parse(args: &[String]) -> Result<CliCommand, String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(CliCommand::Help);
    }

    if args.first().is_some_and(|arg| arg == "route") {
        return parse_route_command(args);
    }

    if args.first().is_some_and(|arg| arg == "diagnose") {
        return parse_diagnose_command(args);
    }

    parse_inspect_command(args)
}

fn parse_inspect_command(args: &[String]) -> Result<CliCommand, String> {
    let mut json = false;
    let mut interface = None;
    let mut inspect_seen = false;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];

        match arg.as_str() {
            "inspect" => {
                if inspect_seen {
                    return Err("the inspect command may only be specified once".into());
                }
                inspect_seen = true;
            }
            "--json" | "-j" => json = true,
            "--interface" | "-i" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| format!("{arg} requires an interface name"))?;
                if value.trim().is_empty() || value.starts_with('-') {
                    return Err(format!("{arg} requires a non-empty interface name"));
                }
                interface = Some(value.clone());
            }
            value if value.starts_with("--interface=") => {
                let name = value.trim_start_matches("--interface=");
                if name.trim().is_empty() {
                    return Err("--interface requires a non-empty interface name".into());
                }
                interface = Some(name.to_owned());
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            value => return Err(format!("unknown command or argument: {value}")),
        }

        index += 1;
    }

    Ok(CliCommand::Inspect { json, interface })
}

fn parse_diagnose_command(args: &[String]) -> Result<CliCommand, String> {
    let mut json = false;

    for argument in args.iter().skip(1) {
        match argument.as_str() {
            "--json" | "-j" => json = true,
            value => return Err(format!("unknown diagnose argument: {value}")),
        }
    }

    Ok(CliCommand::Diagnose { json })
}

fn parse_route_command(args: &[String]) -> Result<CliCommand, String> {
    if args.get(1).map(String::as_str) != Some("explain") {
        return Err("usage: dex-inspector route explain <IP-ADDRESS> [--json]".into());
    }

    let value = args
        .get(2)
        .ok_or_else(|| "route explain requires an IP destination".to_owned())?;
    let destination = value
        .parse::<IpAddr>()
        .map_err(|_| format!("'{value}' is not a valid IPv4 or IPv6 address"))?;

    let mut json = false;
    for argument in args.iter().skip(3) {
        match argument.as_str() {
            "--json" | "-j" => json = true,
            value => return Err(format!("unknown route explain argument: {value}")),
        }
    }

    Ok(CliCommand::RouteExplain { destination, json })
}

pub fn help_text() -> &'static str {
    concat!(
        "DexInspector — read-only Linux network inspection

",
        "USAGE:
",
        "    dex-inspector [inspect] [OPTIONS]
",
        "    dex-inspector diagnose [--json]
",
        "    dex-inspector route explain <IP-ADDRESS> [--json]

",
        "INSPECT OPTIONS:
",
        "    -i, --interface NAME   Show one interface and its routes
",
        "    -j, --json             Print the versioned JSON report
",
        "    -h, --help             Print this help text
",
        "    -V, --version          Print the application version

",
        "DIAGNOSTICS:
",
        "    diagnose               Analyze the collected snapshot without changing it
",
        "                           Add --json for structured findings

",
        "ROUTE COMMANDS:
",
        "    route explain ADDRESS  Ask the kernel which route it would use
",
        "                           for a destination-only lookup

",
        "All commands are read-only and do not change network state.
"
    )
}

#[cfg(test)]
mod tests {
    use super::{parse, CliCommand};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn defaults_to_full_inspection() {
        assert_eq!(
            parse(&args(&[])).unwrap(),
            CliCommand::Inspect {
                json: false,
                interface: None,
            }
        );
    }

    #[test]
    fn parses_json_and_interface_options() {
        let parsed = parse(&args(&["inspect", "--json", "--interface", "wlan0"])).unwrap();
        assert_eq!(
            parsed,
            CliCommand::Inspect {
                json: true,
                interface: Some("wlan0".into()),
            }
        );
    }

    #[test]
    fn accepts_interface_equals_form() {
        let parsed = parse(&args(&["--interface=enp4s0"])).unwrap();
        assert_eq!(
            parsed,
            CliCommand::Inspect {
                json: false,
                interface: Some("enp4s0".into()),
            }
        );
    }

    #[test]
    fn rejects_missing_interface_value() {
        assert!(parse(&args(&["--interface"])).is_err());
    }

    #[test]
    fn parses_diagnose_command() {
        assert_eq!(
            parse(&args(&["diagnose"])).unwrap(),
            CliCommand::Diagnose { json: false }
        );
    }

    #[test]
    fn parses_json_diagnose_command() {
        assert_eq!(
            parse(&args(&["diagnose", "--json"])).unwrap(),
            CliCommand::Diagnose { json: true }
        );
    }

    #[test]
    fn rejects_unknown_diagnose_arguments() {
        assert!(parse(&args(&["diagnose", "--apply"])).is_err());
    }

    #[test]
    fn parses_ipv4_route_explanation() {
        assert_eq!(
            parse(&args(&["route", "explain", "8.8.8.8", "--json"])).unwrap(),
            CliCommand::RouteExplain {
                destination: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                json: true,
            }
        );
    }

    #[test]
    fn parses_ipv6_route_explanation() {
        assert_eq!(
            parse(&args(&["route", "explain", "2001:4860:4860::8888"])).unwrap(),
            CliCommand::RouteExplain {
                destination: IpAddr::V6("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()),
                json: false,
            }
        );
    }

    #[test]
    fn rejects_non_ip_route_destinations() {
        assert!(parse(&args(&["route", "explain", "example.com"])).is_err());
    }

    #[test]
    fn rejects_unknown_options() {
        assert!(parse(&args(&["--apply"])).is_err());
    }
}
