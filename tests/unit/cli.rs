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
