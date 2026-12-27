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
