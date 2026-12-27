use super::format_policy_rule;
    use dex_inspector::model::PolicyRule;

    #[test]
    fn formats_policy_rule_with_lookup_selectors() {
        let rule = PolicyRule {
            family: "ipv4".into(),
            priority: Some(100),
            source: Some("192.0.2.0/24".into()),
            destination: None,
            fwmark: Some("7".into()),
            fwmask: Some("255".into()),
            input_interface: Some("eth0".into()),
            output_interface: None,
            uid_start: Some(1000),
            uid_end: Some(1099),
            ip_protocol: Some("tcp".into()),
            table: Some("100".into()),
            action: None,
            goto: None,
            suppress_prefixlen: None,
            protocol: None,
        };

        let rendered = format_policy_rule(&rule);
        assert!(rendered.contains("priority 100"));
        assert!(rendered.contains("from 192.0.2.0/24"));
        assert!(rendered.contains("fwmark 7/255"));
        assert!(rendered.contains("lookup 100"));
    }
