use super::{parse_route_lookup, unreachable_route_error, unreachable_route_lookup};
    use crate::model::RouteLookupStatus;

    #[test]
    fn parses_resolved_kernel_route_lookup() {
        let output = r#"[{"dst":"203.0.113.1","gateway":"192.0.2.1","dev":"eth0","prefsrc":"192.0.2.10","uid":1000}]"#;
        let result = parse_route_lookup(output, "203.0.113.1").unwrap();

        assert!(matches!(result.status, RouteLookupStatus::Resolved));
        assert_eq!(result.gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(result.device.as_deref(), Some("eth0"));
        assert_eq!(result.uid, Some(1000));
    }

    #[test]
    fn recognizes_only_kernel_unreachable_errors() {
        assert_eq!(
            unreachable_route_error("RTNETLINK answers: Network is unreachable").as_deref(),
            Some("Network is unreachable")
        );
        assert_eq!(
            unreachable_route_error("RTNETLINK answers: Invalid argument"),
            None
        );
    }

    #[test]
    fn represents_unreachable_route_as_a_normal_result() {
        let result = unreachable_route_lookup("2001:db8::1", "Network is unreachable".into());
        assert!(matches!(result.status, RouteLookupStatus::Unreachable));
        assert_eq!(result.error.as_deref(), Some("Network is unreachable"));
    }
