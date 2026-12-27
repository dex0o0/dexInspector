use super::{AddressFamily, LinuxPlatform, Platform, PlatformCommand, ServiceUnit};
    use crate::api::RouteQuery;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dex-inspector-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn typed_commands_map_to_fixed_program_and_arguments() {
        let (program, args) = PlatformCommand::IpRouteShow(AddressFamily::Ipv6).argv();
        assert_eq!(program, "ip");
        assert_eq!(args, ["-j", "-6", "route", "show", "table", "all"]);

        let (program, args) = PlatformCommand::SystemdShow(ServiceUnit::IntermuxWatch).argv();
        assert_eq!(program, "systemctl");
        assert_eq!(
            args.last().map(String::as_str),
            Some("intermux-watch.service")
        );
    }

    #[test]
    fn route_destination_is_typed_and_family_checked() {
        let destination: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let (program, args) = PlatformCommand::IpRouteGet(RouteQuery::new(destination)).argv();
        assert_eq!(program, "ip");
        assert_eq!(args[1], "-6");
        assert_eq!(args[4], "2001:db8::1");
    }

    #[test]
    fn route_query_selectors_map_to_fixed_iproute2_arguments() {
        let query = RouteQuery {
            source: Some("192.0.2.10".parse().unwrap()),
            uid: Some(1000),
            fwmark: Some(66),
            input_interface: Some("eth0".into()),
            output_interface: Some("wg0".into()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };
        let (program, args) = PlatformCommand::IpRouteGet(query).argv();

        assert_eq!(program, "ip");
        assert_eq!(
            args,
            [
                "-j",
                "-4",
                "route",
                "get",
                "8.8.8.8",
                "from",
                "192.0.2.10",
                "iif",
                "eth0",
                "oif",
                "wg0",
                "mark",
                "66",
                "uid",
                "1000"
            ]
        );
    }

    #[test]
    fn output_reader_detects_limit_exceeded_without_unbounded_capture() {
        use super::read_limited;
        use std::io::Cursor;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let overflow = Arc::new(AtomicBool::new(false));
        let reader = read_limited(
            Cursor::new(b"0123456789".to_vec()),
            4,
            Arc::clone(&overflow),
        );
        let captured = reader.join().unwrap().unwrap();

        assert_eq!(captured.len(), 5);
        assert!(overflow.load(Ordering::Acquire));
    }

    #[test]
    fn cancelled_command_is_rejected_before_process_spawn() {
        use super::{run_bounded_command, PlatformError};
        use crate::api::CancellationToken;
        use std::time::Duration;

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = run_bounded_command(
            PlatformCommand::IpAddressShow,
            Duration::from_secs(1),
            1024,
            &cancellation,
        )
        .unwrap_err();

        assert!(matches!(error, PlatformError::Cancelled { .. }));
    }

    #[test]
    fn read_link_treats_regular_files_as_non_symlinks() {
        let path = unique_temp_path("resolver-file");
        fs::write(&path, "nameserver 192.0.2.1\\n").unwrap();

        let result = LinuxPlatform.read_link(path.to_str().unwrap()).unwrap();

        assert_eq!(result, None);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn read_link_preserves_symlink_targets() {
        let target = unique_temp_path("resolver-target");
        let link = unique_temp_path("resolver-link");
        fs::write(&target, "nameserver 192.0.2.1\\n").unwrap();
        symlink(&target, &link).unwrap();

        let result = LinuxPlatform.read_link(link.to_str().unwrap()).unwrap();

        assert_eq!(result, Some(target.clone()));
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();
    }
