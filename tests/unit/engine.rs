use super::Inspector;
    use crate::api::{
        CancellationToken, CollectorId, CollectorSelection, CollectorState, EvidenceSource,
        InspectionEvent, InspectionOutcome, InspectionRequest,
    };
    use crate::model::Route;
    use crate::platform::{
        AddressFamily, CommandOutput, Platform, PlatformCommand, PlatformError, ServiceUnit,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct FakePlatform {
        files: BTreeMap<String, String>,
        file_errors: BTreeMap<String, PlatformError>,
        commands: Mutex<BTreeMap<String, Result<String, PlatformError>>>,
        dirs: BTreeMap<String, Vec<String>>,
        existing_paths: Vec<String>,
        delay_ms: u64,
    }

    impl FakePlatform {
        fn route_key(family: AddressFamily) -> String {
            match family {
                AddressFamily::Ipv4 => "route4".into(),
                AddressFamily::Ipv6 => "route6".into(),
            }
        }

        fn rule_key(family: AddressFamily) -> String {
            match family {
                AddressFamily::Ipv4 => "rule4".into(),
                AddressFamily::Ipv6 => "rule6".into(),
            }
        }

        fn command_key(command: &PlatformCommand) -> String {
            match command {
                PlatformCommand::IpAddressShow => "address".into(),
                PlatformCommand::IpRouteShow(family) => Self::route_key(*family),
                PlatformCommand::IpRuleShow(family) => Self::rule_key(*family),
                PlatformCommand::IpRouteGet(_) => "route_get".into(),
                PlatformCommand::SystemdShow(unit) => format!("service:{}", unit.unit_name()),
            }
        }

        fn fixture() -> Self {
            let mut files = BTreeMap::new();
            files.insert("/sys/class/net/eth0/ifindex".into(), "2".into());
            files.insert(
                "/sys/class/net/eth0/address".into(),
                "02:00:00:00:00:01".into(),
            );
            files.insert("/sys/class/net/eth0/mtu".into(), "1500".into());
            files.insert("/sys/class/net/eth0/operstate".into(), "up".into());
            files.insert("/sys/class/net/eth0/carrier".into(), "1".into());
            files.insert("/etc/resolv.conf".into(), "nameserver 192.0.2.53\n".into());

            let mut commands = BTreeMap::new();
            commands.insert(
                "address".into(),
                Ok(r#"[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"}]}]"#.into()),
            );
            commands.insert(
                "route4".into(),
                Ok(
                    r#"[{"dst":"default","dev":"eth0","gateway":"192.0.2.1","table":"main"}]"#
                        .into(),
                ),
            );
            commands.insert("route6".into(), Ok("[]".into()));
            commands.insert("rule4".into(), Ok("[]".into()));
            commands.insert("rule6".into(), Ok("[]".into()));

            let service_output = "LoadState=loaded\nActiveState=active\nSubState=running\n";
            for unit in ServiceUnit::NETWORK_MANAGERS
                .into_iter()
                .chain(ServiceUnit::ROUTING_HELPERS)
                .chain(ServiceUnit::RESOLVERS)
            {
                commands.insert(
                    format!("service:{}", unit.unit_name()),
                    Ok(service_output.into()),
                );
            }

            Self {
                files,
                file_errors: BTreeMap::new(),
                commands: Mutex::new(commands),
                dirs: BTreeMap::from([("/sys/class/net".into(), vec!["eth0".into()])]),
                existing_paths: vec!["/run/systemd/system".into()],
                delay_ms: 0,
            }
        }
    }

    impl Platform for FakePlatform {
        fn read_dir_names(&self, path: &str) -> Result<Vec<String>, PlatformError> {
            self.dirs
                .get(path)
                .cloned()
                .ok_or_else(|| PlatformError::Io {
                    operation: "read directory",
                    path: path.into(),
                    message: "fixture is missing".into(),
                })
        }

        fn read_text(&self, path: &str) -> Result<Option<String>, PlatformError> {
            if let Some(error) = self.file_errors.get(path) {
                return Err(error.clone());
            }
            Ok(self.files.get(path).cloned())
        }

        fn read_link(&self, _path: &str) -> Result<Option<PathBuf>, PlatformError> {
            Ok(None)
        }

        fn canonicalize(&self, _path: &str) -> Result<Option<PathBuf>, PlatformError> {
            Ok(None)
        }

        fn path_exists(&self, path: &str) -> bool {
            self.existing_paths.iter().any(|item| item == path)
        }

        fn run_command(
            &self,
            command: PlatformCommand,
            _timeout: Duration,
            _max_output_bytes: usize,
            cancellation: &CancellationToken,
        ) -> Result<CommandOutput, PlatformError> {
            if cancellation.is_cancelled() {
                return Err(PlatformError::Cancelled {
                    program: "fake".into(),
                });
            }
            if self.delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(self.delay_ms));
            }
            let key = Self::command_key(&command);
            let commands = self.commands.lock().expect("fake command mutex poisoned");
            match commands.get(&key) {
                Some(Ok(output)) => Ok(CommandOutput {
                    stdout: output.clone(),
                }),
                Some(Err(error)) => Err(error.clone()),
                None => Err(PlatformError::CommandNotFound { program: key }),
            }
        }

        fn unix_time_ms(&self) -> u64 {
            1_800_000_000_000
        }
    }

    #[test]
    fn engine_builds_complete_snapshot_from_independent_collectors() {
        let inspector = Inspector {
            platform: Arc::new(FakePlatform::fixture()),
        };
        let result = inspector.run(InspectionRequest::default()).unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Complete);
        let snapshot = result.snapshot;
        snapshot.validate().unwrap();
        assert_eq!(snapshot.report.interfaces.len(), 1);
        assert_eq!(snapshot.report.interfaces[0].addresses.len(), 1);
        assert_eq!(snapshot.report.routes.len(), 1);
        assert_eq!(snapshot.report.policy_rules.len(), 0);
        assert_eq!(snapshot.report.dns.nameservers, vec!["192.0.2.53"]);
        assert_eq!(snapshot.collectors.len(), CollectorId::ALL.len());
        assert!(snapshot
            .collectors
            .iter()
            .all(|result| result.state == CollectorState::Complete));
        assert!(snapshot.scope.as_ref().unwrap().is_unfiltered());
        assert!(snapshot
            .evidence
            .iter()
            .any(|item| { item.subject.as_deref() == Some(CollectorId::Addresses.as_str()) }));
    }

    #[test]
    fn failed_route_family_produces_partial_result_without_losing_other_data() {
        let fake = FakePlatform::fixture();
        fake.commands.lock().unwrap().insert(
            "route6".into(),
            Err(PlatformError::CommandNotFound {
                program: "ip".into(),
            }),
        );
        let inspector = Inspector {
            platform: Arc::new(fake),
        };

        let result = inspector.run(InspectionRequest::default()).unwrap();
        assert_eq!(result.outcome, InspectionOutcome::Partial);
        assert_eq!(result.snapshot.report.interfaces.len(), 1);
        assert_eq!(result.snapshot.report.routes.len(), 1);
        let routes = result
            .snapshot
            .collectors
            .iter()
            .find(|item| item.collector == CollectorId::Routes)
            .unwrap();
        assert_eq!(routes.state, CollectorState::Partial);
        assert_eq!(result.snapshot.issues.len(), 1);
        assert!(result.snapshot.evidence.iter().any(|item| {
            item.source == EvidenceSource::CollectionIssue
                && item.subject.as_deref() == Some("routes:ROUTES_IPV6_QUERY_FAILED")
        }));
    }

    #[test]
    fn selected_collectors_skip_unrequested_sources() {
        let inspector = Inspector {
            platform: Arc::new(FakePlatform::fixture()),
        };
        let request = InspectionRequest {
            collectors: CollectorSelection::Only(
                [CollectorId::Interfaces, CollectorId::Routes]
                    .into_iter()
                    .collect(),
            ),
            ..InspectionRequest::default()
        };

        let result = inspector.run(request).unwrap();
        assert_eq!(result.snapshot.collectors.len(), 2);
        assert_eq!(result.snapshot.report.interfaces.len(), 1);
        assert!(result.snapshot.report.dns.nameservers.is_empty());
        assert_eq!(
            result
                .snapshot
                .scope
                .as_ref()
                .unwrap()
                .interface_filter
                .as_deref(),
            None
        );
    }

    #[test]
    fn emits_ordered_lifecycle_events() {
        let inspector = Inspector {
            platform: Arc::new(FakePlatform::fixture()),
        };
        let events = Mutex::new(Vec::new());
        inspector
            .run_with_observer(
                InspectionRequest {
                    collectors: CollectorSelection::Only(
                        [CollectorId::Interfaces].into_iter().collect(),
                    ),
                    ..InspectionRequest::default()
                },
                &CancellationToken::new(),
                |event| events.lock().unwrap().push(event),
            )
            .unwrap();

        let events = events.into_inner().unwrap();
        assert!(matches!(
            events.first(),
            Some(InspectionEvent::RunStarted { .. })
        ));
        assert!(matches!(
            events.last(),
            Some(InspectionEvent::RunFinished {
                outcome: InspectionOutcome::Complete,
                ..
            })
        ));

        let progress_index = events
            .iter()
            .position(|event| matches!(event, InspectionEvent::CollectorProgress { .. }))
            .unwrap();
        let finished_index = events
            .iter()
            .position(|event| matches!(event, InspectionEvent::CollectorFinished { .. }))
            .unwrap();
        assert!(progress_index < finished_index);

        let progress = match &events[progress_index] {
            InspectionEvent::CollectorProgress {
                collector,
                completed,
                total,
                ..
            } => Some((*collector, *completed, *total)),
            _ => None,
        };
        assert_eq!(progress, Some((CollectorId::Interfaces, Some(1), Some(1))));
    }

    #[test]
    fn collector_deadline_returns_partial_snapshot() {
        let mut fake = FakePlatform::fixture();
        fake.delay_ms = 250;
        let inspector = Inspector {
            platform: Arc::new(fake),
        };
        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::Addresses].into_iter().collect(),
                ),
                collector_timeout_ms: 100,
                command_timeout_ms: 100,
                ..InspectionRequest::default()
            })
            .unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Partial);
        let addresses = result
            .snapshot
            .collectors
            .iter()
            .find(|item| item.collector == CollectorId::Addresses)
            .unwrap();
        assert_eq!(addresses.state, CollectorState::TimedOut);
        assert_eq!(result.snapshot.issues[0].code, "COLLECTOR_TIMEOUT");
    }

    #[test]
    fn cancellation_returns_without_waiting_for_a_slow_collector() {
        let mut fake = FakePlatform::fixture();
        fake.delay_ms = 300;
        let inspector = Arc::new(Inspector {
            platform: Arc::new(fake),
        });
        let cancellation = CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        let worker_inspector = Arc::clone(&inspector);
        let worker = std::thread::spawn(move || {
            worker_inspector.run_with_observer(
                InspectionRequest {
                    collectors: CollectorSelection::Only(
                        [CollectorId::Addresses].into_iter().collect(),
                    ),
                    ..InspectionRequest::default()
                },
                &worker_cancellation,
                |_| {},
            )
        });

        std::thread::sleep(Duration::from_millis(30));
        cancellation.cancel();
        let result = worker.join().unwrap().unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Cancelled);
        assert_eq!(
            result.snapshot.collectors[0].state,
            CollectorState::Cancelled
        );
    }

    #[test]
    fn collection_issue_evidence_ids_follow_snapshot_order_across_collectors() {
        let mut fake = FakePlatform::fixture();
        fake.files
            .insert("/etc/resolv.conf".into(), "# empty resolver".into());
        fake.commands.lock().unwrap().insert(
            "route6".into(),
            Err(PlatformError::CommandNotFound {
                program: "ip".into(),
            }),
        );
        let inspector = Inspector {
            platform: Arc::new(fake),
        };

        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::Routes, CollectorId::DnsConfiguration]
                        .into_iter()
                        .collect(),
                ),
                ..InspectionRequest::default()
            })
            .unwrap();

        assert_eq!(result.snapshot.issues.len(), 2);
        for (index, issue) in result.snapshot.issues.iter().enumerate() {
            let collector = issue.collector.unwrap();
            let expected_id = format!("issue-{}-{index}", collector.as_str());
            assert!(result
                .snapshot
                .evidence
                .iter()
                .any(|item| item.id == expected_id));
        }

        let findings =
            crate::detailed_diagnostics::diagnose_snapshot_detailed(&result.snapshot).unwrap();
        let inspection_finding = findings
            .iter()
            .find(|finding| finding.code == "INSPECT001")
            .unwrap();
        inspection_finding
            .validate_against(&result.snapshot)
            .unwrap();
        assert!(findings.iter().any(|finding| finding.code == "DNS001"));
    }

    #[test]
    fn resolver_collection_keeps_multiple_entries_and_deduplicates_values() {
        let mut fake = FakePlatform::fixture();
        fake.files.insert(
            "/etc/resolv.conf".into(),
            [
                "nameserver 192.0.2.54",
                "nameserver 192.0.2.53",
                "nameserver 192.0.2.54",
                "search example.test internal",
                "domain example.test",
                "options timeout:2",
                "options rotate",
            ]
            .join("\n"),
        );
        let inspector = Inspector {
            platform: Arc::new(fake),
        };

        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::DnsConfiguration].into_iter().collect(),
                ),
                ..InspectionRequest::default()
            })
            .unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Complete);
        assert_eq!(
            result.snapshot.report.dns.nameservers,
            vec!["192.0.2.53", "192.0.2.54"]
        );
        assert_eq!(
            result.snapshot.report.dns.search_domains,
            vec!["example.test", "internal"]
        );
        assert_eq!(
            result.snapshot.report.dns.options,
            vec!["rotate", "timeout:2"]
        );
    }

    #[test]
    fn empty_and_missing_resolver_sources_have_distinct_collection_states() {
        let mut empty = FakePlatform::fixture();
        empty
            .files
            .insert("/etc/resolv.conf".into(), "# no resolver entries".into());
        let empty_result = Inspector {
            platform: Arc::new(empty),
        }
        .run(InspectionRequest {
            collectors: CollectorSelection::Only(
                [CollectorId::DnsConfiguration].into_iter().collect(),
            ),
            ..InspectionRequest::default()
        })
        .unwrap();

        assert_eq!(empty_result.outcome, InspectionOutcome::Partial);
        assert_eq!(
            empty_result.snapshot.collectors[0].state,
            CollectorState::Partial
        );
        assert_eq!(
            empty_result.snapshot.issues[0].code,
            "DNS_NAMESERVERS_EMPTY"
        );

        let mut missing = FakePlatform::fixture();
        missing.files.remove("/etc/resolv.conf");
        let missing_result = Inspector {
            platform: Arc::new(missing),
        }
        .run(InspectionRequest {
            collectors: CollectorSelection::Only(
                [CollectorId::DnsConfiguration].into_iter().collect(),
            ),
            ..InspectionRequest::default()
        })
        .unwrap();

        assert_eq!(missing_result.outcome, InspectionOutcome::Partial);
        assert_eq!(
            missing_result.snapshot.collectors[0].state,
            CollectorState::Unavailable
        );
        assert_eq!(
            missing_result.snapshot.issues[0].code,
            "DNS_CONFIG_NOT_FOUND"
        );
        assert!(missing_result.snapshot.evidence.iter().any(|item| {
            item.source == crate::api::EvidenceSource::CollectionIssue
                && item.subject.as_deref() == Some("dns_configuration:DNS_CONFIG_NOT_FOUND")
        }));
    }

    #[test]
    fn unreadable_resolver_source_is_not_misreported_as_empty_dns() {
        let mut unreadable = FakePlatform::fixture();
        unreadable.file_errors.insert(
            "/etc/resolv.conf".into(),
            PlatformError::Io {
                operation: "read",
                path: "/etc/resolv.conf".into(),
                message: "permission denied".into(),
            },
        );
        let result = Inspector {
            platform: Arc::new(unreadable),
        }
        .run(InspectionRequest {
            collectors: CollectorSelection::Only(
                [CollectorId::DnsConfiguration].into_iter().collect(),
            ),
            ..InspectionRequest::default()
        })
        .unwrap();

        assert_eq!(
            result.snapshot.collectors[0].state,
            CollectorState::Unavailable
        );
        assert_eq!(result.snapshot.issues.len(), 1);
        assert_eq!(result.snapshot.issues[0].code, "PLATFORM_IO");
        assert!(result.snapshot.report.dns.nameservers.is_empty());

        let findings =
            crate::detailed_diagnostics::diagnose_snapshot_detailed(&result.snapshot).unwrap();
        assert!(findings.iter().all(|finding| finding.code != "DNS001"));
        let inspection_finding = findings
            .iter()
            .find(|finding| finding.code == "INSPECT001")
            .expect("the read failure should be visible as an inspection-quality finding");
        inspection_finding
            .validate_against(&result.snapshot)
            .unwrap();
    }

    #[test]
    fn non_systemd_platform_reports_service_discovery_as_unsupported() {
        let mut fake = FakePlatform::fixture();
        fake.existing_paths.clear();
        let inspector = Inspector {
            platform: Arc::new(fake),
        };

        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::NetworkServices].into_iter().collect(),
                ),
                ..InspectionRequest::default()
            })
            .unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Partial);
        assert_eq!(
            result.snapshot.collectors[0].state,
            CollectorState::Unsupported
        );
        assert_eq!(
            result.snapshot.report.network_services.service_manager,
            "not_detected"
        );
        assert_eq!(
            result.snapshot.issues[0].code,
            "SERVICE_MANAGER_UNAVAILABLE"
        );
        assert!(result.snapshot.evidence.iter().any(|item| {
            item.source == crate::api::EvidenceSource::CollectionIssue
                && item.subject.as_deref() == Some("network_services:SERVICE_MANAGER_UNAVAILABLE")
        }));
    }

    #[test]
    fn inactive_network_manager_unit_is_not_misreported_as_missing() {
        let fake = FakePlatform::fixture();
        fake.commands.lock().unwrap().insert(
            "service:NetworkManager.service".into(),
            Ok("LoadState=loaded\nActiveState=inactive\nSubState=dead\n".into()),
        );
        let inspector = Inspector {
            platform: Arc::new(fake),
        };

        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::NetworkServices].into_iter().collect(),
                ),
                ..InspectionRequest::default()
            })
            .unwrap();

        let manager = result
            .snapshot
            .report
            .network_services
            .network_managers
            .iter()
            .find(|unit| unit.unit == "NetworkManager.service")
            .unwrap();
        assert_eq!(manager.load_state.as_deref(), Some("loaded"));
        assert_eq!(manager.active_state.as_deref(), Some("inactive"));
        assert_eq!(manager.sub_state.as_deref(), Some("dead"));
    }

    #[test]
    fn disabled_optional_service_source_is_skipped_without_partial_outcome() {
        let inspector = Inspector {
            platform: Arc::new(FakePlatform::fixture()),
        };
        let result = inspector
            .run(InspectionRequest {
                collectors: CollectorSelection::Only(
                    [CollectorId::NetworkServices].into_iter().collect(),
                ),
                include_optional_sources: false,
                ..InspectionRequest::default()
            })
            .unwrap();

        assert_eq!(result.outcome, InspectionOutcome::Complete);
        assert_eq!(result.snapshot.collectors[0].state, CollectorState::Skipped);
    }

    #[test]
    fn interface_filter_limits_interface_and_route_results() {
        let inspector = Inspector {
            platform: Arc::new(FakePlatform::fixture()),
        };
        let result = inspector
            .run(InspectionRequest {
                interface_filter: Some("eth0".into()),
                ..InspectionRequest::default()
            })
            .unwrap();

        assert!(result
            .snapshot
            .report
            .interfaces
            .iter()
            .all(|interface| interface.name == "eth0"));
        assert!(result
            .snapshot
            .report
            .routes
            .iter()
            .all(|route: &Route| route.device.as_deref() == Some("eth0")));
        assert_eq!(
            result
                .snapshot
                .scope
                .as_ref()
                .unwrap()
                .interface_filter
                .as_deref(),
            Some("eth0")
        );
    }
