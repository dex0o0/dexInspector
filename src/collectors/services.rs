use super::*;

impl Collector for NetworkServicesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::NetworkServices
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        if !context.request.include_optional_sources {
            return CollectorExecution {
                state: CollectorState::Skipped,
                items_collected: None,
                issues: Vec::new(),
            };
        }

        if !context.platform.path_exists(SYSTEMD_RUNTIME_DIR) {
            report.network_services = NetworkServices {
                service_manager: "not_detected".into(),
                network_managers: Vec::new(),
                routing_helpers: Vec::new(),
                resolver_services: Vec::new(),
            };
            return CollectorExecution::from_issues(
                vec![issue(
                    self.id(),
                    "SERVICE_MANAGER_UNAVAILABLE",
                    "systemd was not detected; service discovery was skipped",
                )],
                0,
                CollectorState::Unsupported,
            );
        }

        let mut issues = Vec::new();
        let (network_managers, manager_count) = collect_service_group(
            context,
            self.id(),
            &ServiceUnit::NETWORK_MANAGERS,
            &mut issues,
        );
        let (routing_helpers, helper_count) = collect_service_group(
            context,
            self.id(),
            &ServiceUnit::ROUTING_HELPERS,
            &mut issues,
        );
        let (resolver_services, resolver_count) =
            collect_service_group(context, self.id(), &ServiceUnit::RESOLVERS, &mut issues);

        let count = manager_count + helper_count + resolver_count;
        report.network_services = NetworkServices {
            service_manager: "systemd".into(),
            network_managers,
            routing_helpers,
            resolver_services,
        };

        if context.cancellation.is_cancelled() {
            CollectorExecution::from_issues(issues, count, CollectorState::Cancelled)
        } else if !issues.is_empty() {
            let state = if count == 0 {
                CollectorState::Unavailable
            } else {
                CollectorState::Partial
            };
            CollectorExecution::from_issues(issues, count, state)
        } else {
            CollectorExecution::complete(count)
        }
    }
}
