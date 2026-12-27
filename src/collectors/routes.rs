use super::*;

impl Collector for RoutesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Routes
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let mut issues = Vec::new();
        let mut successful_families = 0usize;
        let mut failed_families = 0usize;
        let mut routes = Vec::new();

        for (family, label) in [(AddressFamily::Ipv4, "ipv4"), (AddressFamily::Ipv6, "ipv6")] {
            if context.cancellation.is_cancelled() {
                issues.push(issue(
                    self.id(),
                    "COLLECTION_CANCELLED",
                    "route discovery stopped after cancellation was requested",
                ));
                break;
            }

            match execute(context, PlatformCommand::IpRouteShow(family), self.id()) {
                Ok(output) => match parse_routes(&output, label) {
                    Ok(mut found) => {
                        successful_families += 1;
                        if let Some(filter) = context.request.interface_filter.as_deref() {
                            found.retain(|route| route.device.as_deref() == Some(filter));
                        }
                        routes.append(&mut found);
                    }
                    Err(message) => {
                        failed_families += 1;
                        issues.push(issue(
                            self.id(),
                            if label == "ipv4" {
                                "ROUTES_IPV4_PARSE_FAILED"
                            } else {
                                "ROUTES_IPV6_PARSE_FAILED"
                            },
                            message,
                        ));
                    }
                },
                Err(error) => {
                    failed_families += 1;
                    issues.push(issue(
                        self.id(),
                        if label == "ipv4" {
                            "ROUTES_IPV4_QUERY_FAILED"
                        } else {
                            "ROUTES_IPV6_QUERY_FAILED"
                        },
                        error.to_string(),
                    ));
                }
            }
        }

        sort_routes(&mut routes);
        let count = routes.len();
        report.routes = routes;

        let state = if context.cancellation.is_cancelled() {
            CollectorState::Cancelled
        } else if successful_families == 0 {
            CollectorState::Unavailable
        } else if failed_families > 0 {
            CollectorState::Partial
        } else {
            CollectorState::Complete
        };

        if state == CollectorState::Complete {
            CollectorExecution::complete(count)
        } else {
            CollectorExecution::from_issues(issues, count, state)
        }
    }
}
