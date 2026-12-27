use super::*;

impl Collector for PolicyRulesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::PolicyRules
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let mut issues = Vec::new();
        let mut successful_families = 0usize;
        let mut failed_families = 0usize;
        let mut rules = Vec::new();

        for (family, label) in [(AddressFamily::Ipv4, "ipv4"), (AddressFamily::Ipv6, "ipv6")] {
            if context.cancellation.is_cancelled() {
                issues.push(issue(
                    self.id(),
                    "COLLECTION_CANCELLED",
                    "policy-rule discovery stopped after cancellation was requested",
                ));
                break;
            }

            match execute(context, PlatformCommand::IpRuleShow(family), self.id()) {
                Ok(output) => match parse_policy_rules(&output, label) {
                    Ok(mut found) => {
                        successful_families += 1;
                        rules.append(&mut found);
                    }
                    Err(message) => {
                        failed_families += 1;
                        issues.push(issue(
                            self.id(),
                            if label == "ipv4" {
                                "RULES_IPV4_PARSE_FAILED"
                            } else {
                                "RULES_IPV6_PARSE_FAILED"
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
                            "RULES_IPV4_QUERY_FAILED"
                        } else {
                            "RULES_IPV6_QUERY_FAILED"
                        },
                        error.to_string(),
                    ));
                }
            }
        }

        rules.sort_by(|left, right| {
            left.family
                .cmp(&right.family)
                .then_with(|| left.priority.cmp(&right.priority))
        });
        let count = rules.len();
        report.policy_rules = rules;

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
