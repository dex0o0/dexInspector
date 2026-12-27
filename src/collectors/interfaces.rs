use super::*;

impl Collector for InterfacesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Interfaces
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        if context.cancellation.is_cancelled() {
            return cancelled(self.id(), "interface discovery was cancelled");
        }

        let names = match context.platform.read_dir_names(SYSFS_NET) {
            Ok(names) => names,
            Err(error) => return source_failure(self.id(), error),
        };

        let mut issues = Vec::new();
        let mut interfaces = Vec::new();
        let mut interrupted = false;

        for name in names {
            if context.cancellation.is_cancelled() {
                interrupted = true;
                break;
            }
            if context
                .request
                .interface_filter
                .as_deref()
                .is_some_and(|filter| filter != name)
            {
                continue;
            }

            let base = format!("{SYSFS_NET}/{name}");
            let index = optional_text(context, &format!("{base}/ifindex"), self.id(), &mut issues)
                .and_then(|value| value.parse().ok());
            let mac_address =
                optional_text(context, &format!("{base}/address"), self.id(), &mut issues);
            let mtu = optional_text(context, &format!("{base}/mtu"), self.id(), &mut issues)
                .and_then(|value| value.parse().ok());
            let oper_state = optional_text(
                context,
                &format!("{base}/operstate"),
                self.id(),
                &mut issues,
            );
            let carrier =
                optional_text(context, &format!("{base}/carrier"), self.id(), &mut issues)
                    .and_then(|value| match value.as_str() {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    });

            interfaces.push(NetworkInterface {
                name,
                index,
                mac_address,
                mtu,
                oper_state,
                carrier,
                addresses: Vec::new(),
            });
        }

        interfaces.sort_by(|left, right| left.name.cmp(&right.name));
        let count = interfaces.len();
        report.interfaces = interfaces;

        if interrupted {
            issues.push(issue(
                self.id(),
                "COLLECTION_CANCELLED",
                "interface discovery stopped after cancellation was requested",
            ));
            CollectorExecution::from_issues(issues, count, CollectorState::Cancelled)
        } else if !issues.is_empty() {
            CollectorExecution::from_issues(issues, count, CollectorState::Partial)
        } else {
            CollectorExecution::complete(count)
        }
    }
}
