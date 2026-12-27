use super::*;

impl Collector for AddressesCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Addresses
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let output = match execute(context, PlatformCommand::IpAddressShow, self.id()) {
            Ok(output) => output,
            Err(error) => return source_failure(self.id(), error),
        };

        let addresses = match parse_ip_addresses(&output) {
            Ok(addresses) => addresses,
            Err(message) => {
                return parse_failure(self.id(), message);
            }
        };

        let mut collected = 0usize;
        for (name, found) in addresses {
            if context
                .request
                .interface_filter
                .as_deref()
                .is_some_and(|filter| filter != name)
            {
                continue;
            }

            let interface = match report.interfaces.iter_mut().find(|item| item.name == name) {
                Some(interface) => interface,
                None => {
                    report.interfaces.push(empty_interface(name.clone()));
                    report
                        .interfaces
                        .last_mut()
                        .expect("interface was just inserted")
                }
            };
            collected += found.len();
            interface.addresses = found;
        }

        report
            .interfaces
            .sort_by(|left, right| left.name.cmp(&right.name));
        CollectorExecution::complete(collected)
    }
}
