use super::*;

impl Collector for DnsConfigurationCollector {
    fn id(&self) -> CollectorId {
        CollectorId::DnsConfiguration
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let content = match context.platform.read_text(RESOLV_CONF) {
            Ok(Some(content)) => content,
            Ok(None) => {
                let issue = issue(
                    self.id(),
                    "DNS_CONFIG_NOT_FOUND",
                    format!("{RESOLV_CONF} does not exist"),
                );
                return CollectorExecution::from_issues(
                    vec![issue],
                    0,
                    CollectorState::Unavailable,
                );
            }
            Err(error) => return source_failure(self.id(), error),
        };

        let mut config = DnsConfig {
            source: resolver_source_path(context.platform),
            nameservers: Vec::new(),
            search_domains: Vec::new(),
            options: Vec::new(),
        };

        for line in content.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let line = line.split(';').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let Some(directive) = fields.next() else {
                continue;
            };

            match directive {
                "nameserver" => {
                    if let Some(value) = fields.next() {
                        config.nameservers.push(value.to_owned());
                    }
                }
                "search" => config.search_domains.extend(fields.map(str::to_owned)),
                "domain" => {
                    if let Some(value) = fields.next() {
                        config.search_domains.push(value.to_owned());
                    }
                }
                "options" => config.options.extend(fields.map(str::to_owned)),
                _ => {}
            }
        }

        config.nameservers.sort();
        config.nameservers.dedup();
        config.search_domains.sort();
        config.search_domains.dedup();
        config.options.sort();
        config.options.dedup();

        let mut issues = Vec::new();
        if config.nameservers.is_empty() {
            issues.push(issue(
                self.id(),
                "DNS_NAMESERVERS_EMPTY",
                format!("no nameserver entries were found in {RESOLV_CONF}"),
            ));
        }

        let count = config.nameservers.len();
        report.dns = config;
        if issues.is_empty() {
            CollectorExecution::complete(count)
        } else {
            CollectorExecution::from_issues(issues, count, CollectorState::Partial)
        }
    }
}

impl Collector for DnsOwnershipCollector {
    fn id(&self) -> CollectorId {
        CollectorId::DnsOwnership
    }

    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution {
        let symlink_target = match context.platform.read_link(RESOLV_CONF) {
            Ok(target) => target,
            Err(error) => return source_failure(self.id(), error),
        };
        let resolved_target = match context.platform.canonicalize(RESOLV_CONF) {
            Ok(target) => target,
            Err(error) => {
                let issue = platform_issue(self.id(), error);
                let detection_target = symlink_target.as_deref().map(absolute_resolver_link_target);
                let (owner_hint, confidence, evidence) =
                    infer_dns_owner(detection_target.as_deref(), &report.dns.nameservers);
                report.dns_ownership = DnsOwnership {
                    resolver_file: RESOLV_CONF.into(),
                    is_symlink: symlink_target.is_some(),
                    symlink_target: symlink_target.map(|path| path.display().to_string()),
                    resolved_target: None,
                    owner_hint,
                    confidence,
                    evidence,
                };
                return CollectorExecution::from_issues(vec![issue], 1, CollectorState::Partial);
            }
        };

        let absolute_link_target = symlink_target.as_deref().map(absolute_resolver_link_target);
        let detection_target = resolved_target
            .as_deref()
            .or(absolute_link_target.as_deref());
        let (owner_hint, confidence, evidence) =
            infer_dns_owner(detection_target, &report.dns.nameservers);

        report.dns_ownership = DnsOwnership {
            resolver_file: RESOLV_CONF.into(),
            is_symlink: symlink_target.is_some(),
            symlink_target: symlink_target.map(|path| path.display().to_string()),
            resolved_target: resolved_target.map(|path| path.display().to_string()),
            owner_hint,
            confidence,
            evidence,
        };

        CollectorExecution::complete(1)
    }
}
