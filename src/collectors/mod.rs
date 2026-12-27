//! Independent Linux collectors.
//!
//! Each collector owns one bounded source family and updates only its
//! corresponding report section. Failures are returned as structured issues;
//! the inspection engine decides whether the overall snapshot is partial.

use crate::api::{
    CancellationToken, CollectionIssue, CollectionIssueSeverity, CollectorId, CollectorState,
    InspectionRequest,
};
use crate::model::{
    DnsConfig, DnsOwnership, InterfaceAddress, NetworkInterface, NetworkServices, PolicyRule,
    Report, Route, SystemdUnitStatus,
};
use crate::platform::{AddressFamily, Platform, PlatformCommand, PlatformError, ServiceUnit};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SYSFS_NET: &str = "/sys/class/net";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";

#[derive(Debug, Clone)]
pub(crate) struct CollectorExecution {
    pub state: CollectorState,
    pub items_collected: Option<u64>,
    pub issues: Vec<CollectionIssue>,
}

impl CollectorExecution {
    fn complete(items: usize) -> Self {
        Self {
            state: CollectorState::Complete,
            items_collected: Some(items as u64),
            issues: Vec::new(),
        }
    }

    fn from_issues(issues: Vec<CollectionIssue>, items: usize, state: CollectorState) -> Self {
        Self {
            state,
            items_collected: Some(items as u64),
            issues,
        }
    }
}

pub(crate) struct CollectorContext<'a> {
    pub request: &'a InspectionRequest,
    pub platform: &'a dyn Platform,
    pub cancellation: &'a CancellationToken,
}

pub(crate) trait Collector: Send + Sync {
    fn id(&self) -> CollectorId;
    fn collect(&self, context: &CollectorContext<'_>, report: &mut Report) -> CollectorExecution;
}

pub(crate) struct InterfacesCollector;
pub(crate) struct AddressesCollector;
pub(crate) struct RoutesCollector;
pub(crate) struct PolicyRulesCollector;
pub(crate) struct DnsConfigurationCollector;
pub(crate) struct DnsOwnershipCollector;
pub(crate) struct NetworkServicesCollector;

pub(crate) fn built_in_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(InterfacesCollector),
        Box::new(AddressesCollector),
        Box::new(RoutesCollector),
        Box::new(PolicyRulesCollector),
        Box::new(DnsConfigurationCollector),
        Box::new(DnsOwnershipCollector),
        Box::new(NetworkServicesCollector),
    ]
}

mod addresses;
mod dns;
mod interfaces;
mod parsers;
mod policy_rules;
mod routes;
mod services;
mod support;

pub(super) use parsers::*;
pub(super) use support::*;

#[cfg(test)]
#[path = "../../tests/unit/collectors.rs"]
mod tests;
