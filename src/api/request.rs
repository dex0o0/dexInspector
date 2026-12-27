use super::{
    DEFAULT_COLLECTOR_TIMEOUT_MS, DEFAULT_COMMAND_TIMEOUT_MS, DEFAULT_MAX_COMMAND_OUTPUT_BYTES,
    MAX_COLLECTOR_TIMEOUT_MS, MAX_COMMAND_OUTPUT_BYTES, MAX_COMMAND_TIMEOUT_MS,
    MIN_COMMAND_OUTPUT_BYTES, MIN_TIMEOUT_MS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

/// A stable identifier for one independently executed data collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorId {
    Interfaces,
    Addresses,
    Routes,
    PolicyRules,
    DnsConfiguration,
    DnsOwnership,
    NetworkServices,
}

impl CollectorId {
    /// Canonical collector order used for deterministic requests and results.
    pub const ALL: [Self; 7] = [
        Self::Interfaces,
        Self::Addresses,
        Self::Routes,
        Self::PolicyRules,
        Self::DnsConfiguration,
        Self::DnsOwnership,
        Self::NetworkServices,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interfaces => "interfaces",
            Self::Addresses => "addresses",
            Self::Routes => "routes",
            Self::PolicyRules => "policy_rules",
            Self::DnsConfiguration => "dns_configuration",
            Self::DnsOwnership => "dns_ownership",
            Self::NetworkServices => "network_services",
        }
    }
}

impl fmt::Display for CollectorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which collectors an inspection run should execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CollectorSelection {
    /// Run every collector supported by the selected platform.
    #[default]
    All,
    /// Run only the listed collectors.
    Only(BTreeSet<CollectorId>),
}

/// Validated, frontend-neutral input to an inspection run.
///
/// The default request performs a full, read-only inspection. Timeout and
/// output limits are explicit so the engine can enforce resource bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InspectionRequest {
    pub collectors: CollectorSelection,
    pub interface_filter: Option<String>,
    pub collector_timeout_ms: u64,
    pub command_timeout_ms: u64,
    pub max_command_output_bytes: usize,
    pub include_optional_sources: bool,
}

impl Default for InspectionRequest {
    fn default() -> Self {
        Self {
            collectors: CollectorSelection::All,
            interface_filter: None,
            collector_timeout_ms: DEFAULT_COLLECTOR_TIMEOUT_MS,
            command_timeout_ms: DEFAULT_COMMAND_TIMEOUT_MS,
            max_command_output_bytes: DEFAULT_MAX_COMMAND_OUTPUT_BYTES,
            include_optional_sources: true,
        }
    }
}

impl InspectionRequest {
    /// Validate request values before any platform access or process execution.
    pub fn validate(&self) -> Result<(), RequestValidationError> {
        if matches!(
            &self.collectors,
            CollectorSelection::Only(collectors) if collectors.is_empty()
        ) {
            return Err(RequestValidationError::EmptyCollectorSelection);
        }

        if self
            .interface_filter
            .as_deref()
            .is_some_and(|name| !valid_interface_name(name))
        {
            return Err(RequestValidationError::InvalidInterfaceFilter);
        }

        if !(MIN_TIMEOUT_MS..=MAX_COLLECTOR_TIMEOUT_MS).contains(&self.collector_timeout_ms) {
            return Err(RequestValidationError::InvalidCollectorTimeout);
        }

        if !(MIN_TIMEOUT_MS..=MAX_COMMAND_TIMEOUT_MS).contains(&self.command_timeout_ms) {
            return Err(RequestValidationError::InvalidCommandTimeout);
        }

        if self.command_timeout_ms > self.collector_timeout_ms {
            return Err(RequestValidationError::CommandTimeoutExceedsCollectorTimeout);
        }

        if !(MIN_COMMAND_OUTPUT_BYTES..=MAX_COMMAND_OUTPUT_BYTES)
            .contains(&self.max_command_output_bytes)
        {
            return Err(RequestValidationError::InvalidCommandOutputLimit);
        }

        Ok(())
    }

    /// Return selected collectors in canonical order.
    pub fn selected_collectors(&self) -> Vec<CollectorId> {
        match &self.collectors {
            CollectorSelection::All => CollectorId::ALL.to_vec(),
            CollectorSelection::Only(selected) => CollectorId::ALL
                .into_iter()
                .filter(|collector| selected.contains(collector))
                .collect(),
        }
    }
}

/// A read-only kernel route lookup request.
///
/// Selectors map to the corresponding `ip route get` arguments. The destination
/// is mandatory; every additional selector is optional and remains typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteQuery {
    pub destination: IpAddr,
    pub source: Option<IpAddr>,
    pub uid: Option<u32>,
    pub fwmark: Option<u32>,
    pub input_interface: Option<String>,
    pub output_interface: Option<String>,
}

impl RouteQuery {
    pub fn new(destination: IpAddr) -> Self {
        Self {
            destination,
            source: None,
            uid: None,
            fwmark: None,
            input_interface: None,
            output_interface: None,
        }
    }

    /// Reject selectors that cannot describe one coherent kernel lookup.
    pub fn validate(&self) -> Result<(), RouteQueryValidationError> {
        if self
            .source
            .is_some_and(|source| source.is_ipv4() != self.destination.is_ipv4())
        {
            return Err(RouteQueryValidationError::AddressFamilyMismatch);
        }

        if self
            .input_interface
            .as_deref()
            .is_some_and(|name| !valid_interface_name(name))
        {
            return Err(RouteQueryValidationError::InvalidInputInterface);
        }

        if self
            .output_interface
            .as_deref()
            .is_some_and(|name| !valid_interface_name(name))
        {
            return Err(RouteQueryValidationError::InvalidOutputInterface);
        }

        Ok(())
    }
}

fn valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && !bytes
            .iter()
            .any(|byte| *byte == b'/' || *byte == 0 || byte.is_ascii_whitespace())
}

/// Why a route query was rejected before running a kernel lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteQueryValidationError {
    AddressFamilyMismatch,
    InvalidInputInterface,
    InvalidOutputInterface,
}

impl fmt::Display for RouteQueryValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AddressFamilyMismatch => {
                "source and destination addresses must use the same IP family"
            }
            Self::InvalidInputInterface => "input interface name is invalid",
            Self::InvalidOutputInterface => "output interface name is invalid",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for RouteQueryValidationError {}

/// The validated query together with the kernel's read-only lookup result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteQueryResult {
    pub query: RouteQuery,
    pub lookup: crate::model::RouteLookup,
}

/// Why an inspection request was rejected before execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestValidationError {
    EmptyCollectorSelection,
    InvalidInterfaceFilter,
    InvalidCollectorTimeout,
    InvalidCommandTimeout,
    CommandTimeoutExceedsCollectorTimeout,
    InvalidCommandOutputLimit,
}

impl fmt::Display for RequestValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyCollectorSelection => "collector selection cannot be empty",
            Self::InvalidInterfaceFilter => {
                "interface filter must be a valid Linux interface name (1–15 bytes)"
            }
            Self::InvalidCollectorTimeout => "collector timeout is outside the allowed range",
            Self::InvalidCommandTimeout => "command timeout is outside the allowed range",
            Self::CommandTimeoutExceedsCollectorTimeout => {
                "command timeout cannot exceed the collector timeout"
            }
            Self::InvalidCommandOutputLimit => {
                "maximum command output size is outside the allowed range"
            }
        };

        formatter.write_str(message)
    }
}

impl std::error::Error for RequestValidationError {}
