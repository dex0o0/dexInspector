use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub interfaces: Vec<NetworkInterface>,
    pub routes: Vec<Route>,
    pub policy_rules: Vec<PolicyRule>,
    pub network_services: NetworkServices,
    pub dns_ownership: DnsOwnership,
    pub dns: DnsConfig,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub index: Option<u32>,
    pub mac_address: Option<String>,
    pub mtu: Option<u32>,
    pub oper_state: Option<String>,
    pub carrier: Option<bool>,
    pub addresses: Vec<InterfaceAddress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    pub family: String,
    pub local: String,
    pub prefix_len: u8,
    pub scope: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub family: String,
    pub destination: String,
    pub gateway: Option<String>,
    pub device: Option<String>,
    pub protocol: Option<String>,
    pub scope: Option<String>,
    pub table: Option<String>,
    pub metric: Option<u64>,
    pub route_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub family: String,
    pub priority: Option<u32>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub fwmark: Option<String>,
    pub fwmask: Option<String>,
    pub input_interface: Option<String>,
    pub output_interface: Option<String>,
    pub uid_start: Option<u32>,
    pub uid_end: Option<u32>,
    pub ip_protocol: Option<String>,
    pub table: Option<String>,
    pub action: Option<String>,
    pub goto: Option<u32>,
    pub suppress_prefixlen: Option<u32>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteLookupStatus {
    Resolved,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLookup {
    pub schema_version: u32,
    pub queried_destination: String,
    pub status: RouteLookupStatus,
    pub error: Option<String>,
    pub resolved_destination: Option<String>,
    pub gateway: Option<String>,
    pub device: Option<String>,
    pub preferred_source: Option<String>,
    pub table: Option<String>,
    pub route_type: Option<String>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnitStatus {
    pub unit: String,
    pub load_state: Option<String>,
    pub active_state: Option<String>,
    pub sub_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkServices {
    pub service_manager: String,
    pub network_managers: Vec<SystemdUnitStatus>,
    pub routing_helpers: Vec<SystemdUnitStatus>,
    pub resolver_services: Vec<SystemdUnitStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsOwnership {
    pub resolver_file: String,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub resolved_target: Option<String>,
    pub owner_hint: Option<String>,
    pub confidence: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub source: String,
    pub nameservers: Vec<String>,
    pub search_domains: Vec<String>,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub component: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    Warning,
}

/// A rule-based observation derived from a collected network snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier for consumers that want to handle specific rules.
    pub code: String,
    pub severity: FindingSeverity,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<String>,
    pub recommendation: String,
}

/// Finding severity is intentionally conservative until rules have broader
/// cross-distribution validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Warning,
}
