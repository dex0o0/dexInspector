//! Narrow Linux platform boundary used by independent collectors.
//!
//! Collectors receive typed, allowlisted commands and filesystem operations;
//! frontend input is never interpreted as an executable or shell fragment.

use crate::api::{CancellationToken, RouteQuery};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceUnit {
    NetworkManager,
    SystemdNetworkd,
    Connman,
    Dhcpcd,
    Netctl,
    Wicked,
    IntermuxWatch,
    SystemdResolved,
    Dnsmasq,
    Unbound,
    Named,
    KnotResolver,
    DnscryptProxy,
    Stubby,
}

impl ServiceUnit {
    pub(crate) const NETWORK_MANAGERS: [Self; 6] = [
        Self::NetworkManager,
        Self::SystemdNetworkd,
        Self::Connman,
        Self::Dhcpcd,
        Self::Netctl,
        Self::Wicked,
    ];

    pub(crate) const ROUTING_HELPERS: [Self; 1] = [Self::IntermuxWatch];

    pub(crate) const RESOLVERS: [Self; 7] = [
        Self::SystemdResolved,
        Self::Dnsmasq,
        Self::Unbound,
        Self::Named,
        Self::KnotResolver,
        Self::DnscryptProxy,
        Self::Stubby,
    ];

    pub(crate) const fn unit_name(self) -> &'static str {
        match self {
            Self::NetworkManager => "NetworkManager.service",
            Self::SystemdNetworkd => "systemd-networkd.service",
            Self::Connman => "connman.service",
            Self::Dhcpcd => "dhcpcd.service",
            Self::Netctl => "netctl.service",
            Self::Wicked => "wicked.service",
            Self::IntermuxWatch => "intermux-watch.service",
            Self::SystemdResolved => "systemd-resolved.service",
            Self::Dnsmasq => "dnsmasq.service",
            Self::Unbound => "unbound.service",
            Self::Named => "named.service",
            Self::KnotResolver => "knot-resolver.service",
            Self::DnscryptProxy => "dnscrypt-proxy.service",
            Self::Stubby => "stubby.service",
        }
    }
}

/// Closed set of platform commands. No caller-supplied executable or raw args.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlatformCommand {
    IpAddressShow,
    IpRouteShow(AddressFamily),
    IpRuleShow(AddressFamily),
    IpRouteGet(RouteQuery),
    SystemdShow(ServiceUnit),
}

impl PlatformCommand {
    fn argv(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::IpAddressShow => ("ip", vec!["-j".into(), "address".into(), "show".into()]),
            Self::IpRouteShow(family) => (
                "ip",
                vec![
                    "-j".into(),
                    family_flag(*family).into(),
                    "route".into(),
                    "show".into(),
                    "table".into(),
                    "all".into(),
                ],
            ),
            Self::IpRuleShow(family) => (
                "ip",
                vec![
                    "-j".into(),
                    family_flag(*family).into(),
                    "rule".into(),
                    "show".into(),
                ],
            ),
            Self::IpRouteGet(query) => {
                let mut args = vec![
                    "-j".into(),
                    if query.destination.is_ipv4() {
                        "-4"
                    } else {
                        "-6"
                    }
                    .into(),
                    "route".into(),
                    "get".into(),
                    query.destination.to_string(),
                ];

                if let Some(source) = query.source {
                    args.extend(["from".into(), source.to_string()]);
                }
                if let Some(interface) = &query.input_interface {
                    args.extend(["iif".into(), interface.clone()]);
                }
                if let Some(interface) = &query.output_interface {
                    args.extend(["oif".into(), interface.clone()]);
                }
                if let Some(mark) = query.fwmark {
                    args.extend(["mark".into(), mark.to_string()]);
                }
                if let Some(uid) = query.uid {
                    args.extend(["uid".into(), uid.to_string()]);
                }

                ("ip", args)
            }
            Self::SystemdShow(unit) => (
                "systemctl",
                vec![
                    "show".into(),
                    "--no-pager".into(),
                    "--property=LoadState,ActiveState,SubState".into(),
                    unit.unit_name().into(),
                ],
            ),
        }
    }
}

const fn family_flag(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "-4",
        AddressFamily::Ipv6 => "-6",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandOutput {
    pub stdout: String,
}

/// Errors preserve the distinction needed for useful partial-collection reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlatformError {
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
    CommandNotFound {
        program: String,
    },
    PermissionDenied {
        program: String,
        message: String,
    },
    TimedOut {
        program: String,
        timeout_ms: u64,
    },
    Cancelled {
        program: String,
    },
    OutputLimitExceeded {
        program: String,
        limit_bytes: usize,
    },
    CommandFailed {
        program: String,
        args: Vec<String>,
        status: Option<i32>,
        stderr: String,
    },
    InvalidUtf8 {
        program: String,
    },
    WorkerFailed {
        program: String,
    },
}

impl PlatformError {
    pub(crate) fn stable_code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "PLATFORM_IO",
            Self::CommandNotFound { .. } => "COMMAND_NOT_FOUND",
            Self::PermissionDenied { .. } => "PERMISSION_DENIED",
            Self::TimedOut { .. } => "COMMAND_TIMEOUT",
            Self::Cancelled { .. } => "OPERATION_CANCELLED",
            Self::OutputLimitExceeded { .. } => "OUTPUT_LIMIT_EXCEEDED",
            Self::CommandFailed { .. } => "COMMAND_FAILED",
            Self::InvalidUtf8 { .. } => "INVALID_COMMAND_OUTPUT",
            Self::WorkerFailed { .. } => "COMMAND_WORKER_FAILED",
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled { .. })
    }

    pub(crate) fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Io { .. } | Self::CommandNotFound { .. } | Self::PermissionDenied { .. }
        )
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                message,
            } => {
                write!(formatter, "could not {operation} '{path}': {message}")
            }
            Self::CommandNotFound { program } => {
                write!(formatter, "required command '{program}' was not found")
            }
            Self::PermissionDenied { program, message } => {
                write!(
                    formatter,
                    "permission denied while running '{program}': {message}"
                )
            }
            Self::TimedOut {
                program,
                timeout_ms,
            } => {
                write!(
                    formatter,
                    "'{program}' exceeded its {timeout_ms} ms timeout"
                )
            }
            Self::Cancelled { program } => write!(formatter, "'{program}' was cancelled"),
            Self::OutputLimitExceeded {
                program,
                limit_bytes,
            } => {
                write!(
                    formatter,
                    "'{program}' exceeded the {limit_bytes}-byte output limit"
                )
            }
            Self::CommandFailed {
                program,
                args,
                status,
                stderr,
            } => {
                write!(formatter, "'{program} {}' failed", args.join(" "))?;
                if let Some(status) = status {
                    write!(formatter, " with exit status {status}")?;
                }
                if !stderr.is_empty() {
                    write!(formatter, ": {stderr}")?;
                }
                Ok(())
            }
            Self::InvalidUtf8 { program } => {
                write!(formatter, "'{program}' returned non-UTF-8 output")
            }
            Self::WorkerFailed { program } => {
                write!(formatter, "output reader for '{program}' failed")
            }
        }
    }
}

impl std::error::Error for PlatformError {}

/// Internal ports implemented by Linux and by deterministic test doubles.
pub(crate) trait Platform: Send + Sync {
    fn read_dir_names(&self, path: &str) -> Result<Vec<String>, PlatformError>;
    fn read_text(&self, path: &str) -> Result<Option<String>, PlatformError>;
    fn read_link(&self, path: &str) -> Result<Option<PathBuf>, PlatformError>;
    fn canonicalize(&self, path: &str) -> Result<Option<PathBuf>, PlatformError>;
    fn path_exists(&self, path: &str) -> bool;
    fn run_command(
        &self,
        command: PlatformCommand,
        timeout: Duration,
        max_output_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<CommandOutput, PlatformError>;
    fn unix_time_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub(crate) struct LinuxPlatform;

mod linux;
mod process;

pub(super) use linux::io_error;
pub(super) use process::{join_reader, read_limited, run_bounded_command};

#[cfg(test)]
#[path = "../../tests/unit/platform.rs"]
mod tests;
