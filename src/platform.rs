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

impl Platform for LinuxPlatform {
    fn read_dir_names(&self, path: &str) -> Result<Vec<String>, PlatformError> {
        let entries =
            fs::read_dir(path).map_err(|error| io_error("read directory", path, error))?;
        let mut names = Vec::new();

        for entry in entries {
            let entry = entry.map_err(|error| io_error("read directory entry in", path, error))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }

        names.sort();
        Ok(names)
    }

    fn read_text(&self, path: &str) -> Result<Option<String>, PlatformError> {
        match fs::read_to_string(path) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_error("read", path, error)),
        }
    }

    fn read_link(&self, path: &str) -> Result<Option<PathBuf>, PlatformError> {
        match fs::read_link(path) {
            Ok(value) => Ok(Some(value)),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) =>
            {
                // A missing path or an existing non-symlink is not an I/O failure.
                Ok(None)
            }
            Err(error) => Err(io_error("read symlink", path, error)),
        }
    }

    fn canonicalize(&self, path: &str) -> Result<Option<PathBuf>, PlatformError> {
        match fs::canonicalize(path) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_error("resolve", path, error)),
        }
    }

    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn run_command(
        &self,
        command: PlatformCommand,
        timeout: Duration,
        max_output_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<CommandOutput, PlatformError> {
        run_bounded_command(command, timeout, max_output_bytes, cancellation)
    }

    fn unix_time_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or_default()
    }
}

fn io_error(operation: &'static str, path: &str, error: io::Error) -> PlatformError {
    PlatformError::Io {
        operation,
        path: path.to_owned(),
        message: error.to_string(),
    }
}

fn read_limited<R: Read + Send + 'static>(
    reader: R,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        reader
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            overflow.store(true, Ordering::Release);
        }
        Ok(bytes)
    })
}

fn join_reader(
    reader: JoinHandle<io::Result<Vec<u8>>>,
    program: &str,
) -> Result<Vec<u8>, PlatformError> {
    reader
        .join()
        .map_err(|_| PlatformError::WorkerFailed {
            program: program.to_owned(),
        })?
        .map_err(|error| PlatformError::Io {
            operation: "read command output",
            path: program.to_owned(),
            message: error.to_string(),
        })
}

fn run_bounded_command(
    request: PlatformCommand,
    timeout: Duration,
    max_output_bytes: usize,
    cancellation: &CancellationToken,
) -> Result<CommandOutput, PlatformError> {
    let (program, args) = request.argv();
    if cancellation.is_cancelled() {
        return Err(PlatformError::Cancelled {
            program: program.to_owned(),
        });
    }

    let mut child = Command::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => PlatformError::CommandNotFound {
                program: program.to_owned(),
            },
            io::ErrorKind::PermissionDenied => PlatformError::PermissionDenied {
                program: program.to_owned(),
                message: error.to_string(),
            },
            _ => PlatformError::Io {
                operation: "spawn command",
                path: program.to_owned(),
                message: error.to_string(),
            },
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PlatformError::WorkerFailed {
            program: program.to_owned(),
        })?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| PlatformError::WorkerFailed {
            program: program.to_owned(),
        })?;
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_reader = read_limited(stdout, max_output_bytes, Arc::clone(&overflow));
    let stderr_reader = read_limited(stderr, max_output_bytes, Arc::clone(&overflow));
    let started = Instant::now();

    let status = loop {
        let failure = if cancellation.is_cancelled() {
            Some(PlatformError::Cancelled {
                program: program.to_owned(),
            })
        } else if overflow.load(Ordering::Acquire) {
            Some(PlatformError::OutputLimitExceeded {
                program: program.to_owned(),
                limit_bytes: max_output_bytes,
            })
        } else if started.elapsed() >= timeout {
            Some(PlatformError::TimedOut {
                program: program.to_owned(),
                timeout_ms: timeout.as_millis().min(u64::MAX as u128) as u64,
            })
        } else {
            None
        };

        if let Some(error) = failure {
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_reader(stdout_reader, program);
            let _ = join_reader(stderr_reader, program);
            return Err(error);
        }

        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_reader(stdout_reader, program);
                let _ = join_reader(stderr_reader, program);
                return Err(PlatformError::Io {
                    operation: "wait for command",
                    path: program.to_owned(),
                    message: error.to_string(),
                });
            }
        }
    };

    let stdout = join_reader(stdout_reader, program)?;
    let stderr = join_reader(stderr_reader, program)?;

    if overflow.load(Ordering::Acquire) {
        return Err(PlatformError::OutputLimitExceeded {
            program: program.to_owned(),
            limit_bytes: max_output_bytes,
        });
    }

    let stdout = String::from_utf8(stdout).map_err(|_| PlatformError::InvalidUtf8 {
        program: program.to_owned(),
    })?;
    let stderr = String::from_utf8_lossy(&stderr).trim().to_owned();

    if !status.success() {
        return Err(PlatformError::CommandFailed {
            program: program.to_owned(),
            args,
            status: status.code(),
            stderr,
        });
    }

    Ok(CommandOutput { stdout })
}

#[cfg(test)]
mod tests {
    use super::{AddressFamily, LinuxPlatform, Platform, PlatformCommand, ServiceUnit};
    use crate::api::RouteQuery;
    use std::fs;
    use std::net::IpAddr;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dex-inspector-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn typed_commands_map_to_fixed_program_and_arguments() {
        let (program, args) = PlatformCommand::IpRouteShow(AddressFamily::Ipv6).argv();
        assert_eq!(program, "ip");
        assert_eq!(args, ["-j", "-6", "route", "show", "table", "all"]);

        let (program, args) = PlatformCommand::SystemdShow(ServiceUnit::IntermuxWatch).argv();
        assert_eq!(program, "systemctl");
        assert_eq!(
            args.last().map(String::as_str),
            Some("intermux-watch.service")
        );
    }

    #[test]
    fn route_destination_is_typed_and_family_checked() {
        let destination: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let (program, args) = PlatformCommand::IpRouteGet(RouteQuery::new(destination)).argv();
        assert_eq!(program, "ip");
        assert_eq!(args[1], "-6");
        assert_eq!(args[4], "2001:db8::1");
    }

    #[test]
    fn route_query_selectors_map_to_fixed_iproute2_arguments() {
        let query = RouteQuery {
            source: Some("192.0.2.10".parse().unwrap()),
            uid: Some(1000),
            fwmark: Some(66),
            input_interface: Some("eth0".into()),
            output_interface: Some("wg0".into()),
            ..RouteQuery::new("8.8.8.8".parse().unwrap())
        };
        let (program, args) = PlatformCommand::IpRouteGet(query).argv();

        assert_eq!(program, "ip");
        assert_eq!(
            args,
            [
                "-j",
                "-4",
                "route",
                "get",
                "8.8.8.8",
                "from",
                "192.0.2.10",
                "iif",
                "eth0",
                "oif",
                "wg0",
                "mark",
                "66",
                "uid",
                "1000"
            ]
        );
    }

    #[test]
    fn output_reader_detects_limit_exceeded_without_unbounded_capture() {
        use super::read_limited;
        use std::io::Cursor;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let overflow = Arc::new(AtomicBool::new(false));
        let reader = read_limited(
            Cursor::new(b"0123456789".to_vec()),
            4,
            Arc::clone(&overflow),
        );
        let captured = reader.join().unwrap().unwrap();

        assert_eq!(captured.len(), 5);
        assert!(overflow.load(Ordering::Acquire));
    }

    #[test]
    fn cancelled_command_is_rejected_before_process_spawn() {
        use super::{run_bounded_command, PlatformError};
        use crate::api::CancellationToken;
        use std::time::Duration;

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = run_bounded_command(
            PlatformCommand::IpAddressShow,
            Duration::from_secs(1),
            1024,
            &cancellation,
        )
        .unwrap_err();

        assert!(matches!(error, PlatformError::Cancelled { .. }));
    }

    #[test]
    fn read_link_treats_regular_files_as_non_symlinks() {
        let path = unique_temp_path("resolver-file");
        fs::write(&path, "nameserver 192.0.2.1\\n").unwrap();

        let result = LinuxPlatform.read_link(path.to_str().unwrap()).unwrap();

        assert_eq!(result, None);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn read_link_preserves_symlink_targets() {
        let target = unique_temp_path("resolver-target");
        let link = unique_temp_path("resolver-link");
        fs::write(&target, "nameserver 192.0.2.1\\n").unwrap();
        symlink(&target, &link).unwrap();

        let result = LinuxPlatform.read_link(link.to_str().unwrap()).unwrap();

        assert_eq!(result, Some(target.clone()));
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();
    }
}
