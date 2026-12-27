use super::*;

pub(super) fn read_limited<R: Read + Send + 'static>(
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

pub(super) fn join_reader(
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

pub(super) fn run_bounded_command(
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
