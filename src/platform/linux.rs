use super::*;
use super::process::run_bounded_command;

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
pub(super) fn io_error(operation: &'static str, path: &str, error: io::Error) -> PlatformError {
    PlatformError::Io {
        operation,
        path: path.to_owned(),
        message: error.to_string(),
    }
}
