use super::{CollectorId, RequestValidationError};
use std::fmt;

/// Fatal errors that prevent a usable inspection result from being produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionError {
    InvalidRequest(RequestValidationError),
    PlatformUnavailable {
        platform: String,
        reason: String,
    },
    RequiredCollectorFailed {
        collector: CollectorId,
        message: String,
    },
    Internal {
        message: String,
    },
}

impl fmt::Display for InspectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(error) => write!(formatter, "invalid inspection request: {error}"),
            Self::PlatformUnavailable { platform, reason } => {
                write!(formatter, "platform '{platform}' is unavailable: {reason}")
            }
            Self::RequiredCollectorFailed { collector, message } => {
                write!(
                    formatter,
                    "required collector '{collector}' failed: {message}"
                )
            }
            Self::Internal { message } => write!(formatter, "inspection failed: {message}"),
        }
    }
}

impl std::error::Error for InspectionError {}
