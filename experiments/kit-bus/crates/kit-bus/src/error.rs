use std::fmt;

use prost::Message;

use crate::proto::{self, Code};

/// Why a bus call failed. Carried across the bus as [`proto::Error`].
#[derive(Debug, Clone, PartialEq)]
pub struct BusError {
    pub code: Code,
    pub message: String,
    pub retryable: bool,
    pub upstream: Option<proto::Upstream>,
}

impl BusError {
    fn new(code: Code, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
            upstream: None,
        }
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(Code::InvalidArgument, message, false)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(Code::NotFound, message, false)
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(Code::PermissionDenied, message, false)
    }

    pub fn failed_precondition(message: impl Into<String>) -> Self {
        Self::new(Code::FailedPrecondition, message, false)
    }

    pub fn deadline_exceeded(message: impl Into<String>) -> Self {
        Self::new(Code::DeadlineExceeded, message, true)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(Code::Unavailable, message, true)
    }

    pub fn unimplemented(message: impl Into<String>) -> Self {
        Self::new(Code::Unimplemented, message, false)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(Code::Internal, message, false)
    }

    /// A remote dependency failed. Retryable when it did not answer or
    /// answered with a 5xx.
    pub fn upstream(dependency: &str, http_status: u32, attempts: u32) -> Self {
        Self {
            code: Code::Upstream,
            message: format!("{dependency} failed with status {http_status}"),
            retryable: http_status == 0 || http_status >= 500,
            upstream: Some(proto::Upstream {
                dependency: dependency.to_owned(),
                http_status,
                attempts,
            }),
        }
    }
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str_name(), self.message)
    }
}

impl std::error::Error for BusError {}

impl From<BusError> for proto::Error {
    fn from(error: BusError) -> Self {
        Self {
            code: error.code as i32,
            message: error.message,
            retryable: error.retryable,
            upstream: error.upstream,
        }
    }
}

impl From<proto::Error> for BusError {
    fn from(error: proto::Error) -> Self {
        Self {
            code: Code::try_from(error.code).unwrap_or(Code::Unspecified),
            message: error.message,
            retryable: error.retryable,
            upstream: error.upstream,
        }
    }
}

pub fn encode<M: Message>(message: &M) -> Vec<u8> {
    message.encode_to_vec()
}

pub fn decode<M: Message + Default>(payload: &[u8]) -> Result<M, BusError> {
    M::decode(payload).map_err(|error| {
        BusError::invalid_argument(format!("malformed payload: {error}"))
    })
}
