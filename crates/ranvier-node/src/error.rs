//! One error type for the node.
//!
//! The roles are small and compose often, so a single enum keeps signatures
//! readable while still letting a caller distinguish the cases that change its
//! behaviour: a conflict is not a stale manifest, and an integrity failure is not
//! a transport timeout. `kind` returns that classification for the HTTP layer and
//! the CLI.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Validation,
    Integrity,
    Conflict,
    Stale,
    NotFound,
    Execution,
    Transport,
    Subtensor,
    Key,
    Io,
    Coordinator,
}

impl ErrorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorKind::Validation => "validation",
            ErrorKind::Integrity => "integrity",
            ErrorKind::Conflict => "conflict",
            ErrorKind::Stale => "stale",
            ErrorKind::NotFound => "not_found",
            ErrorKind::Execution => "execution",
            ErrorKind::Transport => "transport",
            ErrorKind::Subtensor => "subtensor",
            ErrorKind::Key => "key",
            ErrorKind::Io => "io",
            ErrorKind::Coordinator => "coordinator",
        }
    }

    /// The HTTP status a role should answer with.
    pub fn http_status(&self) -> u16 {
        match self {
            ErrorKind::Validation => 400,
            ErrorKind::Integrity => 422,
            ErrorKind::Conflict => 409,
            ErrorKind::Stale => 409,
            ErrorKind::NotFound => 404,
            ErrorKind::Execution => 422,
            ErrorKind::Transport => 502,
            ErrorKind::Subtensor => 502,
            ErrorKind::Key => 401,
            ErrorKind::Io => 500,
            ErrorKind::Coordinator => 409,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, message)
    }

    pub fn integrity(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Integrity, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, message)
    }

    pub fn stale(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Stale, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    pub fn execution(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Execution, message)
    }

    pub fn transport(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Transport, message)
    }

    pub fn subtensor(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Subtensor, message)
    }

    pub fn key(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Key, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Io, message)
    }

    pub fn coordinator(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Coordinator, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::io(error.to_string())
    }
}

impl From<ranvier_core::models::ModelError> for Error {
    fn from(error: ranvier_core::models::ModelError) -> Self {
        Error::validation(error.message)
    }
}

impl From<ranvier_core::executor::ExecError> for Error {
    fn from(error: ranvier_core::executor::ExecError) -> Self {
        Error::execution(error.message)
    }
}

impl From<ranvier_core::json::JsonError> for Error {
    fn from(error: ranvier_core::json::JsonError) -> Self {
        Error::validation(format!("json: {}", error))
    }
}

impl From<crate::keys::KeyError> for Error {
    fn from(error: crate::keys::KeyError) -> Self {
        Error::key(error.message)
    }
}

impl From<crate::scale::DecodeError> for Error {
    fn from(error: crate::scale::DecodeError) -> Self {
        Error::validation(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
