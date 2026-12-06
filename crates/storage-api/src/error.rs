//! Unified error types for cloud and object storage operations.

use thiserror::Error;

use crate::model::Entry;

/// Unified error returned by storage providers, OAuth and credential stores.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("ambiguous path `{path}`: {} matching entries found; specify an entry id", candidates.len())]
    AmbiguousPath {
        path: String,
        candidates: Vec<Entry>,
    },

    #[error("operation not supported by this provider: {0}")]
    Unsupported(String),

    #[error("authentication failed: {0}")]
    Unauthorized(String),

    #[error("access denied by storage provider: {0}")]
    Forbidden(String),

    #[error("rate limited by storage provider: {message}")]
    RateLimited {
        message: String,
        retry_after_secs: Option<u64>,
    },

    #[error("storage quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("content exceeds size limit of {limit} bytes")]
    TooLarge { limit: u64, actual: Option<u64> },

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("credentials error: {0}")]
    Credentials(String),

    #[error("OAuth error: {0}")]
    OAuth(String),

    #[error("network/transport error: {0}")]
    Transport(String),

    #[error("storage provider error: {0}")]
    Provider(String),
}
