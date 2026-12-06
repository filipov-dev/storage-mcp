//! Tool-facing errors with neutral denial messages and automatic secret redaction.

use storage_api::StorageError;
use storage_api::redact::redact_text;

/// Neutral message returned for both nonexistent and policy-denied nodes so existence is never leaked.
pub const NOT_FOUND_OR_ACCESSIBLE: &str = "not found or not accessible";

/// Error returned from an MCP tool handler (mapped to `CallToolResult::error`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ToolError {
    message: String,
}

impl ToolError {
    /// Create a tool error, redacting any credential patterns from `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: redact_text(&message.into(), &[]),
        }
    }

    /// Neutral error for both missing and policy-denied nodes.
    pub fn not_found_or_denied() -> Self {
        Self {
            message: NOT_FOUND_OR_ACCESSIBLE.to_owned(),
        }
    }

    /// Human-readable error message safe to return to the MCP client.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Convert a [`StorageError`] into a safe, redacted [`ToolError`].
    pub fn from_storage(err: StorageError) -> Self {
        match err {
            StorageError::NotFound(_) | StorageError::Forbidden(_) => Self::not_found_or_denied(),
            StorageError::AlreadyExists(msg) => Self::new(format!("already exists: {msg}")),
            StorageError::AmbiguousPath { path, .. } => Self::new(format!(
                "ambiguous path `{path}`: multiple entries match; specify an entry `id`"
            )),
            StorageError::Unsupported(msg) => {
                Self::new(format!("operation not supported by this provider: {msg}"))
            }
            StorageError::Unauthorized(msg) => Self::new(format!(
                "authentication failed: {msg}. Check credentials in `storage-mcp ui`."
            )),
            StorageError::RateLimited {
                message,
                retry_after_secs,
            } => match retry_after_secs {
                Some(secs) => Self::new(format!(
                    "rate limited by storage provider ({message}); retry after {secs}s"
                )),
                None => Self::new(format!("rate limited by storage provider: {message}")),
            },
            StorageError::QuotaExceeded(msg) => Self::new(format!("storage quota exceeded: {msg}")),
            StorageError::TooLarge { limit, actual } => match actual {
                Some(size) => Self::new(format!(
                    "content size ({size} bytes) exceeds limit of {limit} bytes"
                )),
                None => Self::new(format!("content exceeds limit of {limit} bytes")),
            },
            StorageError::InvalidInput(msg) => Self::new(format!("invalid input: {msg}")),
            StorageError::Credentials(msg) => Self::new(format!(
                "credentials error: {msg}. Check profile setup in `storage-mcp ui`."
            )),
            StorageError::OAuth(msg) => Self::new(format!(
                "OAuth error: {msg}. Re-authorize the profile in `storage-mcp ui`."
            )),
            StorageError::Transport(msg) => Self::new(format!("network error: {msg}")),
            StorageError::Provider(msg) => Self::new(format!("storage provider error: {msg}")),
        }
    }
}
