//! HMAC-SHA256 signed opaque pagination cursors scoped to a target folder.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::ToolError;

type HmacSha256 = Hmac<Sha256>;

/// Data embedded inside an opaque pagination cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorPayload {
    /// Canonical target identifier (`path:/Work` or `id:folder-1`) preventing cross-folder replay.
    pub scope: String,
    /// Underlying provider pagination token.
    pub provider_cursor: String,
}

/// Encodes and verifies HMAC-SHA256 signed pagination cursors.
#[derive(Clone)]
pub struct CursorCodec {
    key: [u8; 32],
}

impl std::fmt::Debug for CursorCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CursorCodec")
            .field("key", &"[redacted]")
            .finish()
    }
}

impl Default for CursorCodec {
    fn default() -> Self {
        Self::random()
    }
}

impl CursorCodec {
    /// Generate a fresh random per-process HMAC key.
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        rand::fill(&mut key);
        Self { key }
    }

    /// Construct a codec from an explicit 32-byte key (useful for deterministic tests or persistence).
    pub const fn from_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Sign and encode `payload` into an opaque URL-safe string.
    pub fn encode(&self, payload: &CursorPayload) -> Result<String, ToolError> {
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| ToolError::new(format!("encode cursor: {e}")))?;
        let mut mac = HmacSha256::new_from_slice(&self.key)
            .map_err(|_| ToolError::new("cursor signing key error"))?;
        mac.update(&bytes);
        let tag = mac.finalize().into_bytes();
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&bytes),
            URL_SAFE_NO_PAD.encode(tag)
        ))
    }

    /// Verify signature, decode payload, and verify it belongs to `expected_scope`.
    pub fn decode(&self, token: &str, expected_scope: &str) -> Result<CursorPayload, ToolError> {
        let (encoded_body, encoded_tag) = token
            .split_once('.')
            .ok_or_else(|| ToolError::new("invalid pagination cursor"))?;
        if encoded_tag.contains('.') {
            return Err(ToolError::new("invalid pagination cursor"));
        }
        let body = URL_SAFE_NO_PAD
            .decode(encoded_body)
            .map_err(|_| ToolError::new("invalid pagination cursor"))?;
        let tag = URL_SAFE_NO_PAD
            .decode(encoded_tag)
            .map_err(|_| ToolError::new("invalid pagination cursor"))?;

        let mut mac = HmacSha256::new_from_slice(&self.key)
            .map_err(|_| ToolError::new("cursor verification key error"))?;
        mac.update(&body);
        mac.verify_slice(&tag)
            .map_err(|_| ToolError::new("invalid or expired pagination cursor"))?;

        let payload: CursorPayload = serde_json::from_slice(&body)
            .map_err(|_| ToolError::new("invalid pagination cursor"))?;
        if payload.scope != expected_scope {
            return Err(ToolError::new(
                "pagination cursor does not match the requested folder",
            ));
        }
        Ok(payload)
    }
}
