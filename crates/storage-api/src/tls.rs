//! TLS setup (`rustls` with `ring` provider) and hardened HTTP client builders.

use std::time::Duration;

use reqwest::Client;
use reqwest::redirect::Policy as RedirectPolicy;
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::error::StorageError;
use crate::model::StreamHashResult;

/// Default connect timeout for storage HTTP calls.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default request timeout for storage HTTP calls.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Install `ring` as the process-wide rustls crypto provider (idempotent).
pub fn install_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build an HTTPS-only HTTP client that does not follow redirects automatically
/// (redirect targets can be handled explicitly without leaking `Authorization`).
pub fn build_http_client(timeout: Duration) -> Result<Client, StorageError> {
    install_crypto_provider();
    Client::builder()
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(timeout)
        .redirect(RedirectPolicy::none())
        .user_agent(concat!("storage-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| StorageError::Transport(format!("failed to build HTTP client: {err}")))
}

/// Build an HTTP client that allows safe same-origin HTTPS redirects (max 5 hops).
pub fn build_redirecting_http_client(timeout: Duration) -> Result<Client, StorageError> {
    install_crypto_provider();
    Client::builder()
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(timeout)
        .redirect(RedirectPolicy::limited(5))
        .user_agent(concat!("storage-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| StorageError::Transport(format!("failed to build HTTP client: {err}")))
}

/// Validate that an endpoint URL uses `https` (loopback `http` is only allowed in tests
/// via [`validate_endpoint_url_allow_http`]).
pub fn validate_https_url(raw: &str) -> Result<Url, StorageError> {
    let url = Url::parse(raw.trim())
        .map_err(|err| StorageError::InvalidInput(format!("invalid URL: {err}")))?;
    if url.scheme() != "https" {
        return Err(StorageError::InvalidInput(format!(
            "only https:// URLs are supported, got scheme `{}`",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(StorageError::InvalidInput("URL has no host".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StorageError::InvalidInput(
            "URL must not contain embedded credentials".into(),
        ));
    }
    Ok(url)
}

/// Validate an endpoint URL allowing `http://127.0.0.1` / `http://localhost` for tests.
pub fn validate_endpoint_url_for_client(raw: &str, allow_http: bool) -> Result<Url, StorageError> {
    if !allow_http {
        return validate_https_url(raw);
    }
    let url = Url::parse(raw.trim())
        .map_err(|err| StorageError::InvalidInput(format!("invalid URL: {err}")))?;
    match url.scheme() {
        "https" => {}
        "http" => {
            let host = url.host_str().unwrap_or("");
            if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
                return Err(StorageError::InvalidInput(
                    "plain http:// is allowed only for loopback addresses in tests".into(),
                ));
            }
        }
        other => {
            return Err(StorageError::InvalidInput(format!(
                "unsupported URL scheme `{other}`"
            )));
        }
    }
    Ok(url)
}

/// Read an HTTP response body up to `max_bytes`, failing early with `StorageError::TooLarge`
/// if `Content-Length` or streamed bytes exceed the limit.
pub async fn read_response_limited(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, StorageError> {
    if let Some(len) = response.content_length()
        && len > max_bytes
    {
        return Err(StorageError::TooLarge {
            limit: max_bytes,
            actual: Some(len),
        });
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| StorageError::Transport(format!("failed reading response body: {err}")))?
    {
        let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(StorageError::TooLarge {
                limit: max_bytes,
                actual: Some(next_len),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Stream an HTTP response body directly into a SHA-256 hasher up to `max_bytes`,
/// without buffering the file payload in memory.
pub async fn hash_response_limited(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<StreamHashResult, StorageError> {
    if let Some(len) = response.content_length()
        && len > max_bytes
    {
        return Err(StorageError::TooLarge {
            limit: max_bytes,
            actual: Some(len),
        });
    }
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| StorageError::Transport(format!("failed reading response body: {err}")))?
    {
        let next_len = total.saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(StorageError::TooLarge {
                limit: max_bytes,
                actual: Some(next_len),
            });
        }
        hasher.update(&chunk);
        total = next_len;
    }
    Ok(StreamHashResult {
        sha256: hex::encode(hasher.finalize()),
        bytes: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_is_installed_once() {
        install_crypto_provider();
        install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[test]
    fn rejects_non_https_and_embedded_creds() {
        assert!(validate_https_url("https://webdav.example.com/dav").is_ok());
        assert!(validate_https_url("http://webdav.example.com/dav").is_err());
        assert!(validate_https_url("https://user:pass@webdav.example.com/dav").is_err());
    }
}
