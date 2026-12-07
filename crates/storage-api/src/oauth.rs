//! OAuth 2.0 Authorization Code + PKCE flow and token refresh manager for
//! Yandex Disk, Google Drive and OneDrive Personal (`consumers`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;

use crate::config::{OAuthScopeMode, ProviderKind, StorageAccountConfig};
use crate::credentials::{CredentialStore, SecretKind, SecretString};
use crate::error::StorageError;
use crate::redact::redact_text;
use crate::tls::{DEFAULT_REQUEST_TIMEOUT, build_http_client};

/// Yandex OAuth authorization endpoint.
pub const YANDEX_AUTHORIZE_URL: &str = "https://oauth.yandex.ru/authorize";
/// Yandex OAuth token endpoint.
pub const YANDEX_TOKEN_URL: &str = "https://oauth.yandex.ru/token";
/// Yandex OAuth built-in verification-code redirect URI (displays the code in the browser).
pub const YANDEX_VERIFICATION_CODE_URI: &str = "https://oauth.yandex.ru/verification_code";
/// Fixed local callback port for Yandex OAuth when loopback redirect is used.
pub const YANDEX_CALLBACK_PORT: u16 = 8765;

/// Google OAuth authorization endpoint.
pub const GOOGLE_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
/// Google OAuth token endpoint.
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Microsoft identity platform endpoints for personal Microsoft accounts (`consumers`).
pub const ONEDRIVE_AUTHORIZE_URL: &str =
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize";
pub const ONEDRIVE_TOKEN_URL: &str =
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";

/// Default timeout waiting for browser sign-in callback (5 minutes).
pub const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

/// Refresh an access token slightly before its stated expiry.
const EXPIRY_SKEW: Duration = Duration::from_secs(60);

/// Loopback redirect host exposed to the OAuth provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectHost {
    /// `http://127.0.0.1:<port>` (Google, Yandex).
    Loopback,
    /// `http://localhost:<port>` (Microsoft Entra Public client).
    Localhost,
}

impl RedirectHost {
    pub fn format_uri(self, port: u16) -> String {
        match self {
            Self::Loopback => format!("http://127.0.0.1:{port}"),
            Self::Localhost => format!("http://localhost:{port}"),
        }
    }
}

/// Validate a Microsoft Entra tenant identifier (`consumers`, `common`, `organizations`,
/// tenant GUID, or verified domain name).
pub fn validate_microsoft_tenant(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(StorageError::InvalidInput(
            "invalid Microsoft tenant".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return Err(StorageError::InvalidInput(format!(
            "invalid Microsoft tenant `{trimmed}`: expected consumers, common, organizations, a \
             GUID or domain name"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Static OAuth provider parameters.
#[derive(Debug, Clone)]
pub struct OAuthProviderSpec {
    pub authorize_url: String,
    pub token_url: String,
    pub scope: String,
    pub redirect_host: RedirectHost,
    pub fixed_port: Option<u16>,
    /// When `Some`, the provider supports copy-paste verification-code sign-in
    /// (e.g. `https://oauth.yandex.ru/verification_code`) without binding a local port.
    pub verification_code_uri: Option<String>,
    pub extra_authorize_params: Vec<(String, String)>,
}

impl OAuthProviderSpec {
    /// Build provider OAuth spec from account config.
    pub fn for_account(account: &StorageAccountConfig) -> Result<Self, StorageError> {
        let mode = account.oauth_scope.unwrap_or_default();
        match account.provider {
            ProviderKind::YandexDisk => {
                let scope = match mode {
                    OAuthScopeMode::ReadOnly => "cloud_api:disk.info cloud_api:disk.read",
                    OAuthScopeMode::ReadWrite => {
                        "cloud_api:disk.info cloud_api:disk.read cloud_api:disk.write"
                    }
                };
                Ok(Self {
                    authorize_url: YANDEX_AUTHORIZE_URL.to_owned(),
                    token_url: YANDEX_TOKEN_URL.to_owned(),
                    scope: scope.to_owned(),
                    redirect_host: RedirectHost::Loopback,
                    fixed_port: Some(YANDEX_CALLBACK_PORT),
                    verification_code_uri: Some(YANDEX_VERIFICATION_CODE_URI.to_owned()),
                    extra_authorize_params: vec![("force_confirm".into(), "yes".into())],
                })
            }
            ProviderKind::GoogleDrive => {
                let scope = match mode {
                    OAuthScopeMode::ReadOnly => "https://www.googleapis.com/auth/drive.readonly",
                    OAuthScopeMode::ReadWrite => "https://www.googleapis.com/auth/drive",
                };
                Ok(Self {
                    authorize_url: GOOGLE_AUTHORIZE_URL.to_owned(),
                    token_url: GOOGLE_TOKEN_URL.to_owned(),
                    scope: scope.to_owned(),
                    redirect_host: RedirectHost::Loopback,
                    fixed_port: None,
                    verification_code_uri: None,
                    extra_authorize_params: vec![
                        ("access_type".into(), "offline".into()),
                        ("prompt".into(), "consent".into()),
                    ],
                })
            }
            ProviderKind::OneDrivePersonal => {
                let scope = match mode {
                    OAuthScopeMode::ReadOnly => "Files.Read offline_access",
                    OAuthScopeMode::ReadWrite => "Files.ReadWrite offline_access",
                };
                let tenant = match account
                    .onedrive_tenant
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(t) => validate_microsoft_tenant(t)?,
                    None => "consumers".to_owned(),
                };
                Ok(Self {
                    authorize_url: format!(
                        "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
                    ),
                    token_url: format!(
                        "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
                    ),
                    scope: scope.to_owned(),
                    redirect_host: RedirectHost::Localhost,
                    fixed_port: None,
                    verification_code_uri: None,
                    extra_authorize_params: Vec::new(),
                })
            }
            other => Err(StorageError::InvalidInput(format!(
                "provider `{}` does not use OAuth",
                other.display_name()
            ))),
        }
    }
}

/// PKCE S256 verifier + challenge pair.
#[derive(Debug, Clone)]
pub struct Pkce {
    pub verifier: SecretString,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            verifier: SecretString::new(verifier),
            challenge,
        }
    }
}

/// Generate a random URL-safe CSRF `state` token.
pub fn generate_state() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Loopback HTTP listener waiting for one OAuth authorization callback.
pub struct CallbackListener {
    listener: TcpListener,
    port: u16,
}

impl CallbackListener {
    /// Bind to `127.0.0.1:<port>` (pass `0` for an ephemeral OS port).
    pub async fn bind(port: u16) -> Result<Self, StorageError> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|err| {
                StorageError::OAuth(format!(
                    "failed to bind OAuth callback listener on 127.0.0.1:{port}: {err}"
                ))
            })?;
        let actual_port = listener
            .local_addr()
            .map_err(|err| StorageError::OAuth(format!("failed to read callback port: {err}")))?
            .port();
        Ok(Self {
            listener,
            port: actual_port,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the browser redirect and extract the authorization code after verifying `state`.
    pub async fn wait_for_code(
        self,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<SecretString, StorageError> {
        tokio::time::timeout(timeout, self.accept_loop(expected_state))
            .await
            .map_err(|_| StorageError::OAuth("timed out waiting for browser sign-in".into()))?
    }

    async fn accept_loop(self, expected_state: &str) -> Result<SecretString, StorageError> {
        loop {
            let (mut stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|err| StorageError::OAuth(format!("callback accept error: {err}")))?;
            let mut buf = vec![0u8; 8192];
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|err| StorageError::OAuth(format!("callback read error: {err}")))?;
            let req = String::from_utf8_lossy(&buf[..n]);
            let Some(first_line) = req.lines().next() else {
                continue;
            };
            let Some(target) = first_line.split_whitespace().nth(1) else {
                continue;
            };
            if target == "/favicon.ico" {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                continue;
            }
            let fake_url = format!("http://127.0.0.1{target}");
            let Ok(parsed) = Url::parse(&fake_url) else {
                let _ =
                    respond_html(&mut stream, "400 Bad Request", "Invalid callback request.").await;
                return Err(StorageError::OAuth("malformed callback URL".into()));
            };

            let mut code: Option<String> = None;
            let mut state: Option<String> = None;
            let mut oauth_error: Option<String> = None;
            let mut oauth_error_desc: Option<String> = None;

            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "error" => oauth_error = Some(v.into_owned()),
                    "error_description" => oauth_error_desc = Some(v.into_owned()),
                    _ => {}
                }
            }

            if let Some(err) = oauth_error {
                let _ = respond_html(
                    &mut stream,
                    "200 OK",
                    "Sign-in was cancelled or denied. You can close this window.",
                )
                .await;
                let detail = oauth_error_desc
                    .map(|d| format!("{err}: {d}"))
                    .unwrap_or(err);
                return Err(StorageError::OAuth(format!(
                    "provider denied sign-in ({detail})"
                )));
            }

            if state.as_deref() != Some(expected_state) {
                let _ = respond_html(
                    &mut stream,
                    "400 Bad Request",
                    "State mismatch. Please retry sign-in from storage-mcp.",
                )
                .await;
                return Err(StorageError::OAuth("OAuth state mismatch".into()));
            }

            let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
                let _ = respond_html(
                    &mut stream,
                    "400 Bad Request",
                    "Authorization code missing in callback.",
                )
                .await;
                return Err(StorageError::OAuth("missing authorization code".into()));
            };

            let _ = respond_html(
                &mut stream,
                "200 OK",
                "Sign-in complete! You can close this browser tab and return to storage-mcp.",
            )
            .await;
            return Ok(SecretString::new(auth_code));
        }
    }
}

async fn respond_html(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>storage-mcp</title></head>\
         <body style=\"font-family:sans-serif;max-width:520px;margin:64px auto;padding:16px\">\
         <h2>storage-mcp</h2><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await
}

/// Token response returned by OAuth 2.0 token endpoints.
#[derive(Debug, Clone)]
pub struct TokenPair {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub expires_in: Duration,
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Low-level OAuth 2.0 token endpoint client.
#[derive(Clone)]
pub struct TokenClient {
    http: Client,
    token_url: String,
    client_id: String,
    client_secret: Option<SecretString>,
}

impl TokenClient {
    pub fn new(
        token_url: String,
        client_id: String,
        client_secret: Option<SecretString>,
    ) -> Result<Self, StorageError> {
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            token_url,
            client_id,
            client_secret,
        })
    }

    /// Exchange an authorization code + PKCE verifier for access and refresh tokens.
    pub async fn exchange_code(
        &self,
        code: &SecretString,
        redirect_uri: &str,
        pkce_verifier: &SecretString,
    ) -> Result<TokenPair, StorageError> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("client_id", &self.client_id),
            ("code", code.expose()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", pkce_verifier.expose()),
        ];
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose()));
        }
        self.post_token(&form).await
    }

    /// Refresh an access token using a stored refresh token.
    pub async fn refresh(
        &self,
        refresh_token: &SecretString,
        scope: Option<&str>,
    ) -> Result<TokenPair, StorageError> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("client_id", &self.client_id),
            ("refresh_token", refresh_token.expose()),
        ];
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose()));
        }
        if let Some(sc) = scope {
            form.push(("scope", sc));
        }
        self.post_token(&form).await
    }

    async fn post_token(&self, form: &[(&str, &str)]) -> Result<TokenPair, StorageError> {
        let resp = self
            .http
            .post(&self.token_url)
            .form(form)
            .send()
            .await
            .map_err(|err| StorageError::OAuth(format!("token request failed: {err}")))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| StorageError::OAuth(format!("failed reading token response: {err}")))?;
        if !status.is_success() {
            let mut secrets = Vec::new();
            if let Some(s) = &self.client_secret {
                secrets.push(s.expose());
            }
            let safe = redact_text(&body, &secrets);
            return Err(StorageError::OAuth(format!(
                "token endpoint returned HTTP {}: {}",
                status.as_u16(),
                safe.chars().take(400).collect::<String>()
            )));
        }
        let parsed: RawTokenResponse = serde_json::from_str(&body)
            .map_err(|err| StorageError::OAuth(format!("invalid token JSON: {err}")))?;
        if parsed.access_token.is_empty() {
            return Err(StorageError::OAuth(
                "token endpoint returned empty access_token".into(),
            ));
        }
        Ok(TokenPair {
            access_token: SecretString::new(parsed.access_token),
            refresh_token: parsed
                .refresh_token
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            expires_in: Duration::from_secs(parsed.expires_in.unwrap_or(3600)),
        })
    }
}

/// Interactive browser OAuth login session used by TUI (`storage-mcp ui`).
pub struct OAuthLogin {
    spec: OAuthProviderSpec,
    client_id: String,
    client_secret: Option<SecretString>,
    pkce: Pkce,
    state: String,
    listener: CallbackListener,
    redirect_uri: String,
}

impl OAuthLogin {
    /// Start an interactive OAuth login session by binding the loopback callback listener.
    pub async fn start(
        spec: OAuthProviderSpec,
        client_id: String,
        client_secret: Option<SecretString>,
    ) -> Result<Self, StorageError> {
        let port = spec.fixed_port.unwrap_or(0);
        let listener = CallbackListener::bind(port).await?;
        let redirect_uri = spec.redirect_host.format_uri(listener.port());
        Ok(Self {
            spec,
            client_id,
            client_secret,
            pkce: Pkce::generate(),
            state: generate_state(),
            listener,
            redirect_uri,
        })
    }

    /// URL to open in the user's browser.
    pub fn authorization_url(&self) -> Result<Url, StorageError> {
        let mut url = Url::parse(&self.spec.authorize_url)
            .map_err(|err| StorageError::OAuth(format!("invalid authorize URL: {err}")))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.spec.scope)
                .append_pair("state", &self.state)
                .append_pair("code_challenge", &self.pkce.challenge)
                .append_pair("code_challenge_method", "S256");
            for (k, v) in &self.spec.extra_authorize_params {
                q.append_pair(k, v);
            }
        }
        Ok(url)
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Wait for the browser callback, exchange the code, and store the refresh token in `store`.
    pub async fn finish_and_store(
        self,
        store: &dyn CredentialStore,
        profile: &str,
        timeout: Duration,
    ) -> Result<TokenPair, StorageError> {
        let code = self.listener.wait_for_code(&self.state, timeout).await?;
        let token_client =
            TokenClient::new(self.spec.token_url, self.client_id, self.client_secret)?;
        let pair = token_client
            .exchange_code(&code, &self.redirect_uri, &self.pkce.verifier)
            .await?;
        let refresh = pair.refresh_token.as_ref().ok_or_else(|| {
            StorageError::OAuth(
                "provider did not return a refresh_token; ensure offline access / consent is enabled"
                    .into(),
            )
        })?;
        store.set(profile, SecretKind::OAuthRefreshToken, refresh)?;
        Ok(pair)
    }
}

/// Interactive verification-code OAuth login (no local callback port; user copies the code
/// displayed by `https://oauth.yandex.ru/verification_code` into `storage-mcp ui`).
pub struct OAuthCodeLogin {
    spec: OAuthProviderSpec,
    client_id: String,
    client_secret: Option<SecretString>,
    pkce: Pkce,
    redirect_uri: String,
}

impl OAuthCodeLogin {
    pub fn start(
        spec: OAuthProviderSpec,
        client_id: String,
        client_secret: Option<SecretString>,
    ) -> Result<Self, StorageError> {
        let redirect_uri = spec.verification_code_uri.clone().ok_or_else(|| {
            StorageError::OAuth("verification-code flow is not configured for this provider".into())
        })?;
        Ok(Self {
            spec,
            client_id,
            client_secret,
            pkce: Pkce::generate(),
            redirect_uri,
        })
    }

    pub fn authorization_url(&self) -> Result<Url, StorageError> {
        let mut url = Url::parse(&self.spec.authorize_url)
            .map_err(|err| StorageError::OAuth(format!("invalid authorize URL: {err}")))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.spec.scope)
                .append_pair("code_challenge", &self.pkce.challenge)
                .append_pair("code_challenge_method", "S256");
            for (k, v) in &self.spec.extra_authorize_params {
                q.append_pair(k, v);
            }
        }
        Ok(url)
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Exchange the user-pasted confirmation code + PKCE verifier and store the refresh token.
    pub async fn exchange_and_store(
        self,
        code: &str,
        store: &dyn CredentialStore,
        profile: &str,
    ) -> Result<TokenPair, StorageError> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err(StorageError::OAuth("verification code is empty".into()));
        }
        let token_client =
            TokenClient::new(self.spec.token_url, self.client_id, self.client_secret)?;
        let pair = token_client
            .exchange_code(
                &SecretString::new(trimmed),
                &self.redirect_uri,
                &self.pkce.verifier,
            )
            .await?;
        let refresh = pair.refresh_token.as_ref().ok_or_else(|| {
            StorageError::OAuth(
                "provider did not return a refresh_token; ensure offline access / consent is enabled"
                    .into(),
            )
        })?;
        store.set(profile, SecretKind::OAuthRefreshToken, refresh)?;
        Ok(pair)
    }
}

struct CachedAccessToken {
    token: SecretString,
    expires_at: Instant,
}

/// Manages an in-memory access token, refreshing from the stored refresh token on demand
/// and persisting rotated refresh tokens back to the `CredentialStore`.
pub struct OAuthTokenManager {
    profile: String,
    scope: Option<String>,
    token_client: TokenClient,
    store: Arc<dyn CredentialStore>,
    cached: Mutex<Option<CachedAccessToken>>,
}

impl OAuthTokenManager {
    pub fn new(
        profile: String,
        token_url: String,
        client_id: String,
        client_secret: Option<SecretString>,
        scope: Option<String>,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Self, StorageError> {
        let token_client = TokenClient::new(token_url, client_id, client_secret)?;
        Ok(Self {
            profile,
            scope,
            token_client,
            store,
            cached: Mutex::new(None),
        })
    }

    /// Build a token manager using standard provider endpoints and secrets from `store`.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Self, StorageError> {
        let spec = OAuthProviderSpec::for_account(account)?;
        let client_id = account
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StorageError::InvalidInput("missing oauth_client_id".into()))?
            .to_owned();
        let client_secret = store.get(profile, SecretKind::OAuthClientSecret)?;
        let refresh_scope = match account.provider {
            ProviderKind::OneDrivePersonal => Some(spec.scope),
            _ => None,
        };
        Self::new(
            profile.to_owned(),
            spec.token_url,
            client_id,
            client_secret,
            refresh_scope,
            store,
        )
    }

    /// Return a valid access token, refreshing if absent or nearing expiry.
    pub async fn access_token(&self) -> Result<SecretString, StorageError> {
        let mut guard = self.cached.lock().await;
        if let Some(entry) = guard.as_ref()
            && Instant::now() + EXPIRY_SKEW < entry.expires_at
        {
            return Ok(entry.token.clone());
        }
        let refresh = self
            .store
            .get(&self.profile, SecretKind::OAuthRefreshToken)?
            .ok_or_else(|| {
                StorageError::Unauthorized(format!(
                    "no OAuth refresh token stored for profile `{}`; sign in via `storage-mcp ui`",
                    self.profile
                ))
            })?;
        let pair = self
            .token_client
            .refresh(&refresh, self.scope.as_deref())
            .await?;
        if let Some(new_refresh) = &pair.refresh_token
            && new_refresh.expose() != refresh.expose()
        {
            self.store
                .set(&self.profile, SecretKind::OAuthRefreshToken, new_refresh)?;
        }
        let expires_at = Instant::now() + pair.expires_in;
        *guard = Some(CachedAccessToken {
            token: pair.access_token.clone(),
            expires_at,
        });
        Ok(pair.access_token)
    }

    /// Force invalidation of the cached access token (e.g. after HTTP 401).
    pub async fn invalidate(&self) {
        let mut guard = self.cached.lock().await;
        *guard = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::MemoryCredentialStore;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn pkce_challenge_matches_s256() {
        let pkce = Pkce::generate();
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.expose().as_bytes()));
        assert_eq!(pkce.challenge, expected);
        assert!(pkce.verifier.expose().len() >= 43);
    }

    #[tokio::test]
    async fn callback_accepts_code_and_rejects_bad_state() {
        let listener = CallbackListener::bind(0).await.unwrap();
        let port = listener.port();
        let state = "expected-state-123";
        let waiter =
            tokio::spawn(
                async move { listener.wait_for_code(state, Duration::from_secs(5)).await },
            );

        let client = build_http_client(Duration::from_secs(5)).unwrap();
        let resp = client
            .get(format!(
                "http://127.0.0.1:{port}/?code=abc999&state={state}"
            ))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let code = waiter.await.unwrap().unwrap();
        assert_eq!(code.expose(), "abc999");

        // State mismatch
        let listener2 = CallbackListener::bind(0).await.unwrap();
        let port2 = listener2.port();
        let waiter2 = tokio::spawn(async move {
            listener2
                .wait_for_code("good", Duration::from_secs(5))
                .await
        });
        let _ = client
            .get(format!("http://127.0.0.1:{port2}/?code=abc&state=bad"))
            .send()
            .await
            .unwrap();
        assert!(waiter2.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn token_manager_refreshes_and_rotates_refresh_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-rt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-at",
                "refresh_token": "rotated-rt",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;

        let store = Arc::new(MemoryCredentialStore::default().with_secret(
            "p1",
            SecretKind::OAuthRefreshToken,
            "old-rt",
        ));
        let mgr = OAuthTokenManager::new(
            "p1".into(),
            format!("{}/token", server.uri()),
            "cid".into(),
            None,
            None,
            store.clone(),
        )
        .unwrap();

        let tok = mgr.access_token().await.unwrap();
        assert_eq!(tok.expose(), "fresh-at");
        assert_eq!(
            store
                .get("p1", SecretKind::OAuthRefreshToken)
                .unwrap()
                .unwrap()
                .expose(),
            "rotated-rt"
        );
    }

    #[tokio::test]
    async fn code_login_exchanges_verification_code_with_pkce() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=1234567"))
            .and(body_string_contains("code_verifier="))
            .and(body_string_contains(
                "redirect_uri=https%3A%2F%2Foauth.yandex.ru%2Fverification_code",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ya-at",
                "refresh_token": "ya-rt",
                "expires_in": 31536000
            })))
            .mount(&server)
            .await;

        let mut spec = OAuthProviderSpec::for_account(&StorageAccountConfig::for_provider(
            ProviderKind::YandexDisk,
        ))
        .unwrap();
        spec.token_url = format!("{}/token", server.uri());

        let login = OAuthCodeLogin::start(spec, "ya-client".into(), None).unwrap();
        let url = login.authorization_url().unwrap();
        assert!(url.as_str().contains("verification_code"));
        assert!(url.as_str().contains("code_challenge="));

        let store = MemoryCredentialStore::default();
        login
            .exchange_and_store(" 1234567 ", &store, "ya")
            .await
            .unwrap();
        assert_eq!(
            store
                .get("ya", SecretKind::OAuthRefreshToken)
                .unwrap()
                .unwrap()
                .expose(),
            "ya-rt"
        );
    }
}
