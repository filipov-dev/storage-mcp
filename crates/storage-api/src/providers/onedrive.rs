//! OneDrive Personal storage provider using Microsoft Graph API v1.0.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, RETRY_AFTER};
use reqwest::{Client, Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::config::{ProviderKind, StorageAccountConfig};
use crate::credentials::{CredentialStore, SecretString};
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, FileHashes, FileVersion, ListPage, NodeRef,
    ReadContent, ShareLink, StorageInfo, StreamHashResult, join_path, normalize_path,
    validate_entry_name,
};
use crate::oauth::OAuthTokenManager;
use crate::provider::StorageProvider;
use crate::redact::{redact_text, redact_url};
use crate::tls::{
    DEFAULT_REQUEST_TIMEOUT, build_http_client, hash_response_limited, read_response_limited,
    validate_endpoint_url_for_client,
};

/// Default Microsoft Graph API v1.0 base URL.
pub const ONEDRIVE_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Maximum file size eligible for simple single-PUT upload (4 MiB).
pub const SIMPLE_UPLOAD_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Default upload session chunk size (5 MiB, exact multiple of 320 KiB as required by Graph API).
pub const UPLOAD_SESSION_CHUNK_BYTES: usize = 5 * 1024 * 1024;

/// Maximum polling attempts for async `copy` monitor URLs.
const COPY_POLL_MAX_ATTEMPTS: usize = 60;

/// Default polling interval for async `copy` monitor URLs in production.
const DEFAULT_COPY_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Characters to percent-encode inside a single Graph API path segment or item ID.
///
/// Encodes everything outside RFC 3986 unreserved characters (`A-Z a-z 0-9 - _ . ~`),
/// ensuring `:`, `/`, `?`, `#`, `%`, spaces and non-ASCII characters are always safe.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

enum OneDriveAuth {
    OAuth(Arc<OAuthTokenManager>),
    StaticToken(SecretString),
}

impl OneDriveAuth {
    async fn access_token(&self) -> Result<SecretString, StorageError> {
        match self {
            Self::OAuth(mgr) => mgr.access_token().await,
            Self::StaticToken(tok) => Ok(tok.clone()),
        }
    }

    async fn invalidate(&self) {
        if let Self::OAuth(mgr) = self {
            mgr.invalidate().await;
        }
    }

    fn can_refresh(&self) -> bool {
        matches!(self, Self::OAuth(_))
    }
}

/// OneDrive Personal provider backed by Microsoft Graph API v1.0.
pub struct OneDriveProvider {
    http: Client,
    base_url: String,
    parsed_base: Url,
    root_path: Option<String>,
    auth: OneDriveAuth,
    allow_http: bool,
    upload_chunk_size: usize,
    copy_poll_interval: Duration,
}

impl OneDriveProvider {
    /// Construct a production provider from account configuration and OS credential store.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Self, StorageError> {
        if account.provider != ProviderKind::OneDrivePersonal {
            return Err(StorageError::InvalidInput(format!(
                "expected OneDrivePersonal account config, got {}",
                account.provider.display_name()
            )));
        }
        account.validate()?;
        let manager = OAuthTokenManager::from_account(profile, account, store)?;
        let root_path = match account.root_path.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => {
                let norm = normalize_path(raw)?;
                if norm == "/" { None } else { Some(norm) }
            }
            _ => None,
        };
        let parsed_base = validate_endpoint_url_for_client(ONEDRIVE_GRAPH_BASE_URL, false)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            base_url: ONEDRIVE_GRAPH_BASE_URL.trim_end_matches('/').to_owned(),
            parsed_base,
            root_path,
            auth: OneDriveAuth::OAuth(Arc::new(manager)),
            allow_http: false,
            upload_chunk_size: UPLOAD_SESSION_CHUNK_BYTES,
            copy_poll_interval: DEFAULT_COPY_POLL_INTERVAL,
        })
    }

    /// Construct a provider using a custom base URL (e.g. `wiremock`) and static bearer token.
    pub fn new_for_test(base_url: &str, token: &str) -> Result<Self, StorageError> {
        if token.trim().is_empty() {
            return Err(StorageError::InvalidInput("test token is empty".into()));
        }
        let trimmed = base_url.trim().trim_end_matches('/');
        let parsed_base = validate_endpoint_url_for_client(trimmed, true)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            base_url: trimmed.to_owned(),
            parsed_base,
            root_path: None,
            auth: OneDriveAuth::StaticToken(SecretString::new(token)),
            allow_http: true,
            upload_chunk_size: UPLOAD_SESSION_CHUNK_BYTES,
            copy_poll_interval: Duration::from_millis(10),
        })
    }

    /// Build the canonical Graph API item URL for `target`.
    pub fn item_url(&self, target: &NodeRef) -> Result<String, StorageError> {
        match target {
            NodeRef::Id(raw_id) => {
                let id = validate_item_id(raw_id)?;
                if id == "root" {
                    Ok(format!("{}/me/drive/root", self.base_url))
                } else {
                    let encoded = encode_segment(id);
                    Ok(format!("{}/me/drive/items/{encoded}", self.base_url))
                }
            }
            NodeRef::Path(raw_path) => {
                let resolved = self.apply_root_path(raw_path)?;
                if resolved == "/" {
                    Ok(format!("{}/me/drive/root", self.base_url))
                } else {
                    let encoded = encode_path_segments(&resolved);
                    Ok(format!("{}/me/drive/root:/{encoded}:", self.base_url))
                }
            }
        }
    }

    /// Build a Graph API colon-addressed child action URL (`content` or `createUploadSession`).
    fn child_action_url(
        &self,
        parent: &NodeRef,
        name: &str,
        action: &str,
    ) -> Result<String, StorageError> {
        let valid_name = validate_entry_name(name)?;
        let encoded_name = encode_segment(&valid_name);
        match parent {
            NodeRef::Id(raw_id) => {
                let id = validate_item_id(raw_id)?;
                if id == "root" {
                    Ok(format!(
                        "{}/me/drive/root:/{encoded_name}:/{action}",
                        self.base_url
                    ))
                } else {
                    let encoded_id = encode_segment(id);
                    Ok(format!(
                        "{}/me/drive/items/{encoded_id}:/{encoded_name}:/{action}",
                        self.base_url
                    ))
                }
            }
            NodeRef::Path(raw_path) => {
                let parent_path = self.apply_root_path(raw_path)?;
                let full_path = join_path(&parent_path, &valid_name)?;
                let encoded = encode_path_segments(&full_path);
                Ok(format!(
                    "{}/me/drive/root:/{encoded}:/{action}",
                    self.base_url
                ))
            }
        }
    }

    fn apply_root_path(&self, raw: &str) -> Result<String, StorageError> {
        let norm = normalize_path(raw)?;
        match &self.root_path {
            None => Ok(norm),
            Some(root) => {
                if norm == "/" {
                    Ok(root.clone())
                } else {
                    Ok(format!("{root}{norm}"))
                }
            }
        }
    }

    /// Validate that an `@odata.nextLink` cursor stays on the same origin and path prefix
    /// as `self.base_url` to prevent SSRF or bearer token exfiltration.
    fn validate_cursor_url(&self, cursor: &str) -> Result<String, StorageError> {
        let trimmed = cursor.trim();
        let parsed = Url::parse(trimmed)
            .map_err(|err| StorageError::InvalidInput(format!("invalid cursor URL: {err}")))?;
        if !trimmed.starts_with(&self.base_url)
            || parsed.scheme() != self.parsed_base.scheme()
            || parsed.host_str() != self.parsed_base.host_str()
            || parsed.port_or_known_default() != self.parsed_base.port_or_known_default()
        {
            return Err(StorageError::InvalidInput(
                "cursor URL does not match OneDrive Graph API base URL".into(),
            ));
        }
        let base_path = self.parsed_base.path().trim_end_matches('/');
        if !base_path.is_empty() {
            let cursor_path = parsed.path();
            let valid_prefix = cursor_path == base_path
                || cursor_path
                    .strip_prefix(base_path)
                    .is_some_and(|rest| rest.starts_with('/'));
            if !valid_prefix {
                return Err(StorageError::InvalidInput(
                    "cursor URL path escapes Graph API base path".into(),
                ));
            }
        }
        Ok(trimmed.to_owned())
    }

    /// Execute an authenticated Graph API request, retrying once on HTTP 401 for OAuth tokens.
    async fn send_authed<F>(&self, build: F) -> Result<Response, StorageError>
    where
        F: Fn(&Client, &str) -> reqwest::RequestBuilder,
    {
        let token = self.auth.access_token().await?;
        let resp = build(&self.http, token.expose())
            .send()
            .await
            .map_err(|err| {
                self.transport_error("OneDrive request failed", &err, &[token.expose()])
            })?;

        if resp.status() == StatusCode::UNAUTHORIZED && self.auth.can_refresh() {
            self.auth.invalidate().await;
            let fresh = self.auth.access_token().await?;
            return build(&self.http, fresh.expose())
                .send()
                .await
                .map_err(|err| {
                    self.transport_error("OneDrive retry request failed", &err, &[fresh.expose()])
                });
        }
        Ok(resp)
    }

    fn transport_error(
        &self,
        context: &str,
        err: &reqwest::Error,
        secrets: &[&str],
    ) -> StorageError {
        let msg = redact_text(&err.to_string(), secrets);
        StorageError::Transport(format!("{context}: {msg}"))
    }

    async fn ensure_success(&self, resp: Response) -> Result<Response, StorageError> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        Err(self.map_error_response(resp).await)
    }

    async fn map_error_response(&self, resp: Response) -> StorageError {
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        let (code, message) = parse_graph_error(&body);
        let safe_msg = redact_text(&message, &[]);
        let summary = if safe_msg.is_empty() {
            format!("Graph API returned HTTP {}", status.as_u16())
        } else {
            format!("Graph API HTTP {}: {safe_msg}", status.as_u16())
        };

        if code.as_deref() == Some("quotaLimitReached")
            || status == StatusCode::INSUFFICIENT_STORAGE
        {
            return StorageError::QuotaExceeded(summary);
        }

        match status {
            StatusCode::UNAUTHORIZED => StorageError::Unauthorized(summary),
            StatusCode::FORBIDDEN => StorageError::Forbidden(summary),
            StatusCode::NOT_FOUND => StorageError::NotFound(summary),
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                StorageError::AlreadyExists(summary)
            }
            StatusCode::TOO_MANY_REQUESTS => StorageError::RateLimited {
                message: summary,
                retry_after_secs: retry_after,
            },
            _ => StorageError::Provider(summary),
        }
    }

    async fn resolve_parent_id(&self, parent: &NodeRef) -> Result<String, StorageError> {
        if let NodeRef::Id(raw) = parent {
            let id = validate_item_id(raw)?;
            if id != "root" {
                return Ok(id.to_owned());
            }
        }
        let meta = self.get_metadata(parent).await?;
        meta.id.ok_or_else(|| {
            StorageError::Provider("OneDrive item metadata did not include an id".into())
        })
    }

    async fn upload_via_session(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        overwrite: bool,
    ) -> Result<Entry, StorageError> {
        let url = self.child_action_url(parent, name, "createUploadSession")?;
        let conflict_behavior = if overwrite { "replace" } else { "fail" };
        let body = json!({
            "item": {
                "@microsoft.graph.conflictBehavior": conflict_behavior,
                "name": name,
            }
        });

        let resp = self
            .send_authed(|client, tok| {
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let session: UploadSessionResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid upload session JSON: {err}")))?;
        if session.upload_url.trim().is_empty() {
            return Err(StorageError::Provider(
                "OneDrive upload session returned empty uploadUrl".into(),
            ));
        }
        validate_endpoint_url_for_client(&session.upload_url, self.allow_http)?;

        let total = content.len();
        let mut offset = 0usize;
        let mut final_item: Option<DriveItem> = None;

        for chunk in content.chunks(self.upload_chunk_size) {
            let end = offset + chunk.len() - 1;
            let content_range = format!("bytes {offset}-{end}/{total}");
            // Upload chunks directly to pre-authenticated uploadUrl WITHOUT Authorization header.
            let chunk_resp = self
                .http
                .put(&session.upload_url)
                .header("Content-Range", &content_range)
                .header(CONTENT_LENGTH, chunk.len())
                .body(chunk.to_vec())
                .send()
                .await
                .map_err(|err| {
                    StorageError::Transport(format!(
                        "OneDrive chunk upload to {} failed: {}",
                        redact_url(&session.upload_url),
                        redact_text(&err.to_string(), &[])
                    ))
                })?;

            let status = chunk_resp.status();
            if status == StatusCode::ACCEPTED {
                offset += chunk.len();
                continue;
            }
            if status == StatusCode::OK || status == StatusCode::CREATED {
                let item: DriveItem = chunk_resp.json().await.map_err(|err| {
                    StorageError::Provider(format!("invalid uploaded DriveItem JSON: {err}"))
                })?;
                final_item = Some(item);
                break;
            }
            return Err(self.map_error_response(chunk_resp).await);
        }

        let item = final_item.ok_or_else(|| {
            StorageError::Provider(
                "OneDrive upload session finished without returning DriveItem metadata".into(),
            )
        })?;
        Ok(map_drive_item(item))
    }

    /// Fetch a Graph API content endpoint, following 3xx redirects to pre-authenticated
    /// download URLs without forwarding the `Authorization` header.
    async fn fetch_content_response(&self, url: &str) -> Result<Response, StorageError> {
        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;

        if resp.status().is_redirection() {
            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    StorageError::Provider(
                        "OneDrive content redirect response missing Location header".into(),
                    )
                })?
                .to_owned();
            validate_endpoint_url_for_client(&location, self.allow_http)?;

            // Follow redirect to pre-authenticated download URL WITHOUT Authorization header.
            let dl_resp = self.http.get(&location).send().await.map_err(|err| {
                StorageError::Transport(format!(
                    "OneDrive download from {} failed: {}",
                    redact_url(&location),
                    redact_text(&err.to_string(), &[])
                ))
            })?;
            if !dl_resp.status().is_success() {
                let code = dl_resp.status().as_u16();
                return Err(StorageError::Provider(format!(
                    "OneDrive download from {} returned HTTP {code}",
                    redact_url(&location)
                )));
            }
            return Ok(dl_resp);
        }

        self.ensure_success(resp).await
    }

    async fn poll_copy_monitor(&self, monitor_url: &str) -> Result<Entry, StorageError> {
        validate_endpoint_url_for_client(monitor_url, self.allow_http)?;

        for _ in 0..COPY_POLL_MAX_ATTEMPTS {
            // Monitor URL is pre-authenticated; do NOT send Authorization header.
            let resp = self.http.get(monitor_url).send().await.map_err(|err| {
                StorageError::Transport(format!(
                    "OneDrive copy monitor poll to {} failed: {}",
                    redact_url(monitor_url),
                    redact_text(&err.to_string(), &[])
                ))
            })?;
            let resp = self.ensure_success(resp).await?;
            let status_doc: CopyMonitorStatus = resp.json().await.map_err(|err| {
                StorageError::Provider(format!("invalid copy monitor JSON: {err}"))
            })?;

            match status_doc.status.as_deref() {
                Some("completed") => {
                    let resource_id = status_doc.resource_id.ok_or_else(|| {
                        StorageError::Provider("OneDrive copy completed without resourceId".into())
                    })?;
                    return self.get_metadata(&NodeRef::id(&resource_id)?).await;
                }
                Some("failed") | Some("deleteFailed") => {
                    let detail = status_doc
                        .error
                        .map(|v| redact_text(&v.to_string(), &[]))
                        .unwrap_or_else(|| "unknown error".into());
                    return Err(StorageError::Provider(format!(
                        "OneDrive async copy failed: {detail}"
                    )));
                }
                _ => {
                    tokio::time::sleep(self.copy_poll_interval).await;
                }
            }
        }

        Err(StorageError::Provider(
            "OneDrive async copy did not complete within polling limit".into(),
        ))
    }
}

#[async_trait]
impl StorageProvider for OneDriveProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::OneDrivePersonal
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: AddressingMode::IdBased,
            native_hashes: vec!["quick_xor".into(), "sha1".into(), "sha256".into()],
            supports_share: true,
            share_is_presigned: false,
            supports_virtual_docs: false,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        let url = format!("{}/me/drive", self.base_url);
        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let drive: DriveResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid /me/drive JSON: {err}")))?;

        let account_label = drive
            .owner
            .and_then(|o| o.user)
            .and_then(|u| u.display_name)
            .filter(|s| !s.trim().is_empty());
        let used_bytes = drive.quota.as_ref().and_then(|q| q.used);
        let total_bytes = drive.quota.as_ref().and_then(|q| q.total);

        Ok(StorageInfo {
            provider: ProviderKind::OneDrivePersonal,
            account_label,
            used_bytes,
            total_bytes,
        })
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        let url = if let Some(next_link) = cursor {
            self.validate_cursor_url(next_link)?
        } else {
            let item = self.item_url(target)?;
            let top = limit.clamp(1, 1000);
            format!("{item}/children?$top={top}")
        };

        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let page: ChildrenResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid children JSON: {err}")))?;

        let entries = page.value.into_iter().map(map_drive_item).collect();
        Ok(ListPage {
            entries,
            next_cursor: page.next_link.filter(|s| !s.trim().is_empty()),
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        let url = self.item_url(target)?;
        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid DriveItem JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        _export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let url = format!("{}/content", self.item_url(target)?);
        let resp = self.fetch_content_response(&url).await?;
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = read_response_limited(resp, max_bytes).await?;
        Ok(ReadContent {
            bytes,
            mime_type,
            exported_as: None,
        })
    }

    async fn stream_sha256(
        &self,
        target: &NodeRef,
        max_bytes: u64,
    ) -> Result<StreamHashResult, StorageError> {
        let url = format!("{}/content", self.item_url(target)?);
        let resp = self.fetch_content_response(&url).await?;
        hash_response_limited(resp, max_bytes).await
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let valid_name = validate_entry_name(name)?;
        let url = format!("{}/children", self.item_url(parent)?);
        let body = json!({
            "name": valid_name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail",
        });

        let resp = self
            .send_authed(|client, tok| {
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid created folder JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn write_content(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        content_type: Option<&str>,
        overwrite: bool,
    ) -> Result<Entry, StorageError> {
        let valid_name = validate_entry_name(name)?;
        if content.len() > SIMPLE_UPLOAD_MAX_BYTES {
            return self
                .upload_via_session(parent, &valid_name, content, overwrite)
                .await;
        }

        let url = self.child_action_url(parent, &valid_name, "content")?;
        let ct = content_type
            .unwrap_or("application/octet-stream")
            .to_owned();
        let payload = content.to_vec();

        let resp = self
            .send_authed(|client, tok| {
                let mut req = client
                    .put(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .header(CONTENT_TYPE, &ct);
                if !overwrite {
                    req = req.header("If-None-Match", "*");
                }
                req.body(payload.clone())
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid uploaded item JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let valid_name = new_name.map(validate_entry_name).transpose()?;
        let dest_id = self.resolve_parent_id(dest_parent).await?;
        let url = self.item_url(source)?;
        let mut body = json!({
            "parentReference": { "id": dest_id }
        });
        if let Some(name) = valid_name
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("name".into(), json!(name));
        }

        let resp = self
            .send_authed(|client, tok| {
                client
                    .request(Method::PATCH, &url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid moved item JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let valid_name = new_name.map(validate_entry_name).transpose()?;
        let dest_id = self.resolve_parent_id(dest_parent).await?;
        let url = format!("{}/copy", self.item_url(source)?);
        let mut body = json!({
            "parentReference": { "id": dest_id }
        });
        if let Some(name) = valid_name
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("name".into(), json!(name));
        }

        let resp = self
            .send_authed(|client, tok| {
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;

        if resp.status() == StatusCode::ACCEPTED {
            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    StorageError::Provider(
                        "OneDrive async copy 202 response missing Location monitor URL".into(),
                    )
                })?
                .to_owned();
            return self.poll_copy_monitor(&location).await;
        }

        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid copied item JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let valid_name = validate_entry_name(new_name)?;
        let url = self.item_url(target)?;
        let body = json!({ "name": valid_name });

        let resp = self
            .send_authed(|client, tok| {
                client
                    .request(Method::PATCH, &url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let item: DriveItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid renamed item JSON: {err}")))?;
        Ok(map_drive_item(item))
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let url = self.item_url(target)?;
        let resp = self
            .send_authed(|client, tok| {
                client
                    .delete(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let _ = self.ensure_success(resp).await?;
        Ok(())
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        let url = format!("{}/permissions", self.item_url(target)?);
        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let perms: PermissionsResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid permissions JSON: {err}")))?;

        let shares = perms
            .value
            .into_iter()
            .filter_map(map_permission_to_share)
            .collect();
        Ok(shares)
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        let url = format!("{}/createLink", self.item_url(target)?);
        let mut body = json!({
            "type": "view",
            "scope": "anonymous",
        });
        if let Some(secs) = expires_in_secs {
            if secs == 0 {
                return Err(StorageError::InvalidInput(
                    "expires_in_secs must be positive".into(),
                ));
            }
            let secs_i64 = i64::try_from(secs)
                .map_err(|_| StorageError::InvalidInput("expires_in_secs is too large".into()))?;
            let exp = (Utc::now() + ChronoDuration::seconds(secs_i64)).to_rfc3339();
            if let Some(obj) = body.as_object_mut() {
                obj.insert("expirationDateTime".into(), json!(exp));
            }
        }

        let resp = self
            .send_authed(|client, tok| {
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .json(&body)
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let perm: PermissionItem = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid createLink JSON: {err}")))?;

        map_permission_to_share(perm).ok_or_else(|| {
            StorageError::Provider(
                "OneDrive createLink response did not contain link.webUrl".into(),
            )
        })
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let base_item = self.item_url(target)?;
        if let Some(perm_id) = share_id {
            let valid_id = validate_item_id(perm_id)?;
            let encoded = encode_segment(valid_id);
            let url = format!("{base_item}/permissions/{encoded}");
            let resp = self
                .send_authed(|client, tok| {
                    client
                        .delete(&url)
                        .header(AUTHORIZATION, format!("Bearer {tok}"))
                })
                .await?;
            let _ = self.ensure_success(resp).await?;
            return Ok(());
        }

        let shares = self.list_shares(target).await?;
        for share in shares {
            if let Some(perm_id) = share.id {
                let valid_id = validate_item_id(&perm_id)?;
                let encoded = encode_segment(valid_id);
                let url = format!("{base_item}/permissions/{encoded}");
                let resp = self
                    .send_authed(|client, tok| {
                        client
                            .delete(&url)
                            .header(AUTHORIZATION, format!("Bearer {tok}"))
                    })
                    .await?;
                let _ = self.ensure_success(resp).await?;
            }
        }
        Ok(())
    }

    async fn search(
        &self,
        root: &NodeRef,
        query: &str,
        max_results: usize,
        _max_depth: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(StorageError::InvalidInput("search query is empty".into()));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(StorageError::InvalidInput(
                "search query contains control characters".into(),
            ));
        }
        let top = max_results.clamp(1, 500);
        let escaped = trimmed.replace('\'', "''");
        let encoded = encode_segment(&escaped);
        let base = self.item_url(root)?;
        let url = format!("{base}/search(q='{encoded}')?$top={top}");

        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let page: ChildrenResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid search JSON: {err}")))?;

        let mut entries: Vec<Entry> = page.value.into_iter().map(map_drive_item).collect();
        entries.truncate(top);
        Ok(entries)
    }

    async fn list_versions(
        &self,
        target: &NodeRef,
        limit: usize,
    ) -> Result<Vec<FileVersion>, StorageError> {
        let top = limit.clamp(1, 1000);
        let url = format!("{}/versions?$top={top}", self.item_url(target)?);
        let resp = self
            .send_authed(|client, tok| {
                client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
            })
            .await?;
        let resp = self.ensure_success(resp).await?;
        let parsed: VersionsResponse = resp
            .json()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid versions JSON: {err}")))?;

        let mut versions: Vec<FileVersion> = parsed
            .value
            .into_iter()
            .filter_map(|v| {
                let version_id = v.id.filter(|s| !s.trim().is_empty())?;
                Some(FileVersion {
                    version_id,
                    modified_at: v.last_modified_date_time.filter(|s| !s.trim().is_empty()),
                    size: v.size,
                    is_latest: false,
                    hashes: FileHashes::default(),
                })
            })
            .collect();
        versions.truncate(top);
        if let Some(first) = versions.first_mut() {
            first.is_latest = true;
        }
        Ok(versions)
    }

    async fn read_version(
        &self,
        target: &NodeRef,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<ReadContent, StorageError> {
        let valid_vid = validate_item_id(version_id)?;
        let encoded_vid = encode_segment(valid_vid);
        let url = format!("{}/versions/{encoded_vid}/content", self.item_url(target)?);
        let resp = self.fetch_content_response(&url).await?;
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = read_response_limited(resp, max_bytes).await?;
        Ok(ReadContent {
            bytes,
            mime_type,
            exported_as: None,
        })
    }
}

fn validate_item_id(raw: &str) -> Result<&str, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_control)
    {
        return Err(StorageError::InvalidInput(
            "invalid OneDrive item, permission or version id".into(),
        ));
    }
    Ok(trimmed)
}

fn encode_segment(seg: &str) -> String {
    utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string()
}

fn encode_path_segments(norm_path: &str) -> String {
    norm_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_graph_error(body: &str) -> (Option<String>, String) {
    #[derive(Deserialize)]
    struct ErrorEnvelope {
        error: Option<ErrorBody>,
    }
    #[derive(Deserialize)]
    struct ErrorBody {
        code: Option<String>,
        message: Option<String>,
    }

    if let Ok(env) = serde_json::from_str::<ErrorEnvelope>(body)
        && let Some(err) = env.error
    {
        let msg = match (&err.code, &err.message) {
            (Some(c), Some(m)) => format!("{c}: {m}"),
            (None, Some(m)) => m.clone(),
            (Some(c), None) => c.clone(),
            (None, None) => String::new(),
        };
        return (err.code, msg);
    }
    (None, body.chars().take(400).collect())
}

fn derive_entry_path(item: &DriveItem, name: &str) -> Option<String> {
    if item.root.is_some() {
        return Some("/".to_owned());
    }
    let parent_raw = item
        .parent_reference
        .as_ref()
        .and_then(|p| p.path.as_deref())?;
    let after_root = if let Some((_, rest)) = parent_raw.split_once("root:") {
        rest
    } else if parent_raw.ends_with("/root") {
        ""
    } else {
        parent_raw
    };
    let decoded_parent = percent_decode_str(after_root).decode_utf8_lossy();
    let parent_norm = normalize_path(&decoded_parent).ok()?;
    join_path(&parent_norm, name).ok()
}

fn map_drive_item(item: DriveItem) -> Entry {
    let is_root = item.root.is_some();
    let is_folder = is_root || item.folder.is_some();
    let kind = if is_folder {
        EntryKind::Folder
    } else {
        EntryKind::File
    };
    let name = if is_root {
        "/".to_owned()
    } else {
        item.name.clone().unwrap_or_else(|| "/".to_owned())
    };
    let path = derive_entry_path(&item, &name);
    let parent_ids = item
        .parent_reference
        .and_then(|p| p.id)
        .filter(|id| !id.is_empty())
        .into_iter()
        .collect();

    let mut hashes = FileHashes::default();
    let mime_type = if let Some(file) = item.file {
        if let Some(h) = file.hashes {
            hashes.quick_xor = h.quick_xor_hash.filter(|s| !s.is_empty());
            hashes.sha1 = h.sha1_hash.filter(|s| !s.is_empty());
            hashes.sha256 = h.sha256_hash.filter(|s| !s.is_empty());
        }
        file.mime_type
    } else {
        None
    };
    hashes.etag = item
        .e_tag
        .map(|s| s.trim_matches('"').to_owned())
        .filter(|s| !s.is_empty());

    // Security invariant: never expose Graph's recursive `folder.size`, so policy-hidden
    // subfolders cannot leak their sizes through a parent folder's metadata.
    let size = if is_folder { None } else { item.size };

    Entry {
        name,
        id: item.id,
        path,
        kind,
        size,
        created_at: item.created_date_time,
        modified_at: item.last_modified_date_time,
        mime_type,
        hashes,
        export_formats: Vec::new(),
        parent_ids,
    }
}

fn map_permission_to_share(perm: PermissionItem) -> Option<ShareLink> {
    let link = perm.link?;
    let web_url = link.web_url.filter(|s| !s.trim().is_empty())?;
    if let Some(scope) = link.scope.as_deref()
        && !scope.eq_ignore_ascii_case("anonymous")
    {
        return None;
    }
    let role = match link.link_type.as_deref() {
        Some("edit") => "writer".to_owned(),
        Some("view") => "reader".to_owned(),
        Some(other) if !other.is_empty() => other.to_owned(),
        _ => perm
            .roles
            .first()
            .cloned()
            .unwrap_or_else(|| "reader".to_owned()),
    };
    Some(ShareLink {
        id: perm.id.filter(|s| !s.is_empty()),
        url: web_url,
        role,
        expires_at: perm.expiration_date_time.filter(|s| !s.is_empty()),
        is_presigned: false,
    })
}

#[derive(Deserialize)]
struct DriveResponse {
    owner: Option<DriveOwner>,
    quota: Option<DriveQuota>,
}

#[derive(Deserialize)]
struct DriveOwner {
    user: Option<DriveIdentity>,
}

#[derive(Deserialize)]
struct DriveIdentity {
    #[serde(rename = "displayName")]
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct DriveQuota {
    used: Option<u64>,
    total: Option<u64>,
}

#[derive(Deserialize)]
struct ChildrenResponse {
    #[serde(default)]
    value: Vec<DriveItem>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Deserialize)]
struct DriveItem {
    id: Option<String>,
    name: Option<String>,
    size: Option<u64>,
    folder: Option<serde_json::Value>,
    file: Option<DriveFile>,
    root: Option<serde_json::Value>,
    #[serde(rename = "createdDateTime")]
    created_date_time: Option<String>,
    #[serde(rename = "lastModifiedDateTime")]
    last_modified_date_time: Option<String>,
    #[serde(rename = "eTag")]
    e_tag: Option<String>,
    #[serde(rename = "parentReference")]
    parent_reference: Option<ParentReference>,
}

#[derive(Deserialize)]
struct DriveFile {
    #[serde(rename = "mimeType")]
    mime_type: Option<String>,
    hashes: Option<DriveHashes>,
}

#[derive(Deserialize)]
struct DriveHashes {
    #[serde(rename = "quickXorHash")]
    quick_xor_hash: Option<String>,
    #[serde(rename = "sha1Hash")]
    sha1_hash: Option<String>,
    #[serde(rename = "sha256Hash")]
    sha256_hash: Option<String>,
}

#[derive(Deserialize)]
struct ParentReference {
    id: Option<String>,
    path: Option<String>,
}

#[derive(Deserialize)]
struct UploadSessionResponse {
    #[serde(rename = "uploadUrl")]
    upload_url: String,
}

#[derive(Deserialize)]
struct CopyMonitorStatus {
    status: Option<String>,
    #[serde(rename = "resourceId")]
    resource_id: Option<String>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct PermissionsResponse {
    #[serde(default)]
    value: Vec<PermissionItem>,
}

#[derive(Deserialize)]
struct PermissionItem {
    id: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(rename = "expirationDateTime")]
    expiration_date_time: Option<String>,
    link: Option<SharingLink>,
}

#[derive(Deserialize)]
struct SharingLink {
    #[serde(rename = "webUrl")]
    web_url: Option<String>,
    scope: Option<String>,
    #[serde(rename = "type")]
    link_type: Option<String>,
}

#[derive(Deserialize)]
struct VersionsResponse {
    #[serde(default)]
    value: Vec<DriveItemVersion>,
}

#[derive(Deserialize)]
struct DriveItemVersion {
    id: Option<String>,
    #[serde(rename = "lastModifiedDateTime")]
    last_modified_date_time: Option<String>,
    size: Option<u64>,
}
