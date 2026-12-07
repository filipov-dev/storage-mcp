//! Yandex Disk REST API provider (`https://cloud-api.yandex.net/v1/disk`).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, Response, StatusCode};
use serde::Deserialize;
use tracing::debug;
use url::Url;

use crate::config::{ProviderKind, StorageAccountConfig};
use crate::credentials::{CredentialStore, SecretString};
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, FileHashes, ListPage, NodeRef, ReadContent,
    ShareLink, StorageInfo, StreamHashResult, TrashEntry, TrashPage, join_path, normalize_path,
    split_parent, validate_entry_name,
};
use crate::oauth::OAuthTokenManager;
use crate::provider::StorageProvider;
use crate::redact::redact_text;
use crate::tls::{
    DEFAULT_REQUEST_TIMEOUT, build_http_client, build_redirecting_http_client,
    hash_response_limited, read_response_limited, validate_endpoint_url_for_client,
};

/// Default Yandex Disk REST API base URL.
pub const DEFAULT_YANDEX_DISK_BASE_URL: &str = "https://cloud-api.yandex.net/v1/disk";

const DEFAULT_POLL_INITIAL_DELAY: Duration = Duration::from_millis(200);
const DEFAULT_POLL_MAX_DELAY: Duration = Duration::from_secs(2);
const DEFAULT_POLL_MAX_ATTEMPTS: usize = 60;
const MAX_LIST_LIMIT: usize = 1000;

enum AuthSource {
    OAuth(Box<OAuthTokenManager>),
    Static(SecretString),
}

impl AuthSource {
    async fn token(&self) -> Result<SecretString, StorageError> {
        match self {
            Self::OAuth(mgr) => mgr.access_token().await,
            Self::Static(tok) => Ok(tok.clone()),
        }
    }

    async fn invalidate(&self) -> bool {
        match self {
            Self::OAuth(mgr) => {
                mgr.invalidate().await;
                true
            }
            Self::Static(_) => false,
        }
    }
}

/// Yandex Disk REST API v1 storage provider.
pub struct YandexDiskProvider {
    http: Client,
    transfer_http: Client,
    base_url: String,
    root_path: Option<String>,
    auth: AuthSource,
    allow_http: bool,
    poll_initial_delay: Duration,
    poll_max_delay: Duration,
    poll_max_attempts: usize,
}

impl YandexDiskProvider {
    /// Construct a production provider from account configuration and OS credential store.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Self, StorageError> {
        if account.provider != ProviderKind::YandexDisk {
            return Err(StorageError::InvalidInput(format!(
                "expected YandexDisk account config, got {}",
                account.provider.display_name()
            )));
        }
        account.validate()?;
        let root_path = normalize_root_path(account.root_path.as_deref())?;
        let token_mgr = OAuthTokenManager::from_account(profile, account, store)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        let transfer_http = build_redirecting_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            transfer_http,
            base_url: DEFAULT_YANDEX_DISK_BASE_URL.to_owned(),
            root_path,
            auth: AuthSource::OAuth(Box::new(token_mgr)),
            allow_http: false,
            poll_initial_delay: DEFAULT_POLL_INITIAL_DELAY,
            poll_max_delay: DEFAULT_POLL_MAX_DELAY,
            poll_max_attempts: DEFAULT_POLL_MAX_ATTEMPTS,
        })
    }

    /// Construct a provider pointed at a custom base URL (e.g. `wiremock`) with a static OAuth token.
    pub fn new_for_test(base_url: &str, token: &str) -> Result<Self, StorageError> {
        let validated = validate_endpoint_url_for_client(base_url, true)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        let transfer_http = build_redirecting_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            transfer_http,
            base_url: validated.as_str().trim_end_matches('/').to_owned(),
            root_path: None,
            auth: AuthSource::Static(SecretString::new(token)),
            allow_http: true,
            poll_initial_delay: Duration::from_millis(5),
            poll_max_delay: Duration::from_millis(25),
            poll_max_attempts: 20,
        })
    }

    /// Configure an optional root path prefix (e.g. `/Projects`).
    pub fn with_root_path(mut self, root_path: &str) -> Result<Self, StorageError> {
        self.root_path = normalize_root_path(Some(root_path))?;
        Ok(self)
    }

    fn endpoint_url(&self, suffix: &str) -> Result<Url, StorageError> {
        let raw = if suffix.is_empty() {
            self.base_url.clone()
        } else {
            format!("{}{suffix}", self.base_url)
        };
        Url::parse(&raw)
            .map_err(|err| StorageError::InvalidInput(format!("invalid Yandex Disk URL: {err}")))
    }

    fn resolve_logical_path(&self, target: &NodeRef) -> Result<String, StorageError> {
        match target {
            NodeRef::Path(raw) => normalize_path(raw),
            NodeRef::Id(_) => Err(StorageError::Unsupported(
                "Yandex Disk is path-based and does not support lookup by id".into(),
            )),
        }
    }

    fn to_remote_path(&self, logical_path: &str) -> Result<String, StorageError> {
        let norm = normalize_path(logical_path)?;
        match &self.root_path {
            None => Ok(norm),
            Some(prefix) => {
                if norm == "/" {
                    Ok(prefix.clone())
                } else {
                    Ok(format!("{prefix}{norm}"))
                }
            }
        }
    }

    fn to_logical_path(&self, raw_disk_path: &str) -> String {
        let stripped = raw_disk_path.strip_prefix("disk:").unwrap_or(raw_disk_path);
        let norm = normalize_path(stripped).unwrap_or_else(|_| "/".to_owned());
        if let Some(prefix) = &self.root_path {
            if norm == *prefix {
                return "/".to_owned();
            }
            if let Some(rest) = norm.strip_prefix(&format!("{prefix}/")) {
                return format!("/{rest}");
            }
        }
        norm
    }

    /// Send an authenticated request to the Yandex Disk API, retrying once on 401 when using OAuth.
    async fn send_api(&self, method: Method, url: Url) -> Result<Response, StorageError> {
        let mut retried = false;
        loop {
            let token = self.auth.token().await?;
            let header_val = HeaderValue::from_str(&format!("OAuth {}", token.expose()))
                .map_err(|_| StorageError::Credentials("invalid OAuth token characters".into()))?;
            let resp = self
                .http
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, header_val)
                .send()
                .await
                .map_err(|err| {
                    StorageError::Transport(format!(
                        "Yandex Disk request failed ({}): {}",
                        redact_href(url.as_str()),
                        redact_text(&err.to_string(), &[token.expose()])
                    ))
                })?;

            if resp.status() == StatusCode::UNAUTHORIZED && !retried && self.auth.invalidate().await
            {
                retried = true;
                continue;
            }
            if !resp.status().is_success() {
                return Err(map_api_error(resp, token.expose()).await);
            }
            return Ok(resp);
        }
    }

    async fn fetch_resource(
        &self,
        remote_path: &str,
        limit: usize,
        offset: Option<usize>,
    ) -> Result<YandexResource, StorageError> {
        let mut url = self.endpoint_url("/resources")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("path", remote_path);
            q.append_pair("limit", &limit.to_string());
            if let Some(off) = offset {
                q.append_pair("offset", &off.to_string());
            }
        }
        let resp = self.send_api(Method::GET, url).await?;
        resp.json::<YandexResource>().await.map_err(|err| {
            StorageError::Provider(format!("invalid Yandex Disk resource JSON: {err}"))
        })
    }

    fn resource_to_entry(&self, res: YandexResource) -> Entry {
        let logical_path = self.to_logical_path(&res.path);
        let kind = match res.resource_type.as_str() {
            "dir" => EntryKind::Folder,
            _ => EntryKind::File,
        };
        let name = if logical_path == "/" {
            "/".to_owned()
        } else if !res.name.is_empty() {
            res.name
        } else {
            logical_path.rsplit('/').next().unwrap_or("/").to_owned()
        };
        let size = match kind {
            EntryKind::File => res.size,
            EntryKind::Folder | EntryKind::VirtualDocument => None,
        };
        let hashes = FileHashes {
            md5: res.md5.filter(|s| !s.is_empty()),
            sha256: res.sha256.filter(|s| !s.is_empty()),
            ..FileHashes::default()
        };
        Entry {
            name,
            id: res.resource_id.filter(|s| !s.is_empty()),
            path: Some(logical_path),
            kind,
            size,
            created_at: res.created.filter(|s| !s.is_empty()),
            modified_at: res.modified.filter(|s| !s.is_empty()),
            mime_type: res.mime_type.filter(|s| !s.is_empty()),
            hashes,
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        }
    }

    async fn poll_operation(&self, op_href: &str) -> Result<(), StorageError> {
        let url = validate_endpoint_url_for_client(op_href, self.allow_http).map_err(|err| {
            StorageError::Provider(format!(
                "invalid Yandex Disk operation URL ({}): {err}",
                redact_href(op_href)
            ))
        })?;
        let mut delay = self.poll_initial_delay;
        for attempt in 0..self.poll_max_attempts {
            let resp = self.send_api(Method::GET, url.clone()).await?;
            let op: YandexOperationStatus = resp.json().await.map_err(|err| {
                StorageError::Provider(format!("invalid Yandex Disk operation status JSON: {err}"))
            })?;
            debug!(attempt, status = %op.status, "polled Yandex Disk async operation");
            match op.status.as_str() {
                "success" => return Ok(()),
                "failed" => {
                    return Err(StorageError::Provider(
                        "Yandex Disk asynchronous operation failed".into(),
                    ));
                }
                "in-progress" => {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(self.poll_max_delay);
                }
                other => {
                    return Err(StorageError::Provider(format!(
                        "unexpected Yandex Disk operation status `{other}`"
                    )));
                }
            }
        }
        Err(StorageError::Provider(
            "timed out waiting for Yandex Disk asynchronous operation".into(),
        ))
    }

    async fn maybe_poll_accepted(&self, resp: Response) -> Result<(), StorageError> {
        if resp.status() == StatusCode::ACCEPTED {
            let link: YandexLink = resp.json().await.map_err(|err| {
                StorageError::Provider(format!("invalid Yandex Disk 202 response JSON: {err}"))
            })?;
            self.poll_operation(&link.href).await?;
        }
        Ok(())
    }

    async fn fetch_download_response(&self, target: &NodeRef) -> Result<Response, StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;

        let mut url = self.endpoint_url("/resources/download")?;
        url.query_pairs_mut().append_pair("path", &remote);
        let resp = self.send_api(Method::GET, url).await?;
        let link: YandexLink = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Yandex Disk download link JSON: {err}"))
        })?;

        let safe_href = redact_href(&link.href);
        let download_url =
            validate_endpoint_url_for_client(&link.href, self.allow_http).map_err(|err| {
                StorageError::Provider(format!(
                    "invalid Yandex Disk download URL ({safe_href}): {err}"
                ))
            })?;

        // Follow the signed download URL WITHOUT sending the OAuth Authorization header.
        let dl_resp = self
            .transfer_http
            .get(download_url)
            .send()
            .await
            .map_err(|err| {
                StorageError::Transport(format!(
                    "download from {safe_href} failed: {}",
                    sanitize_transfer_error(&err.to_string(), &link.href, &safe_href)
                ))
            })?;

        if !dl_resp.status().is_success() {
            let status = dl_resp.status();
            let retry_after = parse_retry_after(&dl_resp);
            let body = dl_resp.text().await.unwrap_or_default();
            let safe_body = sanitize_transfer_error(&body, &link.href, &safe_href);
            return Err(map_status_fallback(
                status,
                &format!(
                    "download from {safe_href} returned HTTP {}: {}",
                    status.as_u16(),
                    truncate(&safe_body, 300)
                ),
                retry_after,
            ));
        }

        Ok(dl_resp)
    }

    async fn transfer_entry(
        &self,
        endpoint_suffix: &str,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let src_logical = self.resolve_logical_path(source)?;
        let (_, src_name) = split_parent(&src_logical)?
            .ok_or_else(|| StorageError::InvalidInput("cannot move or copy root folder".into()))?;
        let final_name = match new_name {
            Some(n) => validate_entry_name(n)?,
            None => src_name,
        };
        let dest_parent_logical = self.resolve_logical_path(dest_parent)?;
        let dest_logical = join_path(&dest_parent_logical, &final_name)?;

        let src_remote = self.to_remote_path(&src_logical)?;
        let dest_remote = self.to_remote_path(&dest_logical)?;

        let mut url = self.endpoint_url(endpoint_suffix)?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("from", &src_remote);
            q.append_pair("path", &dest_remote);
        }
        let resp = self.send_api(Method::POST, url).await?;
        self.maybe_poll_accepted(resp).await?;

        let dest_res = self.fetch_resource(&dest_remote, 0, None).await?;
        Ok(self.resource_to_entry(dest_res))
    }
}

#[async_trait]
impl StorageProvider for YandexDiskProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::YandexDisk
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: AddressingMode::PathBased,
            native_hashes: vec!["md5".into(), "sha256".into()],
            supports_share: true,
            share_is_presigned: false,
            supports_virtual_docs: false,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        let url = self.endpoint_url("")?;
        let resp = self.send_api(Method::GET, url).await?;
        let info: YandexDiskInfo = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Yandex Disk info JSON: {err}"))
        })?;
        let account_label = info.user.and_then(|u| {
            u.display_name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| u.login.filter(|s| !s.trim().is_empty()))
        });
        Ok(StorageInfo {
            provider: ProviderKind::YandexDisk,
            account_label,
            used_bytes: info.used_space,
            total_bytes: info.total_space,
        })
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;
        let offset: usize = match cursor {
            Some(c) if !c.trim().is_empty() => c.trim().parse().map_err(|_| {
                StorageError::InvalidInput(format!("invalid pagination cursor `{c}`"))
            })?,
            _ => 0,
        };
        let page_limit = limit.clamp(1, MAX_LIST_LIMIT);
        let res = self
            .fetch_resource(&remote, page_limit, Some(offset))
            .await?;
        if res.resource_type != "dir" {
            return Err(StorageError::InvalidInput("target is not a folder".into()));
        }
        let Some(embedded) = res.embedded else {
            return Ok(ListPage::default());
        };
        let item_count = embedded.items.len();
        let effective_offset = embedded.offset.unwrap_or(offset);
        let next_offset = effective_offset.saturating_add(item_count);
        let next_cursor = embedded
            .total
            .filter(|&total| item_count > 0 && next_offset < total)
            .map(|_| next_offset.to_string());
        let entries = embedded
            .items
            .into_iter()
            .map(|item| self.resource_to_entry(item))
            .collect();
        Ok(ListPage {
            entries,
            next_cursor,
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;
        let res = self.fetch_resource(&remote, 0, None).await?;
        Ok(self.resource_to_entry(res))
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        _export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let dl_resp = self.fetch_download_response(target).await?;

        let mime_type = dl_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
            .filter(|s| !s.is_empty());

        let bytes = read_response_limited(dl_resp, max_bytes).await?;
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
        let dl_resp = self.fetch_download_response(target).await?;
        hash_response_limited(dl_resp, max_bytes).await
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let name = validate_entry_name(name)?;
        let parent_logical = self.resolve_logical_path(parent)?;
        let child_logical = join_path(&parent_logical, &name)?;
        let child_remote = self.to_remote_path(&child_logical)?;

        let mut url = self.endpoint_url("/resources")?;
        url.query_pairs_mut().append_pair("path", &child_remote);
        let _ = self.send_api(Method::PUT, url).await?;

        let res = self.fetch_resource(&child_remote, 0, None).await?;
        Ok(self.resource_to_entry(res))
    }

    async fn write_content(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        content_type: Option<&str>,
        overwrite: bool,
    ) -> Result<Entry, StorageError> {
        let name = validate_entry_name(name)?;
        let parent_logical = self.resolve_logical_path(parent)?;
        let child_logical = join_path(&parent_logical, &name)?;
        let child_remote = self.to_remote_path(&child_logical)?;

        let mut url = self.endpoint_url("/resources/upload")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("path", &child_remote);
            q.append_pair("overwrite", if overwrite { "true" } else { "false" });
        }
        let resp = self.send_api(Method::GET, url).await?;
        let link: YandexLink = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Yandex Disk upload link JSON: {err}"))
        })?;

        let safe_href = redact_href(&link.href);
        let upload_url =
            validate_endpoint_url_for_client(&link.href, self.allow_http).map_err(|err| {
                StorageError::Provider(format!(
                    "invalid Yandex Disk upload URL ({safe_href}): {err}"
                ))
            })?;

        // Upload bytes to the signed URL WITHOUT sending the OAuth Authorization header.
        let mut req = self.transfer_http.put(upload_url).body(content.to_vec());
        if let Some(ct) = content_type {
            req = req.header(CONTENT_TYPE, ct);
        }
        let up_resp = req.send().await.map_err(|err| {
            StorageError::Transport(format!(
                "upload to {safe_href} failed: {}",
                sanitize_transfer_error(&err.to_string(), &link.href, &safe_href)
            ))
        })?;

        if !up_resp.status().is_success() {
            let status = up_resp.status();
            let retry_after = parse_retry_after(&up_resp);
            let body = up_resp.text().await.unwrap_or_default();
            let safe_body = sanitize_transfer_error(&body, &link.href, &safe_href);
            return Err(map_status_fallback(
                status,
                &format!(
                    "upload to {safe_href} returned HTTP {}: {}",
                    status.as_u16(),
                    truncate(&safe_body, 300)
                ),
                retry_after,
            ));
        }

        let res = self.fetch_resource(&child_remote, 0, None).await?;
        Ok(self.resource_to_entry(res))
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.transfer_entry("/resources/move", source, dest_parent, new_name)
            .await
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.transfer_entry("/resources/copy", source, dest_parent, new_name)
            .await
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let validated = validate_entry_name(new_name)?;
        let logical = self.resolve_logical_path(target)?;
        let (parent_logical, _) = split_parent(&logical)?
            .ok_or_else(|| StorageError::InvalidInput("cannot rename root folder".into()))?;
        self.move_entry(target, &NodeRef::Path(parent_logical), Some(&validated))
            .await
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let logical = self.resolve_logical_path(target)?;
        if logical == "/" {
            return Err(StorageError::InvalidInput(
                "cannot delete root folder".into(),
            ));
        }
        let remote = self.to_remote_path(&logical)?;
        let mut url = self.endpoint_url("/resources")?;
        url.query_pairs_mut().append_pair("path", &remote);
        let resp = self.send_api(Method::DELETE, url).await?;
        self.maybe_poll_accepted(resp).await
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;
        let res = self.fetch_resource(&remote, 0, None).await?;
        let Some(url) = res.public_url.filter(|s| !s.trim().is_empty()) else {
            return Ok(Vec::new());
        };
        Ok(vec![ShareLink {
            id: res.public_key.filter(|s| !s.is_empty()),
            url,
            role: "reader".into(),
            expires_at: None,
            is_presigned: false,
        }])
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        _expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;
        let mut url = self.endpoint_url("/resources/publish")?;
        url.query_pairs_mut().append_pair("path", &remote);
        let _ = self.send_api(Method::PUT, url).await?;

        let res = self.fetch_resource(&remote, 0, None).await?;
        let public_url = res
            .public_url
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                StorageError::Provider("Yandex Disk did not return public_url after publish".into())
            })?;
        Ok(ShareLink {
            id: res.public_key.filter(|s| !s.is_empty()),
            url: public_url,
            role: "reader".into(),
            expires_at: None,
            is_presigned: false,
        })
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        _share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let logical = self.resolve_logical_path(target)?;
        let remote = self.to_remote_path(&logical)?;
        let mut url = self.endpoint_url("/resources/unpublish")?;
        url.query_pairs_mut().append_pair("path", &remote);
        let _ = self.send_api(Method::PUT, url).await?;
        Ok(())
    }

    async fn list_trash(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<TrashPage, StorageError> {
        let offset: usize = match cursor {
            Some(c) if !c.trim().is_empty() => c.trim().parse().map_err(|_| {
                StorageError::InvalidInput(format!("invalid pagination cursor `{c}`"))
            })?,
            _ => 0,
        };
        let page_limit = limit.clamp(1, MAX_LIST_LIMIT);
        let mut url = self.endpoint_url("/trash/resources")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("path", "trash:/");
            q.append_pair("limit", &page_limit.to_string());
            q.append_pair("offset", &offset.to_string());
        }
        let resp = self.send_api(Method::GET, url).await?;
        let res: YandexResource = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Yandex Disk trash JSON: {err}"))
        })?;
        let Some(embedded) = res.embedded else {
            return Ok(TrashPage::default());
        };
        let item_count = embedded.items.len();
        let effective_offset = embedded.offset.unwrap_or(offset);
        let next_offset = effective_offset.saturating_add(item_count);
        let next_cursor = embedded
            .total
            .filter(|&total| item_count > 0 && next_offset < total)
            .map(|_| next_offset.to_string());

        let entries = embedded
            .items
            .into_iter()
            .map(|item| {
                let kind = match item.resource_type.as_str() {
                    "dir" => EntryKind::Folder,
                    _ => EntryKind::File,
                };
                let size = match kind {
                    EntryKind::File => item.size,
                    EntryKind::Folder | EntryKind::VirtualDocument => None,
                };
                let name = if !item.name.is_empty() {
                    item.name
                } else {
                    item.path
                        .strip_prefix("trash:")
                        .unwrap_or(&item.path)
                        .rsplit('/')
                        .next()
                        .unwrap_or(&item.path)
                        .to_owned()
                };
                let original_path = item
                    .origin_path
                    .filter(|s| !s.trim().is_empty())
                    .map(|p| self.to_logical_path(&p));
                let deleted_at = item
                    .deleted
                    .filter(|s| !s.is_empty())
                    .or_else(|| item.modified.filter(|s| !s.is_empty()));
                TrashEntry {
                    id: item.path,
                    name,
                    original_path,
                    kind,
                    size,
                    deleted_at,
                }
            })
            .collect();

        Ok(TrashPage {
            entries,
            next_cursor,
        })
    }

    async fn restore_trash(&self, trash_id: &str) -> Result<Entry, StorageError> {
        let trimmed = validate_trash_id(trash_id)?;
        let mut url = self.endpoint_url("/trash/resources/restore")?;
        url.query_pairs_mut().append_pair("path", trimmed);
        let resp = self.send_api(Method::PUT, url).await?;

        if resp.status() == StatusCode::ACCEPTED {
            self.maybe_poll_accepted(resp).await?;
            return Ok(self.fallback_restored_entry(trimmed));
        }

        if let Ok(link) = resp.json::<YandexLink>().await
            && let Some(raw_path) = extract_path_from_href(&link.href)
        {
            let remote = raw_path.strip_prefix("disk:").unwrap_or(&raw_path);
            let res = self.fetch_resource(remote, 0, None).await?;
            return Ok(self.resource_to_entry(res));
        }

        Ok(self.fallback_restored_entry(trimmed))
    }

    async fn purge_trash(&self, trash_id: &str) -> Result<(), StorageError> {
        let trimmed = validate_trash_id(trash_id)?;
        let mut url = self.endpoint_url("/trash/resources")?;
        url.query_pairs_mut().append_pair("path", trimmed);
        let resp = self.send_api(Method::DELETE, url).await?;
        self.maybe_poll_accepted(resp).await
    }
}

impl YandexDiskProvider {
    fn fallback_restored_entry(&self, trash_id: &str) -> Entry {
        let stripped = trash_id.strip_prefix("trash:").unwrap_or(trash_id);
        let logical = self.to_logical_path(stripped);
        let name = logical
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(trash_id)
            .to_owned();
        Entry {
            name,
            id: None,
            path: Some(logical),
            kind: EntryKind::File,
            size: None,
            created_at: None,
            modified_at: None,
            mime_type: None,
            hashes: FileHashes::default(),
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        }
    }
}

fn validate_trash_id(raw: &str) -> Result<&str, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(StorageError::InvalidInput("invalid trash_id".into()));
    }
    let inner = trimmed
        .strip_prefix("trash:")
        .unwrap_or(trimmed)
        .trim_matches('/');
    if inner.is_empty() {
        return Err(StorageError::InvalidInput(
            "trash_id must identify a specific item, not the trash root".into(),
        ));
    }
    Ok(trimmed)
}

fn extract_path_from_href(href: &str) -> Option<String> {
    let url = Url::parse(href).ok()?;
    url.query_pairs()
        .find(|(k, _)| k == "path")
        .map(|(_, v)| v.into_owned())
        .filter(|s| !s.trim().is_empty())
}

fn normalize_root_path(raw: Option<&str>) -> Result<Option<String>, StorageError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let norm = normalize_path(s)?;
    if norm == "/" {
        Ok(None)
    } else {
        Ok(Some(norm))
    }
}

/// Strip ALL query parameter values from a signed transfer URL (download/upload `href`)
/// so signed tokens, hashes, and temporary credentials never appear in errors or logs.
fn redact_href(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return redact_text(raw, &[]);
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }
    if url.query().is_some() {
        url.set_query(None);
        return format!("{url}?[redacted]");
    }
    url.to_string()
}

fn sanitize_transfer_error(text: &str, raw_href: &str, safe_href: &str) -> String {
    let replaced = text.replace(raw_href, safe_href);
    redact_text(&replaced, &[])
}

fn parse_retry_after(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

async fn map_api_error(resp: Response, token_secret: &str) -> StorageError {
    let status = resp.status();
    let retry_after = parse_retry_after(&resp);
    let body = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str::<YandexErrorBody>(&body).ok();
    let code = parsed.as_ref().and_then(|e| e.error.as_deref());
    let detail_raw = parsed
        .as_ref()
        .and_then(|e| e.description.as_deref().or(e.message.as_deref()))
        .unwrap_or(&body);
    let detail = truncate(&redact_text(detail_raw, &[token_secret]), 400);

    match code {
        Some("DiskNotFoundError" | "DiskPathDoesntExistsError" | "DiskOperationNotFoundError") => {
            return StorageError::NotFound(detail);
        }
        Some(
            "DiskPathAlreadyExistsError"
            | "DiskResourceAlreadyExistsError"
            | "DiskPathPointsToExistentDirectoryError",
        ) => {
            return StorageError::AlreadyExists(detail);
        }
        Some(
            "DiskResourceUploadLimitExceededError"
            | "DiskNoSpaceError"
            | "DiskLimitExceededError"
            | "DiskUploadTrafficLimitExceededError",
        ) => {
            return StorageError::QuotaExceeded(detail);
        }
        Some("UnauthorizedError") => return StorageError::Unauthorized(detail),
        Some("ForbiddenError") => return StorageError::Forbidden(detail),
        Some("TooManyRequestsError") => {
            return StorageError::RateLimited {
                message: detail,
                retry_after_secs: retry_after,
            };
        }
        Some("FieldValidationError") => return StorageError::InvalidInput(detail),
        _ => {}
    }

    let fallback_msg = if detail.is_empty() {
        format!("HTTP {}", status.as_u16())
    } else {
        detail
    };
    map_status_fallback(status, &fallback_msg, retry_after)
}

fn map_status_fallback(
    status: StatusCode,
    message: &str,
    retry_after_secs: Option<u64>,
) -> StorageError {
    match status {
        StatusCode::UNAUTHORIZED => StorageError::Unauthorized(message.to_owned()),
        StatusCode::FORBIDDEN => StorageError::Forbidden(message.to_owned()),
        StatusCode::NOT_FOUND => StorageError::NotFound(message.to_owned()),
        StatusCode::CONFLICT => StorageError::AlreadyExists(message.to_owned()),
        StatusCode::TOO_MANY_REQUESTS => StorageError::RateLimited {
            message: message.to_owned(),
            retry_after_secs,
        },
        StatusCode::INSUFFICIENT_STORAGE => StorageError::QuotaExceeded(message.to_owned()),
        StatusCode::BAD_REQUEST => StorageError::InvalidInput(message.to_owned()),
        _ => StorageError::Provider(message.to_owned()),
    }
}

#[derive(Debug, Deserialize)]
struct YandexDiskInfo {
    #[serde(default)]
    used_space: Option<u64>,
    #[serde(default)]
    total_space: Option<u64>,
    #[serde(default)]
    user: Option<YandexUser>,
}

#[derive(Debug, Deserialize)]
struct YandexUser {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    login: Option<String>,
}

#[derive(Debug, Deserialize)]
struct YandexResource {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    #[serde(rename = "type", default)]
    resource_type: String,
    #[serde(default)]
    resource_id: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    deleted: Option<String>,
    #[serde(default)]
    origin_path: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    md5: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(rename = "_embedded", default)]
    embedded: Option<YandexEmbedded>,
}

#[derive(Debug, Deserialize)]
struct YandexEmbedded {
    #[serde(default)]
    items: Vec<YandexResource>,
    #[serde(default)]
    total: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct YandexLink {
    href: String,
}

#[derive(Debug, Deserialize)]
struct YandexOperationStatus {
    status: String,
}

#[derive(Debug, Deserialize)]
struct YandexErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    message: Option<String>,
}
