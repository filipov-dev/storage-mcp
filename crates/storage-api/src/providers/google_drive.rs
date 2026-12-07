//! Google Drive API v3 provider (`https://www.googleapis.com`).

use std::sync::Arc;

use async_trait::async_trait;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rand::Rng as _;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use url::Url;

use crate::config::{ProviderKind, StorageAccountConfig};
use crate::credentials::{CredentialStore, SecretString};
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, ExportFormat, FileHashes, FileVersion,
    ListPage, NodeRef, ReadContent, ShareLink, StorageInfo, StreamHashResult, TrashEntry,
    TrashPage, join_path, normalize_path, validate_entry_name,
};
use crate::oauth::OAuthTokenManager;
use crate::provider::StorageProvider;
use crate::redact::{redact_text, redact_url};
use crate::tls::{
    DEFAULT_REQUEST_TIMEOUT, build_http_client, hash_response_limited, read_response_limited,
    validate_endpoint_url_for_client,
};

/// Default Google APIs base URL.
pub const DEFAULT_GOOGLE_DRIVE_BASE_URL: &str = "https://www.googleapis.com";

const FILE_FIELDS: &str = "id,name,mimeType,size,createdTime,modifiedTime,md5Checksum,sha1Checksum,sha256Checksum,parents,webViewLink";
const LIST_FIELDS: &str = "nextPageToken,files(id,name,mimeType,size,createdTime,modifiedTime,md5Checksum,sha1Checksum,sha256Checksum,parents,webViewLink)";
const RESOLVE_FIELDS: &str = "files(id,name,mimeType,size,createdTime,modifiedTime,md5Checksum,sha1Checksum,sha256Checksum,parents,webViewLink)";
const TRASH_LIST_FIELDS: &str =
    "nextPageToken,files(id,name,mimeType,size,modifiedTime,trashedTime,parents)";
const REVISIONS_FIELDS: &str = "revisions(id,modifiedTime,size,md5Checksum)";

const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const DOC_MIME: &str = "application/vnd.google-apps.document";
const SHEET_MIME: &str = "application/vnd.google-apps.spreadsheet";
const SLIDES_MIME: &str = "application/vnd.google-apps.presentation";

const MAX_PAGE_SIZE: usize = 1000;

/// Strict path-segment percent-encoding set so Drive IDs cannot inject `/` or `?` or `#`.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\');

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

/// Google Drive API v3 storage provider (`AddressingMode::IdBased`).
pub struct GoogleDriveProvider {
    http: Client,
    base_url: String,
    root_path: Option<String>,
    include_shared_drives: bool,
    drive_id: Option<String>,
    auth: AuthSource,
}

impl GoogleDriveProvider {
    /// Construct a production provider from account configuration and OS credential store.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Self, StorageError> {
        if account.provider != ProviderKind::GoogleDrive {
            return Err(StorageError::InvalidInput(format!(
                "expected GoogleDrive account config, got {}",
                account.provider.display_name()
            )));
        }
        account.validate()?;
        let root_path = normalize_root_path(account.root_path.as_deref())?;
        let include_shared_drives = account.google_include_shared_drives.unwrap_or(false);
        let drive_id = account
            .google_drive_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let token_mgr = OAuthTokenManager::from_account(profile, account, store)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            base_url: DEFAULT_GOOGLE_DRIVE_BASE_URL.to_owned(),
            root_path,
            include_shared_drives,
            drive_id,
            auth: AuthSource::OAuth(Box::new(token_mgr)),
        })
    }

    /// Construct a provider pointed at a custom base URL (e.g. `wiremock`) with a static Bearer token.
    pub fn new_for_test(base_url: &str, token: &str) -> Result<Self, StorageError> {
        let validated = validate_endpoint_url_for_client(base_url, true)?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            base_url: validated.as_str().trim_end_matches('/').to_owned(),
            root_path: None,
            include_shared_drives: false,
            drive_id: None,
            auth: AuthSource::Static(SecretString::new(token)),
        })
    }

    /// Configure an optional root path prefix (e.g. `/Work`).
    pub fn with_root_path(mut self, root_path: &str) -> Result<Self, StorageError> {
        self.root_path = normalize_root_path(Some(root_path))?;
        Ok(self)
    }

    /// Enable or disable Google Shared Drives support (`supportsAllDrives=true`).
    pub fn with_shared_drives(mut self, include: bool) -> Self {
        self.include_shared_drives = include;
        self
    }

    /// Scope browsing and search to a specific Google Shared Drive ID.
    pub fn with_drive_id(mut self, drive_id: &str) -> Result<Self, StorageError> {
        let trimmed = drive_id.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/')
        {
            return Err(StorageError::InvalidInput(
                "google_drive_id contains invalid characters".into(),
            ));
        }
        self.drive_id = Some(trimmed.to_owned());
        Ok(self)
    }

    fn supports_all_drives(&self) -> bool {
        self.include_shared_drives || self.drive_id.is_some()
    }

    fn effective_root_id(&self) -> &str {
        self.drive_id.as_deref().unwrap_or("root")
    }

    fn is_root_id(&self, id: &str) -> bool {
        id == "root" || self.drive_id.as_deref() == Some(id)
    }

    fn append_shared_drive_params(&self, url: &mut Url, is_list_or_search: bool) {
        if !self.supports_all_drives() {
            return;
        }
        let mut q = url.query_pairs_mut();
        q.append_pair("supportsAllDrives", "true");
        if is_list_or_search {
            q.append_pair("includeItemsFromAllDrives", "true");
            if let Some(did) = &self.drive_id {
                q.append_pair("corpora", "drive");
                q.append_pair("driveId", did);
            }
        }
    }

    fn endpoint_url(&self, path: &str) -> Result<Url, StorageError> {
        Url::parse(&format!("{}{path}", self.base_url)).map_err(|err| {
            StorageError::InvalidInput(format!("invalid Google Drive API URL: {err}"))
        })
    }

    async fn send_request(
        &self,
        method: Method,
        url: Url,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, StorageError> {
        let mut retried = false;
        loop {
            let token = self.auth.token().await?;
            let auth_header = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                .map_err(|_| StorageError::Credentials("invalid OAuth token characters".into()))?;
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, auth_header);
            if let Some(ct) = content_type {
                req = req.header(CONTENT_TYPE, ct);
            }
            if let Some(bytes) = &body {
                req = req.body(bytes.clone());
            }
            let resp = req.send().await.map_err(|err| {
                StorageError::Transport(format!(
                    "Google Drive request failed ({}): {}",
                    redact_url(url.as_str()),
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

    async fn send_json(
        &self,
        method: Method,
        url: Url,
        payload: &Value,
    ) -> Result<Response, StorageError> {
        let bytes = serde_json::to_vec(payload).map_err(|err| {
            StorageError::InvalidInput(format!("failed serializing request JSON: {err}"))
        })?;
        self.send_request(
            method,
            url,
            Some("application/json; charset=UTF-8"),
            Some(bytes),
        )
        .await
    }

    async fn get_file_by_id(&self, file_id: &str) -> Result<DriveFile, StorageError> {
        let encoded = encode_segment(file_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded}"))?;
        url.query_pairs_mut().append_pair("fields", FILE_FIELDS);
        self.append_shared_drive_params(&mut url, false);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        resp.json::<DriveFile>()
            .await
            .map_err(|err| StorageError::Provider(format!("invalid Google Drive file JSON: {err}")))
    }

    async fn find_children_by_name(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<Vec<DriveFile>, StorageError> {
        let query = format!(
            "'{}' in parents and name = '{}' and trashed = false",
            escape_drive_query_literal(parent_id),
            escape_drive_query_literal(name)
        );
        let mut url = self.endpoint_url("/drive/v3/files")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("q", &query);
            q.append_pair("fields", RESOLVE_FIELDS);
            q.append_pair("pageSize", "100");
        }
        self.append_shared_drive_params(&mut url, true);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DriveFileList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive file list JSON: {err}"))
        })?;
        Ok(list.files)
    }

    async fn resolve_target_id(&self, target: &NodeRef) -> Result<String, StorageError> {
        match target {
            NodeRef::Id(id) => {
                let trimmed = id.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(StorageError::InvalidInput(
                        "invalid Google Drive file id".into(),
                    ));
                }
                if trimmed == "root" {
                    Ok(self.effective_root_id().to_owned())
                } else {
                    Ok(trimmed.to_owned())
                }
            }
            NodeRef::Path(raw) => {
                let norm = normalize_path(raw)?;
                if norm == "/" && self.root_path.is_none() {
                    return Ok(self.effective_root_id().to_owned());
                }
                let entry = self.resolve_path(&norm).await?;
                entry.id.ok_or_else(|| {
                    StorageError::Provider("Google Drive entry missing file id".into())
                })
            }
        }
    }

    async fn fetch_web_view_link(&self, file_id: &str) -> Result<String, StorageError> {
        let encoded = encode_segment(file_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded}"))?;
        url.query_pairs_mut().append_pair("fields", "webViewLink");
        self.append_shared_drive_params(&mut url, false);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let meta: DriveWebViewLink = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive webViewLink JSON: {err}"))
        })?;
        meta.web_view_link
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| StorageError::Provider("Google Drive did not return webViewLink".into()))
    }

    async fn fetch_permissions(&self, file_id: &str) -> Result<Vec<DrivePermission>, StorageError> {
        let encoded = encode_segment(file_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded}/permissions"))?;
        url.query_pairs_mut()
            .append_pair("fields", "permissions(id,type,role)");
        self.append_shared_drive_params(&mut url, false);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DrivePermissionList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive permissions JSON: {err}"))
        })?;
        Ok(list.permissions)
    }
}

#[async_trait]
impl StorageProvider for GoogleDriveProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::GoogleDrive
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: AddressingMode::IdBased,
            native_hashes: vec!["md5".into(), "sha1".into(), "sha256".into()],
            supports_share: true,
            share_is_presigned: false,
            supports_virtual_docs: true,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        let mut url = self.endpoint_url("/drive/v3/about")?;
        url.query_pairs_mut()
            .append_pair("fields", "user,storageQuota");
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let about: DriveAbout = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive about JSON: {err}"))
        })?;
        let account_label = about.user.and_then(|u| {
            u.email_address
                .filter(|s| !s.trim().is_empty())
                .or_else(|| u.display_name.filter(|s| !s.trim().is_empty()))
        });
        let (used_bytes, total_bytes) = match about.storage_quota {
            Some(q) => (q.usage, q.limit),
            None => (None, None),
        };
        Ok(StorageInfo {
            provider: ProviderKind::GoogleDrive,
            account_label,
            used_bytes,
            total_bytes,
        })
    }

    async fn resolve_path(&self, path: &str) -> Result<Entry, StorageError> {
        let logical = normalize_path(path)?;
        let effective = match &self.root_path {
            None => logical.clone(),
            Some(prefix) => {
                if logical == "/" {
                    prefix.clone()
                } else {
                    format!("{prefix}{logical}")
                }
            }
        };

        if effective == "/" {
            let root = self.get_file_by_id(self.effective_root_id()).await?;
            let mut entry = drive_file_to_entry(root, Some("/".to_owned()));
            if entry.name.is_empty() {
                entry.name = "/".to_owned();
            }
            return Ok(entry);
        }

        let segments: Vec<&str> = effective.trim_start_matches('/').split('/').collect();
        let prefix_seg_count = self
            .root_path
            .as_deref()
            .map(|p| p.trim_start_matches('/').split('/').count())
            .unwrap_or(0);

        let mut parent_id = self.effective_root_id().to_owned();
        let mut current_logical = String::new();
        let mut resolved_entry: Option<Entry> = None;

        for (idx, seg) in segments.iter().enumerate() {
            let reported_path = if idx < prefix_seg_count {
                "/".to_owned()
            } else {
                current_logical.push('/');
                current_logical.push_str(seg);
                current_logical.clone()
            };

            let matches = self.find_children_by_name(&parent_id, seg).await?;
            match matches.len() {
                0 => return Err(StorageError::NotFound(reported_path)),
                1 => {
                    let file = matches.into_iter().next().expect("checked len == 1");
                    let next_id = file.id.clone();
                    let entry = drive_file_to_entry(file, Some(reported_path));
                    parent_id = next_id;
                    resolved_entry = Some(entry);
                }
                _ => {
                    let candidates = matches
                        .into_iter()
                        .map(|f| drive_file_to_entry(f, Some(reported_path.clone())))
                        .collect();
                    return Err(StorageError::AmbiguousPath {
                        path: reported_path,
                        candidates,
                    });
                }
            }
        }

        let mut entry = resolved_entry.ok_or_else(|| StorageError::NotFound(logical.clone()))?;
        entry.path = Some(logical);
        Ok(entry)
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        let parent_id = self.resolve_target_id(target).await?;
        let parent_path = match target {
            NodeRef::Path(p) => Some(normalize_path(p)?),
            NodeRef::Id(_) => None,
        };
        let page_size = limit.clamp(1, MAX_PAGE_SIZE);
        let query = format!(
            "'{}' in parents and trashed = false",
            escape_drive_query_literal(&parent_id)
        );
        let mut url = self.endpoint_url("/drive/v3/files")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("q", &query);
            q.append_pair("pageSize", &page_size.to_string());
            q.append_pair("fields", LIST_FIELDS);
            if let Some(tok) = cursor.map(str::trim).filter(|s| !s.is_empty()) {
                q.append_pair("pageToken", tok);
            }
        }
        self.append_shared_drive_params(&mut url, true);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DriveFileList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive list JSON: {err}"))
        })?;
        let entries = list
            .files
            .into_iter()
            .map(|f| {
                let child_path = parent_path
                    .as_deref()
                    .and_then(|pp| join_path(pp, &f.name).ok());
                drive_file_to_entry(f, child_path)
            })
            .collect();
        Ok(ListPage {
            entries,
            next_cursor: list.next_page_token.filter(|s| !s.is_empty()),
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        match target {
            NodeRef::Id(id) => {
                let trimmed = id.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(StorageError::InvalidInput(
                        "invalid Google Drive file id".into(),
                    ));
                }
                let effective_id = if trimmed == "root" {
                    self.effective_root_id()
                } else {
                    trimmed
                };
                let file = self.get_file_by_id(effective_id).await?;
                Ok(drive_file_to_entry(file, None))
            }
            NodeRef::Path(raw) => self.resolve_path(raw).await,
        }
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let entry = self.get_metadata(target).await?;
        let file_id = entry
            .id
            .as_deref()
            .ok_or_else(|| StorageError::Provider("Google Drive entry missing file id".into()))?;
        let encoded_id = encode_segment(file_id);

        match entry.kind {
            EntryKind::Folder => Err(StorageError::InvalidInput(
                "cannot read content of a folder".into(),
            )),
            EntryKind::VirtualDocument => {
                let chosen_mime = match export_mime.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(m) => m.to_owned(),
                    None => default_export_mime(entry.mime_type.as_deref())
                        .ok_or_else(|| {
                            StorageError::Unsupported(format!(
                                "no default export format for virtual document `{}`",
                                entry.mime_type.as_deref().unwrap_or("unknown")
                            ))
                        })?
                        .to_owned(),
                };
                let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}/export"))?;
                url.query_pairs_mut().append_pair("mimeType", &chosen_mime);
                let resp = self.send_request(Method::GET, url, None, None).await?;
                let bytes = read_response_limited(resp, max_bytes).await?;
                Ok(ReadContent {
                    bytes,
                    mime_type: Some(chosen_mime.clone()),
                    exported_as: Some(chosen_mime),
                })
            }
            EntryKind::File => {
                if let Some(actual) = entry.size
                    && actual > max_bytes
                {
                    return Err(StorageError::TooLarge {
                        limit: max_bytes,
                        actual: Some(actual),
                    });
                }
                let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
                url.query_pairs_mut().append_pair("alt", "media");
                self.append_shared_drive_params(&mut url, false);
                let resp = self.send_request(Method::GET, url, None, None).await?;
                let resp_ct = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
                    .filter(|s| !s.is_empty());
                let bytes = read_response_limited(resp, max_bytes).await?;
                Ok(ReadContent {
                    bytes,
                    mime_type: entry.mime_type.or(resp_ct),
                    exported_as: None,
                })
            }
        }
    }

    async fn stream_sha256(
        &self,
        target: &NodeRef,
        max_bytes: u64,
    ) -> Result<StreamHashResult, StorageError> {
        let entry = self.get_metadata(target).await?;
        let file_id = entry
            .id
            .as_deref()
            .ok_or_else(|| StorageError::Provider("Google Drive entry missing file id".into()))?;

        match entry.kind {
            EntryKind::Folder => Err(StorageError::InvalidInput("cannot hash a folder".into())),
            EntryKind::VirtualDocument => Err(StorageError::Unsupported(
                "cannot compute binary SHA-256 of a virtual Google document".into(),
            )),
            EntryKind::File => {
                if let Some(actual) = entry.size
                    && actual > max_bytes
                {
                    return Err(StorageError::TooLarge {
                        limit: max_bytes,
                        actual: Some(actual),
                    });
                }
                let encoded_id = encode_segment(file_id);
                let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
                url.query_pairs_mut().append_pair("alt", "media");
                self.append_shared_drive_params(&mut url, false);
                let resp = self.send_request(Method::GET, url, None, None).await?;
                hash_response_limited(resp, max_bytes).await
            }
        }
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let name = validate_entry_name(name)?;
        let parent_id = self.resolve_target_id(parent).await?;
        let mut url = self.endpoint_url("/drive/v3/files")?;
        url.query_pairs_mut().append_pair("fields", FILE_FIELDS);
        self.append_shared_drive_params(&mut url, false);
        let payload = json!({
            "name": name,
            "mimeType": FOLDER_MIME,
            "parents": [parent_id],
        });
        let resp = self.send_json(Method::POST, url, &payload).await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive folder JSON: {err}"))
        })?;
        let known_path = match parent {
            NodeRef::Path(p) => normalize_path(p)
                .ok()
                .and_then(|pp| join_path(&pp, &file.name).ok()),
            NodeRef::Id(_) => None,
        };
        Ok(drive_file_to_entry(file, known_path))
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
        let parent_id = self.resolve_target_id(parent).await?;
        let known_path = match parent {
            NodeRef::Path(p) => normalize_path(p)
                .ok()
                .and_then(|pp| join_path(&pp, &name).ok()),
            NodeRef::Id(_) => None,
        };
        let media_ct = content_type.unwrap_or("application/octet-stream");

        let existing = self.find_children_by_name(&parent_id, &name).await?;
        if !existing.is_empty() {
            if !overwrite {
                return Err(StorageError::AlreadyExists(known_path.unwrap_or(name)));
            }
            if existing.len() > 1 {
                let candidates = existing
                    .into_iter()
                    .map(|f| drive_file_to_entry(f, known_path.clone()))
                    .collect();
                return Err(StorageError::AmbiguousPath {
                    path: known_path.unwrap_or(name),
                    candidates,
                });
            }
            let existing_id = existing.into_iter().next().expect("checked len == 1").id;
            let encoded_id = encode_segment(&existing_id);
            let mut url = self.endpoint_url(&format!("/upload/drive/v3/files/{encoded_id}"))?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("uploadType", "media");
                q.append_pair("fields", FILE_FIELDS);
            }
            self.append_shared_drive_params(&mut url, false);
            let resp = self
                .send_request(Method::PATCH, url, Some(media_ct), Some(content.to_vec()))
                .await?;
            let file: DriveFile = resp.json().await.map_err(|err| {
                StorageError::Provider(format!("invalid Google Drive upload JSON: {err}"))
            })?;
            return Ok(drive_file_to_entry(file, known_path));
        }

        let boundary = generate_multipart_boundary();
        let metadata = json!({
            "name": name,
            "parents": [parent_id],
        });
        let metadata_json = serde_json::to_vec(&metadata).map_err(|err| {
            StorageError::InvalidInput(format!("failed serializing metadata JSON: {err}"))
        })?;
        let body = build_multipart_related(&boundary, &metadata_json, media_ct, content);
        let multipart_ct = format!("multipart/related; boundary={boundary}");

        let mut url = self.endpoint_url("/upload/drive/v3/files")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("uploadType", "multipart");
            q.append_pair("fields", FILE_FIELDS);
        }
        self.append_shared_drive_params(&mut url, false);
        let resp = self
            .send_request(Method::POST, url, Some(&multipart_ct), Some(body))
            .await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive multipart upload JSON: {err}"))
        })?;
        Ok(drive_file_to_entry(file, known_path))
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let src_entry = self.get_metadata(source).await?;
        let src_id = src_entry
            .id
            .as_deref()
            .ok_or_else(|| StorageError::Provider("Google Drive entry missing file id".into()))?;
        if self.is_root_id(src_id) {
            return Err(StorageError::InvalidInput("cannot move root folder".into()));
        }
        let dest_id = self.resolve_target_id(dest_parent).await?;
        let validated_name = new_name.map(validate_entry_name).transpose()?;

        let remove_parents: Vec<&str> = src_entry
            .parent_ids
            .iter()
            .map(String::as_str)
            .filter(|p| *p != dest_id)
            .collect();
        let need_add = !src_entry.parent_ids.iter().any(|p| p == &dest_id);

        let encoded_id = encode_segment(src_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("fields", FILE_FIELDS);
            if need_add {
                q.append_pair("addParents", &dest_id);
            }
            if !remove_parents.is_empty() {
                q.append_pair("removeParents", &remove_parents.join(","));
            }
        }
        self.append_shared_drive_params(&mut url, false);
        let payload = match &validated_name {
            Some(n) => json!({ "name": n }),
            None => json!({}),
        };
        let resp = self.send_json(Method::PATCH, url, &payload).await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive move JSON: {err}"))
        })?;
        let known_path = match dest_parent {
            NodeRef::Path(p) => normalize_path(p)
                .ok()
                .and_then(|pp| join_path(&pp, &file.name).ok()),
            NodeRef::Id(_) => None,
        };
        Ok(drive_file_to_entry(file, known_path))
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let src_id = self.resolve_target_id(source).await?;
        let dest_id = self.resolve_target_id(dest_parent).await?;
        let validated_name = new_name.map(validate_entry_name).transpose()?;

        let encoded_id = encode_segment(&src_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}/copy"))?;
        url.query_pairs_mut().append_pair("fields", FILE_FIELDS);
        self.append_shared_drive_params(&mut url, false);

        let payload = match &validated_name {
            Some(n) => json!({ "parents": [dest_id], "name": n }),
            None => json!({ "parents": [dest_id] }),
        };
        let resp = self.send_json(Method::POST, url, &payload).await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive copy JSON: {err}"))
        })?;
        let known_path = match dest_parent {
            NodeRef::Path(p) => normalize_path(p)
                .ok()
                .and_then(|pp| join_path(&pp, &file.name).ok()),
            NodeRef::Id(_) => None,
        };
        Ok(drive_file_to_entry(file, known_path))
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let validated = validate_entry_name(new_name)?;
        let target_id = self.resolve_target_id(target).await?;
        if self.is_root_id(&target_id) {
            return Err(StorageError::InvalidInput(
                "cannot rename root folder".into(),
            ));
        }
        let encoded_id = encode_segment(&target_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
        url.query_pairs_mut().append_pair("fields", FILE_FIELDS);
        self.append_shared_drive_params(&mut url, false);
        let payload = json!({ "name": validated });
        let resp = self.send_json(Method::PATCH, url, &payload).await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive rename JSON: {err}"))
        })?;
        Ok(drive_file_to_entry(file, None))
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let target_id = self.resolve_target_id(target).await?;
        if self.is_root_id(&target_id) {
            return Err(StorageError::InvalidInput(
                "cannot delete root folder".into(),
            ));
        }
        let encoded_id = encode_segment(&target_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
        self.append_shared_drive_params(&mut url, false);
        let payload = json!({ "trashed": true });
        let _ = self.send_json(Method::PATCH, url, &payload).await?;
        Ok(())
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        let target_id = self.resolve_target_id(target).await?;
        let perms: Vec<DrivePermission> = self
            .fetch_permissions(&target_id)
            .await?
            .into_iter()
            .filter(|p| p.perm_type == "anyone")
            .collect();
        if perms.is_empty() {
            return Ok(Vec::new());
        }
        let web_view_link = self.fetch_web_view_link(&target_id).await?;
        Ok(perms
            .into_iter()
            .map(|p| ShareLink {
                id: Some(p.id),
                url: web_view_link.clone(),
                role: p.role,
                expires_at: None,
                is_presigned: false,
            })
            .collect())
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        _expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        let target_id = self.resolve_target_id(target).await?;
        let encoded_id = encode_segment(&target_id);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}/permissions"))?;
        url.query_pairs_mut().append_pair("fields", "id,type,role");
        self.append_shared_drive_params(&mut url, false);
        let payload = json!({
            "type": "anyone",
            "role": "reader",
        });
        let resp = self.send_json(Method::POST, url, &payload).await?;
        let perm: DrivePermission = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive permission JSON: {err}"))
        })?;
        let web_view_link = self.fetch_web_view_link(&target_id).await?;
        Ok(ShareLink {
            id: Some(perm.id),
            url: web_view_link,
            role: perm.role,
            expires_at: None,
            is_presigned: false,
        })
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let target_id = self.resolve_target_id(target).await?;
        let encoded_id = encode_segment(&target_id);
        if let Some(perm_id) = share_id {
            let trimmed = perm_id.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(StorageError::InvalidInput("invalid permission id".into()));
            }
            let encoded_perm = encode_segment(trimmed);
            let mut url = self.endpoint_url(&format!(
                "/drive/v3/files/{encoded_id}/permissions/{encoded_perm}"
            ))?;
            self.append_shared_drive_params(&mut url, false);
            let _ = self.send_request(Method::DELETE, url, None, None).await?;
            return Ok(());
        }
        let perms = self.fetch_permissions(&target_id).await?;
        for perm in perms.into_iter().filter(|p| p.perm_type == "anyone") {
            let encoded_perm = encode_segment(&perm.id);
            let mut url = self.endpoint_url(&format!(
                "/drive/v3/files/{encoded_id}/permissions/{encoded_perm}"
            ))?;
            self.append_shared_drive_params(&mut url, false);
            let _ = self.send_request(Method::DELETE, url, None, None).await?;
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

        let is_root_scope = match root {
            NodeRef::Path(p) => normalize_path(p)? == "/" && self.root_path.is_none(),
            NodeRef::Id(id) => self.is_root_id(id.trim()),
        };

        let escaped_query = escape_drive_query_literal(trimmed);
        let drive_query = if is_root_scope {
            format!("name contains '{escaped_query}' and trashed = false")
        } else {
            let parent_id = self.resolve_target_id(root).await?;
            format!(
                "'{}' in parents and name contains '{escaped_query}' and trashed = false",
                escape_drive_query_literal(&parent_id)
            )
        };

        let page_size = max_results.clamp(1, MAX_PAGE_SIZE);
        let mut url = self.endpoint_url("/drive/v3/files")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("q", &drive_query);
            q.append_pair("pageSize", &page_size.to_string());
            q.append_pair("fields", RESOLVE_FIELDS);
        }
        self.append_shared_drive_params(&mut url, true);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DriveFileList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive search JSON: {err}"))
        })?;
        Ok(list
            .files
            .into_iter()
            .map(|f| drive_file_to_entry(f, None))
            .collect())
    }

    async fn list_trash(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<TrashPage, StorageError> {
        let page_size = limit.clamp(1, MAX_PAGE_SIZE);
        let mut url = self.endpoint_url("/drive/v3/files")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("q", "trashed = true");
            q.append_pair("pageSize", &page_size.to_string());
            q.append_pair("fields", TRASH_LIST_FIELDS);
            if let Some(tok) = cursor.map(str::trim).filter(|s| !s.is_empty()) {
                q.append_pair("pageToken", tok);
            }
        }
        self.append_shared_drive_params(&mut url, true);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DriveFileList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive trash list JSON: {err}"))
        })?;
        let entries = list
            .files
            .into_iter()
            .map(|f| {
                let mime_ref = f.mime_type.as_deref();
                let kind = if mime_ref == Some(FOLDER_MIME) {
                    EntryKind::Folder
                } else if virtual_doc_exports(mime_ref).is_some() {
                    EntryKind::VirtualDocument
                } else {
                    EntryKind::File
                };
                let size = match kind {
                    EntryKind::File => f.size,
                    EntryKind::Folder | EntryKind::VirtualDocument => None,
                };
                let deleted_at = f
                    .trashed_time
                    .filter(|s| !s.is_empty())
                    .or_else(|| f.modified_time.filter(|s| !s.is_empty()));
                TrashEntry {
                    id: f.id,
                    name: f.name,
                    original_path: None,
                    kind,
                    size,
                    deleted_at,
                }
            })
            .collect();
        Ok(TrashPage {
            entries,
            next_cursor: list.next_page_token.filter(|s| !s.is_empty()),
        })
    }

    async fn restore_trash(&self, trash_id: &str) -> Result<Entry, StorageError> {
        let trimmed = trash_id.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) || self.is_root_id(trimmed) {
            return Err(StorageError::InvalidInput("invalid trash file id".into()));
        }
        let encoded_id = encode_segment(trimmed);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
        url.query_pairs_mut().append_pair("fields", FILE_FIELDS);
        self.append_shared_drive_params(&mut url, false);
        let payload = json!({ "trashed": false });
        let resp = self.send_json(Method::PATCH, url, &payload).await?;
        let file: DriveFile = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive restore JSON: {err}"))
        })?;
        Ok(drive_file_to_entry(file, None))
    }

    async fn purge_trash(&self, trash_id: &str) -> Result<(), StorageError> {
        let trimmed = trash_id.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) || self.is_root_id(trimmed) {
            return Err(StorageError::InvalidInput("invalid trash file id".into()));
        }
        let encoded_id = encode_segment(trimmed);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}"))?;
        self.append_shared_drive_params(&mut url, false);
        let _ = self.send_request(Method::DELETE, url, None, None).await?;
        Ok(())
    }

    async fn list_versions(
        &self,
        target: &NodeRef,
        limit: usize,
    ) -> Result<Vec<FileVersion>, StorageError> {
        let file_id = self.resolve_target_id(target).await?;
        let encoded_id = encode_segment(&file_id);
        let page_size = limit.clamp(1, MAX_PAGE_SIZE);
        let mut url = self.endpoint_url(&format!("/drive/v3/files/{encoded_id}/revisions"))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("pageSize", &page_size.to_string());
            q.append_pair("fields", REVISIONS_FIELDS);
        }
        self.append_shared_drive_params(&mut url, false);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let list: DriveRevisionList = resp.json().await.map_err(|err| {
            StorageError::Provider(format!("invalid Google Drive revisions JSON: {err}"))
        })?;
        let total = list.revisions.len();
        let mut versions: Vec<FileVersion> = list
            .revisions
            .into_iter()
            .enumerate()
            .map(|(idx, rev)| FileVersion {
                version_id: rev.id,
                modified_at: rev.modified_time.filter(|s| !s.is_empty()),
                size: rev.size,
                is_latest: idx + 1 == total,
                hashes: FileHashes {
                    md5: rev.md5_checksum.filter(|s| !s.is_empty()),
                    ..FileHashes::default()
                },
            })
            .collect();
        versions.reverse();
        Ok(versions)
    }

    async fn read_version(
        &self,
        target: &NodeRef,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<ReadContent, StorageError> {
        let trimmed_ver = version_id.trim();
        if trimmed_ver.is_empty() || trimmed_ver.chars().any(char::is_control) {
            return Err(StorageError::InvalidInput("invalid revision id".into()));
        }
        let file_id = self.resolve_target_id(target).await?;
        let encoded_id = encode_segment(&file_id);
        let encoded_ver = encode_segment(trimmed_ver);
        let mut url = self.endpoint_url(&format!(
            "/drive/v3/files/{encoded_id}/revisions/{encoded_ver}"
        ))?;
        url.query_pairs_mut().append_pair("alt", "media");
        self.append_shared_drive_params(&mut url, false);
        let resp = self.send_request(Method::GET, url, None, None).await?;
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
            .filter(|s| !s.is_empty());
        let bytes = read_response_limited(resp, max_bytes).await?;
        Ok(ReadContent {
            bytes,
            mime_type,
            exported_as: None,
        })
    }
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

fn encode_segment(raw: &str) -> String {
    utf8_percent_encode(raw, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Escape single quotes and backslashes for Google Drive `q` single-quoted string literals.
fn escape_drive_query_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            other => out.push(other),
        }
    }
    out
}

fn generate_multipart_boundary() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("storage_mcp_{}", hex::encode(bytes))
}

fn build_multipart_related(
    boundary: &str,
    metadata_json: &[u8],
    media_content_type: &str,
    media_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(metadata_json.len() + media_bytes.len() + 256);
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n");
    out.extend_from_slice(metadata_json);
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(media_content_type.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(media_bytes);
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

fn virtual_doc_exports(mime_type: Option<&str>) -> Option<Vec<ExportFormat>> {
    match mime_type {
        Some(DOC_MIME) => Some(vec![
            ExportFormat {
                mime_type: "text/markdown".into(),
                label: "Markdown".into(),
                extension: "md".into(),
            },
            ExportFormat {
                mime_type: "text/plain".into(),
                label: "Plain text".into(),
                extension: "txt".into(),
            },
            ExportFormat {
                mime_type: "application/pdf".into(),
                label: "PDF".into(),
                extension: "pdf".into(),
            },
        ]),
        Some(SHEET_MIME) => Some(vec![
            ExportFormat {
                mime_type: "text/csv".into(),
                label: "CSV".into(),
                extension: "csv".into(),
            },
            ExportFormat {
                mime_type: "application/pdf".into(),
                label: "PDF".into(),
                extension: "pdf".into(),
            },
        ]),
        Some(SLIDES_MIME) => Some(vec![
            ExportFormat {
                mime_type: "text/plain".into(),
                label: "Plain text".into(),
                extension: "txt".into(),
            },
            ExportFormat {
                mime_type: "application/pdf".into(),
                label: "PDF".into(),
                extension: "pdf".into(),
            },
        ]),
        _ => None,
    }
}

fn default_export_mime(mime_type: Option<&str>) -> Option<&'static str> {
    match mime_type {
        Some(DOC_MIME) => Some("text/markdown"),
        Some(SHEET_MIME) => Some("text/csv"),
        Some(SLIDES_MIME) => Some("text/plain"),
        _ => None,
    }
}

fn drive_file_to_entry(file: DriveFile, known_path: Option<String>) -> Entry {
    let mime_ref = file.mime_type.as_deref();
    let (kind, export_formats) = if mime_ref == Some(FOLDER_MIME) {
        (EntryKind::Folder, Vec::new())
    } else if let Some(formats) = virtual_doc_exports(mime_ref) {
        (EntryKind::VirtualDocument, formats)
    } else {
        (EntryKind::File, Vec::new())
    };
    let size = match kind {
        EntryKind::File => file.size,
        EntryKind::Folder | EntryKind::VirtualDocument => None,
    };
    let hashes = FileHashes {
        md5: file.md5_checksum.filter(|s| !s.is_empty()),
        sha1: file.sha1_checksum.filter(|s| !s.is_empty()),
        sha256: file.sha256_checksum.filter(|s| !s.is_empty()),
        ..FileHashes::default()
    };
    Entry {
        name: file.name,
        id: Some(file.id),
        path: known_path,
        kind,
        size,
        created_at: file.created_time.filter(|s| !s.is_empty()),
        modified_at: file.modified_time.filter(|s| !s.is_empty()),
        mime_type: file.mime_type.filter(|s| !s.is_empty()),
        hashes,
        export_formats,
        parent_ids: file.parents.unwrap_or_default(),
    }
}

fn parse_retry_after(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

async fn map_api_error(resp: Response, token_secret: &str) -> StorageError {
    let status = resp.status();
    let retry_after = parse_retry_after(&resp);
    let body = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str::<DriveErrorEnvelope>(&body).ok();
    let reason = parsed
        .as_ref()
        .and_then(|e| e.error.errors.first())
        .and_then(|d| d.reason.as_deref());
    let detail_raw = parsed
        .as_ref()
        .and_then(|e| e.error.message.as_deref())
        .unwrap_or(&body);
    let detail: String = redact_text(detail_raw, &[token_secret])
        .chars()
        .take(400)
        .collect();
    let message = if detail.is_empty() {
        format!("HTTP {}", status.as_u16())
    } else {
        detail
    };

    match reason {
        Some("notFound") => return StorageError::NotFound(message),
        Some("authError") => return StorageError::Unauthorized(message),
        Some("storageQuotaExceeded") => return StorageError::QuotaExceeded(message),
        Some("rateLimitExceeded" | "userRateLimitExceeded") => {
            return StorageError::RateLimited {
                message,
                retry_after_secs: retry_after,
            };
        }
        Some("alreadyExists") => return StorageError::AlreadyExists(message),
        _ => {}
    }

    match status {
        StatusCode::UNAUTHORIZED => StorageError::Unauthorized(message),
        StatusCode::FORBIDDEN => StorageError::Forbidden(message),
        StatusCode::NOT_FOUND => StorageError::NotFound(message),
        StatusCode::CONFLICT => StorageError::AlreadyExists(message),
        StatusCode::TOO_MANY_REQUESTS => StorageError::RateLimited {
            message,
            retry_after_secs: retry_after,
        },
        StatusCode::BAD_REQUEST => StorageError::InvalidInput(message),
        _ => StorageError::Provider(message),
    }
}

fn deserialize_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_u64()),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected u64 or numeric string, got {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct DriveAbout {
    #[serde(default)]
    user: Option<DriveUser>,
    #[serde(rename = "storageQuota", default)]
    storage_quota: Option<DriveStorageQuota>,
}

#[derive(Debug, Deserialize)]
struct DriveUser {
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
    #[serde(rename = "emailAddress", default)]
    email_address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveStorageQuota {
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    usage: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    limit: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DriveFileList {
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
    #[serde(default)]
    files: Vec<DriveFile>,
}

#[derive(Debug, Deserialize)]
struct DriveFile {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    size: Option<u64>,
    #[serde(rename = "createdTime", default)]
    created_time: Option<String>,
    #[serde(rename = "modifiedTime", default)]
    modified_time: Option<String>,
    #[serde(rename = "trashedTime", default)]
    trashed_time: Option<String>,
    #[serde(rename = "md5Checksum", default)]
    md5_checksum: Option<String>,
    #[serde(rename = "sha1Checksum", default)]
    sha1_checksum: Option<String>,
    #[serde(rename = "sha256Checksum", default)]
    sha256_checksum: Option<String>,
    #[serde(default)]
    parents: Option<Vec<String>>,
    #[serde(rename = "webViewLink", default)]
    #[allow(dead_code)]
    web_view_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveWebViewLink {
    #[serde(rename = "webViewLink", default)]
    web_view_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DrivePermissionList {
    #[serde(default)]
    permissions: Vec<DrivePermission>,
}

#[derive(Debug, Deserialize)]
struct DrivePermission {
    id: String,
    #[serde(rename = "type", default)]
    perm_type: String,
    #[serde(default)]
    role: String,
}

#[derive(Debug, Deserialize)]
struct DriveRevisionList {
    #[serde(default)]
    revisions: Vec<DriveRevision>,
}

#[derive(Debug, Deserialize)]
struct DriveRevision {
    id: String,
    #[serde(rename = "modifiedTime", default)]
    modified_time: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    size: Option<u64>,
    #[serde(rename = "md5Checksum", default)]
    md5_checksum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveErrorEnvelope {
    error: DriveErrorBody,
}

#[derive(Debug, Deserialize)]
struct DriveErrorBody {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    errors: Vec<DriveErrorDetail>,
}

#[derive(Debug, Deserialize)]
struct DriveErrorDetail {
    #[serde(default)]
    reason: Option<String>,
}
