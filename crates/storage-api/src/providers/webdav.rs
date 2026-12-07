//! Generic HTTPS WebDAV provider (RFC 4918 / RFC 4331).

use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{TimeDelta, Utc};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION, RETRY_AFTER};
use reqwest::{Client, Method, Response, StatusCode};
use serde::Deserialize;
use url::Url;

use crate::config::{MAIL_RU_WEBDAV_URL, ProviderKind, StorageAccountConfig, WebDavAuthMethod};
use crate::credentials::{CredentialStore, SecretKind, SecretString};
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, FileHashes, ListPage, NodeRef, ReadContent,
    ShareLink, StorageInfo, StreamHashResult, join_path, normalize_path, split_parent,
    validate_entry_name,
};
use crate::provider::StorageProvider;
use crate::redact::redact_text;
use crate::tls::{
    DEFAULT_REQUEST_TIMEOUT, build_http_client, hash_response_limited, read_response_limited,
    validate_endpoint_url_for_client, validate_https_url,
};

/// Maximum redirect hops allowed during `GET` downloads.
const MAX_REDIRECT_HOPS: usize = 5;

/// Maximum length of an error body snippet included in `StorageError`.
const MAX_ERROR_BODY_LEN: usize = 512;

/// RFC 3986 path-segment percent-encoding set: keep unreserved chars (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const PROPFIND_QUOTA_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:resourcetype/>
    <d:quota-used-bytes/>
    <d:quota-available-bytes/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_METADATA_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getlastmodified/>
    <d:creationdate/>
    <d:getcontenttype/>
    <d:getetag/>
    <oc:checksums/>
  </d:prop>
</d:propfind>"#;

/// Authentication credentials for a WebDAV server.
#[derive(Clone)]
pub enum WebDavCredentials {
    /// HTTP Basic authentication (`Authorization: Basic <base64(user:pass)>`).
    Basic {
        username: String,
        password: SecretString,
    },
    /// HTTP Bearer token (`Authorization: Bearer <token>`).
    Bearer(SecretString),
}

impl fmt::Debug for WebDavCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("WebDavCredentials::Basic")
                .field("username", username)
                .field("password", &"[redacted]")
                .finish(),
            Self::Bearer(_) => f.write_str("WebDavCredentials::Bearer([redacted])"),
        }
    }
}

impl WebDavCredentials {
    fn authorization_header(&self) -> String {
        match self {
            Self::Basic { username, password } => {
                let raw = format!("{username}:{}", password.expose());
                format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
            }
            Self::Bearer(token) => format!("Bearer {}", token.expose()),
        }
    }

    fn secret_values(&self) -> [&str; 1] {
        match self {
            Self::Basic { password, .. } => [password.expose()],
            Self::Bearer(token) => [token.expose()],
        }
    }

    fn account_label(&self) -> Option<String> {
        match self {
            Self::Basic { username, .. } if !username.trim().is_empty() => Some(username.clone()),
            _ => None,
        }
    }
}

/// Generic HTTPS WebDAV storage provider (also backing the Mail.ru Cloud preset).
#[derive(Clone)]
pub struct WebDavProvider {
    client: Client,
    base_url: Url,
    root_path: String,
    auth: WebDavCredentials,
    kind: ProviderKind,
    allow_http: bool,
    nextcloud_ocs: bool,
}

impl fmt::Debug for WebDavProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavProvider")
            .field("base_url", &self.base_url.as_str())
            .field("root_path", &self.root_path)
            .field("auth", &self.auth)
            .field("kind", &self.kind)
            .field("allow_http", &self.allow_http)
            .field("nextcloud_ocs", &self.nextcloud_ocs)
            .finish()
    }
}

impl WebDavProvider {
    /// Construct a WebDAV provider from profile configuration and credential store.
    ///
    /// Enforces `https://` endpoint URLs via [`validate_https_url`].
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: &dyn CredentialStore,
    ) -> Result<Self, StorageError> {
        account.validate()?;

        let endpoint = match account.provider {
            ProviderKind::WebDav => account
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StorageError::InvalidInput("WebDAV requires an https:// endpoint URL".into())
                })?,
            ProviderKind::MailRu => account
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(MAIL_RU_WEBDAV_URL),
            other => {
                return Err(StorageError::InvalidInput(format!(
                    "expected WebDAV or Mail.ru account config, got `{}`",
                    other.slug()
                )));
            }
        };

        let base_url = validate_https_url(endpoint)?;
        let root_path = match account
            .root_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(r) => normalize_path(r)?,
            None => "/".to_owned(),
        };

        let auth_method = match account.provider {
            ProviderKind::MailRu => WebDavAuthMethod::Basic,
            _ => account.webdav_auth.unwrap_or_default(),
        };

        let auth = match auth_method {
            WebDavAuthMethod::Basic => {
                let username = account
                    .username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        StorageError::InvalidInput("WebDAV Basic auth requires a username".into())
                    })?
                    .to_owned();
                let password = store.get(profile, SecretKind::Password)?.ok_or_else(|| {
                    StorageError::Credentials(format!(
                        "missing WebDAV password in credential store for profile `{profile}`"
                    ))
                })?;
                WebDavCredentials::Basic { username, password }
            }
            WebDavAuthMethod::Bearer => {
                let token = store
                    .get(profile, SecretKind::BearerToken)?
                    .ok_or_else(|| {
                        StorageError::Credentials(format!(
                            "missing WebDAV bearer token in credential store for profile `{profile}`"
                        ))
                    })?;
                WebDavCredentials::Bearer(token)
            }
        };

        let client = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            client,
            base_url,
            root_path,
            auth,
            kind: account.provider,
            allow_http: false,
            nextcloud_ocs: account.webdav_nextcloud_ocs.unwrap_or(false),
        })
    }

    /// Construct a WebDAV provider for local `wiremock` tests (permits loopback `http://`).
    pub fn new_for_test(
        base_url: &str,
        root_path: Option<String>,
        auth: WebDavCredentials,
        kind: ProviderKind,
    ) -> Result<Self, StorageError> {
        let base_url = validate_endpoint_url_for_client(base_url, true)?;
        let root_path = match root_path.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(r) => normalize_path(r)?,
            None => "/".to_owned(),
        };
        let client = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            client,
            base_url,
            root_path,
            auth,
            kind,
            allow_http: true,
            nextcloud_ocs: false,
        })
    }

    /// Enable or disable Nextcloud / ownCloud OCS Share API extensions.
    pub fn with_nextcloud_ocs(mut self, enabled: bool) -> Self {
        self.nextcloud_ocs = enabled;
        self
    }

    fn redact(&self, text: &str) -> String {
        let secrets = self.auth.secret_values();
        redact_text(text, &secrets)
    }

    fn redact_error(&self, err: StorageError) -> StorageError {
        match err {
            StorageError::Transport(msg) => StorageError::Transport(self.redact(&msg)),
            other => other,
        }
    }

    /// Derive the Nextcloud / ownCloud OCS Share API v1 endpoint URL from `base_url`.
    ///
    /// Preserves any sub-path prefix before `/remote.php/` (e.g. `https://host/nextcloud/remote.php/dav/files/user`
    /// maps to `https://host/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares`).
    fn ocs_shares_url(&self) -> Url {
        let base_path = self.base_url.path();
        let prefix = if let Some(idx) = base_path.find("/remote.php/") {
            base_path[..idx].trim_end_matches('/')
        } else if let Some(p) = base_path.strip_suffix("/remote.php") {
            p.trim_end_matches('/')
        } else {
            ""
        };
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        url.set_path(&format!(
            "{prefix}/ocs/v2.php/apps/files_sharing/api/v1/shares"
        ));
        url
    }

    fn check_ocs_meta(
        &self,
        meta: Option<&OcsMeta>,
        operation: &str,
        path: &str,
    ) -> Result<(), StorageError> {
        let Some(meta) = meta else {
            return Ok(());
        };
        let status_code = meta.statuscode.unwrap_or(200);
        let failed = status_code >= 400
            || meta
                .status
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("failure"));
        if failed {
            let msg = meta.message.as_deref().unwrap_or("");
            let http_status =
                StatusCode::from_u16(status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            return Err(self.map_http_error(http_status, msg, operation, path, None));
        }
        Ok(())
    }

    async fn delete_ocs_share(&self, share_id: &str, path: &str) -> Result<(), StorageError> {
        let trimmed = share_id.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidInput("invalid share_id".into()));
        }

        let mut url = self.ocs_shares_url();
        let encoded_id = utf8_percent_encode(trimmed, PATH_SEGMENT_ENCODE_SET);
        let new_path = format!("{}/{encoded_id}", url.path().trim_end_matches('/'));
        url.set_path(&new_path);
        url.query_pairs_mut().append_pair("format", "json");

        let resp = self
            .client
            .delete(url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .header("OCS-APIRequest", "true")
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let body = resp
            .text()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        if !status.is_success() {
            return Err(self.map_http_error(status, &body, "OCS DELETE share", path, retry_after));
        }

        if !body.trim().is_empty()
            && let Ok(env) = serde_json::from_str::<OcsEnvelope>(&body)
        {
            self.check_ocs_meta(env.ocs.meta.as_ref(), "OCS DELETE share", path)?;
        }

        Ok(())
    }

    fn extract_path(&self, target: &NodeRef) -> Result<String, StorageError> {
        match target {
            NodeRef::Path(raw) => normalize_path(raw),
            NodeRef::Id(_) => Err(StorageError::InvalidInput(
                "WebDAV is a path-based provider; specify a path instead of an id".into(),
            )),
        }
    }

    /// Combine `root_path` and a normalized logical path into a normalized server-relative path.
    fn full_logical_path(&self, logical_path: &str) -> String {
        if self.root_path == "/" {
            logical_path.to_owned()
        } else if logical_path == "/" {
            self.root_path.clone()
        } else {
            format!("{}{}", self.root_path, logical_path)
        }
    }

    /// Build a fully percent-encoded URL for a normalized logical path.
    fn build_url(&self, logical_path: &str) -> Result<Url, StorageError> {
        let base_prefix = self.base_url.path().trim_end_matches('/');
        let full_path = self.full_logical_path(logical_path);

        let mut encoded_path = String::from(base_prefix);
        if full_path == "/" {
            encoded_path.push('/');
        } else {
            for seg in full_path.trim_start_matches('/').split('/') {
                if seg.is_empty() {
                    continue;
                }
                encoded_path.push('/');
                encoded_path
                    .push_str(&utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string());
            }
        }

        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        url.set_path(&encoded_path);
        Ok(url)
    }

    /// Decode and normalize a WebDAV `<href>` into a logical path relative to `base_url` + `root_path`.
    fn href_to_logical_path(&self, href: &str) -> Result<String, StorageError> {
        let trimmed = href.trim();
        let raw_path = if let Ok(parsed) = Url::parse(trimmed) {
            parsed.path().to_owned()
        } else {
            trimmed
                .split(['?', '#'])
                .next()
                .unwrap_or(trimmed)
                .to_owned()
        };

        let decoded_href = percent_decode_str(&raw_path)
            .decode_utf8_lossy()
            .into_owned();
        let norm_href = normalize_dav_path(&decoded_href);

        let decoded_base = percent_decode_str(self.base_url.path())
            .decode_utf8_lossy()
            .into_owned();
        let norm_base = normalize_dav_path(&decoded_base);

        let effective_prefix = match (norm_base.as_str(), self.root_path.as_str()) {
            ("/", "/") => String::new(),
            ("/", root) => root.to_owned(),
            (base, "/") => base.to_owned(),
            (base, root) => format!("{base}{root}"),
        };

        let stripped = if effective_prefix.is_empty() {
            norm_href
        } else if norm_href == effective_prefix {
            "/".to_owned()
        } else if let Some(rest) = norm_href.strip_prefix(&format!("{effective_prefix}/")) {
            format!("/{rest}")
        } else {
            norm_href
        };

        normalize_path(&stripped)
    }

    fn propfind_method() -> Method {
        Method::from_bytes(b"PROPFIND").expect("valid HTTP method PROPFIND")
    }

    fn mkcol_method() -> Method {
        Method::from_bytes(b"MKCOL").expect("valid HTTP method MKCOL")
    }

    fn move_method() -> Method {
        Method::from_bytes(b"MOVE").expect("valid HTTP method MOVE")
    }

    fn copy_method() -> Method {
        Method::from_bytes(b"COPY").expect("valid HTTP method COPY")
    }

    async fn send_propfind(
        &self,
        logical_path: &str,
        depth: &str,
        body: &'static str,
    ) -> Result<Vec<DavResponse>, StorageError> {
        let url = self.build_url(logical_path)?;
        let resp = self
            .client
            .request(Self::propfind_method(), url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .header("Depth", depth)
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(body)
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let text = resp
            .text()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        if status != StatusCode::MULTI_STATUS && !status.is_success() {
            return Err(self.map_http_error(status, &text, "PROPFIND", logical_path, retry_after));
        }

        parse_multistatus(&text).map_err(|err| {
            StorageError::Provider(format!(
                "failed to parse WebDAV PROPFIND XML for `{logical_path}`: {}",
                self.redact(&err)
            ))
        })
    }

    fn map_http_error(
        &self,
        status: StatusCode,
        body: &str,
        operation: &str,
        path: &str,
        retry_after_secs: Option<u64>,
    ) -> StorageError {
        let snippet = self.snippet(body);
        let detail = if snippet.is_empty() {
            format!("{operation} `{path}` failed with HTTP {}", status.as_u16())
        } else {
            format!(
                "{operation} `{path}` failed with HTTP {}: {snippet}",
                status.as_u16()
            )
        };

        match status {
            StatusCode::UNAUTHORIZED => StorageError::Unauthorized(detail),
            StatusCode::FORBIDDEN => StorageError::Forbidden(detail),
            StatusCode::NOT_FOUND | StatusCode::GONE => StorageError::NotFound(path.to_owned()),
            StatusCode::PRECONDITION_FAILED => StorageError::AlreadyExists(path.to_owned()),
            StatusCode::PAYLOAD_TOO_LARGE => StorageError::TooLarge {
                limit: 0,
                actual: None,
            },
            StatusCode::TOO_MANY_REQUESTS => StorageError::RateLimited {
                message: detail,
                retry_after_secs,
            },
            StatusCode::INSUFFICIENT_STORAGE => StorageError::QuotaExceeded(detail),
            _ => StorageError::Provider(detail),
        }
    }

    fn snippet(&self, body: &str) -> String {
        let redacted = self.redact(body);
        let trimmed = redacted.trim();
        if trimmed.len() <= MAX_ERROR_BODY_LEN {
            trimmed.to_owned()
        } else {
            let mut end = MAX_ERROR_BODY_LEN;
            while end > 0 && !trimmed.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &trimmed[..end])
        }
    }

    fn response_to_entry(&self, dav: &DavResponse) -> Result<Entry, StorageError> {
        let path = self.href_to_logical_path(&dav.href)?;
        let name = if path == "/" {
            "/".to_owned()
        } else {
            split_parent(&path)?
                .map(|(_, seg)| seg)
                .or_else(|| dav.props.display_name.clone())
                .unwrap_or_else(|| path.clone())
        };

        let kind = if dav.props.is_collection || path == "/" {
            EntryKind::Folder
        } else {
            EntryKind::File
        };

        let size = if kind == EntryKind::File {
            dav.props.content_length
        } else {
            None
        };

        let mime_type = if kind == EntryKind::File {
            dav.props.content_type.clone()
        } else {
            None
        };

        Ok(Entry {
            name,
            id: None,
            path: Some(path),
            kind,
            size,
            created_at: dav.props.creation_date.clone(),
            modified_at: dav.props.last_modified.clone(),
            mime_type,
            hashes: FileHashes {
                md5: dav.props.md5.clone(),
                sha1: dav.props.sha1.clone(),
                sha256: dav.props.sha256.clone(),
                etag: dav.props.etag.clone(),
                ..FileHashes::default()
            },
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        })
    }

    async fn get_with_safe_redirects(&self, logical_path: &str) -> Result<Response, StorageError> {
        let mut current_url = self.build_url(logical_path)?;

        for hop in 0..=MAX_REDIRECT_HOPS {
            let mut req = self.client.get(current_url.clone());
            if same_origin(&self.base_url, &current_url) {
                req = req.header(AUTHORIZATION, self.auth.authorization_header());
            }

            let resp = req
                .send()
                .await
                .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

            let status = resp.status();
            if is_redirect(status) {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(StorageError::Transport(format!(
                        "GET `{logical_path}` exceeded maximum redirect limit ({MAX_REDIRECT_HOPS} hops)"
                    )));
                }
                let location = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        StorageError::Provider(format!(
                            "redirect HTTP {} for `{logical_path}` missing valid Location header",
                            status.as_u16()
                        ))
                    })?;

                let next_url = current_url.join(location).map_err(|err| {
                    StorageError::Provider(format!(
                        "invalid redirect Location URL for `{logical_path}`: {}",
                        self.redact(&err.to_string())
                    ))
                })?;

                self.validate_redirect_url(&next_url)?;
                current_url = next_url;
                continue;
            }

            if !status.is_success() {
                let retry_after = parse_retry_after(&resp);
                let body = resp.text().await.unwrap_or_default();
                return Err(self.map_http_error(status, &body, "GET", logical_path, retry_after));
            }

            return Ok(resp);
        }

        Err(StorageError::Transport(format!(
            "GET `{logical_path}` exceeded maximum redirect limit ({MAX_REDIRECT_HOPS} hops)"
        )))
    }

    fn validate_redirect_url(&self, url: &Url) -> Result<(), StorageError> {
        match url.scheme() {
            "https" => {
                if url.host_str().is_none() {
                    return Err(StorageError::Transport(
                        "redirect target URL has no host".into(),
                    ));
                }
                Ok(())
            }
            "http" if self.allow_http => {
                validate_endpoint_url_for_client(url.as_str(), true).map(|_| ())
            }
            other => Err(StorageError::Transport(format!(
                "refusing redirect to insecure or unsupported URL scheme `{other}`"
            ))),
        }
    }

    async fn move_or_copy(
        &self,
        method: Method,
        op_name: &str,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let src_path = self.extract_path(source)?;
        if src_path == "/" {
            return Err(StorageError::InvalidInput(format!(
                "cannot {op_name} root folder"
            )));
        }
        let dest_parent_path = self.extract_path(dest_parent)?;
        let dest_name = match new_name {
            Some(name) => validate_entry_name(name)?,
            None => split_parent(&src_path)?
                .map(|(_, name)| name)
                .ok_or_else(|| StorageError::InvalidInput("invalid source path".into()))?,
        };
        let dest_path = join_path(&dest_parent_path, &dest_name)?;

        let src_url = self.build_url(&src_path)?;
        let dest_url = self.build_url(&dest_path)?;

        let mut req = self
            .client
            .request(method.clone(), src_url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .header("Destination", dest_url.as_str())
            .header("Overwrite", "T");

        if method == Self::copy_method() {
            req = req.header("Depth", "infinity");
        }

        let resp = req
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let etag = header_str(&resp, ETAG);

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(self.map_http_error(status, &body, op_name, &src_path, retry_after));
        }

        Ok(Entry {
            name: dest_name,
            id: None,
            path: Some(dest_path),
            kind: EntryKind::File,
            size: None,
            created_at: None,
            modified_at: None,
            mime_type: None,
            hashes: FileHashes {
                etag,
                ..FileHashes::default()
            },
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        })
    }
}

#[async_trait]
impl StorageProvider for WebDavProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: AddressingMode::PathBased,
            native_hashes: vec!["etag".into()],
            supports_share: self.nextcloud_ocs,
            share_is_presigned: false,
            supports_virtual_docs: false,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        let responses = self.send_propfind("/", "0", PROPFIND_QUOTA_BODY).await?;
        let (used_bytes, avail_bytes) = responses
            .first()
            .map(|r| (r.props.quota_used_bytes, r.props.quota_available_bytes))
            .unwrap_or((None, None));

        let total_bytes = match (used_bytes, avail_bytes) {
            (Some(used), Some(avail)) => Some(used.saturating_add(avail)),
            _ => None,
        };

        let account_label = self
            .auth
            .account_label()
            .or_else(|| self.base_url.host_str().map(ToOwned::to_owned));

        Ok(StorageInfo {
            provider: self.kind,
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
        let target_path = self.extract_path(target)?;
        let responses = self
            .send_propfind(&target_path, "1", PROPFIND_METADATA_BODY)
            .await?;

        let mut children = Vec::new();
        for dav in &responses {
            let entry = self.response_to_entry(dav)?;
            if entry.path.as_deref() == Some(target_path.as_str()) {
                if entry.kind != EntryKind::Folder {
                    return Err(StorageError::InvalidInput(format!(
                        "target `{target_path}` is not a folder"
                    )));
                }
                continue;
            }
            children.push(entry);
        }

        children.sort_by(|a, b| a.name.cmp(&b.name));

        let offset = match cursor {
            None => 0usize,
            Some(c) => c.parse::<usize>().map_err(|_| {
                StorageError::InvalidInput(format!("invalid pagination cursor `{c}`"))
            })?,
        };
        let limit = limit.max(1);
        let start = offset.min(children.len());
        let end = start.saturating_add(limit).min(children.len());
        let next_cursor = (end < children.len()).then(|| end.to_string());

        Ok(ListPage {
            entries: children[start..end].to_vec(),
            next_cursor,
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        let target_path = self.extract_path(target)?;
        let responses = self
            .send_propfind(&target_path, "0", PROPFIND_METADATA_BODY)
            .await?;

        let mut first_entry = None;
        for dav in &responses {
            let entry = self.response_to_entry(dav)?;
            if entry.path.as_deref() == Some(target_path.as_str()) {
                return Ok(entry);
            }
            if first_entry.is_none() {
                first_entry = Some(entry);
            }
        }

        first_entry.ok_or(StorageError::NotFound(target_path))
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        _export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let target_path = self.extract_path(target)?;
        if target_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot read content of a folder".into(),
            ));
        }

        let resp = self.get_with_safe_redirects(&target_path).await?;
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
            .filter(|s| !s.is_empty());

        let bytes = read_response_limited(resp, max_bytes)
            .await
            .map_err(|err| self.redact_error(err))?;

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
        let target_path = self.extract_path(target)?;
        if target_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot hash content of a folder".into(),
            ));
        }

        let resp = self.get_with_safe_redirects(&target_path).await?;
        hash_response_limited(resp, max_bytes)
            .await
            .map_err(|err| self.redact_error(err))
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let parent_path = self.extract_path(parent)?;
        let name = validate_entry_name(name)?;
        let new_path = join_path(&parent_path, &name)?;
        let url = self.build_url(&new_path)?;

        let resp = self
            .client
            .request(Self::mkcol_method(), url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let etag = header_str(&resp, ETAG);

        if status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::CONFLICT {
            return Err(StorageError::AlreadyExists(new_path));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(self.map_http_error(status, &body, "MKCOL", &new_path, retry_after));
        }

        Ok(Entry {
            name,
            id: None,
            path: Some(new_path),
            kind: EntryKind::Folder,
            size: None,
            created_at: None,
            modified_at: None,
            mime_type: None,
            hashes: FileHashes {
                etag,
                ..FileHashes::default()
            },
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        })
    }

    async fn write_content(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        content_type: Option<&str>,
        overwrite: bool,
    ) -> Result<Entry, StorageError> {
        let parent_path = self.extract_path(parent)?;
        let name = validate_entry_name(name)?;
        let new_path = join_path(&parent_path, &name)?;

        if !overwrite {
            match self
                .send_propfind(&new_path, "0", PROPFIND_METADATA_BODY)
                .await
            {
                Ok(_) => return Err(StorageError::AlreadyExists(new_path)),
                Err(StorageError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }

        let url = self.build_url(&new_path)?;
        let mut req = self
            .client
            .put(url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .body(content.to_vec());

        if let Some(ct) = content_type {
            req = req.header(CONTENT_TYPE, ct);
        }
        if !overwrite {
            req = req.header(IF_NONE_MATCH, "*");
        }

        let resp = req
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let etag = header_str(&resp, ETAG);

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(self.map_http_error(status, &body, "PUT", &new_path, retry_after));
        }

        Ok(Entry {
            name,
            id: None,
            path: Some(new_path),
            kind: EntryKind::File,
            size: Some(content.len() as u64),
            created_at: None,
            modified_at: None,
            mime_type: content_type.map(ToOwned::to_owned),
            hashes: FileHashes {
                etag,
                ..FileHashes::default()
            },
            export_formats: Vec::new(),
            parent_ids: Vec::new(),
        })
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.move_or_copy(Self::move_method(), "MOVE", source, dest_parent, new_name)
            .await
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.move_or_copy(Self::copy_method(), "COPY", source, dest_parent, new_name)
            .await
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let src_path = self.extract_path(target)?;
        let (parent_path, _) = split_parent(&src_path)?
            .ok_or_else(|| StorageError::InvalidInput("cannot rename root folder".into()))?;
        self.move_entry(target, &NodeRef::Path(parent_path), Some(new_name))
            .await
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let target_path = self.extract_path(target)?;
        if target_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot delete root folder".into(),
            ));
        }
        let url = self.build_url(&target_path)?;
        let resp = self
            .client
            .delete(url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(self.map_http_error(status, &body, "DELETE", &target_path, retry_after));
        }
        Ok(())
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        if !self.nextcloud_ocs {
            return Err(StorageError::Unsupported(format!(
                "{} does not support public share links via WebDAV",
                self.kind.display_name()
            )));
        }

        let target_path = self.extract_path(target)?;
        let ocs_path = self.full_logical_path(&target_path);

        let mut url = self.ocs_shares_url();
        url.query_pairs_mut()
            .append_pair("format", "json")
            .append_pair("path", &ocs_path);

        let resp = self
            .client
            .get(url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .header("OCS-APIRequest", "true")
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let body = resp
            .text()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "OCS GET shares",
                &target_path,
                retry_after,
            ));
        }

        let env: OcsEnvelope = serde_json::from_str(&body).map_err(|err| {
            StorageError::Provider(format!(
                "failed to parse Nextcloud OCS shares response for `{target_path}`: {}",
                self.redact(&err.to_string())
            ))
        })?;
        self.check_ocs_meta(env.ocs.meta.as_ref(), "OCS GET shares", &target_path)?;

        let Some(data) = env.ocs.data else {
            return Ok(Vec::new());
        };
        if data.is_null() {
            return Ok(Vec::new());
        }

        let shares: Vec<OcsShare> = serde_json::from_value(data).map_err(|err| {
            StorageError::Provider(format!(
                "invalid Nextcloud OCS shares array for `{target_path}`: {}",
                self.redact(&err.to_string())
            ))
        })?;

        Ok(shares
            .into_iter()
            .filter_map(OcsShare::into_share_link)
            .collect())
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        if !self.nextcloud_ocs {
            return Err(StorageError::Unsupported(format!(
                "{} does not support public share links via WebDAV",
                self.kind.display_name()
            )));
        }

        let target_path = self.extract_path(target)?;
        let ocs_path = self.full_logical_path(&target_path);

        let mut params: Vec<(&str, String)> = vec![
            ("path", ocs_path),
            ("shareType", "3".to_owned()),
            ("permissions", "1".to_owned()),
        ];

        if let Some(secs) = expires_in_secs {
            if secs == 0 {
                return Err(StorageError::InvalidInput(
                    "expires_in_secs must be greater than 0".into(),
                ));
            }
            let secs_i64 = i64::try_from(secs).map_err(|_| {
                StorageError::InvalidInput("expires_in_secs is out of range".into())
            })?;
            let expire_dt = Utc::now()
                .checked_add_signed(TimeDelta::seconds(secs_i64))
                .ok_or_else(|| StorageError::InvalidInput("expires_in_secs overflow".into()))?;
            params.push(("expireDate", expire_dt.format("%Y-%m-%d").to_string()));
        }

        let mut url = self.ocs_shares_url();
        url.query_pairs_mut().append_pair("format", "json");

        let resp = self
            .client
            .post(url)
            .header(AUTHORIZATION, self.auth.authorization_header())
            .header("OCS-APIRequest", "true")
            .form(&params)
            .send()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        let status = resp.status();
        let retry_after = parse_retry_after(&resp);
        let body = resp
            .text()
            .await
            .map_err(|err| StorageError::Transport(self.redact(&err.to_string())))?;

        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "OCS POST share",
                &target_path,
                retry_after,
            ));
        }

        let env: OcsEnvelope = serde_json::from_str(&body).map_err(|err| {
            StorageError::Provider(format!(
                "failed to parse Nextcloud OCS create_share response for `{target_path}`: {}",
                self.redact(&err.to_string())
            ))
        })?;
        self.check_ocs_meta(env.ocs.meta.as_ref(), "OCS POST share", &target_path)?;

        let data = env.ocs.data.ok_or_else(|| {
            StorageError::Provider(format!(
                "Nextcloud OCS create_share for `{target_path}` returned empty data"
            ))
        })?;
        let share: OcsShare = serde_json::from_value(data).map_err(|err| {
            StorageError::Provider(format!(
                "invalid Nextcloud OCS share object for `{target_path}`: {}",
                self.redact(&err.to_string())
            ))
        })?;

        share.into_share_link().ok_or_else(|| {
            StorageError::Provider(format!(
                "Nextcloud OCS create_share for `{target_path}` returned a share without url"
            ))
        })
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        if !self.nextcloud_ocs {
            return Err(StorageError::Unsupported(format!(
                "{} does not support public share links via WebDAV",
                self.kind.display_name()
            )));
        }

        let target_path = self.extract_path(target)?;
        if let Some(id) = share_id {
            return self.delete_ocs_share(id, &target_path).await;
        }

        let shares = self.list_shares(target).await?;
        for share in shares {
            if let Some(id) = share.id.as_deref() {
                self.delete_ocs_share(id, &target_path).await?;
            }
        }
        Ok(())
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn parse_retry_after(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn header_str(resp: &Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn normalize_dav_path(raw: &str) -> String {
    let segments: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

// ---------------------------------------------------------------------------
// Nextcloud / ownCloud OCS Share API v1 JSON models
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OcsEnvelope {
    ocs: OcsBody,
}

#[derive(Debug, Deserialize)]
struct OcsBody {
    #[serde(default)]
    meta: Option<OcsMeta>,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OcsMeta {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    statuscode: Option<u16>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OcsShare {
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    permissions: Option<u32>,
    #[serde(default)]
    expiration: Option<String>,
}

impl OcsShare {
    fn id_string(&self) -> Option<String> {
        match self.id.as_ref()? {
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }

    fn into_share_link(self) -> Option<ShareLink> {
        let id = self.id_string();
        let url = self
            .url
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())?;
        let role = match self.permissions {
            Some(p) if (p & !1) != 0 => "editor",
            _ => "reader",
        }
        .to_owned();
        let expires_at = self
            .expiration
            .map(|e| e.trim().to_owned())
            .filter(|e| !e.is_empty());
        Some(ShareLink {
            id,
            url,
            role,
            expires_at,
            is_presigned: false,
        })
    }
}

// ---------------------------------------------------------------------------
// WebDAV 207 Multi-Status XML parser (namespace-prefix agnostic)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct DavProps {
    display_name: Option<String>,
    is_collection: bool,
    content_length: Option<u64>,
    last_modified: Option<String>,
    creation_date: Option<String>,
    content_type: Option<String>,
    etag: Option<String>,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    quota_used_bytes: Option<u64>,
    quota_available_bytes: Option<u64>,
}

impl DavProps {
    fn merge_from(&mut self, other: DavProps) {
        if other.display_name.is_some() {
            self.display_name = other.display_name;
        }
        if other.is_collection {
            self.is_collection = true;
        }
        if other.content_length.is_some() {
            self.content_length = other.content_length;
        }
        if other.last_modified.is_some() {
            self.last_modified = other.last_modified;
        }
        if other.creation_date.is_some() {
            self.creation_date = other.creation_date;
        }
        if other.content_type.is_some() {
            self.content_type = other.content_type;
        }
        if other.etag.is_some() {
            self.etag = other.etag;
        }
        if other.md5.is_some() {
            self.md5 = other.md5;
        }
        if other.sha1.is_some() {
            self.sha1 = other.sha1;
        }
        if other.sha256.is_some() {
            self.sha256 = other.sha256;
        }
        if other.quota_used_bytes.is_some() {
            self.quota_used_bytes = other.quota_used_bytes;
        }
        if other.quota_available_bytes.is_some() {
            self.quota_available_bytes = other.quota_available_bytes;
        }
    }
}

fn parse_oc_checksums(raw: &str, props: &mut DavProps) {
    for token in raw.split_whitespace() {
        let Some((algo, digest)) = token.split_once(':') else {
            continue;
        };
        let digest = digest.trim().to_ascii_lowercase();
        if digest.is_empty() {
            continue;
        }
        match algo.trim().to_ascii_uppercase().as_str() {
            "SHA256" | "SHA-256" => props.sha256 = Some(digest),
            "SHA1" | "SHA-1" => props.sha1 = Some(digest),
            "MD5" => props.md5 = Some(digest),
            _ => {}
        }
    }
}

#[derive(Debug, Default, Clone)]
struct DavResponse {
    href: String,
    props: DavProps,
}

fn local_name(raw: &str) -> String {
    let local = match raw.rsplit_once(':') {
        Some((_, name)) => name,
        None => raw,
    };
    local.to_ascii_lowercase()
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
}

fn parse_multistatus(xml: &str) -> Result<Vec<DavResponse>, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut responses = Vec::new();
    let mut stack: Vec<String> = Vec::new();

    let mut in_response = false;
    let mut cur_response = DavResponse::default();
    let mut cur_propstat_props = DavProps::default();
    let mut cur_propstat_status: Option<u16> = None;
    let mut in_propstat = false;
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                match name.as_str() {
                    "response" => {
                        in_response = true;
                        cur_response = DavResponse::default();
                    }
                    "propstat" if in_response => {
                        in_propstat = true;
                        cur_propstat_props = DavProps::default();
                        cur_propstat_status = None;
                    }
                    "collection"
                        if in_propstat
                            && stack.last().map(String::as_str) == Some("resourcetype") =>
                    {
                        cur_propstat_props.is_collection = true;
                    }
                    _ => {}
                }
                text_buf.clear();
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "collection"
                    && in_propstat
                    && stack.last().map(String::as_str) == Some("resourcetype")
                {
                    cur_propstat_props.is_collection = true;
                }
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                let entity = e.as_ref();
                if let Some(ch) = e
                    .resolve_char_ref()
                    .map_err(|err| format!("XML numeric entity error: {err}"))?
                {
                    text_buf.push(ch);
                } else if let Some(resolved) = resolve_xml_entity(entity) {
                    text_buf.push_str(resolved);
                } else {
                    text_buf.push('&');
                    text_buf.push_str(entity);
                    text_buf.push(';');
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|idx| stack.get(idx))
                    .map(String::as_str);

                if in_response {
                    let trimmed = text_buf.trim();
                    match (parent, name.as_str()) {
                        (Some("response"), "href") if !trimmed.is_empty() => {
                            cur_response.href = trimmed.to_owned();
                        }
                        (Some("propstat"), "status") if in_propstat => {
                            cur_propstat_status = parse_http_status_code(trimmed);
                        }
                        (Some("prop"), "displayname") if in_propstat && !trimmed.is_empty() => {
                            cur_propstat_props.display_name = Some(trimmed.to_owned());
                        }
                        (Some("prop"), "getcontentlength") if in_propstat => {
                            if let Ok(n) = trimmed.parse::<u64>() {
                                cur_propstat_props.content_length = Some(n);
                            }
                        }
                        (Some("prop"), "getlastmodified") if in_propstat && !trimmed.is_empty() => {
                            cur_propstat_props.last_modified = Some(trimmed.to_owned());
                        }
                        (Some("prop"), "creationdate") if in_propstat && !trimmed.is_empty() => {
                            cur_propstat_props.creation_date = Some(trimmed.to_owned());
                        }
                        (Some("prop"), "getcontenttype") if in_propstat && !trimmed.is_empty() => {
                            let mime = trimmed.split(';').next().unwrap_or(trimmed).trim();
                            if !mime.is_empty() {
                                cur_propstat_props.content_type = Some(mime.to_owned());
                            }
                        }
                        (Some("prop"), "getetag") if in_propstat && !trimmed.is_empty() => {
                            cur_propstat_props.etag = Some(trimmed.to_owned());
                        }
                        (Some("prop"), "checksums") | (Some("checksums"), "checksum")
                            if in_propstat && !trimmed.is_empty() =>
                        {
                            parse_oc_checksums(trimmed, &mut cur_propstat_props);
                        }
                        (Some("prop"), "quota-used-bytes") if in_propstat => {
                            if let Ok(n) = trimmed.parse::<u64>() {
                                cur_propstat_props.quota_used_bytes = Some(n);
                            }
                        }
                        (Some("prop"), "quota-available-bytes") if in_propstat => {
                            if let Ok(n) = trimmed.parse::<u64>() {
                                cur_propstat_props.quota_available_bytes = Some(n);
                            }
                        }
                        (_, "propstat") if in_propstat => {
                            let ok_status =
                                cur_propstat_status.is_none_or(|code| (200..300).contains(&code));
                            if ok_status {
                                cur_response
                                    .props
                                    .merge_from(std::mem::take(&mut cur_propstat_props));
                            }
                            in_propstat = false;
                            cur_propstat_status = None;
                        }
                        (_, "response") => {
                            if !cur_response.href.is_empty() {
                                responses.push(std::mem::take(&mut cur_response));
                            }
                            in_response = false;
                            in_propstat = false;
                        }
                        _ => {}
                    }
                }

                text_buf.clear();
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(format!("malformed XML: {err}")),
            _ => {}
        }
    }

    Ok(responses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::MemoryCredentialStore;

    #[test]
    fn https_provider_rejects_plain_http_redirect_even_for_loopback() {
        let store =
            MemoryCredentialStore::default().with_secret("prod", SecretKind::Password, "pw");
        let mut cfg = StorageAccountConfig::for_provider(ProviderKind::WebDav);
        cfg.endpoint = Some("https://webdav.example.com/dav".into());
        cfg.username = Some("alice".into());
        let provider = WebDavProvider::from_account("prod", &cfg, &store).unwrap();

        assert!(
            provider
                .validate_redirect_url(&Url::parse("https://cdn.example.com/file").unwrap())
                .is_ok()
        );
        assert!(
            provider
                .validate_redirect_url(&Url::parse("http://127.0.0.1:8080/file").unwrap())
                .is_err()
        );
        assert!(
            provider
                .validate_redirect_url(&Url::parse("http://cdn.example.com/file").unwrap())
                .is_err()
        );
    }

    #[test]
    fn parses_xml_entities_and_cdata_in_multistatus() {
        let xml = r#"<ns:multistatus xmlns:ns="DAV:">
          <ns:response>
            <ns:href>/docs/A&amp;B&#x20;&lt;1&gt;.txt</ns:href>
            <ns:propstat>
              <ns:prop>
                <ns:displayname><![CDATA[A&B <1>.txt]]></ns:displayname>
                <ns:getcontentlength>10</ns:getcontentlength>
                <ns:resourcetype/>
              </ns:prop>
              <ns:status>HTTP/1.1 200 OK</ns:status>
            </ns:propstat>
          </ns:response>
        </ns:multistatus>"#;

        let parsed = parse_multistatus(xml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].href, "/docs/A&B <1>.txt");
        assert_eq!(parsed[0].props.display_name.as_deref(), Some("A&B <1>.txt"));
        assert_eq!(parsed[0].props.content_length, Some(10));
        assert!(!parsed[0].props.is_collection);
    }

    #[test]
    fn derives_ocs_shares_url_with_and_without_subpath_prefix() {
        let auth = WebDavCredentials::Basic {
            username: "alice".into(),
            password: SecretString::new("pw"),
        };

        let p1 = WebDavProvider::new_for_test(
            "https://cloud.example.com/nextcloud/remote.php/dav/files/alice",
            None,
            auth.clone(),
            ProviderKind::WebDav,
        )
        .unwrap();
        assert_eq!(
            p1.ocs_shares_url().as_str(),
            "https://cloud.example.com/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares"
        );

        let p2 = WebDavProvider::new_for_test(
            "https://cloud.example.com:8443/remote.php/dav/files/alice",
            None,
            auth.clone(),
            ProviderKind::WebDav,
        )
        .unwrap();
        assert_eq!(
            p2.ocs_shares_url().as_str(),
            "https://cloud.example.com:8443/ocs/v2.php/apps/files_sharing/api/v1/shares"
        );

        let p3 = WebDavProvider::new_for_test(
            "https://webdav.example.com/dav",
            None,
            auth,
            ProviderKind::WebDav,
        )
        .unwrap();
        assert_eq!(
            p3.ocs_shares_url().as_str(),
            "https://webdav.example.com/ocs/v2.php/apps/files_sharing/api/v1/shares"
        );
    }
}
