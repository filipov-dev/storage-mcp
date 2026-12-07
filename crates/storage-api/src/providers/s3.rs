//! S3-compatible object storage provider with pure-Rust AWS Signature Version 4 (SigV4).

use std::collections::{BTreeMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac as _};
use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST, LAST_MODIFIED, RETRY_AFTER};
use reqwest::{Client, Method, Response, StatusCode};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::config::{
    DEFAULT_S3_PRESIGN_TTL_SECS, MAX_S3_PRESIGN_TTL_SECS, ProviderKind, S3AddressingStyle,
    StorageAccountConfig,
};
use crate::credentials::{CredentialStore, SecretKind, SecretString};
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, FileHashes, FileVersion, ListPage, NodeRef,
    ReadContent, ShareLink, StorageInfo, StreamHashResult, join_path, normalize_path, split_parent,
    validate_entry_name,
};
use crate::provider::StorageProvider;
use crate::redact::{redact_text, redact_url};
use crate::tls::{
    DEFAULT_REQUEST_TIMEOUT, build_http_client, hash_response_limited, read_response_limited,
    validate_endpoint_url_for_client, validate_https_url,
};

type HmacSha256 = Hmac<Sha256>;

const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SIGV4_SERVICE: &str = "s3";
const SIGV4_TERMINATOR: &str = "aws4_request";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Output of SigV4 request signing ready to send over HTTP.
#[derive(Debug, Clone)]
pub struct SignedRequest {
    pub url: String,
    pub host: String,
    pub amz_date: String,
    pub payload_sha256: String,
    pub authorization: String,
    pub signed_headers: String,
    pub canonical_uri: String,
    pub canonical_query: String,
}

/// S3-compatible object storage provider (AWS S3, Yandex Object Storage, Cloudflare R2, MinIO).
pub struct S3Provider {
    http: Client,
    endpoint: Url,
    region: String,
    bucket: String,
    root_prefix: Option<String>,
    addressing: S3AddressingStyle,
    access_key: SecretString,
    secret_key: SecretString,
    presign_ttl: u64,
}

impl S3Provider {
    /// Construct a production S3 provider from account config and secret store.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: &dyn CredentialStore,
    ) -> Result<Self, StorageError> {
        if account.provider != ProviderKind::S3 {
            return Err(StorageError::InvalidInput(format!(
                "expected S3 account config, got {}",
                account.provider.display_name()
            )));
        }
        account.validate()?;

        let endpoint_raw = account
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StorageError::InvalidInput("missing S3 endpoint URL".into()))?;
        let endpoint = validate_https_url(endpoint_raw)?;

        let bucket = account
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StorageError::InvalidInput("missing S3 bucket name".into()))?
            .to_owned();
        let region = account
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StorageError::InvalidInput("missing S3 region".into()))?
            .to_owned();
        let addressing = account.s3_addressing.unwrap_or_default();
        let presign_ttl = account
            .s3_presign_ttl_secs
            .unwrap_or(DEFAULT_S3_PRESIGN_TTL_SECS);
        let root_prefix = normalize_root_prefix(account.root_path.as_deref())?;

        let access_key = store
            .get(profile, SecretKind::S3AccessKeyId)?
            .ok_or_else(|| {
                StorageError::Credentials(format!(
                    "missing S3 access key id for profile `{profile}`"
                ))
            })?;
        let secret_key = store
            .get(profile, SecretKind::S3SecretAccessKey)?
            .ok_or_else(|| {
                StorageError::Credentials(format!(
                    "missing S3 secret access key for profile `{profile}`"
                ))
            })?;

        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            endpoint,
            region,
            bucket,
            root_prefix,
            addressing,
            access_key,
            secret_key,
            presign_ttl,
        })
    }

    /// Construct an S3 provider for tests (allows loopback `http://` endpoints).
    #[allow(clippy::too_many_arguments)]
    pub fn new_for_test(
        endpoint: &str,
        region: &str,
        bucket: &str,
        root_prefix: Option<String>,
        addressing: S3AddressingStyle,
        access_key: &str,
        secret_key: &str,
        presign_ttl: u64,
    ) -> Result<Self, StorageError> {
        let endpoint = validate_endpoint_url_for_client(endpoint, true)?;
        let bucket = bucket.trim();
        if bucket.is_empty()
            || bucket.contains('/')
            || bucket.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(StorageError::InvalidInput("invalid S3 bucket name".into()));
        }
        let region = region.trim();
        if region.is_empty() || region.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(StorageError::InvalidInput("invalid S3 region".into()));
        }
        if presign_ttl == 0 || presign_ttl > MAX_S3_PRESIGN_TTL_SECS {
            return Err(StorageError::InvalidInput(format!(
                "S3 presign TTL must be between 1 and {MAX_S3_PRESIGN_TTL_SECS} seconds"
            )));
        }
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(StorageError::InvalidInput(
                "S3 access key and secret key must not be empty".into(),
            ));
        }

        let root_prefix = normalize_root_prefix(root_prefix.as_deref())?;
        let http = build_http_client(DEFAULT_REQUEST_TIMEOUT)?;
        Ok(Self {
            http,
            endpoint,
            region: region.to_owned(),
            bucket: bucket.to_owned(),
            root_prefix,
            addressing,
            access_key: SecretString::new(access_key),
            secret_key: SecretString::new(secret_key),
            presign_ttl,
        })
    }

    /// Build the `(host_header, canonical_uri)` pair for a given optional object key.
    fn host_and_canonical_uri(&self, key: Option<&str>) -> Result<(String, String), StorageError> {
        let base_host = self
            .endpoint
            .host_str()
            .ok_or_else(|| StorageError::InvalidInput("S3 endpoint has no host".into()))?;
        let scheme = self.endpoint.scheme();
        let port_suffix = match self.endpoint.port() {
            Some(p) if !is_default_port(scheme, p) => format!(":{p}"),
            _ => String::new(),
        };

        let base_path = self.endpoint.path().trim_end_matches('/');
        let base_path_encoded = if base_path.is_empty() {
            String::new()
        } else {
            aws_uri_encode(base_path, false)
        };

        let clean_key = key
            .map(|k| k.trim_start_matches('/'))
            .filter(|k| !k.is_empty());

        match self.addressing {
            S3AddressingStyle::PathStyle => {
                let host = format!("{base_host}{port_suffix}");
                let encoded_bucket = aws_uri_encode(&self.bucket, true);
                let uri = match clean_key {
                    Some(k) => {
                        let encoded_key = aws_uri_encode(k, false);
                        format!("{base_path_encoded}/{encoded_bucket}/{encoded_key}")
                    }
                    None => format!("{base_path_encoded}/{encoded_bucket}"),
                };
                Ok((host, uri))
            }
            S3AddressingStyle::VirtualHosted => {
                let host = format!("{}.{base_host}{port_suffix}", self.bucket);
                let uri = match clean_key {
                    Some(k) => {
                        let encoded_key = aws_uri_encode(k, false);
                        format!("{base_path_encoded}/{encoded_key}")
                    }
                    None => {
                        if base_path_encoded.is_empty() {
                            "/".to_owned()
                        } else {
                            format!("{base_path_encoded}/")
                        }
                    }
                };
                Ok((host, uri))
            }
        }
    }

    /// Build the full unsigned HTTP/HTTPS URL for an object key (or bucket root if `None`).
    pub fn build_object_url(&self, key: Option<&str>) -> Result<Url, StorageError> {
        let (host, canonical_uri) = self.host_and_canonical_uri(key)?;
        let raw = format!("{}://{host}{canonical_uri}", self.endpoint.scheme());
        Url::parse(&raw)
            .map_err(|err| StorageError::InvalidInput(format!("failed building S3 URL: {err}")))
    }

    /// Sign an S3 HTTP request using AWS Signature Version 4 at a specific UTC timestamp.
    pub fn sign_request_at(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: &[u8],
        now: DateTime<Utc>,
    ) -> Result<SignedRequest, StorageError> {
        let (host, canonical_uri) = self.host_and_canonical_uri(key)?;
        let canonical_query = build_canonical_query(query);
        let payload_sha256 = sha256_hex(payload);

        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        headers.insert("host".to_owned(), host.clone());
        headers.insert("x-amz-content-sha256".to_owned(), payload_sha256.clone());
        headers.insert("x-amz-date".to_owned(), amz_date.clone());
        for (k, v) in extra_headers {
            let lower = k.trim().to_ascii_lowercase();
            let val = collapse_header_whitespace(v);
            headers.insert(lower, val);
        }

        let mut canonical_headers = String::new();
        let mut signed_names = Vec::with_capacity(headers.len());
        for (k, v) in &headers {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v);
            canonical_headers.push('\n');
            signed_names.push(k.as_str());
        }
        let signed_headers = signed_names.join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
        );

        let credential_scope = format!(
            "{date_stamp}/{}/{SIGV4_SERVICE}/{SIGV4_TERMINATOR}",
            self.region
        );
        let string_to_sign = format!(
            "{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_signing_key(self.secret_key.expose(), &date_stamp, &self.region);
        let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

        let authorization = format!(
            "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key.expose()
        );

        let scheme = self.endpoint.scheme();
        let url = if canonical_query.is_empty() {
            format!("{scheme}://{host}{canonical_uri}")
        } else {
            format!("{scheme}://{host}{canonical_uri}?{canonical_query}")
        };

        Ok(SignedRequest {
            url,
            host,
            amz_date,
            payload_sha256,
            authorization,
            signed_headers,
            canonical_uri,
            canonical_query,
        })
    }

    /// Sign an S3 HTTP request at the current UTC timestamp.
    pub fn sign_request(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: &[u8],
    ) -> Result<SignedRequest, StorageError> {
        self.sign_request_at(method, key, query, extra_headers, payload, Utc::now())
    }

    /// Generate a SigV4 query-string presigned GET URL at a specific UTC timestamp.
    pub fn presign_get_url_at(
        &self,
        key: &str,
        expires_in_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<String, StorageError> {
        if expires_in_secs == 0 || expires_in_secs > MAX_S3_PRESIGN_TTL_SECS {
            return Err(StorageError::InvalidInput(format!(
                "S3 presign TTL must be between 1 and {MAX_S3_PRESIGN_TTL_SECS} seconds"
            )));
        }
        let clean_key = key.trim_start_matches('/');
        if clean_key.is_empty() {
            return Err(StorageError::InvalidInput(
                "cannot presign empty S3 object key".into(),
            ));
        }

        let (host, canonical_uri) = self.host_and_canonical_uri(Some(clean_key))?;
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let credential_scope = format!(
            "{date_stamp}/{}/{SIGV4_SERVICE}/{SIGV4_TERMINATOR}",
            self.region
        );
        let credential = format!("{}/{credential_scope}", self.access_key.expose());
        let expires_str = expires_in_secs.to_string();

        let query_params = [
            ("X-Amz-Algorithm", SIGV4_ALGORITHM),
            ("X-Amz-Credential", credential.as_str()),
            ("X-Amz-Date", amz_date.as_str()),
            ("X-Amz-Expires", expires_str.as_str()),
            ("X-Amz-SignedHeaders", "host"),
        ];
        let canonical_query = build_canonical_query(&query_params);

        let canonical_headers = format!("host:{host}\n");
        let canonical_request = format!(
            "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\n{UNSIGNED_PAYLOAD}"
        );
        let string_to_sign = format!(
            "{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_signing_key(self.secret_key.expose(), &date_stamp, &self.region);
        let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

        let scheme = self.endpoint.scheme();
        Ok(format!(
            "{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
        ))
    }

    /// Generate a SigV4 query-string presigned GET URL at the current UTC timestamp.
    pub fn presign_get_url(&self, key: &str, expires_in_secs: u64) -> Result<String, StorageError> {
        self.presign_get_url_at(key, expires_in_secs, Utc::now())
    }

    fn resolve_target_path(&self, target: &NodeRef) -> Result<String, StorageError> {
        match target {
            NodeRef::Path(raw) => normalize_path(raw),
            NodeRef::Id(_) => Err(StorageError::InvalidInput(
                "S3 provider is path-based; use NodeRef::Path".into(),
            )),
        }
    }

    /// Convert a normalized external path (`/a/b.txt`) into an S3 object key (`[root_prefix/]a/b.txt`).
    fn path_to_key(&self, norm_path: &str) -> String {
        let rel = norm_path.trim_start_matches('/');
        match (&self.root_prefix, rel.is_empty()) {
            (None, true) => String::new(),
            (None, false) => rel.to_owned(),
            (Some(rp), true) => rp.clone(),
            (Some(rp), false) => format!("{rp}/{rel}"),
        }
    }

    /// Convert an S3 key back into a normalized external path (`/a/b.txt`).
    fn key_to_path(&self, raw_key: &str) -> Option<String> {
        let trimmed = raw_key.trim_start_matches('/').trim_end_matches('/');
        let rel = match &self.root_prefix {
            None => trimmed,
            Some(rp) => {
                if trimmed == rp {
                    ""
                } else {
                    trimmed
                        .strip_prefix(rp.as_str())
                        .and_then(|r| r.strip_prefix('/'))?
                }
            }
        };
        if rel.is_empty() {
            Some("/".to_owned())
        } else {
            normalize_path(rel).ok()
        }
    }

    fn folder_prefix_for_key(&self, key: &str) -> String {
        if key.is_empty() {
            String::new()
        } else {
            format!("{}/", key.trim_end_matches('/'))
        }
    }

    fn redact_secrets(&self, text: &str) -> String {
        redact_text(text, &[self.access_key.expose(), self.secret_key.expose()])
    }

    async fn send_signed(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: &[u8],
    ) -> Result<Response, StorageError> {
        let signed = self.sign_request(method.as_str(), key, query, extra_headers, payload)?;
        let mut req = self
            .http
            .request(method, &signed.url)
            .header(HOST, &signed.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("authorization", &signed.authorization);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if !payload.is_empty() {
            req = req.body(payload.to_vec());
        }
        req.send().await.map_err(|err| {
            let safe_url = redact_url(&signed.url);
            let safe_err = self.redact_secrets(&err.to_string());
            StorageError::Transport(format!("S3 request to {safe_url} failed: {safe_err}"))
        })
    }

    async fn map_error_response(&self, resp: Response) -> StorageError {
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        let (code, message) = parse_s3_error_xml(&body);
        let raw_summary = match (code.as_deref(), message.as_deref()) {
            (Some(c), Some(m)) if !m.is_empty() => {
                format!("S3 HTTP {} ({c}): {m}", status.as_u16())
            }
            (Some(c), _) => format!("S3 HTTP {} ({c})", status.as_u16()),
            (None, Some(m)) if !m.is_empty() => format!("S3 HTTP {}: {m}", status.as_u16()),
            _ => format!("S3 HTTP {}", status.as_u16()),
        };
        let summary = self.redact_secrets(&raw_summary);

        match code.as_deref() {
            Some("NoSuchKey") | Some("NoSuchBucket") | Some("NoSuchVersion") | Some("NotFound") => {
                return StorageError::NotFound(summary);
            }
            Some("InvalidAccessKeyId")
            | Some("SignatureDoesNotMatch")
            | Some("ExpiredToken")
            | Some("InvalidToken") => {
                return StorageError::Unauthorized(summary);
            }
            Some("AccessDenied") => return StorageError::Forbidden(summary),
            Some("SlowDown") | Some("RequestLimitExceeded") => {
                return StorageError::RateLimited {
                    message: summary,
                    retry_after_secs: retry_after,
                };
            }
            Some("EntityTooLarge") => {
                return StorageError::TooLarge {
                    limit: 0,
                    actual: None,
                };
            }
            _ => {}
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

    async fn list_objects_v2(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        max_keys: usize,
        continuation_token: Option<&str>,
    ) -> Result<ListBucketResult, StorageError> {
        let max_keys_str = max_keys.clamp(1, 1000).to_string();
        let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("max-keys", &max_keys_str)];
        if let Some(delim) = delimiter {
            query.push(("delimiter", delim));
        }
        if !prefix.is_empty() {
            query.push(("prefix", prefix));
        }
        if let Some(tok) = continuation_token {
            query.push(("continuation-token", tok));
        }

        let resp = self
            .send_signed(Method::GET, None, &query, &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let xml = resp
            .text()
            .await
            .map_err(|err| StorageError::Transport(format!("failed reading S3 list XML: {err}")))?;
        parse_list_bucket_result(&xml)
    }

    async fn list_all_keys_under_prefix(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self
                .list_objects_v2(prefix, None, 1000, token.as_deref())
                .await?;
            for item in page.contents {
                keys.push(item.key);
            }
            if page.is_truncated
                && let Some(next) = page.next_continuation_token.filter(|s| !s.is_empty())
            {
                token = Some(next);
                continue;
            }
            break;
        }
        Ok(keys)
    }

    async fn head_object(&self, key: &str) -> Result<Option<HeadObjectMeta>, StorageError> {
        let resp = self
            .send_signed(Method::HEAD, Some(key), &[], &[], &[])
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let headers = resp.headers();
        let size = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let mime_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let modified_at = headers
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let etag = headers
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty());
        let sha256 = headers
            .get("x-amz-checksum-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let sha1 = headers
            .get("x-amz-checksum-sha1")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let crc32 = headers
            .get("x-amz-checksum-crc32")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        Ok(Some(HeadObjectMeta {
            size,
            mime_type,
            modified_at,
            hashes: FileHashes {
                md5: None,
                sha1,
                sha256,
                quick_xor: None,
                crc32,
                etag,
            },
        }))
    }

    async fn copy_single_object(
        &self,
        src_key: &str,
        dest_key: &str,
    ) -> Result<CopyResult, StorageError> {
        let encoded_bucket = aws_uri_encode(&self.bucket, true);
        let encoded_src = aws_uri_encode(src_key.trim_start_matches('/'), false);
        let copy_source = format!("/{encoded_bucket}/{encoded_src}");

        let resp = self
            .send_signed(
                Method::PUT,
                Some(dest_key),
                &[],
                &[("x-amz-copy-source", &copy_source)],
                &[],
            )
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(CopyResult::NotFound);
        }
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let header_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty());
        let body = resp.text().await.unwrap_or_default();
        let (xml_etag, last_modified) = parse_copy_object_result(&body);
        Ok(CopyResult::Copied {
            etag: xml_etag.or(header_etag),
            modified_at: last_modified,
        })
    }

    async fn delete_single_object(&self, key: &str) -> Result<(), StorageError> {
        let resp = self
            .send_signed(Method::DELETE, Some(key), &[], &[], &[])
            .await?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(self.map_error_response(resp).await)
    }

    async fn copy_or_move(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
        delete_source: bool,
    ) -> Result<Entry, StorageError> {
        let src_path = self.resolve_target_path(source)?;
        let Some((_, src_name)) = split_parent(&src_path)? else {
            return Err(StorageError::InvalidInput(
                "cannot move or copy root folder".into(),
            ));
        };
        let dest_parent_path = self.resolve_target_path(dest_parent)?;
        let final_name = match new_name {
            Some(n) => validate_entry_name(n)?,
            None => src_name,
        };
        let dest_path = join_path(&dest_parent_path, &final_name)?;

        if dest_path == src_path {
            return self.get_metadata(source).await;
        }
        if dest_path
            .strip_prefix(&src_path)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(StorageError::InvalidInput(
                "cannot move or copy a folder into itself".into(),
            ));
        }

        let src_key = self.path_to_key(&src_path);
        let dest_key = self.path_to_key(&dest_path);

        match self.copy_single_object(&src_key, &dest_key).await? {
            CopyResult::Copied { etag, modified_at } => {
                if delete_source {
                    self.delete_single_object(&src_key).await?;
                }
                Ok(Entry {
                    name: final_name,
                    id: None,
                    path: Some(dest_path),
                    kind: EntryKind::File,
                    size: None,
                    created_at: None,
                    modified_at,
                    mime_type: None,
                    hashes: FileHashes {
                        etag,
                        ..FileHashes::default()
                    },
                    export_formats: Vec::new(),
                    parent_ids: Vec::new(),
                })
            }
            CopyResult::NotFound => {
                // Source is not a single object; treat as a virtual folder prefix.
                let src_prefix = self.folder_prefix_for_key(&src_key);
                let dest_prefix = self.folder_prefix_for_key(&dest_key);
                let keys = self.list_all_keys_under_prefix(&src_prefix).await?;
                if keys.is_empty() {
                    return Err(StorageError::NotFound(src_path));
                }
                for key in &keys {
                    let suffix = key.strip_prefix(&src_prefix).unwrap_or(key);
                    let target_key = format!("{dest_prefix}{suffix}");
                    match self.copy_single_object(key, &target_key).await? {
                        CopyResult::Copied { .. } => {}
                        CopyResult::NotFound => {
                            return Err(StorageError::NotFound(key.clone()));
                        }
                    }
                }
                if delete_source {
                    for key in &keys {
                        self.delete_single_object(key).await?;
                    }
                }
                Ok(Entry {
                    name: final_name,
                    id: None,
                    path: Some(dest_path),
                    kind: EntryKind::Folder,
                    size: None,
                    created_at: None,
                    modified_at: None,
                    mime_type: None,
                    hashes: FileHashes::default(),
                    export_formats: Vec::new(),
                    parent_ids: Vec::new(),
                })
            }
        }
    }
}

#[async_trait]
impl StorageProvider for S3Provider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::S3
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: AddressingMode::PathBased,
            native_hashes: vec![
                "etag".into(),
                "sha256".into(),
                "sha1".into(),
                "crc32".into(),
            ],
            supports_share: true,
            share_is_presigned: true,
            supports_virtual_docs: false,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        let prefix = self
            .root_prefix
            .as_deref()
            .map(|rp| format!("{rp}/"))
            .unwrap_or_default();
        let _ = self.list_objects_v2(&prefix, None, 1, None).await?;
        let host = self.endpoint.host_str().unwrap_or("s3");
        Ok(StorageInfo {
            provider: ProviderKind::S3,
            account_label: Some(format!("{host}/{}", self.bucket)),
            used_bytes: None,
            total_bytes: None,
        })
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        let key = self.path_to_key(&norm_path);
        let prefix = self.folder_prefix_for_key(&key);

        let page = self
            .list_objects_v2(&prefix, Some("/"), limit, cursor)
            .await?;

        let mut entries = Vec::new();
        let mut seen_folders = HashSet::new();

        for cp in page.common_prefixes {
            if cp == prefix {
                continue;
            }
            let Some(folder_path) = self.key_to_path(&cp) else {
                continue;
            };
            let Some((_, name)) = split_parent(&folder_path)? else {
                continue;
            };
            if seen_folders.insert(folder_path.clone()) {
                entries.push(Entry {
                    name,
                    id: None,
                    path: Some(folder_path),
                    kind: EntryKind::Folder,
                    size: None,
                    created_at: None,
                    modified_at: None,
                    mime_type: None,
                    hashes: FileHashes::default(),
                    export_formats: Vec::new(),
                    parent_ids: Vec::new(),
                });
            }
        }

        for obj in page.contents {
            // Skip the folder marker object matching the requested prefix itself.
            if obj.key == prefix {
                continue;
            }
            let is_marker = obj.key.ends_with('/');
            let Some(entry_path) = self.key_to_path(&obj.key) else {
                continue;
            };
            let Some((_, name)) = split_parent(&entry_path)? else {
                continue;
            };
            if is_marker {
                if seen_folders.insert(entry_path.clone()) {
                    entries.push(Entry {
                        name,
                        id: None,
                        path: Some(entry_path),
                        kind: EntryKind::Folder,
                        size: None,
                        created_at: None,
                        modified_at: obj.last_modified,
                        mime_type: None,
                        hashes: FileHashes::default(),
                        export_formats: Vec::new(),
                        parent_ids: Vec::new(),
                    });
                }
                continue;
            }
            let etag = obj
                .etag
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| !s.is_empty());
            entries.push(Entry {
                name,
                id: None,
                path: Some(entry_path),
                kind: EntryKind::File,
                size: obj.size,
                created_at: None,
                modified_at: obj.last_modified,
                mime_type: None,
                hashes: FileHashes {
                    etag,
                    ..FileHashes::default()
                },
                export_formats: Vec::new(),
                parent_ids: Vec::new(),
            });
        }

        let next_cursor = if page.is_truncated {
            page.next_continuation_token.filter(|s| !s.is_empty())
        } else {
            None
        };

        Ok(ListPage {
            entries,
            next_cursor,
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Ok(Entry {
                name: "/".to_owned(),
                id: None,
                path: Some("/".to_owned()),
                kind: EntryKind::Folder,
                size: None,
                created_at: None,
                modified_at: None,
                mime_type: None,
                hashes: FileHashes::default(),
                export_formats: Vec::new(),
                parent_ids: Vec::new(),
            });
        }

        let key = self.path_to_key(&norm_path);
        let (_, name) = split_parent(&norm_path)?
            .ok_or_else(|| StorageError::InvalidInput("invalid path".into()))?;

        if let Some(meta) = self.head_object(&key).await? {
            return Ok(Entry {
                name,
                id: None,
                path: Some(norm_path),
                kind: EntryKind::File,
                size: meta.size,
                created_at: None,
                modified_at: meta.modified_at,
                mime_type: meta.mime_type,
                hashes: meta.hashes,
                export_formats: Vec::new(),
                parent_ids: Vec::new(),
            });
        }

        // Check whether `<key>/` exists as a virtual folder prefix.
        let prefix = self.folder_prefix_for_key(&key);
        let listing = self.list_objects_v2(&prefix, Some("/"), 1, None).await?;
        if !listing.contents.is_empty() || !listing.common_prefixes.is_empty() {
            return Ok(Entry {
                name,
                id: None,
                path: Some(norm_path),
                kind: EntryKind::Folder,
                size: None,
                created_at: None,
                modified_at: None,
                mime_type: None,
                hashes: FileHashes::default(),
                export_formats: Vec::new(),
                parent_ids: Vec::new(),
            });
        }

        Err(StorageError::NotFound(norm_path))
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        _export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot read content of root folder".into(),
            ));
        }
        let key = self.path_to_key(&norm_path);
        let resp = self
            .send_signed(Method::GET, Some(&key), &[], &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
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
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput("cannot hash root folder".into()));
        }
        let key = self.path_to_key(&norm_path);
        let resp = self
            .send_signed(Method::GET, Some(&key), &[], &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        hash_response_limited(resp, max_bytes).await
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let parent_path = self.resolve_target_path(parent)?;
        let valid_name = validate_entry_name(name)?;
        let full_path = join_path(&parent_path, &valid_name)?;
        let key = self.path_to_key(&full_path);
        let marker_key = self.folder_prefix_for_key(&key);

        let resp = self
            .send_signed(Method::PUT, Some(&marker_key), &[], &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }

        Ok(Entry {
            name: valid_name,
            id: None,
            path: Some(full_path),
            kind: EntryKind::Folder,
            size: None,
            created_at: None,
            modified_at: None,
            mime_type: None,
            hashes: FileHashes::default(),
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
        let parent_path = self.resolve_target_path(parent)?;
        let valid_name = validate_entry_name(name)?;
        let full_path = join_path(&parent_path, &valid_name)?;
        let key = self.path_to_key(&full_path);

        if !overwrite && self.head_object(&key).await?.is_some() {
            return Err(StorageError::AlreadyExists(full_path));
        }

        let ct = content_type.unwrap_or("application/octet-stream");
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&key),
                &[],
                &[("content-type", ct)],
                content,
            )
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }

        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty());

        Ok(Entry {
            name: valid_name,
            id: None,
            path: Some(full_path),
            kind: EntryKind::File,
            size: Some(content.len() as u64),
            created_at: None,
            modified_at: None,
            mime_type: Some(ct.to_owned()),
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
        self.copy_or_move(source, dest_parent, new_name, true).await
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.copy_or_move(source, dest_parent, new_name, false)
            .await
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        let Some((parent_path, _)) = split_parent(&norm_path)? else {
            return Err(StorageError::InvalidInput(
                "cannot rename root folder".into(),
            ));
        };
        let parent = NodeRef::Path(parent_path);
        self.copy_or_move(target, &parent, Some(new_name), true)
            .await
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot delete root folder".into(),
            ));
        }
        let key = self.path_to_key(&norm_path);

        if self.head_object(&key).await?.is_some() {
            return self.delete_single_object(&key).await;
        }

        let prefix = self.folder_prefix_for_key(&key);
        let keys = self.list_all_keys_under_prefix(&prefix).await?;
        if keys.is_empty() {
            return Err(StorageError::NotFound(norm_path));
        }
        for k in keys {
            self.delete_single_object(&k).await?;
        }
        Ok(())
    }

    async fn list_shares(&self, _target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        Err(StorageError::Unsupported(
            "S3 presigned URLs are stateless and expire automatically by TTL".into(),
        ))
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot create presigned URL for root folder".into(),
            ));
        }
        let ttl = expires_in_secs.unwrap_or(self.presign_ttl);
        if ttl == 0 || ttl > MAX_S3_PRESIGN_TTL_SECS {
            return Err(StorageError::InvalidInput(format!(
                "S3 presign TTL must be between 1 and {MAX_S3_PRESIGN_TTL_SECS} seconds"
            )));
        }
        let key = self.path_to_key(&norm_path);
        let now = Utc::now();
        let url = self.presign_get_url_at(&key, ttl, now)?;
        let expires_at = (now + ChronoDuration::seconds(ttl as i64)).to_rfc3339();
        Ok(ShareLink {
            id: None,
            url,
            role: "reader".to_owned(),
            expires_at: Some(expires_at),
            is_presigned: true,
        })
    }

    async fn revoke_share(
        &self,
        _target: &NodeRef,
        _share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "S3 presigned URLs are stateless and expire automatically by TTL".into(),
        ))
    }

    async fn list_versions(
        &self,
        target: &NodeRef,
        limit: usize,
    ) -> Result<Vec<FileVersion>, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot list versions of root folder".into(),
            ));
        }
        let key = self.path_to_key(&norm_path);
        if key.is_empty() {
            return Err(StorageError::InvalidInput(
                "cannot list versions of empty S3 object key".into(),
            ));
        }

        let max_keys = limit.clamp(1, 1000);
        let max_keys_str = max_keys.to_string();
        let query = [
            ("max-keys", max_keys_str.as_str()),
            ("prefix", key.as_str()),
            ("versions", ""),
        ];
        let resp = self
            .send_signed(Method::GET, None, &query, &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let xml = resp.text().await.map_err(|err| {
            StorageError::Transport(format!("failed reading S3 versions XML: {err}"))
        })?;
        let mut versions = parse_list_versions_result(&xml, &key)?;
        versions.truncate(max_keys);
        Ok(versions)
    }

    async fn read_version(
        &self,
        target: &NodeRef,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<ReadContent, StorageError> {
        let norm_path = self.resolve_target_path(target)?;
        if norm_path == "/" {
            return Err(StorageError::InvalidInput(
                "cannot read version of root folder".into(),
            ));
        }
        let vid = version_id.trim();
        if vid.is_empty() || vid.chars().any(char::is_control) {
            return Err(StorageError::InvalidInput("invalid S3 version_id".into()));
        }
        let key = self.path_to_key(&norm_path);
        if key.is_empty() {
            return Err(StorageError::InvalidInput(
                "cannot read version of empty S3 object key".into(),
            ));
        }
        let resp = self
            .send_signed(Method::GET, Some(&key), &[("versionId", vid)], &[], &[])
            .await?;
        if !resp.status().is_success() {
            return Err(self.map_error_response(resp).await);
        }
        let mime_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let bytes = read_response_limited(resp, max_bytes).await?;
        Ok(ReadContent {
            bytes,
            mime_type,
            exported_as: None,
        })
    }
}

/// Percent-encode a string according to AWS Signature Version 4 URI encoding rules.
///
/// Unreserved characters `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~` are never encoded.
/// `/` is preserved when `encode_slash` is `false`. All other bytes use uppercase `%XX`.
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && *byte == b'/');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

fn build_canonical_query(params: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn collapse_header_whitespace(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256(key, data))
}

fn derive_signing_key(secret_key: &str, date_stamp: &str, region: &str) -> [u8; 32] {
    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, SIGV4_SERVICE.as_bytes());
    hmac_sha256(&k_service, SIGV4_TERMINATOR.as_bytes())
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
}

fn normalize_root_prefix(raw: Option<&str>) -> Result<Option<String>, StorageError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let norm = normalize_path(s)?;
    let trimmed = norm.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

struct HeadObjectMeta {
    size: Option<u64>,
    mime_type: Option<String>,
    modified_at: Option<String>,
    hashes: FileHashes,
}

enum CopyResult {
    Copied {
        etag: Option<String>,
        modified_at: Option<String>,
    },
    NotFound,
}

#[derive(Default)]
struct ListBucketResult {
    contents: Vec<ListedObject>,
    common_prefixes: Vec<String>,
    next_continuation_token: Option<String>,
    is_truncated: bool,
}

#[derive(Default)]
struct ListedObject {
    key: String,
    last_modified: Option<String>,
    etag: Option<String>,
    size: Option<u64>,
}

fn local_name_string(raw: &str) -> String {
    match raw.rsplit_once(':') {
        Some((_, local)) => local.to_owned(),
        None => raw.to_owned(),
    }
}

fn append_general_ref(out: &mut String, e: &quick_xml::events::BytesRef<'_>) {
    if let Ok(Some(ch)) = e.resolve_char_ref() {
        out.push(ch);
        return;
    }
    let name: &str = e.as_ref();
    if let Some(resolved) = resolve_xml_entity(name) {
        out.push_str(resolved);
    } else {
        out.push('&');
        out.push_str(name);
        out.push(';');
    }
}

fn parse_list_bucket_result(xml: &str) -> Result<ListBucketResult, StorageError> {
    let mut reader = Reader::from_str(xml);
    let mut result = ListBucketResult::default();
    let mut stack: Vec<String> = Vec::new();
    let mut current_obj: Option<ListedObject> = None;
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local_name_string(e.name().as_ref());
                if name == "Contents" {
                    current_obj = Some(ListedObject::default());
                }
                stack.push(name);
                text_buf.clear();
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                append_general_ref(&mut text_buf, &e);
            }
            Ok(Event::End(e)) => {
                let name = local_name_string(e.name().as_ref());
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|idx| stack.get(idx))
                    .map(String::as_str);

                match (parent, name.as_str()) {
                    (Some("Contents"), "Key") => {
                        if let Some(obj) = current_obj.as_mut() {
                            obj.key = std::mem::take(&mut text_buf);
                        }
                    }
                    (Some("Contents"), "LastModified") => {
                        if let Some(obj) = current_obj.as_mut() {
                            let v = std::mem::take(&mut text_buf);
                            if !v.is_empty() {
                                obj.last_modified = Some(v);
                            }
                        }
                    }
                    (Some("Contents"), "ETag") => {
                        if let Some(obj) = current_obj.as_mut() {
                            let v = std::mem::take(&mut text_buf);
                            if !v.is_empty() {
                                obj.etag = Some(v);
                            }
                        }
                    }
                    (Some("Contents"), "Size") => {
                        if let Some(obj) = current_obj.as_mut() {
                            obj.size = text_buf.trim().parse::<u64>().ok();
                        }
                    }
                    (_, "Contents") => {
                        if let Some(obj) = current_obj.take()
                            && !obj.key.is_empty()
                        {
                            result.contents.push(obj);
                        }
                    }
                    (Some("CommonPrefixes"), "Prefix") => {
                        let v = std::mem::take(&mut text_buf);
                        if !v.is_empty() {
                            result.common_prefixes.push(v);
                        }
                    }
                    (Some("ListBucketResult"), "NextContinuationToken") => {
                        let v = std::mem::take(&mut text_buf);
                        if !v.is_empty() {
                            result.next_continuation_token = Some(v);
                        }
                    }
                    (Some("ListBucketResult"), "IsTruncated") => {
                        result.is_truncated = text_buf.trim().eq_ignore_ascii_case("true");
                    }
                    _ => {}
                }

                text_buf.clear();
                let _ = stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Provider(format!(
                    "failed parsing S3 ListObjectsV2 XML: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(result)
}

fn parse_s3_error_xml(xml: &str) -> (Option<String>, Option<String>) {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut code = None;
    let mut message = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                stack.push(local_name_string(e.name().as_ref()));
                text_buf.clear();
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                append_general_ref(&mut text_buf, &e);
            }
            Ok(Event::End(e)) => {
                let name = local_name_string(e.name().as_ref());
                match name.as_str() {
                    "Code" if code.is_none() => code = Some(std::mem::take(&mut text_buf)),
                    "Message" if message.is_none() => message = Some(std::mem::take(&mut text_buf)),
                    _ => {}
                }
                text_buf.clear();
                let _ = stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    (code, message)
}

fn parse_copy_object_result(xml: &str) -> (Option<String>, Option<String>) {
    let mut reader = Reader::from_str(xml);
    let mut text_buf = String::new();
    let mut etag = None;
    let mut last_modified = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(_)) => text_buf.clear(),
            Ok(Event::Text(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                append_general_ref(&mut text_buf, &e);
            }
            Ok(Event::End(e)) => {
                let name = local_name_string(e.name().as_ref());
                match name.as_str() {
                    "ETag" => {
                        let cleaned = text_buf.trim().trim_matches('"').to_owned();
                        if !cleaned.is_empty() {
                            etag = Some(cleaned);
                        }
                    }
                    "LastModified" => {
                        let cleaned = text_buf.trim().to_owned();
                        if !cleaned.is_empty() {
                            last_modified = Some(cleaned);
                        }
                    }
                    _ => {}
                }
                text_buf.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    (etag, last_modified)
}

#[derive(Default)]
struct RawS3Version {
    key: String,
    version_id: Option<String>,
    last_modified: Option<String>,
    etag: Option<String>,
    size: Option<u64>,
    is_latest: bool,
}

fn parse_list_versions_result(
    xml: &str,
    expected_key: &str,
) -> Result<Vec<FileVersion>, StorageError> {
    let mut reader = Reader::from_str(xml);
    let mut versions = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current: Option<RawS3Version> = None;
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local_name_string(e.name().as_ref());
                if name == "Version" {
                    current = Some(RawS3Version::default());
                }
                stack.push(name);
                text_buf.clear();
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                append_general_ref(&mut text_buf, &e);
            }
            Ok(Event::End(e)) => {
                let name = local_name_string(e.name().as_ref());
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|idx| stack.get(idx))
                    .map(String::as_str);

                match (parent, name.as_str()) {
                    (Some("Version"), "Key") => {
                        if let Some(v) = current.as_mut() {
                            v.key = std::mem::take(&mut text_buf);
                        }
                    }
                    (Some("Version"), "VersionId") => {
                        if let Some(v) = current.as_mut() {
                            let val = text_buf.trim().to_owned();
                            if !val.is_empty() {
                                v.version_id = Some(val);
                            }
                        }
                    }
                    (Some("Version"), "LastModified") => {
                        if let Some(v) = current.as_mut() {
                            let val = text_buf.trim().to_owned();
                            if !val.is_empty() {
                                v.last_modified = Some(val);
                            }
                        }
                    }
                    (Some("Version"), "ETag") => {
                        if let Some(v) = current.as_mut() {
                            let val = text_buf.trim().trim_matches('"').to_owned();
                            if !val.is_empty() {
                                v.etag = Some(val);
                            }
                        }
                    }
                    (Some("Version"), "Size") => {
                        if let Some(v) = current.as_mut() {
                            v.size = text_buf.trim().parse::<u64>().ok();
                        }
                    }
                    (Some("Version"), "IsLatest") => {
                        if let Some(v) = current.as_mut() {
                            v.is_latest = text_buf.trim().eq_ignore_ascii_case("true");
                        }
                    }
                    (_, "Version") => {
                        if let Some(v) = current.take()
                            && v.key == expected_key
                            && let Some(version_id) = v.version_id
                        {
                            versions.push(FileVersion {
                                version_id,
                                modified_at: v.last_modified,
                                size: v.size,
                                is_latest: v.is_latest,
                                hashes: FileHashes {
                                    etag: v.etag,
                                    ..FileHashes::default()
                                },
                            });
                        }
                    }
                    _ => {}
                }

                text_buf.clear();
                let _ = stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Provider(format!(
                    "failed parsing S3 ListObjectVersions XML: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(versions)
}
