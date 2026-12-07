//! Non-secret connection configuration for the six storage providers.

use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::model::{AddressingMode, normalize_path};
use crate::tls::validate_https_url;

/// Supported storage backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Yandex Disk REST API (`https://cloud-api.yandex.net/v1/disk`).
    YandexDisk,
    /// Google Drive API v3 (`https://www.googleapis.com/drive/v3`).
    GoogleDrive,
    /// Microsoft OneDrive Personal via Graph API (`consumers` tenant).
    OneDrivePersonal,
    /// Mail.ru Cloud via WebDAV (`https://webdav.cloud.mail.ru`).
    MailRu,
    /// Generic HTTPS WebDAV server (Nextcloud, ownCloud, Synology, Yandex WebDAV, etc.).
    WebDav,
    /// S3-compatible object storage (AWS S3, Yandex Object Storage, R2, MinIO, etc.).
    S3,
}

impl ProviderKind {
    /// All providers in TUI cycle order.
    pub const ALL: [Self; 6] = [
        Self::YandexDisk,
        Self::GoogleDrive,
        Self::OneDrivePersonal,
        Self::MailRu,
        Self::WebDav,
        Self::S3,
    ];

    /// Human-readable display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::YandexDisk => "Yandex Disk (REST API)",
            Self::GoogleDrive => "Google Drive (API v3)",
            Self::OneDrivePersonal => "OneDrive Personal (Graph API)",
            Self::MailRu => "Mail.ru Cloud (WebDAV)",
            Self::WebDav => "WebDAV (custom server)",
            Self::S3 => "S3-compatible storage",
        }
    }

    /// Short machine slug.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::YandexDisk => "yandex_disk",
            Self::GoogleDrive => "google_drive",
            Self::OneDrivePersonal => "onedrive_personal",
            Self::MailRu => "mail_ru",
            Self::WebDav => "webdav",
            Self::S3 => "s3",
        }
    }

    /// Next provider in cycle order (for TUI).
    pub const fn next(self) -> Self {
        match self {
            Self::YandexDisk => Self::GoogleDrive,
            Self::GoogleDrive => Self::OneDrivePersonal,
            Self::OneDrivePersonal => Self::MailRu,
            Self::MailRu => Self::WebDav,
            Self::WebDav => Self::S3,
            Self::S3 => Self::YandexDisk,
        }
    }

    /// Whether this provider uses browser OAuth 2.0.
    pub const fn uses_oauth(self) -> bool {
        matches!(
            self,
            Self::YandexDisk | Self::GoogleDrive | Self::OneDrivePersonal
        )
    }

    /// Whether this provider uses stable provider IDs rather than paths as primary node keys.
    pub const fn addressing_mode(self) -> AddressingMode {
        match self {
            Self::GoogleDrive | Self::OneDrivePersonal => AddressingMode::IdBased,
            Self::YandexDisk | Self::MailRu | Self::WebDav | Self::S3 => AddressingMode::PathBased,
        }
    }
}

/// Authentication method for generic WebDAV servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebDavAuthMethod {
    /// HTTP Basic authentication (username + password / app password).
    #[default]
    Basic,
    /// HTTP Bearer token (`Authorization: Bearer <token>`).
    Bearer,
}

/// S3 bucket URL addressing style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S3AddressingStyle {
    /// `https://<endpoint>/<bucket>/<key>` — safest default for MinIO, R2, custom S3.
    #[default]
    PathStyle,
    /// `https://<bucket>.<endpoint-host>/<key>` — AWS S3 / Yandex Object Storage virtual host.
    VirtualHosted,
}

/// OAuth scope preset requested during browser sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthScopeMode {
    /// Read-only OAuth scope (narrower token when write/delete/share are not needed).
    #[default]
    ReadOnly,
    /// Read-write OAuth scope (required for write, delete, and share operations).
    ReadWrite,
}

/// Non-secret connection settings for one storage profile.
///
/// Secrets (passwords, bearer tokens, S3 keys, OAuth client secrets and refresh tokens)
/// are never stored here; they live exclusively in the OS keychain / secret store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAccountConfig {
    pub provider: ProviderKind,
    /// Base endpoint URL for WebDAV or S3 (must be `https://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional root path / prefix inside the storage (normalized, e.g. `/Projects`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,
    /// Login / email for WebDAV Basic auth or Mail.ru Cloud, or informational label for OAuth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Auth method for generic WebDAV (`basic` or `bearer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_auth: Option<WebDavAuthMethod>,
    /// OAuth 2.0 client ID for Yandex Disk, Google Drive or OneDrive Personal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    /// OAuth scope mode (`read_only` or `read_write`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_scope: Option<OAuthScopeMode>,
    /// S3 bucket name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_bucket: Option<String>,
    /// S3 region (e.g. `us-east-1`, `ru-central1`, `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    /// S3 addressing style (`path_style` or `virtual_hosted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_addressing: Option<S3AddressingStyle>,
    /// Default presigned URL TTL in seconds for S3 `create_share` (default 3600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_presign_ttl_secs: Option<u64>,
    /// Google Drive: include Shared Drives (`supportsAllDrives=true&includeItemsFromAllDrives=true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_include_shared_drives: Option<bool>,
    /// Google Drive: optional specific Shared Drive ID to browse instead of My Drive `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_drive_id: Option<String>,
    /// Microsoft Entra tenant for OneDrive / M365 / SharePoint (defaults to `"consumers"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onedrive_tenant: Option<String>,
    /// Enable Nextcloud / ownCloud WebDAV extensions (`oc:checksums` + OCS Share API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_nextcloud_ocs: Option<bool>,
}

/// Default Mail.ru Cloud WebDAV endpoint.
pub const MAIL_RU_WEBDAV_URL: &str = "https://webdav.cloud.mail.ru";
/// Default presigned URL TTL for S3 shares (1 hour).
pub const DEFAULT_S3_PRESIGN_TTL_SECS: u64 = 3600;
/// Maximum allowed presigned URL TTL for S3 shares (7 days, AWS SigV4 limit).
pub const MAX_S3_PRESIGN_TTL_SECS: u64 = 7 * 24 * 3600;

impl StorageAccountConfig {
    /// Empty placeholder config (used as `Approvable::minimal()`).
    pub fn empty() -> Self {
        Self {
            provider: ProviderKind::WebDav,
            endpoint: None,
            root_path: None,
            username: None,
            webdav_auth: None,
            oauth_client_id: None,
            oauth_scope: None,
            s3_bucket: None,
            s3_region: None,
            s3_addressing: None,
            s3_presign_ttl_secs: None,
            google_include_shared_drives: None,
            google_drive_id: None,
            onedrive_tenant: None,
            webdav_nextcloud_ocs: None,
        }
    }

    /// Default template for a given provider (for TUI initialization).
    pub fn for_provider(provider: ProviderKind) -> Self {
        let mut cfg = Self::empty();
        cfg.provider = provider;
        match provider {
            ProviderKind::MailRu => {
                cfg.endpoint = Some(MAIL_RU_WEBDAV_URL.to_owned());
                cfg.webdav_auth = Some(WebDavAuthMethod::Basic);
            }
            ProviderKind::WebDav => {
                cfg.webdav_auth = Some(WebDavAuthMethod::Basic);
            }
            ProviderKind::YandexDisk
            | ProviderKind::GoogleDrive
            | ProviderKind::OneDrivePersonal => {
                cfg.oauth_scope = Some(OAuthScopeMode::ReadOnly);
            }
            ProviderKind::S3 => {
                cfg.s3_region = Some("us-east-1".to_owned());
                cfg.s3_addressing = Some(S3AddressingStyle::PathStyle);
                cfg.s3_presign_ttl_secs = Some(DEFAULT_S3_PRESIGN_TTL_SECS);
            }
        }
        cfg
    }

    /// Whether this config represents an unconfigured/minimal placeholder.
    pub fn is_empty(&self) -> bool {
        self.endpoint.as_deref().unwrap_or("").trim().is_empty()
            && self.username.as_deref().unwrap_or("").trim().is_empty()
            && self
                .oauth_client_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            && self.s3_bucket.as_deref().unwrap_or("").trim().is_empty()
    }

    /// Human-readable short description for Touch ID approval prompts and TUI headers.
    pub fn summary_label(&self) -> String {
        match self.provider {
            ProviderKind::YandexDisk => match self.username.as_deref().filter(|s| !s.is_empty()) {
                Some(u) => format!("Yandex Disk ({u})"),
                None => "Yandex Disk".to_owned(),
            },
            ProviderKind::GoogleDrive => match self.username.as_deref().filter(|s| !s.is_empty()) {
                Some(u) => format!("Google Drive ({u})"),
                None => "Google Drive".to_owned(),
            },
            ProviderKind::OneDrivePersonal => {
                match self.username.as_deref().filter(|s| !s.is_empty()) {
                    Some(u) => format!("OneDrive Personal ({u})"),
                    None => "OneDrive Personal".to_owned(),
                }
            }
            ProviderKind::MailRu => format!(
                "Mail.ru Cloud ({})",
                self.username.as_deref().unwrap_or("unconfigured")
            ),
            ProviderKind::WebDav => format!(
                "WebDAV ({})",
                self.endpoint.as_deref().unwrap_or("unconfigured")
            ),
            ProviderKind::S3 => format!(
                "S3 ({}/{})",
                self.endpoint.as_deref().unwrap_or("unconfigured"),
                self.s3_bucket.as_deref().unwrap_or("")
            ),
        }
    }

    /// Validate connection parameters before saving or connecting.
    pub fn validate(&self) -> Result<(), StorageError> {
        if let Some(root) = self.root_path.as_deref().filter(|s| !s.trim().is_empty()) {
            normalize_path(root)?;
        }
        if let Some(user) = self.username.as_deref()
            && user.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidInput(
                "username contains control characters".into(),
            ));
        }
        if let Some(tenant) = self
            .onedrive_tenant
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            crate::oauth::validate_microsoft_tenant(tenant)?;
        }
        if let Some(drive_id) = self
            .google_drive_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            && drive_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/')
        {
            return Err(StorageError::InvalidInput(
                "google_drive_id contains invalid characters".into(),
            ));
        }
        match self.provider {
            ProviderKind::YandexDisk
            | ProviderKind::GoogleDrive
            | ProviderKind::OneDrivePersonal => {
                let client_id = self.oauth_client_id.as_deref().map(str::trim).unwrap_or("");
                if client_id.is_empty() {
                    return Err(StorageError::InvalidInput(format!(
                        "{} requires an OAuth client ID",
                        self.provider.display_name()
                    )));
                }
                if client_id
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(StorageError::InvalidInput(
                        "OAuth client ID contains invalid characters".into(),
                    ));
                }
            }
            ProviderKind::MailRu => {
                let user = self.username.as_deref().map(str::trim).unwrap_or("");
                if user.is_empty() {
                    return Err(StorageError::InvalidInput(
                        "Mail.ru Cloud requires a login (email)".into(),
                    ));
                }
                if let Some(ep) = self.endpoint.as_deref().filter(|s| !s.trim().is_empty()) {
                    validate_https_url(ep)?;
                }
            }
            ProviderKind::WebDav => {
                let ep = self.endpoint.as_deref().map(str::trim).unwrap_or("");
                if ep.is_empty() {
                    return Err(StorageError::InvalidInput(
                        "WebDAV requires an https:// endpoint URL".into(),
                    ));
                }
                validate_https_url(ep)?;
                if self.webdav_auth.unwrap_or_default() == WebDavAuthMethod::Basic {
                    let user = self.username.as_deref().map(str::trim).unwrap_or("");
                    if user.is_empty() {
                        return Err(StorageError::InvalidInput(
                            "WebDAV Basic auth requires a username".into(),
                        ));
                    }
                }
            }
            ProviderKind::S3 => {
                let ep = self.endpoint.as_deref().map(str::trim).unwrap_or("");
                if ep.is_empty() {
                    return Err(StorageError::InvalidInput(
                        "S3 requires an https:// endpoint URL".into(),
                    ));
                }
                validate_https_url(ep)?;
                let bucket = self.s3_bucket.as_deref().map(str::trim).unwrap_or("");
                if bucket.is_empty()
                    || bucket.contains('/')
                    || bucket.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(StorageError::InvalidInput("invalid S3 bucket name".into()));
                }
                let region = self.s3_region.as_deref().map(str::trim).unwrap_or("");
                if region.is_empty() || region.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(StorageError::InvalidInput("invalid S3 region".into()));
                }
                if let Some(ttl) = self.s3_presign_ttl_secs
                    && (ttl == 0 || ttl > MAX_S3_PRESIGN_TTL_SECS)
                {
                    return Err(StorageError::InvalidInput(format!(
                        "S3 presign TTL must be between 1 and {MAX_S3_PRESIGN_TTL_SECS} seconds"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_each_provider() {
        let mut s3 = StorageAccountConfig::for_provider(ProviderKind::S3);
        s3.endpoint = Some("https://storage.yandexcloud.net".into());
        s3.s3_bucket = Some("my-bucket".into());
        s3.s3_region = Some("ru-central1".into());
        assert!(s3.validate().is_ok());

        s3.endpoint = Some("http://insecure.local".into());
        assert!(s3.validate().is_err());

        let mut gdrive = StorageAccountConfig::for_provider(ProviderKind::GoogleDrive);
        assert!(gdrive.validate().is_err());
        gdrive.oauth_client_id = Some("12345.apps.googleusercontent.com".into());
        assert!(gdrive.validate().is_ok());
    }
}
