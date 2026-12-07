//! Mail.ru Cloud WebDAV preset (`https://webdav.cloud.mail.ru`).

use async_trait::async_trait;

use crate::config::{MAIL_RU_WEBDAV_URL, ProviderKind, StorageAccountConfig, WebDavAuthMethod};
use crate::credentials::{CredentialStore, SecretString};
use crate::error::StorageError;
use crate::model::{
    Capabilities, Entry, ListPage, NodeRef, ReadContent, ShareLink, StorageInfo, StreamHashResult,
};
use crate::provider::StorageProvider;
use crate::providers::webdav::{WebDavCredentials, WebDavProvider};

const MAIL_RU_AUTH_GUIDANCE: &str = "Mail.ru Cloud WebDAV requires: (1) an app password \
    (https://account.mail.ru/user/2-step-auth/passwords — regular account passwords are rejected), \
    and (2) an active paid Mail Space subscription (WebDAV is disabled on free accounts).";

/// Mail.ru Cloud storage provider backed by [`WebDavProvider`].
#[derive(Debug, Clone)]
pub struct MailRuProvider(WebDavProvider);

impl MailRuProvider {
    /// Construct a Mail.ru Cloud provider from profile configuration and credential store.
    ///
    /// Defaults to [`MAIL_RU_WEBDAV_URL`] when `account.endpoint` is omitted.
    pub fn from_account(
        profile: &str,
        account: &StorageAccountConfig,
        store: &dyn CredentialStore,
    ) -> Result<Self, StorageError> {
        if account.provider != ProviderKind::MailRu {
            return Err(StorageError::InvalidInput(format!(
                "expected Mail.ru Cloud account config, got `{}`",
                account.provider.slug()
            )));
        }

        let mut cfg = account.clone();
        if cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            cfg.endpoint = Some(MAIL_RU_WEBDAV_URL.to_owned());
        }
        cfg.webdav_auth = Some(WebDavAuthMethod::Basic);
        cfg.webdav_nextcloud_ocs = Some(false);

        let inner = WebDavProvider::from_account(profile, &cfg, store)?;
        Ok(Self(inner))
    }

    /// Construct a Mail.ru Cloud provider for local `wiremock` tests (permits loopback `http://`).
    pub fn new_for_test(
        base_url: &str,
        username: &str,
        password: &str,
    ) -> Result<Self, StorageError> {
        let auth = WebDavCredentials::Basic {
            username: username.to_owned(),
            password: SecretString::new(password),
        };
        let inner = WebDavProvider::new_for_test(base_url, None, auth, ProviderKind::MailRu)?;
        Ok(Self(inner))
    }

    fn enrich_error(err: StorageError) -> StorageError {
        match err {
            StorageError::Unauthorized(msg) => {
                StorageError::Unauthorized(format!("{msg}. {MAIL_RU_AUTH_GUIDANCE}"))
            }
            StorageError::Forbidden(msg) => {
                StorageError::Forbidden(format!("{msg}. {MAIL_RU_AUTH_GUIDANCE}"))
            }
            other => other,
        }
    }
}

#[async_trait]
impl StorageProvider for MailRuProvider {
    fn kind(&self) -> ProviderKind {
        self.0.kind()
    }

    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        self.0.check_connection().await.map_err(Self::enrich_error)
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        self.0
            .list_children(target, cursor, limit)
            .await
            .map_err(Self::enrich_error)
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        self.0
            .get_metadata(target)
            .await
            .map_err(Self::enrich_error)
    }

    async fn resolve_path(&self, path: &str) -> Result<Entry, StorageError> {
        self.0.resolve_path(path).await.map_err(Self::enrich_error)
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        self.0
            .read_content(target, max_bytes, export_mime)
            .await
            .map_err(Self::enrich_error)
    }

    async fn stream_sha256(
        &self,
        target: &NodeRef,
        max_bytes: u64,
    ) -> Result<StreamHashResult, StorageError> {
        self.0
            .stream_sha256(target, max_bytes)
            .await
            .map_err(Self::enrich_error)
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        self.0
            .create_folder(parent, name)
            .await
            .map_err(Self::enrich_error)
    }

    async fn write_content(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        content_type: Option<&str>,
        overwrite: bool,
    ) -> Result<Entry, StorageError> {
        self.0
            .write_content(parent, name, content, content_type, overwrite)
            .await
            .map_err(Self::enrich_error)
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.0
            .move_entry(source, dest_parent, new_name)
            .await
            .map_err(Self::enrich_error)
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        self.0
            .copy_entry(source, dest_parent, new_name)
            .await
            .map_err(Self::enrich_error)
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        self.0
            .rename_entry(target, new_name)
            .await
            .map_err(Self::enrich_error)
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        self.0
            .delete_entry(target)
            .await
            .map_err(Self::enrich_error)
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        self.0.list_shares(target).await
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        self.0.create_share(target, expires_in_secs).await
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        self.0.revoke_share(target, share_id).await
    }
}
