//! Unified async trait implemented by all six storage providers and test mocks.

use async_trait::async_trait;

use crate::config::ProviderKind;
use crate::error::StorageError;
use crate::model::{Capabilities, Entry, ListPage, NodeRef, ReadContent, ShareLink, StorageInfo};

/// Unified provider interface for cloud and object storages.
#[async_trait]
pub trait StorageProvider: Send + Sync {
    /// Provider kind.
    fn kind(&self) -> ProviderKind;

    /// Declared capabilities (addressing mode, native hashes, sharing, virtual docs).
    fn capabilities(&self) -> Capabilities;

    /// Verify credentials and return storage/quota information.
    async fn check_connection(&self) -> Result<StorageInfo, StorageError>;

    /// List direct children of a folder (`target`).
    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError>;

    /// Fetch full metadata (including native hashes) for a single file or folder.
    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError>;

    /// Resolve a normalized path to an `Entry`.
    ///
    /// For path-based providers this delegates to `get_metadata(&NodeRef::Path(path))`.
    /// For id-based providers (Google Drive) this resolves segment by segment and returns
    /// `StorageError::AmbiguousPath` if duplicate names exist in the same folder.
    async fn resolve_path(&self, path: &str) -> Result<Entry, StorageError> {
        let target = NodeRef::path(path)?;
        self.get_metadata(&target).await
    }

    /// Read full file content (or export a virtual cloud document) up to `max_bytes`.
    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError>;

    /// Create a subfolder named `name` inside `parent`.
    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError>;

    /// Create or overwrite a file named `name` inside `parent`.
    async fn write_content(
        &self,
        parent: &NodeRef,
        name: &str,
        content: &[u8],
        content_type: Option<&str>,
        overwrite: bool,
    ) -> Result<Entry, StorageError>;

    /// Move `source` into folder `dest_parent`, optionally renaming it to `new_name`.
    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError>;

    /// Copy `source` into folder `dest_parent`, optionally giving the copy `new_name`.
    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError>;

    /// Rename `target` in place to `new_name`.
    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError>;

    /// Delete `target` (to trash or permanently depending on provider semantics).
    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError>;

    /// List active public share links on `target`.
    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError>;

    /// Create a public share link (or presigned GET URL for S3) for `target`.
    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError>;

    /// Revoke a public share link (`share_id` may be omitted for single-link providers like Yandex Disk).
    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError>;
}
