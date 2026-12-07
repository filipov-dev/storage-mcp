//! Unified async trait implemented by all six storage providers and test mocks.

use std::collections::VecDeque;

use async_trait::async_trait;
use sha2::{Digest as _, Sha256};

use crate::config::ProviderKind;
use crate::error::StorageError;
use crate::model::{
    Capabilities, Entry, EntryKind, FileVersion, ListPage, NodeRef, ReadContent, ShareLink,
    StorageInfo, StreamHashResult, TrashPage,
};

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

    /// Compute SHA-256 of a file on the server side without returning file bytes to the caller.
    ///
    /// Providers with streaming HTTP downloads (`WebDavProvider`, `S3Provider`, etc.) should
    /// override this to hash response chunks directly without buffering the whole file.
    async fn stream_sha256(
        &self,
        target: &NodeRef,
        max_bytes: u64,
    ) -> Result<StreamHashResult, StorageError> {
        let content = self.read_content(target, max_bytes, None).await?;
        let sha256 = hex::encode(Sha256::digest(&content.bytes));
        Ok(StreamHashResult {
            sha256,
            bytes: content.bytes.len() as u64,
        })
    }

    /// Search entries by name substring starting from `root`.
    ///
    /// Providers with native search APIs (Google Drive, OneDrive) override this; others fall
    /// back to a bounded BFS traversal via `list_children`.
    async fn search(
        &self,
        root: &NodeRef,
        query: &str,
        max_results: usize,
        max_depth: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Err(StorageError::InvalidInput("search query is empty".into()));
        }
        let max_results = max_results.clamp(1, 500);
        let max_depth = max_depth.min(20);
        let mut results = Vec::new();
        let mut queue: VecDeque<(NodeRef, usize)> = VecDeque::new();
        queue.push_back((root.clone(), 0));
        let mut requests = 0usize;
        const MAX_REQUESTS: usize = 200;

        while let Some((folder, depth)) = queue.pop_front() {
            if results.len() >= max_results || requests >= MAX_REQUESTS {
                break;
            }
            let mut cursor: Option<String> = None;
            loop {
                if requests >= MAX_REQUESTS {
                    break;
                }
                requests += 1;
                let page = self.list_children(&folder, cursor.as_deref(), 200).await?;
                for entry in page.entries {
                    if entry.name.to_lowercase().contains(&needle) {
                        results.push(entry.clone());
                        if results.len() >= max_results {
                            break;
                        }
                    }
                    if entry.kind == EntryKind::Folder && depth < max_depth {
                        let next_ref = match (&entry.id, &entry.path) {
                            (Some(id), _)
                                if self.capabilities().addressing
                                    == crate::AddressingMode::IdBased =>
                            {
                                NodeRef::Id(id.clone())
                            }
                            (_, Some(p)) => NodeRef::Path(p.clone()),
                            (Some(id), None) => NodeRef::Id(id.clone()),
                            (None, None) => continue,
                        };
                        queue.push_back((next_ref, depth + 1));
                    }
                }
                if results.len() >= max_results {
                    break;
                }
                match page.next_cursor {
                    Some(c) if !c.is_empty() => cursor = Some(c),
                    _ => break,
                }
            }
        }
        Ok(results)
    }

    /// List entries currently in the provider's trash / recycle bin.
    async fn list_trash(
        &self,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<TrashPage, StorageError> {
        Err(StorageError::Unsupported(
            "trash listing is not supported by this provider".into(),
        ))
    }

    /// Restore an entry from the provider's trash by its trash ID / trash path.
    async fn restore_trash(&self, _trash_id: &str) -> Result<Entry, StorageError> {
        Err(StorageError::Unsupported(
            "restoring from trash is not supported by this provider".into(),
        ))
    }

    /// Permanently delete an entry from the provider's trash.
    async fn purge_trash(&self, _trash_id: &str) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "purging trash entries is not supported by this provider".into(),
        ))
    }

    /// List historical versions/revisions of a file.
    async fn list_versions(
        &self,
        _target: &NodeRef,
        _limit: usize,
    ) -> Result<Vec<FileVersion>, StorageError> {
        Err(StorageError::Unsupported(
            "file version history is not supported by this provider".into(),
        ))
    }

    /// Read the content of a specific historical version/revision of a file.
    async fn read_version(
        &self,
        _target: &NodeRef,
        _version_id: &str,
        _max_bytes: u64,
    ) -> Result<ReadContent, StorageError> {
        Err(StorageError::Unsupported(
            "reading historical file versions is not supported by this provider".into(),
        ))
    }
}
