//! Unified domain model for storage nodes, metadata, hashes and share links.

use serde::{Deserialize, Serialize};

use crate::config::ProviderKind;
use crate::error::StorageError;

/// Primary addressing model of a storage provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressingMode {
    /// Nodes are identified primarily by normalized path (WebDAV, Yandex Disk REST, S3).
    PathBased,
    /// Nodes are identified primarily by stable provider ID (Google Drive, OneDrive).
    IdBased,
}

/// Reference to a node in a storage provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRef {
    /// Normalized path starting with `/` (e.g. `/` or `/Work/report.pdf`).
    Path(String),
    /// Stable provider-specific node identifier (e.g. Google Drive file ID or OneDrive item ID).
    Id(String),
}

impl NodeRef {
    /// Root folder reference for path-based operations.
    pub fn root_path() -> Self {
        Self::Path("/".to_owned())
    }

    /// Construct a validated normalized path reference.
    pub fn path(raw: &str) -> Result<Self, StorageError> {
        Ok(Self::Path(normalize_path(raw)?))
    }

    /// Construct a validated provider ID reference.
    pub fn id(raw: &str) -> Result<Self, StorageError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(StorageError::InvalidInput("invalid node id".into()));
        }
        Ok(Self::Id(trimmed.to_owned()))
    }
}

/// Kind of a storage entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Folder,
    File,
    /// Virtual cloud document (Google Docs / Sheets / Slides) that must be exported.
    VirtualDocument,
}

/// Export format available for a virtual cloud document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFormat {
    pub mime_type: String,
    pub label: String,
    pub extension: String,
}

/// Cryptographic hashes and ETag reported natively by the storage provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_xor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc32: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

impl FileHashes {
    pub fn is_empty(&self) -> bool {
        self.md5.is_none()
            && self.sha1.is_none()
            && self.sha256.is_none()
            && self.quick_xor.is_none()
            && self.crc32.is_none()
            && self.etag.is_none()
    }
}

/// A storage file, folder or virtual document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Entry display name (segment name; `/` for root).
    pub name: String,
    /// Stable provider ID when available (Google Drive, OneDrive, Yandex resource_id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Normalized path when known (always present for path-based providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub kind: EntryKind,
    /// Size in bytes when known (for files; may be `None` for folders or virtual docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "FileHashes::is_empty")]
    pub hashes: FileHashes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_formats: Vec<ExportFormat>,
    /// Parent IDs when reported by id-based providers (e.g. Google Drive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_ids: Vec<String>,
}

/// One page of children returned by `list_children`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPage {
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Content read from a file or exported from a virtual document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadContent {
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub exported_as: Option<String>,
}

/// A public share link or presigned URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLink {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub url: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub is_presigned: bool,
}

/// Connection check / quota summary returned by `check_connection`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageInfo {
    pub provider: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
}

/// Declared capabilities of a provider implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub addressing: AddressingMode,
    pub native_hashes: Vec<String>,
    pub supports_share: bool,
    pub share_is_presigned: bool,
    pub supports_virtual_docs: bool,
    pub folder_size_is_native: bool,
}

/// Result of streaming SHA-256 calculation on the server side without returning file bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHashResult {
    pub sha256: String,
    pub bytes: u64,
}

/// One entry in a cloud provider's trash / recycle bin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEntry {
    /// Provider trash identifier (path in Yandex Disk trash or file ID in Google Drive).
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_path: Option<String>,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

/// One page of trash entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashPage {
    pub entries: Vec<TrashEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One historical version/revision of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersion {
    pub version_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default)]
    pub is_latest: bool,
    #[serde(default, skip_serializing_if = "FileHashes::is_empty")]
    pub hashes: FileHashes,
}

/// Normalize a storage path into canonical `/a/b/c` form (or `/` for root).
///
/// Rejects control characters, NUL bytes, backslashes, and `.` / `..` traversal segments.
pub fn normalize_path(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_owned());
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(StorageError::InvalidInput(
            "path contains control characters".into(),
        ));
    }
    if trimmed.contains('\\') {
        return Err(StorageError::InvalidInput(
            "path must use `/` separators, not `\\`".into(),
        ));
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(StorageError::InvalidInput(format!(
                "path traversal segment `{seg}` is not allowed"
            )));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Validate a single file or folder name (no slashes, no `.` or `..`, no control chars).
pub fn validate_entry_name(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidInput("entry name is empty".into()));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(StorageError::InvalidInput(format!(
            "invalid entry name `{trimmed}`"
        )));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return Err(StorageError::InvalidInput(format!(
            "entry name `{trimmed}` contains forbidden characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Join a normalized parent path and a validated child segment.
pub fn join_path(parent: &str, name: &str) -> Result<String, StorageError> {
    let parent = normalize_path(parent)?;
    let name = validate_entry_name(name)?;
    if parent == "/" {
        Ok(format!("/{name}"))
    } else {
        Ok(format!("{parent}/{name}"))
    }
}

/// Split a normalized non-root path into `(parent_path, name)`.
pub fn split_parent(path: &str) -> Result<Option<(String, String)>, StorageError> {
    let norm = normalize_path(path)?;
    if norm == "/" {
        return Ok(None);
    }
    match norm.rsplit_once('/') {
        Some(("", name)) => Ok(Some(("/".to_owned(), name.to_owned()))),
        Some((parent, name)) => Ok(Some((parent.to_owned(), name.to_owned()))),
        None => Ok(None),
    }
}

/// Return ancestor paths of a normalized path from `/` down to the path itself.
pub fn path_ancestors(path: &str) -> Result<Vec<String>, StorageError> {
    let norm = normalize_path(path)?;
    let mut out = vec!["/".to_owned()];
    if norm == "/" {
        return Ok(out);
    }
    let mut current = String::new();
    for seg in norm.trim_start_matches('/').split('/') {
        current.push('/');
        current.push_str(seg);
        out.push(current.clone());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_paths_and_rejects_traversal() {
        assert_eq!(normalize_path("").unwrap(), "/");
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert_eq!(normalize_path("Work//Reports/").unwrap(), "/Work/Reports");
        assert_eq!(
            normalize_path("/Документы/Отчёт.pdf").unwrap(),
            "/Документы/Отчёт.pdf"
        );
        assert!(normalize_path("/Work/../Secret").is_err());
        assert!(normalize_path("/Work/./a").is_err());
        assert!(normalize_path("a\\b").is_err());
        assert!(normalize_path("/a\0b").is_err());
    }

    #[test]
    fn splits_and_joins_paths() {
        assert_eq!(join_path("/", "docs").unwrap(), "/docs");
        assert_eq!(join_path("/docs", "a.txt").unwrap(), "/docs/a.txt");
        assert_eq!(split_parent("/").unwrap(), None);
        assert_eq!(
            split_parent("/docs").unwrap(),
            Some(("/".into(), "docs".into()))
        );
        assert_eq!(
            split_parent("/docs/a.txt").unwrap(),
            Some(("/docs".into(), "a.txt".into()))
        );
        assert_eq!(
            path_ancestors("/a/b/c").unwrap(),
            vec!["/", "/a", "/a/b", "/a/b/c"]
        );
    }
}
