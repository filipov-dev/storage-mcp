//! In-memory mock `StorageProvider` for unit and integration tests across crates.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use sha2::{Digest as _, Sha256};

use crate::config::ProviderKind;
use crate::error::StorageError;
use crate::model::{
    AddressingMode, Capabilities, Entry, EntryKind, ExportFormat, FileHashes, FileVersion,
    ListPage, NodeRef, ReadContent, ShareLink, StorageInfo, TrashEntry, TrashPage, join_path,
    normalize_path, split_parent, validate_entry_name,
};
use crate::provider::StorageProvider;

#[derive(Debug, Clone)]
struct MockVersion {
    version_id: String,
    modified_at: String,
    content: Vec<u8>,
    hashes: FileHashes,
}

#[derive(Debug, Clone)]
struct MockNode {
    entry: Entry,
    content: Vec<u8>,
    exports: BTreeMap<String, Vec<u8>>,
    shares: Vec<ShareLink>,
    versions: Vec<MockVersion>,
}

/// Configurable in-memory storage provider supporting both path-based and id-based tests.
pub struct MockStorageProvider {
    kind: ProviderKind,
    addressing: AddressingMode,
    supports_share: bool,
    nodes: Mutex<Vec<MockNode>>,
    trash: Mutex<Vec<MockNode>>,
    next_id: Mutex<u64>,
}

impl MockStorageProvider {
    pub fn new(kind: ProviderKind) -> Self {
        let addressing = kind.addressing_mode();
        let supports_share = !matches!(kind, ProviderKind::MailRu | ProviderKind::WebDav);
        let root = MockNode {
            entry: Entry {
                name: "/".into(),
                id: Some("root".into()),
                path: Some("/".into()),
                kind: EntryKind::Folder,
                size: None,
                created_at: Some("2026-01-01T00:00:00Z".into()),
                modified_at: Some("2026-01-01T00:00:00Z".into()),
                mime_type: None,
                hashes: FileHashes::default(),
                export_formats: Vec::new(),
                parent_ids: Vec::new(),
            },
            content: Vec::new(),
            exports: BTreeMap::new(),
            shares: Vec::new(),
            versions: Vec::new(),
        };
        Self {
            kind,
            addressing,
            supports_share,
            nodes: Mutex::new(vec![root]),
            trash: Mutex::new(Vec::new()),
            next_id: Mutex::new(1),
        }
    }

    fn alloc_id(&self) -> String {
        let mut g = self.next_id.lock().unwrap();
        let id = format!("id-{}", *g);
        *g += 1;
        id
    }

    /// Seed a folder at `path`, returning its assigned ID.
    pub fn add_folder(&self, path: &str) -> String {
        let norm = normalize_path(path).unwrap();
        let (parent_path, name) = split_parent(&norm).unwrap().expect("non-root folder");
        let parent_id = self
            .find_id_by_path(&parent_path)
            .unwrap_or_else(|| "root".into());
        let id = self.alloc_id();
        let node = MockNode {
            entry: Entry {
                name,
                id: Some(id.clone()),
                path: Some(norm),
                kind: EntryKind::Folder,
                size: None,
                created_at: Some("2026-01-01T00:00:00Z".into()),
                modified_at: Some("2026-01-01T00:00:00Z".into()),
                mime_type: None,
                hashes: FileHashes::default(),
                export_formats: Vec::new(),
                parent_ids: vec![parent_id],
            },
            content: Vec::new(),
            exports: BTreeMap::new(),
            shares: Vec::new(),
            versions: Vec::new(),
        };
        self.nodes.lock().unwrap().push(node);
        id
    }

    /// Seed a regular file at `path`, computing its `sha256` hash automatically.
    pub fn add_file(&self, path: &str, content: &[u8], mime: &str) -> String {
        let norm = normalize_path(path).unwrap();
        let (parent_path, name) = split_parent(&norm).unwrap().expect("non-root file");
        let parent_id = self
            .find_id_by_path(&parent_path)
            .unwrap_or_else(|| "root".into());
        let id = self.alloc_id();
        let sha256 = hex::encode(Sha256::digest(content));
        let node = MockNode {
            entry: Entry {
                name,
                id: Some(id.clone()),
                path: Some(norm),
                kind: EntryKind::File,
                size: Some(content.len() as u64),
                created_at: Some("2026-01-02T00:00:00Z".into()),
                modified_at: Some("2026-01-02T00:00:00Z".into()),
                mime_type: Some(mime.into()),
                hashes: FileHashes {
                    sha256: Some(sha256.clone()),
                    etag: Some(format!("\"{}\"", &sha256[..16])),
                    ..FileHashes::default()
                },
                export_formats: Vec::new(),
                parent_ids: vec![parent_id],
            },
            content: content.to_vec(),
            exports: BTreeMap::new(),
            shares: Vec::new(),
            versions: Vec::new(),
        };
        self.nodes.lock().unwrap().push(node);
        id
    }

    /// Seed a virtual document (like a Google Doc) with export payloads.
    pub fn add_virtual_doc(&self, path: &str, markdown: &str) -> String {
        let norm = normalize_path(path).unwrap();
        let (parent_path, name) = split_parent(&norm).unwrap().expect("non-root doc");
        let parent_id = self
            .find_id_by_path(&parent_path)
            .unwrap_or_else(|| "root".into());
        let id = self.alloc_id();
        let mut exports = BTreeMap::new();
        exports.insert("text/markdown".into(), markdown.as_bytes().to_vec());
        exports.insert("text/plain".into(), markdown.as_bytes().to_vec());
        let node = MockNode {
            entry: Entry {
                name,
                id: Some(id.clone()),
                path: Some(norm),
                kind: EntryKind::VirtualDocument,
                size: None,
                created_at: Some("2026-01-02T00:00:00Z".into()),
                modified_at: Some("2026-01-02T00:00:00Z".into()),
                mime_type: Some("application/vnd.google-apps.document".into()),
                hashes: FileHashes::default(),
                export_formats: vec![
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
                ],
                parent_ids: vec![parent_id],
            },
            content: Vec::new(),
            exports,
            shares: Vec::new(),
            versions: Vec::new(),
        };
        self.nodes.lock().unwrap().push(node);
        id
    }

    fn find_id_by_path(&self, path: &str) -> Option<String> {
        let guard = self.nodes.lock().unwrap();
        guard
            .iter()
            .find(|n| n.entry.path.as_deref() == Some(path))
            .and_then(|n| n.entry.id.clone())
    }

    fn resolve_index(nodes: &[MockNode], target: &NodeRef) -> Result<usize, StorageError> {
        match target {
            NodeRef::Id(id) => nodes
                .iter()
                .position(|n| n.entry.id.as_deref() == Some(id.as_str()))
                .ok_or_else(|| StorageError::NotFound(format!("id `{id}`"))),
            NodeRef::Path(raw) => {
                let norm = normalize_path(raw)?;
                let matches: Vec<usize> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| n.entry.path.as_deref() == Some(norm.as_str()))
                    .map(|(i, _)| i)
                    .collect();
                match matches.as_slice() {
                    [] => Err(StorageError::NotFound(norm)),
                    [idx] => Ok(*idx),
                    many => Err(StorageError::AmbiguousPath {
                        path: norm,
                        candidates: many.iter().map(|i| nodes[*i].entry.clone()).collect(),
                    }),
                }
            }
        }
    }
}

#[async_trait]
impl StorageProvider for MockStorageProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            addressing: self.addressing,
            native_hashes: vec!["sha256".into(), "etag".into()],
            supports_share: self.supports_share,
            share_is_presigned: self.kind == ProviderKind::S3,
            supports_virtual_docs: self.kind == ProviderKind::GoogleDrive,
            folder_size_is_native: false,
        }
    }

    async fn check_connection(&self) -> Result<StorageInfo, StorageError> {
        Ok(StorageInfo {
            provider: self.kind,
            account_label: Some("mock@example.com".into()),
            used_bytes: Some(1024),
            total_bytes: Some(1024 * 1024 * 1024),
        })
    }

    async fn list_children(
        &self,
        target: &NodeRef,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPage, StorageError> {
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let parent = &nodes[idx].entry;
        if parent.kind != EntryKind::Folder {
            return Err(StorageError::InvalidInput("target is not a folder".into()));
        }
        let parent_id = parent.id.clone();
        let parent_path = parent.path.clone().unwrap_or_else(|| "/".into());

        let mut children: Vec<Entry> = nodes
            .iter()
            .filter(|n| {
                if n.entry.path.as_deref() == Some("/") {
                    return false;
                }
                if let Some(pid) = &parent_id
                    && !n.entry.parent_ids.is_empty()
                {
                    return n.entry.parent_ids.contains(pid);
                }
                let Some(p) = n.entry.path.as_deref() else {
                    return false;
                };
                split_parent(p)
                    .ok()
                    .flatten()
                    .is_some_and(|(pp, _)| pp == parent_path)
            })
            .map(|n| n.entry.clone())
            .collect();
        children.sort_by(|a, b| a.name.cmp(&b.name));

        let offset: usize = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);
        let limit = limit.max(1);
        let end = (offset + limit).min(children.len());
        let next_cursor = (end < children.len()).then(|| end.to_string());
        Ok(ListPage {
            entries: children[offset.min(children.len())..end].to_vec(),
            next_cursor,
        })
    }

    async fn get_metadata(&self, target: &NodeRef) -> Result<Entry, StorageError> {
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        Ok(nodes[idx].entry.clone())
    }

    async fn read_content(
        &self,
        target: &NodeRef,
        max_bytes: u64,
        export_mime: Option<&str>,
    ) -> Result<ReadContent, StorageError> {
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let node = &nodes[idx];
        match node.entry.kind {
            EntryKind::Folder => Err(StorageError::InvalidInput(
                "cannot read content of a folder".into(),
            )),
            EntryKind::VirtualDocument => {
                let mime = export_mime.unwrap_or("text/markdown");
                let bytes = node.exports.get(mime).ok_or_else(|| {
                    StorageError::Unsupported(format!("export format `{mime}` not available"))
                })?;
                if (bytes.len() as u64) > max_bytes {
                    return Err(StorageError::TooLarge {
                        limit: max_bytes,
                        actual: Some(bytes.len() as u64),
                    });
                }
                Ok(ReadContent {
                    bytes: bytes.clone(),
                    mime_type: Some(mime.to_owned()),
                    exported_as: Some(mime.to_owned()),
                })
            }
            EntryKind::File => {
                if (node.content.len() as u64) > max_bytes {
                    return Err(StorageError::TooLarge {
                        limit: max_bytes,
                        actual: Some(node.content.len() as u64),
                    });
                }
                Ok(ReadContent {
                    bytes: node.content.clone(),
                    mime_type: node.entry.mime_type.clone(),
                    exported_as: None,
                })
            }
        }
    }

    async fn create_folder(&self, parent: &NodeRef, name: &str) -> Result<Entry, StorageError> {
        let name = validate_entry_name(name)?;
        let mut nodes = self.nodes.lock().unwrap();
        let pidx = Self::resolve_index(&nodes, parent)?;
        if nodes[pidx].entry.kind != EntryKind::Folder {
            return Err(StorageError::InvalidInput("parent is not a folder".into()));
        }
        let parent_path = nodes[pidx].entry.path.clone().unwrap_or_else(|| "/".into());
        let parent_id = nodes[pidx]
            .entry
            .id
            .clone()
            .unwrap_or_else(|| "root".into());
        let new_path = join_path(&parent_path, &name)?;
        if self.addressing == AddressingMode::PathBased
            && nodes
                .iter()
                .any(|n| n.entry.path.as_deref() == Some(new_path.as_str()))
        {
            return Err(StorageError::AlreadyExists(new_path));
        }
        let id = self.alloc_id();
        let entry = Entry {
            name,
            id: Some(id),
            path: Some(new_path),
            kind: EntryKind::Folder,
            size: None,
            created_at: Some("2026-01-03T00:00:00Z".into()),
            modified_at: Some("2026-01-03T00:00:00Z".into()),
            mime_type: None,
            hashes: FileHashes::default(),
            export_formats: Vec::new(),
            parent_ids: vec![parent_id],
        };
        nodes.push(MockNode {
            entry: entry.clone(),
            content: Vec::new(),
            exports: BTreeMap::new(),
            shares: Vec::new(),
            versions: Vec::new(),
        });
        Ok(entry)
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
        let mut nodes = self.nodes.lock().unwrap();
        let pidx = Self::resolve_index(&nodes, parent)?;
        if nodes[pidx].entry.kind != EntryKind::Folder {
            return Err(StorageError::InvalidInput("parent is not a folder".into()));
        }
        let parent_path = nodes[pidx].entry.path.clone().unwrap_or_else(|| "/".into());
        let parent_id = nodes[pidx]
            .entry
            .id
            .clone()
            .unwrap_or_else(|| "root".into());
        let new_path = join_path(&parent_path, &name)?;
        let sha256 = hex::encode(Sha256::digest(content));

        if let Some(existing) = nodes
            .iter_mut()
            .find(|n| n.entry.path.as_deref() == Some(new_path.as_str()))
        {
            if !overwrite {
                return Err(StorageError::AlreadyExists(new_path));
            }
            let prev_vid = format!("v{}", existing.versions.len() + 1);
            let prev_content = existing.content.clone();
            let prev_hashes = existing.entry.hashes.clone();
            let prev_mod = existing
                .entry
                .modified_at
                .clone()
                .unwrap_or_else(|| "2026-01-02T00:00:00Z".into());
            existing.versions.push(MockVersion {
                version_id: prev_vid,
                modified_at: prev_mod,
                content: prev_content,
                hashes: prev_hashes,
            });
            existing.content = content.to_vec();
            existing.entry.size = Some(content.len() as u64);
            existing.entry.hashes.sha256 = Some(sha256);
            if let Some(ct) = content_type {
                existing.entry.mime_type = Some(ct.to_owned());
            }
            return Ok(existing.entry.clone());
        }

        let id = self.alloc_id();
        let entry = Entry {
            name,
            id: Some(id),
            path: Some(new_path),
            kind: EntryKind::File,
            size: Some(content.len() as u64),
            created_at: Some("2026-01-03T00:00:00Z".into()),
            modified_at: Some("2026-01-03T00:00:00Z".into()),
            mime_type: content_type.map(ToOwned::to_owned),
            hashes: FileHashes {
                sha256: Some(sha256),
                ..FileHashes::default()
            },
            export_formats: Vec::new(),
            parent_ids: vec![parent_id],
        };
        nodes.push(MockNode {
            entry: entry.clone(),
            content: content.to_vec(),
            exports: BTreeMap::new(),
            shares: Vec::new(),
            versions: Vec::new(),
        });
        Ok(entry)
    }

    async fn move_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let mut nodes = self.nodes.lock().unwrap();
        let sidx = Self::resolve_index(&nodes, source)?;
        let pidx = Self::resolve_index(&nodes, dest_parent)?;
        if nodes[pidx].entry.kind != EntryKind::Folder {
            return Err(StorageError::InvalidInput(
                "destination parent is not a folder".into(),
            ));
        }
        let name = match new_name {
            Some(n) => validate_entry_name(n)?,
            None => nodes[sidx].entry.name.clone(),
        };
        let dest_parent_path = nodes[pidx].entry.path.clone().unwrap_or_else(|| "/".into());
        let dest_parent_id = nodes[pidx]
            .entry
            .id
            .clone()
            .unwrap_or_else(|| "root".into());
        let old_path = nodes[sidx].entry.path.clone().unwrap_or_default();
        let new_path = join_path(&dest_parent_path, &name)?;

        nodes[sidx].entry.name = name;
        nodes[sidx].entry.path = Some(new_path.clone());
        nodes[sidx].entry.parent_ids = vec![dest_parent_id];
        let result = nodes[sidx].entry.clone();

        if result.kind == EntryKind::Folder && !old_path.is_empty() {
            let prefix = format!("{old_path}/");
            for node in nodes.iter_mut() {
                if let Some(p) = node.entry.path.clone()
                    && let Some(rest) = p.strip_prefix(&prefix)
                {
                    node.entry.path = Some(format!("{new_path}/{rest}"));
                }
            }
        }
        Ok(result)
    }

    async fn copy_entry(
        &self,
        source: &NodeRef,
        dest_parent: &NodeRef,
        new_name: Option<&str>,
    ) -> Result<Entry, StorageError> {
        let mut nodes = self.nodes.lock().unwrap();
        let sidx = Self::resolve_index(&nodes, source)?;
        let pidx = Self::resolve_index(&nodes, dest_parent)?;
        if nodes[pidx].entry.kind != EntryKind::Folder {
            return Err(StorageError::InvalidInput(
                "destination parent is not a folder".into(),
            ));
        }
        let name = match new_name {
            Some(n) => validate_entry_name(n)?,
            None => nodes[sidx].entry.name.clone(),
        };
        let dest_parent_path = nodes[pidx].entry.path.clone().unwrap_or_else(|| "/".into());
        let dest_parent_id = nodes[pidx]
            .entry
            .id
            .clone()
            .unwrap_or_else(|| "root".into());
        let new_path = join_path(&dest_parent_path, &name)?;

        let mut cloned = nodes[sidx].clone();
        cloned.entry.id = Some(self.alloc_id());
        cloned.entry.name = name;
        cloned.entry.path = Some(new_path);
        cloned.entry.parent_ids = vec![dest_parent_id];
        cloned.shares.clear();
        let entry = cloned.entry.clone();
        nodes.push(cloned);
        Ok(entry)
    }

    async fn rename_entry(&self, target: &NodeRef, new_name: &str) -> Result<Entry, StorageError> {
        let parent_ref = {
            let nodes = self.nodes.lock().unwrap();
            let idx = Self::resolve_index(&nodes, target)?;
            let p = nodes[idx].entry.path.clone().unwrap_or_else(|| "/".into());
            let (parent_path, _) = split_parent(&p)?
                .ok_or_else(|| StorageError::InvalidInput("cannot rename root".into()))?;
            NodeRef::Path(parent_path)
        };
        self.move_entry(target, &parent_ref, Some(new_name)).await
    }

    async fn delete_entry(&self, target: &NodeRef) -> Result<(), StorageError> {
        let mut nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let path = nodes[idx].entry.path.clone().unwrap_or_default();
        if path == "/" {
            return Err(StorageError::InvalidInput("cannot delete root".into()));
        }
        let is_folder = nodes[idx].entry.kind == EntryKind::Folder;
        let removed = nodes.remove(idx);
        self.trash.lock().unwrap().push(removed);
        if is_folder && !path.is_empty() {
            let prefix = format!("{path}/");
            nodes.retain(|n| {
                !n.entry
                    .path
                    .as_deref()
                    .is_some_and(|p| p.starts_with(&prefix))
            });
        }
        Ok(())
    }

    async fn list_shares(&self, target: &NodeRef) -> Result<Vec<ShareLink>, StorageError> {
        if !self.supports_share {
            return Err(StorageError::Unsupported(
                "public links are not supported by this provider".into(),
            ));
        }
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        Ok(nodes[idx].shares.clone())
    }

    async fn create_share(
        &self,
        target: &NodeRef,
        expires_in_secs: Option<u64>,
    ) -> Result<ShareLink, StorageError> {
        if !self.supports_share {
            return Err(StorageError::Unsupported(
                "public links are not supported by this provider".into(),
            ));
        }
        let mut nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let share_id = self.alloc_id();
        let link = ShareLink {
            id: Some(share_id.clone()),
            url: format!("https://share.example.com/{share_id}"),
            role: "reader".into(),
            expires_at: expires_in_secs.map(|s| format!("+{s}s")),
            is_presigned: self.kind == ProviderKind::S3,
        };
        nodes[idx].shares.push(link.clone());
        Ok(link)
    }

    async fn revoke_share(
        &self,
        target: &NodeRef,
        share_id: Option<&str>,
    ) -> Result<(), StorageError> {
        if !self.supports_share {
            return Err(StorageError::Unsupported(
                "public links are not supported by this provider".into(),
            ));
        }
        let mut nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        if let Some(sid) = share_id {
            nodes[idx].shares.retain(|s| s.id.as_deref() != Some(sid));
        } else {
            nodes[idx].shares.clear();
        }
        Ok(())
    }

    async fn list_trash(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<TrashPage, StorageError> {
        let trash = self.trash.lock().unwrap();
        let offset: usize = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);
        let limit = limit.max(1);
        let end = (offset + limit).min(trash.len());
        let entries = trash[offset.min(trash.len())..end]
            .iter()
            .map(|n| TrashEntry {
                id: n
                    .entry
                    .id
                    .clone()
                    .or_else(|| n.entry.path.clone())
                    .unwrap_or_else(|| n.entry.name.clone()),
                name: n.entry.name.clone(),
                original_path: n.entry.path.clone(),
                kind: n.entry.kind,
                size: n.entry.size,
                deleted_at: Some("2026-01-04T00:00:00Z".into()),
            })
            .collect();
        let next_cursor = (end < trash.len()).then(|| end.to_string());
        Ok(TrashPage {
            entries,
            next_cursor,
        })
    }

    async fn restore_trash(&self, trash_id: &str) -> Result<Entry, StorageError> {
        let mut trash = self.trash.lock().unwrap();
        let pos = trash
            .iter()
            .position(|n| {
                n.entry.id.as_deref() == Some(trash_id) || n.entry.path.as_deref() == Some(trash_id)
            })
            .ok_or_else(|| StorageError::NotFound(format!("trash `{trash_id}`")))?;
        let restored = trash.remove(pos);
        let entry = restored.entry.clone();
        self.nodes.lock().unwrap().push(restored);
        Ok(entry)
    }

    async fn purge_trash(&self, trash_id: &str) -> Result<(), StorageError> {
        let mut trash = self.trash.lock().unwrap();
        let pos = trash
            .iter()
            .position(|n| {
                n.entry.id.as_deref() == Some(trash_id) || n.entry.path.as_deref() == Some(trash_id)
            })
            .ok_or_else(|| StorageError::NotFound(format!("trash `{trash_id}`")))?;
        trash.remove(pos);
        Ok(())
    }

    async fn list_versions(
        &self,
        target: &NodeRef,
        limit: usize,
    ) -> Result<Vec<FileVersion>, StorageError> {
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let node = &nodes[idx];
        if node.entry.kind != EntryKind::File {
            return Err(StorageError::InvalidInput("target is not a file".into()));
        }
        let mut out: Vec<FileVersion> = node
            .versions
            .iter()
            .map(|v| FileVersion {
                version_id: v.version_id.clone(),
                modified_at: Some(v.modified_at.clone()),
                size: Some(v.content.len() as u64),
                is_latest: false,
                hashes: v.hashes.clone(),
            })
            .collect();
        out.push(FileVersion {
            version_id: "latest".into(),
            modified_at: node.entry.modified_at.clone(),
            size: Some(node.content.len() as u64),
            is_latest: true,
            hashes: node.entry.hashes.clone(),
        });
        out.reverse();
        out.truncate(limit.max(1));
        Ok(out)
    }

    async fn read_version(
        &self,
        target: &NodeRef,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<ReadContent, StorageError> {
        let nodes = self.nodes.lock().unwrap();
        let idx = Self::resolve_index(&nodes, target)?;
        let node = &nodes[idx];
        let bytes = if version_id == "latest" {
            &node.content
        } else {
            &node
                .versions
                .iter()
                .find(|v| v.version_id == version_id)
                .ok_or_else(|| StorageError::NotFound(format!("version `{version_id}`")))?
                .content
        };
        if (bytes.len() as u64) > max_bytes {
            return Err(StorageError::TooLarge {
                limit: max_bytes,
                actual: Some(bytes.len() as u64),
            });
        }
        Ok(ReadContent {
            bytes: bytes.clone(),
            mime_type: node.entry.mime_type.clone(),
            exported_as: None,
        })
    }
}
