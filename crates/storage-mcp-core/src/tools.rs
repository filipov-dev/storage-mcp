//! Cloud-only MCP tools with strict per-call policy enforcement and fail-closed audit logging.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rmcp::model::{ContentBlock, JsonObject, Tool, ToolAnnotations};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use storage_api::{
    AddressingMode, Entry, EntryKind, FileHashes, NodeRef, ReadContent, StorageError,
    StorageProvider, TrashEntry, join_path, normalize_path, split_parent, validate_entry_name,
};

use crate::cursor::CursorPayload;
use crate::error::ToolError;
use crate::journal::{JournalEntry, JournalOutcome};
use crate::jq::{JqFilter, jq_property};
use crate::local_files::{LocalFilePolicy, display_path};
use crate::policy::{AccessLevel, NodeGrant, Policy, PolicyMode};
use crate::server::Inner;

pub const LIST_ENTRIES: &str = "list_entries";
pub const GET_SIZE: &str = "get_size";
pub const GET_METADATA: &str = "get_metadata";
pub const READ_FILE: &str = "read_file";
pub const CREATE_FOLDER: &str = "create_folder";
pub const WRITE_FILE: &str = "write_file";
pub const MOVE_ENTRY: &str = "move_entry";
pub const COPY_ENTRY: &str = "copy_entry";
pub const RENAME_ENTRY: &str = "rename_entry";
pub const DELETE_ENTRY: &str = "delete_entry";
pub const LIST_SHARES: &str = "list_shares";
pub const CREATE_SHARE: &str = "create_share";
pub const REVOKE_SHARE: &str = "revoke_share";
pub const COMPUTE_HASH: &str = "compute_hash";
pub const SEARCH_ENTRIES: &str = "search_entries";
pub const DOWNLOAD_TO_LOCAL: &str = "download_to_local";
pub const UPLOAD_FROM_LOCAL: &str = "upload_from_local";
pub const LIST_TRASH: &str = "list_trash";
pub const RESTORE_TRASH: &str = "restore_trash";
pub const PURGE_TRASH: &str = "purge_trash";
pub const LIST_VERSIONS: &str = "list_versions";
pub const READ_VERSION: &str = "read_version";

const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 500;
const DEFAULT_SEARCH_MAX_RESULTS: usize = 50;
const MAX_SEARCH_RESULTS: usize = 200;
const DEFAULT_SEARCH_MAX_DEPTH: usize = 5;
const MAX_SEARCH_DEPTH: usize = 10;
const DEFAULT_TRASH_LIMIT: usize = 50;
const MAX_TRASH_LIMIT: usize = 200;
const DEFAULT_VERSIONS_LIMIT: usize = 20;
const MAX_VERSIONS_LIMIT: usize = 100;
const MAX_FILTER_PAGES: usize = 20;
const MAX_ANCESTRY_DEPTH: usize = 64;

const VISIBILITY_NOTE: &str = "Subject to the owner's live access policy; denied or hidden entries \
    return the same neutral error as missing entries.";

/// Build the full catalog of 22 MCP storage tools.
pub fn tools() -> Vec<Tool> {
    vec![
        build_tool(
            LIST_ENTRIES,
            "List entries",
            format!(
                "List direct children of a cloud folder (default `/`). Returns only `name`, \
                 `kind`, `id`, `path` and `size` (no hashes or extra metadata). Requires `list` \
                 access or a transit folder leading to granted descendants. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized folder path (e.g. `/` or `/Work`). Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider folder ID. Mutually exclusive with `path`." },
                "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIST_LIMIT, "description": format!("Page size (default {DEFAULT_LIST_LIMIT}, max {MAX_LIST_LIMIT}).") },
                "cursor": { "type": "string", "description": "Signed `next_cursor` from a previous `list_entries` call on the same folder." },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            GET_SIZE,
            "Get size",
            format!(
                "Get the size of a file or recursively sum sizes of visible entries inside a \
                 folder (skipping hidden subtrees). Requires `list` access. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized path to file or folder. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider entry ID. Mutually exclusive with `path`." },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            GET_METADATA,
            "Get metadata",
            format!(
                "Fetch full metadata for a file, folder or virtual document, including native \
                 hashes, MIME type, timestamps, export formats and provider capabilities. \
                 Requires `meta` access. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized entry path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider entry ID. Mutually exclusive with `path`." },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            READ_FILE,
            "Read file",
            format!(
                "Read file content or export a virtual cloud document (e.g. Google Doc). \
                 Supports `encoding` = `auto`, `utf8` or `base64` (default auto: UTF-8 text or \
                 image content block for `image/*`). Requires `read` access. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized file path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider entry ID. Mutually exclusive with `path`." },
                "export_mime": { "type": "string", "description": "Export MIME type for virtual documents (e.g. `text/markdown`, `text/plain`)." },
                "encoding": { "type": "string", "enum": ["auto", "utf8", "base64"], "description": "Output encoding (`auto` default, `utf8`, or `base64`)." }
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            CREATE_FOLDER,
            "Create folder",
            format!(
                "Create a new subfolder inside an existing cloud folder. Requires `write` access \
                 on the parent folder. {VISIBILITY_NOTE}"
            ),
            json!({
                "parent_path": { "type": "string", "description": "Parent folder path. Mutually exclusive with `parent_id`." },
                "parent_id": { "type": "string", "description": "Parent folder ID. Mutually exclusive with `parent_path`." },
                "name": { "type": "string", "description": "New folder name (single segment, no `/` or `..`)." }
            }),
            &["name"],
            ToolFlags::CREATE,
        ),
        build_tool(
            WRITE_FILE,
            "Write file",
            format!(
                "Upload a new file (or overwrite an existing file when `overwrite: true`) inside \
                 a cloud folder. Requires `write` access on the parent and target. {VISIBILITY_NOTE}"
            ),
            json!({
                "parent_path": { "type": "string", "description": "Parent folder path. Mutually exclusive with `parent_id`." },
                "parent_id": { "type": "string", "description": "Parent folder ID. Mutually exclusive with `parent_path`." },
                "name": { "type": "string", "description": "File name (single segment, no `/` or `..`)." },
                "content": { "type": "string", "description": "File content encoded as UTF-8 text (default) or base64." },
                "encoding": { "type": "string", "enum": ["utf8", "base64"], "description": "Encoding of `content` (`utf8` default or `base64`)." },
                "content_type": { "type": "string", "description": "Optional MIME content type (e.g. `text/plain`)." },
                "overwrite": { "type": "boolean", "description": "Allow overwriting an existing file (default `false`)." }
            }),
            &["name", "content"],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            MOVE_ENTRY,
            "Move entry",
            format!(
                "Move a cloud file or folder into another folder, optionally renaming it. \
                 Requires `write` access on BOTH source and destination parent. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Source path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Source ID. Mutually exclusive with `path`." },
                "dest_parent_path": { "type": "string", "description": "Destination parent folder path. Mutually exclusive with `dest_parent_id`." },
                "dest_parent_id": { "type": "string", "description": "Destination parent folder ID. Mutually exclusive with `dest_parent_path`." },
                "new_name": { "type": "string", "description": "Optional new name in destination folder." }
            }),
            &[],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            COPY_ENTRY,
            "Copy entry",
            format!(
                "Copy a cloud file or folder into another folder, optionally giving the copy a \
                 new name. Requires `read` access on source and `write` access on destination \
                 parent. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Source path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Source ID. Mutually exclusive with `path`." },
                "dest_parent_path": { "type": "string", "description": "Destination parent folder path. Mutually exclusive with `dest_parent_id`." },
                "dest_parent_id": { "type": "string", "description": "Destination parent folder ID. Mutually exclusive with `dest_parent_path`." },
                "new_name": { "type": "string", "description": "Optional new name for the copied entry." }
            }),
            &[],
            ToolFlags::CREATE,
        ),
        build_tool(
            RENAME_ENTRY,
            "Rename entry",
            format!(
                "Rename a cloud file or folder in place. Requires `write` access on the target. \
                 {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Target path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Target ID. Mutually exclusive with `path`." },
                "new_name": { "type": "string", "description": "New entry name (single segment)." }
            }),
            &["new_name"],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            DELETE_ENTRY,
            "Delete entry",
            format!(
                "Delete a cloud file or folder. Requires `delete` access AND `confirm: true`. \
                 Refuses immediately without `confirm: true`. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Target path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Target ID. Mutually exclusive with `path`." },
                "confirm": { "type": "boolean", "description": "Must be explicitly set to `true` to confirm deletion." }
            }),
            &["confirm"],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            LIST_SHARES,
            "List shares",
            format!(
                "List active public share links on a cloud file or folder. Requires `share` \
                 permission (and at least `list` access) on the target. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Target path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Target ID. Mutually exclusive with `path`." },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            CREATE_SHARE,
            "Create share",
            format!(
                "Create a public share link (or presigned URL on S3) for a cloud entry. Requires \
                 `share` permission on the target. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Target path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Target ID. Mutually exclusive with `path`." },
                "expires_in_secs": { "type": "integer", "minimum": 1, "description": "Optional expiration time in seconds (when supported by provider)." }
            }),
            &[],
            ToolFlags::CREATE,
        ),
        build_tool(
            REVOKE_SHARE,
            "Revoke share",
            format!(
                "Revoke an existing public share link on a cloud entry. Requires `share` \
                 permission on the target. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Target path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Target ID. Mutually exclusive with `path`." },
                "share_id": { "type": "string", "description": "Optional share link ID (may be omitted on single-link providers)." }
            }),
            &[],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            COMPUTE_HASH,
            "Compute hash",
            format!(
                "Return the SHA-256 digest of a cloud file without returning file bytes. Uses \
                 native provider SHA-256 when present unless `force_stream: true`, otherwise \
                 streams and hashes the file server-side up to `max_hash_bytes`. Requires `read` \
                 access (or `meta` if enabled by server config). {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized file path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider file ID. Mutually exclusive with `path`." },
                "force_stream": { "type": "boolean", "description": "Force streaming hash computation even if native SHA-256 is available (default `false`)." }
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            SEARCH_ENTRIES,
            "Search entries",
            format!(
                "Search cloud entries by name substring starting from a root folder (default `/`). \
                 Every hit is filtered through the live access policy and deny-mask patterns; \
                 entries at `list` level omit extended metadata. {VISIBILITY_NOTE}"
            ),
            json!({
                "query": { "type": "string", "description": "Case-insensitive name substring to search for." },
                "path": { "type": "string", "description": "Optional search root folder path (default `/`). Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Optional search root folder ID. Mutually exclusive with `path`." },
                "max_results": { "type": "integer", "minimum": 1, "maximum": MAX_SEARCH_RESULTS, "description": format!("Maximum visible entries returned (default {DEFAULT_SEARCH_MAX_RESULTS}, max {MAX_SEARCH_RESULTS}).") },
                "max_depth": { "type": "integer", "minimum": 0, "maximum": MAX_SEARCH_DEPTH, "description": format!("Maximum folder traversal depth (default {DEFAULT_SEARCH_MAX_DEPTH}, max {MAX_SEARCH_DEPTH}).") },
                "jq": jq_property()
            }),
            &["query"],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            DOWNLOAD_TO_LOCAL,
            "Download to local",
            format!(
                "Download a cloud file (or export a virtual document) directly into an approved \
                 local directory (`allow_path`). Disabled until local directories are approved in \
                 `storage-mcp ui`. Requires `read` access on the cloud entry. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized cloud file path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider cloud file ID. Mutually exclusive with `path`." },
                "local_path": { "type": "string", "description": "Absolute local file path or approved directory path." },
                "overwrite": { "type": "boolean", "description": "Allow overwriting an existing local regular file (default `false`; symlinks are never overwritten)." },
                "export_mime": { "type": "string", "description": "Optional export MIME type for virtual cloud documents." }
            }),
            &["local_path"],
            ToolFlags::CREATE,
        ),
        build_tool(
            UPLOAD_FROM_LOCAL,
            "Upload from local",
            format!(
                "Upload a regular file from an approved local directory (`allow_path`) into a \
                 cloud folder. Disabled until local directories are approved in `storage-mcp ui`. \
                 Requires `write` access on the cloud parent and target. {VISIBILITY_NOTE}"
            ),
            json!({
                "local_path": { "type": "string", "description": "Absolute path to an existing regular file inside an approved local directory." },
                "parent_path": { "type": "string", "description": "Cloud parent folder path. Mutually exclusive with `parent_id`." },
                "parent_id": { "type": "string", "description": "Cloud parent folder ID. Mutually exclusive with `parent_path`." },
                "name": { "type": "string", "description": "Optional cloud file name (defaults to the local file's basename)." },
                "content_type": { "type": "string", "description": "Optional MIME content type." },
                "overwrite": { "type": "boolean", "description": "Allow overwriting an existing cloud file (default `false`)." }
            }),
            &["local_path"],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            LIST_TRASH,
            "List trash",
            format!(
                "List entries currently in the cloud provider's trash / recycle bin. Filtered \
                 strictly through the live access policy and deny-mask patterns (fail-closed when \
                 original path is unknown and `all_disk` is off). {VISIBILITY_NOTE}"
            ),
            json!({
                "cursor": { "type": "string", "description": "Signed `next_cursor` from a previous `list_trash` call." },
                "limit": { "type": "integer", "minimum": 1, "maximum": MAX_TRASH_LIMIT, "description": format!("Page size (default {DEFAULT_TRASH_LIMIT}, max {MAX_TRASH_LIMIT}).") },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            RESTORE_TRASH,
            "Restore trash",
            format!(
                "Restore an entry from the cloud provider's trash. Requires `write` access on the \
                 entry's original path (or `all_disk >= write`) and fails closed when access \
                 cannot be verified. {VISIBILITY_NOTE}"
            ),
            json!({
                "trash_id": { "type": "string", "description": "Trash entry identifier returned by `list_trash`." },
                "expected_path": { "type": "string", "description": "Optional expected original path to verify before restoring." }
            }),
            &["trash_id"],
            ToolFlags::CREATE,
        ),
        build_tool(
            PURGE_TRASH,
            "Purge trash",
            format!(
                "Permanently delete an entry from the cloud provider's trash. Requires `delete` \
                 access on the entry's original path AND `confirm: true`. Refuses immediately \
                 without `confirm: true`. {VISIBILITY_NOTE}"
            ),
            json!({
                "trash_id": { "type": "string", "description": "Trash entry identifier returned by `list_trash`." },
                "confirm": { "type": "boolean", "description": "Must be explicitly set to `true` to confirm permanent deletion." }
            }),
            &["trash_id", "confirm"],
            ToolFlags::DESTRUCTIVE,
        ),
        build_tool(
            LIST_VERSIONS,
            "List versions",
            format!(
                "List historical versions/revisions of a cloud file (when supported by the \
                 provider). Requires `meta` access on the target. {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized file path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider file ID. Mutually exclusive with `path`." },
                "limit": { "type": "integer", "minimum": 1, "maximum": MAX_VERSIONS_LIMIT, "description": format!("Maximum versions returned (default {DEFAULT_VERSIONS_LIMIT}, max {MAX_VERSIONS_LIMIT}).") },
                "jq": jq_property()
            }),
            &[],
            ToolFlags::READ_ONLY,
        ),
        build_tool(
            READ_VERSION,
            "Read version",
            format!(
                "Read content of a specific historical version/revision of a cloud file. Supports \
                 `encoding` = `auto`, `utf8` or `base64`. Requires `read` access on the target. \
                 {VISIBILITY_NOTE}"
            ),
            json!({
                "path": { "type": "string", "description": "Normalized file path. Mutually exclusive with `id`." },
                "id": { "type": "string", "description": "Provider file ID. Mutually exclusive with `path`." },
                "version_id": { "type": "string", "description": "Version identifier returned by `list_versions`." },
                "encoding": { "type": "string", "enum": ["auto", "utf8", "base64"], "description": "Output encoding (`auto` default, `utf8`, or `base64`)." }
            }),
            &["version_id"],
            ToolFlags::READ_ONLY,
        ),
    ]
}

#[derive(Clone, Copy)]
enum ToolFlags {
    ReadOnly,
    Create,
    Destructive,
}

impl ToolFlags {
    const READ_ONLY: Self = Self::ReadOnly;
    const CREATE: Self = Self::Create;
    const DESTRUCTIVE: Self = Self::Destructive;
}

fn build_tool(
    name: &'static str,
    title: &str,
    description: String,
    properties: Value,
    required: &[&str],
    flags: ToolFlags,
) -> Tool {
    let mut schema = JsonObject::new();
    schema.insert("type".into(), json!("object"));
    schema.insert("properties".into(), properties);
    if !required.is_empty() {
        schema.insert("required".into(), json!(required));
    }
    schema.insert("additionalProperties".into(), json!(false));

    let annotations = match flags {
        ToolFlags::ReadOnly => ToolAnnotations::with_title(title)
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(true),
        ToolFlags::Create => ToolAnnotations::with_title(title)
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(true),
        ToolFlags::Destructive => ToolAnnotations::with_title(title)
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(true),
    };

    let mut tool = Tool::new(name, description, Arc::new(schema));
    tool.title = Some(title.to_owned());
    tool.annotations = Some(annotations);
    tool
}

fn parse_args<T: DeserializeOwned>(args: JsonObject) -> Result<T, ToolError> {
    serde_json::from_value(Value::Object(args))
        .map_err(|err| ToolError::new(format!("invalid arguments: {err}")))
}

fn parse_optional_jq(raw: Option<String>) -> Result<Option<JqFilter>, ToolError> {
    raw.map(|code| JqFilter::parse(&code)).transpose()
}

fn validate_opaque_id(raw: &str, field: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ToolError::new(format!("invalid `{field}`")));
    }
    Ok(trimmed.to_owned())
}

fn parse_target(
    path: Option<String>,
    id: Option<String>,
    path_field: &str,
    id_field: &str,
    default_root: bool,
) -> Result<NodeRef, ToolError> {
    match (path, id) {
        (Some(_), Some(_)) => Err(ToolError::new(format!(
            "specify either `{path_field}` or `{id_field}`, not both"
        ))),
        (Some(p), None) => NodeRef::path(&p).map_err(ToolError::from_storage),
        (None, Some(i)) => NodeRef::id(&i).map_err(ToolError::from_storage),
        (None, None) if default_root => Ok(NodeRef::root_path()),
        (None, None) => Err(ToolError::new(format!(
            "specify `{path_field}` or `{id_field}`"
        ))),
    }
}

fn target_label(target: &NodeRef) -> String {
    match target {
        NodeRef::Path(p) => p.clone(),
        NodeRef::Id(id) => format!("id:{id}"),
    }
}

fn entry_label(entry: &Entry, fallback: &NodeRef) -> String {
    if let Some(p) = &entry.path {
        p.clone()
    } else if let Some(id) = &entry.id {
        format!("id:{id}")
    } else {
        target_label(fallback)
    }
}

fn scope_key(target: &NodeRef) -> String {
    match target {
        NodeRef::Path(p) => format!("path:{p}"),
        NodeRef::Id(id) => format!("id:{id}"),
    }
}

fn satisfies(grant: NodeGrant, required_level: AccessLevel, requires_share: bool) -> bool {
    let level_ok = grant.allows_level(required_level);
    let share_ok = !requires_share || grant.allows_share();
    level_ok && share_ok
}

fn journal_entry(
    inner: &Inner,
    operation: &str,
    target: impl Into<String>,
    outcome: JournalOutcome,
) -> JournalEntry {
    JournalEntry::now(
        &inner.config.profile,
        &inner.config.provider_label,
        operation,
        target,
        outcome,
    )
}

fn record_best_effort(inner: &Inner, entry: JournalEntry) {
    let _ = inner.journal.record(entry);
}

fn record_fail_closed(inner: &Inner, entry: JournalEntry) -> Result<(), ToolError> {
    inner.journal.record(entry).map_err(|err| {
        ToolError::new(format!(
            "audit journal write failed; operation aborted: {err}"
        ))
    })
}

async fn get_provider(
    inner: &Inner,
    operation: &str,
    target: &str,
) -> Result<Arc<dyn StorageProvider>, ToolError> {
    inner.provider.provider().await.map_err(|err| {
        let tool_err = ToolError::from_storage(err);
        record_best_effort(
            inner,
            journal_entry(inner, operation, target, JournalOutcome::Error)
                .with_detail(tool_err.message()),
        );
        tool_err
    })
}

struct ResolvedNode {
    entry: Entry,
    effective_ref: NodeRef,
    #[allow(dead_code)]
    grant: NodeGrant,
    id_chain: Vec<String>,
}

async fn build_id_chain(provider: &dyn StorageProvider, entry: &Entry) -> Vec<String> {
    let mut rev = Vec::new();
    let mut seen = HashSet::new();
    if let Some(id) = entry.id.as_deref() {
        rev.push(id.to_owned());
        seen.insert(id.to_owned());
    }
    let mut next_parent = entry.parent_ids.first().cloned();
    let mut steps = 0usize;
    while let Some(pid) = next_parent {
        if steps >= MAX_ANCESTRY_DEPTH || !seen.insert(pid.clone()) {
            break;
        }
        steps += 1;
        rev.push(pid.clone());
        match provider.get_metadata(&NodeRef::Id(pid)).await {
            Ok(parent_entry) => {
                next_parent = parent_entry.parent_ids.first().cloned();
            }
            Err(_) => break,
        }
    }
    rev.reverse();
    rev
}

async fn effective_grant_for_entry(
    provider: &dyn StorageProvider,
    policy: &Policy,
    entry: &Entry,
    fallback_path: Option<&str>,
) -> (NodeGrant, Vec<String>) {
    let id_chain = if policy.has_id_rules() {
        build_id_chain(provider, entry).await
    } else {
        entry.id.iter().cloned().collect()
    };
    let id_refs: Vec<&str> = id_chain.iter().map(String::as_str).collect();
    let path = entry.path.as_deref().or(fallback_path);
    let grant = policy.effective_for_entry_ancestry(&entry.name, path, &id_refs);
    (grant, id_chain)
}

fn format_visible_ambiguity(path: &str, visible: &[(Entry, NodeGrant)]) -> ToolError {
    let summaries: Vec<String> = visible
        .iter()
        .map(|(entry, grant)| {
            let id = entry.id.as_deref().unwrap_or("<no-id>");
            let kind = match entry.kind {
                EntryKind::Folder => "folder",
                EntryKind::File => "file",
                EntryKind::VirtualDocument => "virtual_document",
            };
            if grant.allows_level(AccessLevel::Meta) {
                if let Some(modified) = &entry.modified_at {
                    format!("id={id} ({kind}, modified={modified})")
                } else {
                    format!("id={id} ({kind})")
                }
            } else {
                format!("id={id} ({kind})")
            }
        })
        .collect();
    ToolError::new(format!(
        "ambiguous path `{path}`: {} matching entries found ({}); specify an entry `id`",
        visible.len(),
        summaries.join(", ")
    ))
}

/// Fast policy pre-check before contacting the provider (for deny patterns, AllDisk, or pure-path Tree policies).
fn precheck_policy_without_provider(
    inner: &Inner,
    policy: &Policy,
    target: &NodeRef,
    operation: &str,
    required_level: AccessLevel,
    requires_share: bool,
) -> Result<(), ToolError> {
    // Deny patterns strictly override all grants regardless of mode or ID rules.
    if let NodeRef::Path(path) = target {
        let name = if path == "/" {
            ""
        } else {
            path.rsplit('/').next().unwrap_or("")
        };
        if policy.is_denied_by_pattern(name, Some(path)) {
            record_best_effort(
                inner,
                journal_entry(inner, operation, path, JournalOutcome::Denied)
                    .with_detail("denied by deny_pattern mask"),
            );
            return Err(ToolError::not_found_or_denied());
        }
    }

    match policy.mode {
        PolicyMode::AllDisk { level, share } => {
            let grant = match target {
                NodeRef::Path(path) => policy.effective_for_path(path),
                NodeRef::Id(_) => NodeGrant::new(level, share),
            };
            if !satisfies(grant, required_level, requires_share) {
                record_best_effort(
                    inner,
                    journal_entry(
                        inner,
                        operation,
                        target_label(target),
                        JournalOutcome::Denied,
                    )
                    .with_detail(format!(
                        "denied by all_disk policy (level={}, share={})",
                        grant.level, grant.share
                    )),
                );
                return Err(ToolError::not_found_or_denied());
            }
        }
        PolicyMode::Tree if !policy.has_id_rules() => {
            if let NodeRef::Path(path) = target {
                let grant = policy.effective_for_path(path);
                if !satisfies(grant, required_level, requires_share) {
                    record_best_effort(
                        inner,
                        journal_entry(inner, operation, path, JournalOutcome::Denied).with_detail(
                            format!(
                                "denied by tree policy (effective={}, share={})",
                                grant.level, grant.share
                            ),
                        ),
                    );
                    return Err(ToolError::not_found_or_denied());
                }
            }
        }
        PolicyMode::Tree => {}
    }
    Ok(())
}

/// Resolve `target` through `provider`, filter `AmbiguousPath` candidates through `policy`,
/// and verify the required access level and share right.
async fn resolve_and_authorize(
    inner: &Inner,
    provider: &dyn StorageProvider,
    policy: &Policy,
    target: &NodeRef,
    operation: &str,
    required_level: AccessLevel,
    requires_share: bool,
) -> Result<ResolvedNode, ToolError> {
    precheck_policy_without_provider(
        inner,
        policy,
        target,
        operation,
        required_level,
        requires_share,
    )?;

    let fetched = match target {
        NodeRef::Path(p) => provider.resolve_path(p).await,
        NodeRef::Id(_) => provider.get_metadata(target).await,
    };

    match fetched {
        Ok(entry) => {
            let fallback_path = match target {
                NodeRef::Path(p) => Some(p.as_str()),
                NodeRef::Id(_) => None,
            };
            let (grant, id_chain) =
                effective_grant_for_entry(provider, policy, &entry, fallback_path).await;
            if !satisfies(grant, required_level, requires_share) {
                record_best_effort(
                    inner,
                    journal_entry(
                        inner,
                        operation,
                        entry_label(&entry, target),
                        JournalOutcome::Denied,
                    )
                    .with_detail(format!(
                        "denied by policy (effective={}, share={})",
                        grant.level, grant.share
                    )),
                );
                return Err(ToolError::not_found_or_denied());
            }
            let effective_ref = select_effective_ref(provider, target, &entry);
            Ok(ResolvedNode {
                entry,
                effective_ref,
                grant,
                id_chain,
            })
        }
        Err(StorageError::AmbiguousPath { path, candidates }) => {
            let mut visible = Vec::new();
            for candidate in candidates {
                let (grant, id_chain) =
                    effective_grant_for_entry(provider, policy, &candidate, Some(&path)).await;
                if grant.level > AccessLevel::None {
                    visible.push((candidate, grant, id_chain));
                }
            }
            match visible.len() {
                0 => {
                    record_best_effort(
                        inner,
                        journal_entry(inner, operation, &path, JournalOutcome::Denied)
                            .with_detail("all ambiguous candidates hidden by policy"),
                    );
                    Err(ToolError::not_found_or_denied())
                }
                1 => {
                    let (entry, grant, id_chain) = visible.into_iter().next().unwrap();
                    if !satisfies(grant, required_level, requires_share) {
                        record_best_effort(
                            inner,
                            journal_entry(
                                inner,
                                operation,
                                entry_label(&entry, target),
                                JournalOutcome::Denied,
                            )
                            .with_detail(format!(
                                "single visible candidate denied (effective={}, share={})",
                                grant.level, grant.share
                            )),
                        );
                        return Err(ToolError::not_found_or_denied());
                    }
                    let effective_ref = entry
                        .id
                        .clone()
                        .map(NodeRef::Id)
                        .unwrap_or_else(|| target.clone());
                    Ok(ResolvedNode {
                        entry,
                        effective_ref,
                        grant,
                        id_chain,
                    })
                }
                _ => {
                    let visible_pairs: Vec<(Entry, NodeGrant)> =
                        visible.into_iter().map(|(e, g, _)| (e, g)).collect();
                    let err = format_visible_ambiguity(&path, &visible_pairs);
                    record_best_effort(
                        inner,
                        journal_entry(inner, operation, &path, JournalOutcome::Error)
                            .with_detail(err.message()),
                    );
                    Err(err)
                }
            }
        }
        Err(err) => {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    operation,
                    target_label(target),
                    JournalOutcome::Error,
                )
                .with_detail(tool_err.message()),
            );
            Err(tool_err)
        }
    }
}

fn select_effective_ref(
    provider: &dyn StorageProvider,
    requested: &NodeRef,
    entry: &Entry,
) -> NodeRef {
    match requested {
        NodeRef::Id(_) => requested.clone(),
        NodeRef::Path(_) => {
            if provider.capabilities().addressing == AddressingMode::IdBased
                && let Some(id) = &entry.id
            {
                NodeRef::Id(id.clone())
            } else {
                requested.clone()
            }
        }
    }
}

fn should_scrub_folder_size(policy: &Policy, path: Option<&str>) -> bool {
    if !policy.deny_patterns.is_empty() {
        return true;
    }
    match policy.mode {
        PolicyMode::AllDisk { .. } => false,
        PolicyMode::Tree => {
            policy.has_id_rules() || path.is_some_and(|p| policy.has_hidden_descendants(p))
        }
    }
}

/// Ensure creating/writing/moving/copying to a child path under `parent` does not violate a
/// narrower rule or deny-mask pattern on the destination path itself.
async fn verify_child_write_target(
    inner: &Inner,
    provider: &dyn StorageProvider,
    policy: &Policy,
    parent: &ResolvedNode,
    child_name: &str,
    operation: &str,
    check_existing_id: bool,
) -> Result<Option<String>, ToolError> {
    if policy.is_denied_by_pattern(child_name, None) {
        record_best_effort(
            inner,
            journal_entry(inner, operation, child_name, JournalOutcome::Denied)
                .with_detail("target name denied by deny_pattern mask"),
        );
        return Err(ToolError::not_found_or_denied());
    }
    let Some(parent_path) = parent.entry.path.as_deref() else {
        return Ok(None);
    };
    let child_path = join_path(parent_path, child_name).map_err(ToolError::from_storage)?;
    let parent_id_refs: Vec<&str> = parent.id_chain.iter().map(String::as_str).collect();
    let path_grant =
        policy.effective_for_entry_ancestry(child_name, Some(&child_path), &parent_id_refs);
    if !path_grant.allows_level(AccessLevel::Write) {
        record_best_effort(
            inner,
            journal_entry(inner, operation, &child_path, JournalOutcome::Denied).with_detail(
                format!(
                    "target path denied by policy (effective={})",
                    path_grant.level
                ),
            ),
        );
        return Err(ToolError::not_found_or_denied());
    }
    if check_existing_id
        && policy.has_id_rules()
        && let Ok(existing) = provider.resolve_path(&child_path).await
    {
        let (existing_grant, _) =
            effective_grant_for_entry(provider, policy, &existing, Some(&child_path)).await;
        if !existing_grant.allows_level(AccessLevel::Write) {
            record_best_effort(
                inner,
                journal_entry(inner, operation, &child_path, JournalOutcome::Denied).with_detail(
                    format!(
                        "existing target denied by ID policy (effective={})",
                        existing_grant.level
                    ),
                ),
            );
            return Err(ToolError::not_found_or_denied());
        }
    }
    Ok(Some(child_path))
}

// ---------------------------------------------------------------------------
// 1. list_entries
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListEntriesArgs {
    path: Option<String>,
    id: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    jq: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListEntrySummary {
    name: String,
    kind: EntryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

pub(crate) async fn list_entries(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ListEntriesArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let target = parse_target(args.path, args.id, "path", "id", true)?;
    let limit = args
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let policy = inner.policy.load_policy();

    // Synthesize transit folder listing without touching provider or hidden siblings.
    if let NodeRef::Path(ref path) = target
        && policy.is_transit_folder(path)
    {
        let scope = scope_key(&target);
        let offset = match args.cursor.as_deref() {
            Some(tok) => {
                let payload = inner.cursors.decode(tok, &scope)?;
                payload
                    .provider_cursor
                    .parse::<usize>()
                    .map_err(|_| ToolError::new("invalid pagination cursor"))?
            }
            None => 0,
        };
        let all_names = policy.transit_children(path);
        let start = offset.min(all_names.len());
        let end = (start + limit).min(all_names.len());
        let mut entries = Vec::with_capacity(end - start);
        for name in &all_names[start..end] {
            let child_path = join_path(path, name).map_err(ToolError::from_storage)?;
            entries.push(ListEntrySummary {
                name: name.clone(),
                kind: EntryKind::Folder,
                id: None,
                path: Some(child_path),
                size: None,
            });
        }
        let next_cursor = if end < all_names.len() {
            Some(inner.cursors.encode(&CursorPayload {
                scope,
                provider_cursor: end.to_string(),
            })?)
        } else {
            None
        };

        let mut response = json!({ "entries": entries });
        if let Some(c) = next_cursor {
            response["next_cursor"] = json!(c);
        }
        let blocks = inner
            .finish_json_with_jq(response, jq_filter.as_ref())
            .await?;
        record_fail_closed(
            inner,
            journal_entry(inner, "list", path, JournalOutcome::Allowed)
                .with_items(entries.len())
                .with_detail("transit folder"),
        )?;
        return Ok(blocks);
    }

    // Fast path-policy deny before touching provider.
    precheck_policy_without_provider(inner, &policy, &target, "list", AccessLevel::List, false)?;

    let provider = get_provider(inner, "list", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "list",
        AccessLevel::List,
        false,
    )
    .await?;

    if resolved.entry.kind != EntryKind::Folder {
        let err = ToolError::new("target is not a folder");
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "list",
                entry_label(&resolved.entry, &target),
                JournalOutcome::Error,
            )
            .with_detail(err.message()),
        );
        return Err(err);
    }

    let scope = scope_key(&resolved.effective_ref);
    let mut provider_cursor = match args.cursor.as_deref() {
        Some(tok) => Some(inner.cursors.decode(tok, &scope)?.provider_cursor),
        None => None,
    };

    let mut visible_entries = Vec::new();
    let mut pages_fetched = 0usize;
    let mut next_provider_cursor = None;

    while visible_entries.len() < limit && pages_fetched < MAX_FILTER_PAGES {
        pages_fetched += 1;
        let remaining = limit - visible_entries.len();
        let page = provider
            .list_children(
                &resolved.effective_ref,
                provider_cursor.as_deref(),
                remaining,
            )
            .await
            .map_err(|err| {
                let tool_err = ToolError::from_storage(err);
                record_best_effort(
                    inner,
                    journal_entry(
                        inner,
                        "list",
                        entry_label(&resolved.entry, &target),
                        JournalOutcome::Error,
                    )
                    .with_detail(tool_err.message()),
                );
                tool_err
            })?;

        for child in page.entries {
            let child_path = child.path.clone().or_else(|| {
                resolved
                    .entry
                    .path
                    .as_deref()
                    .and_then(|pp| join_path(pp, &child.name).ok())
            });

            let mut child_chain = resolved.id_chain.clone();
            if let Some(cid) = &child.id {
                child_chain.push(cid.clone());
            }
            let id_refs: Vec<&str> = child_chain.iter().map(String::as_str).collect();
            let grant =
                policy.effective_for_entry_ancestry(&child.name, child_path.as_deref(), &id_refs);

            if grant.level > AccessLevel::None {
                let size = if child.kind == EntryKind::Folder
                    && should_scrub_folder_size(&policy, child_path.as_deref())
                {
                    None
                } else {
                    child.size
                };
                visible_entries.push(ListEntrySummary {
                    name: child.name,
                    kind: child.kind,
                    id: child.id,
                    path: child_path,
                    size,
                });
            } else if child.kind == EntryKind::Folder
                && child_path
                    .as_deref()
                    .is_some_and(|p| policy.is_transit_folder(p))
            {
                visible_entries.push(ListEntrySummary {
                    name: child.name,
                    kind: EntryKind::Folder,
                    id: None,
                    path: child_path,
                    size: None,
                });
            }
        }

        next_provider_cursor = page.next_cursor;
        if next_provider_cursor.is_none() {
            break;
        }
        provider_cursor = next_provider_cursor.clone();
    }

    let signed_cursor = match next_provider_cursor {
        Some(pc) => Some(inner.cursors.encode(&CursorPayload {
            scope,
            provider_cursor: pc,
        })?),
        None => None,
    };

    let mut response = json!({ "entries": visible_entries });
    if let Some(c) = signed_cursor {
        response["next_cursor"] = json!(c);
    }
    let blocks = inner
        .finish_json_with_jq(response, jq_filter.as_ref())
        .await?;
    record_fail_closed(
        inner,
        journal_entry(
            inner,
            "list",
            entry_label(&resolved.entry, &target),
            JournalOutcome::Allowed,
        )
        .with_items(visible_entries.len()),
    )?;
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// 2. get_size
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetSizeArgs {
    path: Option<String>,
    id: Option<String>,
    jq: Option<String>,
}

pub(crate) async fn get_size(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: GetSizeArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &target, "size", AccessLevel::List, false)?;

    let provider = get_provider(inner, "size", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "size",
        AccessLevel::List,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);

    if resolved.entry.kind != EntryKind::Folder {
        let total_bytes = resolved.entry.size.unwrap_or(0);
        let response = json!({
            "path": resolved.entry.path,
            "id": resolved.entry.id,
            "kind": resolved.entry.kind,
            "total_bytes": total_bytes,
            "files": 1usize,
            "folders": 0usize,
            "truncated": false,
        });
        let blocks = inner
            .finish_json_with_jq(response, jq_filter.as_ref())
            .await?;
        record_fail_closed(
            inner,
            journal_entry(inner, "size", &target_str, JournalOutcome::Allowed)
                .with_bytes(total_bytes)
                .with_items(1),
        )?;
        return Ok(blocks);
    }

    let max_entries = inner.max_size_scan_entries();
    let mut visited_entries = 0usize;
    let mut files = 0usize;
    let mut folders = 0usize;
    let mut total_bytes = 0u64;
    let mut truncated = false;

    let mut visited_folders = HashSet::new();
    let mut queue = VecDeque::new();
    visited_folders.insert(scope_key(&resolved.effective_ref));
    queue.push_back((
        resolved.effective_ref.clone(),
        resolved.entry.path.clone(),
        resolved.id_chain.clone(),
    ));

    'scan: while let Some((folder_ref, folder_path, folder_id_chain)) = queue.pop_front() {
        let mut cursor: Option<String> = None;
        loop {
            let page = provider
                .list_children(&folder_ref, cursor.as_deref(), MAX_LIST_LIMIT)
                .await
                .map_err(|err| {
                    let tool_err = ToolError::from_storage(err);
                    record_best_effort(
                        inner,
                        journal_entry(inner, "size", &target_str, JournalOutcome::Error)
                            .with_detail(tool_err.message()),
                    );
                    tool_err
                })?;

            for child in page.entries {
                let child_path = child.path.clone().or_else(|| {
                    folder_path
                        .as_deref()
                        .and_then(|pp| join_path(pp, &child.name).ok())
                });
                let mut child_chain = folder_id_chain.clone();
                if let Some(cid) = &child.id {
                    child_chain.push(cid.clone());
                }
                let id_refs: Vec<&str> = child_chain.iter().map(String::as_str).collect();
                let child_grant = policy.effective_for_entry_ancestry(
                    &child.name,
                    child_path.as_deref(),
                    &id_refs,
                );

                // Skip hidden (`None`) subtrees completely.
                if child_grant.level == AccessLevel::None {
                    continue;
                }

                if visited_entries >= max_entries {
                    truncated = true;
                    break 'scan;
                }
                visited_entries += 1;

                if child.kind == EntryKind::Folder {
                    folders += 1;
                    let child_ref = child_ref_for_provider(provider.as_ref(), &child, &child_path);
                    if let Some(cref) = child_ref
                        && visited_folders.insert(scope_key(&cref))
                    {
                        queue.push_back((cref, child_path, child_chain));
                    }
                } else {
                    files += 1;
                    total_bytes = total_bytes.saturating_add(child.size.unwrap_or(0));
                }
            }

            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }

    let response = json!({
        "path": resolved.entry.path,
        "id": resolved.entry.id,
        "kind": EntryKind::Folder,
        "total_bytes": total_bytes,
        "files": files,
        "folders": folders,
        "truncated": truncated,
    });
    let blocks = inner
        .finish_json_with_jq(response, jq_filter.as_ref())
        .await?;
    record_fail_closed(
        inner,
        journal_entry(inner, "size", &target_str, JournalOutcome::Allowed)
            .with_bytes(total_bytes)
            .with_items(files + folders),
    )?;
    Ok(blocks)
}

fn child_ref_for_provider(
    provider: &dyn StorageProvider,
    child: &Entry,
    child_path: &Option<String>,
) -> Option<NodeRef> {
    if provider.capabilities().addressing == AddressingMode::IdBased {
        child
            .id
            .clone()
            .map(NodeRef::Id)
            .or_else(|| child_path.clone().map(NodeRef::Path))
    } else {
        child_path
            .clone()
            .map(NodeRef::Path)
            .or_else(|| child.id.clone().map(NodeRef::Id))
    }
}

// ---------------------------------------------------------------------------
// 3. get_metadata
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetMetadataArgs {
    path: Option<String>,
    id: Option<String>,
    jq: Option<String>,
}

pub(crate) async fn get_metadata(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: GetMetadataArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &target, "meta", AccessLevel::Meta, false)?;

    let provider = get_provider(inner, "meta", &target_label(&target)).await?;
    let mut resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "meta",
        AccessLevel::Meta,
        false,
    )
    .await?;

    if resolved.entry.kind == EntryKind::Folder
        && should_scrub_folder_size(&policy, resolved.entry.path.as_deref())
    {
        resolved.entry.size = None;
    }

    let response = json!({
        "name": resolved.entry.name,
        "id": resolved.entry.id,
        "path": resolved.entry.path,
        "kind": resolved.entry.kind,
        "size": resolved.entry.size,
        "created_at": resolved.entry.created_at,
        "modified_at": resolved.entry.modified_at,
        "mime_type": resolved.entry.mime_type,
        "hashes": resolved.entry.hashes,
        "export_formats": resolved.entry.export_formats,
        "capabilities": provider.capabilities(),
    });
    let blocks = inner
        .finish_json_with_jq(response, jq_filter.as_ref())
        .await?;
    let mut j = journal_entry(
        inner,
        "meta",
        entry_label(&resolved.entry, &target),
        JournalOutcome::Allowed,
    );
    if let Some(size) = resolved.entry.size {
        j = j.with_bytes(size);
    }
    record_fail_closed(inner, j)?;
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// 4. read_file
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFileArgs {
    path: Option<String>,
    id: Option<String>,
    export_mime: Option<String>,
    encoding: Option<String>,
}

pub(crate) async fn read_file(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ReadFileArgs = parse_args(args)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &target, "read", AccessLevel::Read, false)?;

    let provider = get_provider(inner, "read", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "read",
        AccessLevel::Read,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.kind == EntryKind::Folder {
        let err = ToolError::new("cannot read content of a folder");
        record_best_effort(
            inner,
            journal_entry(inner, "read", &target_str, JournalOutcome::Error)
                .with_detail(err.message()),
        );
        return Err(err);
    }

    let max_read = inner.max_read_bytes();
    if let Some(size) = resolved.entry.size
        && size > max_read
    {
        let err = ToolError::new(format!(
            "file size ({size} bytes) exceeds maximum read limit of {max_read} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(inner, "read", &target_str, JournalOutcome::Error)
                .with_bytes(size)
                .with_detail("exceeds max_read_bytes"),
        );
        return Err(err);
    }

    let read = provider
        .read_content(
            &resolved.effective_ref,
            max_read,
            args.export_mime.as_deref(),
        )
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "read", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let byte_len = read.bytes.len() as u64;
    if byte_len > max_read {
        let err = ToolError::new(format!(
            "content size ({byte_len} bytes) exceeds maximum read limit of {max_read} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(inner, "read", &target_str, JournalOutcome::Error)
                .with_bytes(byte_len)
                .with_detail("exceeds max_read_bytes"),
        );
        return Err(err);
    }

    let exported_as = read.exported_as.clone();
    let blocks = format_read_content(inner, &resolved.entry, read, args.encoding.as_deref(), None)?;

    // Fail-closed: file content is returned ONLY if journal recording succeeds.
    let mut entry =
        journal_entry(inner, "read", &target_str, JournalOutcome::Allowed).with_bytes(byte_len);
    if let Some(exp) = &exported_as {
        entry = entry.with_detail(format!("exported_as={exp}"));
    }
    record_fail_closed(inner, entry)?;
    Ok(blocks)
}

fn format_read_content(
    inner: &Inner,
    entry: &Entry,
    read: ReadContent,
    encoding: Option<&str>,
    version_id: Option<&str>,
) -> Result<Vec<ContentBlock>, ToolError> {
    let byte_len = read.bytes.len() as u64;
    let effective_mime = read.mime_type.clone().or_else(|| entry.mime_type.clone());

    match encoding {
        Some("utf8") => {
            let text = String::from_utf8(read.bytes).map_err(|_| {
                ToolError::new("file content is not valid UTF-8; retry with encoding=\"base64\"")
            })?;
            let mut payload = json!({
                "name": entry.name,
                "id": entry.id,
                "path": entry.path,
                "mime_type": effective_mime,
                "exported_as": read.exported_as,
                "encoding": "utf8",
                "bytes": byte_len,
                "content": text,
            });
            if let Some(vid) = version_id {
                payload["version_id"] = json!(vid);
            }
            inner.finish_json(&payload)
        }
        Some("base64") => {
            let encoded = BASE64_STANDARD.encode(&read.bytes);
            let mut payload = json!({
                "name": entry.name,
                "id": entry.id,
                "path": entry.path,
                "mime_type": effective_mime,
                "exported_as": read.exported_as,
                "encoding": "base64",
                "bytes": byte_len,
                "content": encoded,
            });
            if let Some(vid) = version_id {
                payload["version_id"] = json!(vid);
            }
            inner.finish_json(&payload)
        }
        None | Some("auto") => {
            if let Some(mime) = effective_mime.as_deref()
                && mime.to_ascii_lowercase().starts_with("image/")
            {
                let encoded = BASE64_STANDARD.encode(&read.bytes);
                let mut meta = json!({
                    "name": entry.name,
                    "id": entry.id,
                    "path": entry.path,
                    "mime_type": mime,
                    "encoding": "image",
                    "bytes": byte_len,
                });
                if let Some(vid) = version_id {
                    meta["version_id"] = json!(vid);
                }
                let meta_text = serde_json::to_string(&meta)
                    .map_err(|e| ToolError::new(format!("serialize metadata: {e}")))?;
                let max_resp = inner.max_response_bytes();
                if meta_text.len() + encoded.len() > max_resp {
                    return Err(ToolError::new(format!(
                        "image response exceeds maximum allowed size of {max_resp} bytes"
                    )));
                }
                Ok(vec![
                    ContentBlock::text(meta_text),
                    ContentBlock::image(encoded, mime.to_owned()),
                ])
            } else if !read.bytes.contains(&0)
                && let Ok(text) = String::from_utf8(read.bytes)
            {
                let mut payload = json!({
                    "name": entry.name,
                    "id": entry.id,
                    "path": entry.path,
                    "mime_type": effective_mime,
                    "exported_as": read.exported_as,
                    "encoding": "utf8",
                    "bytes": byte_len,
                    "content": text,
                });
                if let Some(vid) = version_id {
                    payload["version_id"] = json!(vid);
                }
                inner.finish_json(&payload)
            } else {
                Err(ToolError::new(
                    "file appears to contain binary data; retry with encoding=\"base64\" or select a smaller text file",
                ))
            }
        }
        Some(other) => Err(ToolError::new(format!(
            "invalid encoding `{other}`: expected `auto`, `utf8` or `base64`"
        ))),
    }
}

// ---------------------------------------------------------------------------
// 5. create_folder
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateFolderArgs {
    parent_path: Option<String>,
    parent_id: Option<String>,
    name: String,
}

pub(crate) async fn create_folder(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: CreateFolderArgs = parse_args(args)?;
    let name = validate_entry_name(&args.name).map_err(ToolError::from_storage)?;
    let parent = parse_target(
        args.parent_path,
        args.parent_id,
        "parent_path",
        "parent_id",
        false,
    )?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &parent, "mkdir", AccessLevel::Write, false)?;

    let provider = get_provider(inner, "mkdir", &target_label(&parent)).await?;
    let resolved_parent = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &parent,
        "mkdir",
        AccessLevel::Write,
        false,
    )
    .await?;

    if resolved_parent.entry.kind != EntryKind::Folder {
        return Err(ToolError::new("parent is not a folder"));
    }
    let child_path = verify_child_write_target(
        inner,
        provider.as_ref(),
        &policy,
        &resolved_parent,
        &name,
        "mkdir",
        false,
    )
    .await?;
    let journal_target = child_path
        .unwrap_or_else(|| format!("{}/{}", entry_label(&resolved_parent.entry, &parent), name));

    record_fail_closed(
        inner,
        journal_entry(inner, "mkdir", &journal_target, JournalOutcome::Allowed),
    )?;

    let created = provider
        .create_folder(&resolved_parent.effective_ref, &name)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "mkdir", &journal_target, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!(created))
}

// ---------------------------------------------------------------------------
// 6. write_file
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteFileArgs {
    parent_path: Option<String>,
    parent_id: Option<String>,
    name: String,
    content: String,
    encoding: Option<String>,
    content_type: Option<String>,
    #[serde(default)]
    overwrite: bool,
}

pub(crate) async fn write_file(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: WriteFileArgs = parse_args(args)?;
    let name = validate_entry_name(&args.name).map_err(ToolError::from_storage)?;
    let parent = parse_target(
        args.parent_path,
        args.parent_id,
        "parent_path",
        "parent_id",
        false,
    )?;

    let bytes = match args.encoding.as_deref().unwrap_or("utf8") {
        "utf8" => args.content.into_bytes(),
        "base64" => BASE64_STANDARD
            .decode(args.content.trim())
            .map_err(|err| ToolError::new(format!("invalid base64 content: {err}")))?,
        other => {
            return Err(ToolError::new(format!(
                "invalid encoding `{other}`: expected `utf8` or `base64`"
            )));
        }
    };

    let max_write = inner.max_write_bytes();
    let byte_len = bytes.len() as u64;
    if byte_len > max_write {
        return Err(ToolError::new(format!(
            "content size ({byte_len} bytes) exceeds maximum write limit of {max_write} bytes"
        )));
    }

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &parent, "write", AccessLevel::Write, false)?;

    let provider = get_provider(inner, "write", &target_label(&parent)).await?;
    let resolved_parent = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &parent,
        "write",
        AccessLevel::Write,
        false,
    )
    .await?;

    if resolved_parent.entry.kind != EntryKind::Folder {
        return Err(ToolError::new("parent is not a folder"));
    }

    let child_path = verify_child_write_target(
        inner,
        provider.as_ref(),
        &policy,
        &resolved_parent,
        &name,
        "write",
        args.overwrite,
    )
    .await?;
    let journal_target = child_path
        .unwrap_or_else(|| format!("{}/{}", entry_label(&resolved_parent.entry, &parent), name));

    // Fail closed before mutating remote storage (never logs file content).
    record_fail_closed(
        inner,
        journal_entry(inner, "write", &journal_target, JournalOutcome::Allowed)
            .with_bytes(byte_len)
            .with_detail(format!("overwrite={}", args.overwrite)),
    )?;

    let written = provider
        .write_content(
            &resolved_parent.effective_ref,
            &name,
            &bytes,
            args.content_type.as_deref(),
            args.overwrite,
        )
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "write", &journal_target, JournalOutcome::Error)
                    .with_bytes(byte_len)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!(written))
}

// ---------------------------------------------------------------------------
// 7. move_entry & 8. copy_entry
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferEntryArgs {
    path: Option<String>,
    id: Option<String>,
    dest_parent_path: Option<String>,
    dest_parent_id: Option<String>,
    new_name: Option<String>,
}

pub(crate) async fn move_entry(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    transfer_entry(inner, args, "move", AccessLevel::Write).await
}

pub(crate) async fn copy_entry(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    transfer_entry(inner, args, "copy", AccessLevel::Read).await
}

async fn transfer_entry(
    inner: &Inner,
    args: JsonObject,
    operation: &str,
    source_required_level: AccessLevel,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: TransferEntryArgs = parse_args(args)?;
    let source = parse_target(args.path, args.id, "path", "id", false)?;
    let dest_parent = parse_target(
        args.dest_parent_path,
        args.dest_parent_id,
        "dest_parent_path",
        "dest_parent_id",
        false,
    )?;
    let new_name = match args.new_name {
        Some(n) => Some(validate_entry_name(&n).map_err(ToolError::from_storage)?),
        None => None,
    };

    let policy = inner.policy.load_policy();
    // Pre-check BOTH source and destination parent before contacting provider.
    precheck_policy_without_provider(
        inner,
        &policy,
        &source,
        operation,
        source_required_level,
        false,
    )?;
    precheck_policy_without_provider(
        inner,
        &policy,
        &dest_parent,
        operation,
        AccessLevel::Write,
        false,
    )?;

    let provider = get_provider(inner, operation, &target_label(&source)).await?;
    let resolved_src = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &source,
        operation,
        source_required_level,
        false,
    )
    .await?;
    let resolved_dest = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &dest_parent,
        operation,
        AccessLevel::Write,
        false,
    )
    .await?;

    if resolved_dest.entry.kind != EntryKind::Folder {
        return Err(ToolError::new("destination parent is not a folder"));
    }
    if resolved_src.entry.path.as_deref() == Some("/") {
        return Err(ToolError::new("cannot move or copy root folder"));
    }

    // Prevent escaping subtree hiding/narrowing rules by moving or copying a folder containing them.
    if resolved_src.entry.kind == EntryKind::Folder
        && resolved_src
            .entry
            .path
            .as_deref()
            .is_some_and(|p| policy.has_hidden_descendants(p))
    {
        record_best_effort(
            inner,
            journal_entry(
                inner,
                operation,
                entry_label(&resolved_src.entry, &source),
                JournalOutcome::Denied,
            )
            .with_detail("folder contains restricted or hidden descendants"),
        );
        return Err(ToolError::not_found_or_denied());
    }

    let final_name = new_name.as_deref().unwrap_or(&resolved_src.entry.name);
    let dest_child_path = verify_child_write_target(
        inner,
        provider.as_ref(),
        &policy,
        &resolved_dest,
        final_name,
        operation,
        true,
    )
    .await?;

    let src_label = entry_label(&resolved_src.entry, &source);
    let dest_label = dest_child_path.unwrap_or_else(|| {
        format!(
            "{}/{}",
            entry_label(&resolved_dest.entry, &dest_parent),
            final_name
        )
    });

    record_fail_closed(
        inner,
        journal_entry(inner, operation, &src_label, JournalOutcome::Allowed)
            .with_destination(&dest_label),
    )?;

    let result = if operation == "move" {
        provider
            .move_entry(
                &resolved_src.effective_ref,
                &resolved_dest.effective_ref,
                new_name.as_deref(),
            )
            .await
    } else {
        provider
            .copy_entry(
                &resolved_src.effective_ref,
                &resolved_dest.effective_ref,
                new_name.as_deref(),
            )
            .await
    };

    let entry = result.map_err(|err| {
        let tool_err = ToolError::from_storage(err);
        record_best_effort(
            inner,
            journal_entry(inner, operation, &src_label, JournalOutcome::Error)
                .with_destination(&dest_label)
                .with_detail(tool_err.message()),
        );
        tool_err
    })?;

    inner.finish_json(&json!(entry))
}

// ---------------------------------------------------------------------------
// 9. rename_entry
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameEntryArgs {
    path: Option<String>,
    id: Option<String>,
    new_name: String,
}

pub(crate) async fn rename_entry(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: RenameEntryArgs = parse_args(args)?;
    let new_name = validate_entry_name(&args.new_name).map_err(ToolError::from_storage)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(inner, &policy, &target, "rename", AccessLevel::Write, false)?;

    let provider = get_provider(inner, "rename", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "rename",
        AccessLevel::Write,
        false,
    )
    .await?;

    let src_label = entry_label(&resolved.entry, &target);
    if resolved.entry.path.as_deref() == Some("/") {
        return Err(ToolError::new("cannot rename root folder"));
    }

    if resolved.entry.kind == EntryKind::Folder
        && resolved
            .entry
            .path
            .as_deref()
            .is_some_and(|p| policy.has_hidden_descendants(p))
    {
        record_best_effort(
            inner,
            journal_entry(inner, "rename", &src_label, JournalOutcome::Denied)
                .with_detail("folder contains restricted or hidden descendants"),
        );
        return Err(ToolError::not_found_or_denied());
    }

    if policy.is_denied_by_pattern(&new_name, None) {
        record_best_effort(
            inner,
            journal_entry(inner, "rename", &src_label, JournalOutcome::Denied)
                .with_destination(&new_name)
                .with_detail("destination name denied by deny_pattern mask"),
        );
        return Err(ToolError::not_found_or_denied());
    }

    let dest_label = if let Some(ref p) = resolved.entry.path
        && let Some((parent_path, _)) = split_parent(p).map_err(ToolError::from_storage)?
    {
        let sibling_path = join_path(&parent_path, &new_name).map_err(ToolError::from_storage)?;
        let parent_chain: Vec<&str> = resolved
            .id_chain
            .iter()
            .take(resolved.id_chain.len().saturating_sub(1))
            .map(String::as_str)
            .collect();
        let dest_grant =
            policy.effective_for_entry_ancestry(&new_name, Some(&sibling_path), &parent_chain);
        if !dest_grant.allows_level(AccessLevel::Write) {
            record_best_effort(
                inner,
                journal_entry(inner, "rename", &src_label, JournalOutcome::Denied)
                    .with_destination(&sibling_path)
                    .with_detail("destination name denied by policy"),
            );
            return Err(ToolError::not_found_or_denied());
        }
        sibling_path
    } else {
        new_name.clone()
    };

    record_fail_closed(
        inner,
        journal_entry(inner, "rename", &src_label, JournalOutcome::Allowed)
            .with_destination(&dest_label),
    )?;

    let renamed = provider
        .rename_entry(&resolved.effective_ref, &new_name)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "rename", &src_label, JournalOutcome::Error)
                    .with_destination(&dest_label)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!(renamed))
}

// ---------------------------------------------------------------------------
// 10. delete_entry
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteEntryArgs {
    path: Option<String>,
    id: Option<String>,
    confirm: Option<bool>,
}

pub(crate) async fn delete_entry(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: DeleteEntryArgs = parse_args(args)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;

    // Refuse without `confirm: true` BEFORE touching the provider.
    if args.confirm != Some(true) {
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "delete",
                target_label(&target),
                JournalOutcome::Denied,
            )
            .with_detail("missing confirm: true"),
        );
        return Err(ToolError::new(
            "deletion requires explicit confirmation: set `confirm: true`",
        ));
    }

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "delete",
        AccessLevel::Delete,
        false,
    )?;

    let provider = get_provider(inner, "delete", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "delete",
        AccessLevel::Delete,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.path.as_deref() == Some("/") {
        return Err(ToolError::new("cannot delete root folder"));
    }

    if resolved.entry.kind == EntryKind::Folder
        && resolved
            .entry
            .path
            .as_deref()
            .is_some_and(|p| policy.has_hidden_descendants(p))
    {
        record_best_effort(
            inner,
            journal_entry(inner, "delete", &target_str, JournalOutcome::Denied)
                .with_detail("cannot delete folder containing restricted or hidden descendants"),
        );
        return Err(ToolError::not_found_or_denied());
    }

    record_fail_closed(
        inner,
        journal_entry(inner, "delete", &target_str, JournalOutcome::Allowed),
    )?;

    provider
        .delete_entry(&resolved.effective_ref)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "delete", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!({
        "deleted": true,
        "target": target_str,
    }))
}

// ---------------------------------------------------------------------------
// 11. list_shares
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSharesArgs {
    path: Option<String>,
    id: Option<String>,
    jq: Option<String>,
}

pub(crate) async fn list_shares(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ListSharesArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "share_list",
        AccessLevel::List,
        true,
    )?;

    let provider = get_provider(inner, "share_list", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "share_list",
        AccessLevel::List,
        true,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    let shares = provider
        .list_shares(&resolved.effective_ref)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "share_list", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let blocks = inner
        .finish_json_with_jq(
            json!({
                "target": target_str,
                "shares": shares,
            }),
            jq_filter.as_ref(),
        )
        .await?;
    record_fail_closed(
        inner,
        journal_entry(inner, "share_list", &target_str, JournalOutcome::Allowed)
            .with_items(shares.len()),
    )?;
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// 12. create_share
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateShareArgs {
    path: Option<String>,
    id: Option<String>,
    expires_in_secs: Option<u64>,
}

pub(crate) async fn create_share(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: CreateShareArgs = parse_args(args)?;
    if args.expires_in_secs == Some(0) {
        return Err(ToolError::new("`expires_in_secs` must be greater than 0"));
    }
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "share_create",
        AccessLevel::List,
        true,
    )?;

    let provider = get_provider(inner, "share_create", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "share_create",
        AccessLevel::List,
        true,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    let mut entry = journal_entry(inner, "share_create", &target_str, JournalOutcome::Allowed);
    if let Some(secs) = args.expires_in_secs {
        entry = entry.with_detail(format!("expires_in_secs={secs}"));
    }
    record_fail_closed(inner, entry)?;

    let link = provider
        .create_share(&resolved.effective_ref, args.expires_in_secs)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "share_create", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!(link))
}

// ---------------------------------------------------------------------------
// 13. revoke_share
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeShareArgs {
    path: Option<String>,
    id: Option<String>,
    share_id: Option<String>,
}

pub(crate) async fn revoke_share(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: RevokeShareArgs = parse_args(args)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let share_id = args
        .share_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "share_revoke",
        AccessLevel::List,
        true,
    )?;

    let provider = get_provider(inner, "share_revoke", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "share_revoke",
        AccessLevel::List,
        true,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    let mut entry = journal_entry(inner, "share_revoke", &target_str, JournalOutcome::Allowed);
    if let Some(ref sid) = share_id {
        entry = entry.with_detail(format!("share_id={sid}"));
    }
    record_fail_closed(inner, entry)?;

    provider
        .revoke_share(&resolved.effective_ref, share_id.as_deref())
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "share_revoke", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!({
        "revoked": true,
        "target": target_str,
        "share_id": share_id,
    }))
}

// ---------------------------------------------------------------------------
// 14. compute_hash
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeHashArgs {
    path: Option<String>,
    id: Option<String>,
    #[serde(default)]
    force_stream: bool,
}

pub(crate) async fn compute_hash(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ComputeHashArgs = parse_args(args)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let required_level = if inner.config.allow_hash_on_meta {
        AccessLevel::Meta
    } else {
        AccessLevel::Read
    };
    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "compute_hash",
        required_level,
        false,
    )?;

    let provider = get_provider(inner, "compute_hash", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "compute_hash",
        required_level,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.kind != EntryKind::File {
        let err = ToolError::new("cannot compute hash of a folder or virtual document");
        record_best_effort(
            inner,
            journal_entry(inner, "compute_hash", &target_str, JournalOutcome::Error)
                .with_detail(err.message()),
        );
        return Err(err);
    }

    if !args.force_stream
        && let Some(sha256) = resolved.entry.hashes.sha256.clone()
    {
        let response = json!({
            "path": resolved.entry.path,
            "id": resolved.entry.id,
            "sha256": sha256,
            "source": "native",
            "bytes": resolved.entry.size,
        });
        let blocks = inner.finish_json(&response)?;
        let mut entry = journal_entry(inner, "compute_hash", &target_str, JournalOutcome::Allowed)
            .with_detail("source=native");
        if let Some(size) = resolved.entry.size {
            entry = entry.with_bytes(size);
        }
        record_fail_closed(inner, entry)?;
        return Ok(blocks);
    }

    let max_hash = inner.max_hash_bytes();
    if let Some(size) = resolved.entry.size
        && size > max_hash
    {
        let err = ToolError::new(format!(
            "file size ({size} bytes) exceeds maximum hash limit of {max_hash} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(inner, "compute_hash", &target_str, JournalOutcome::Error)
                .with_bytes(size)
                .with_detail("exceeds max_hash_bytes"),
        );
        return Err(err);
    }

    let streamed = provider
        .stream_sha256(&resolved.effective_ref, max_hash)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "compute_hash", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let response = json!({
        "path": resolved.entry.path,
        "id": resolved.entry.id,
        "sha256": streamed.sha256,
        "source": "streamed",
        "bytes": streamed.bytes,
    });
    let blocks = inner.finish_json(&response)?;
    record_fail_closed(
        inner,
        journal_entry(inner, "compute_hash", &target_str, JournalOutcome::Allowed)
            .with_bytes(streamed.bytes)
            .with_detail("source=streamed"),
    )?;
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// 15. search_entries
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchEntriesArgs {
    query: String,
    path: Option<String>,
    id: Option<String>,
    max_results: Option<usize>,
    max_depth: Option<usize>,
    jq: Option<String>,
}

pub(crate) async fn search_entries(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: SearchEntriesArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let query = args.query.trim().to_owned();
    if query.is_empty() {
        return Err(ToolError::new("search query is empty"));
    }
    let root = parse_target(args.path, args.id, "path", "id", true)?;
    let max_results = args
        .max_results
        .unwrap_or(DEFAULT_SEARCH_MAX_RESULTS)
        .clamp(1, MAX_SEARCH_RESULTS);
    let max_depth = args
        .max_depth
        .unwrap_or(DEFAULT_SEARCH_MAX_DEPTH)
        .min(MAX_SEARCH_DEPTH);

    let policy = inner.policy.load_policy();
    let target_str = target_label(&root);

    // Fast fail-closed exit when no entry under `root` can possibly be visible.
    let definitely_empty = match policy.mode {
        PolicyMode::AllDisk {
            level: AccessLevel::None,
            ..
        } => true,
        PolicyMode::Tree
            if policy
                .rules
                .iter()
                .all(|r| r.grant.level == AccessLevel::None) =>
        {
            true
        }
        PolicyMode::Tree if !policy.has_id_rules() => match &root {
            NodeRef::Path(p) => {
                policy.effective_for_path(p).level == AccessLevel::None
                    && !policy.is_transit_folder(p)
            }
            NodeRef::Id(_) => false,
        },
        _ => false,
    };

    if definitely_empty {
        let blocks = inner
            .finish_json_with_jq(
                json!({ "query": query, "entries": Vec::<Entry>::new() }),
                jq_filter.as_ref(),
            )
            .await?;
        record_fail_closed(
            inner,
            journal_entry(inner, "search", &target_str, JournalOutcome::Allowed).with_items(0),
        )?;
        return Ok(blocks);
    }

    let provider = get_provider(inner, "search", &target_str).await?;

    // Resolve non-root path on IdBased providers; hide NotFound silently as empty results.
    let search_root = match &root {
        NodeRef::Path(p)
            if p != "/" && provider.capabilities().addressing == AddressingMode::IdBased =>
        {
            match provider.resolve_path(p).await {
                Ok(entry) => select_effective_ref(provider.as_ref(), &root, &entry),
                Err(StorageError::NotFound(_) | StorageError::Forbidden(_)) => {
                    let blocks = inner
                        .finish_json_with_jq(
                            json!({ "query": query, "entries": Vec::<Entry>::new() }),
                            jq_filter.as_ref(),
                        )
                        .await?;
                    record_fail_closed(
                        inner,
                        journal_entry(inner, "search", &target_str, JournalOutcome::Allowed)
                            .with_items(0),
                    )?;
                    return Ok(blocks);
                }
                Err(err) => {
                    let tool_err = ToolError::from_storage(err);
                    record_best_effort(
                        inner,
                        journal_entry(inner, "search", &target_str, JournalOutcome::Error)
                            .with_detail(tool_err.message()),
                    );
                    return Err(tool_err);
                }
            }
        }
        _ => root.clone(),
    };

    // Over-fetch moderately so hidden hits don't starve visible results.
    let fetch_limit = max_results.saturating_mul(2).clamp(max_results, 500);
    let raw_hits = match provider
        .search(&search_root, &query, fetch_limit, max_depth)
        .await
    {
        Ok(hits) => hits,
        Err(StorageError::NotFound(_) | StorageError::Forbidden(_)) => Vec::new(),
        Err(err) => {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "search", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            return Err(tool_err);
        }
    };

    let mut visible = Vec::new();
    for mut entry in raw_hits {
        let (grant, _) = effective_grant_for_entry(provider.as_ref(), &policy, &entry, None).await;
        if !grant.allows_level(AccessLevel::List) {
            continue;
        }
        if grant.level == AccessLevel::List {
            entry.size = None;
            entry.created_at = None;
            entry.modified_at = None;
            entry.mime_type = None;
            entry.hashes = FileHashes::default();
            entry.export_formats.clear();
        } else if entry.kind == EntryKind::Folder
            && should_scrub_folder_size(&policy, entry.path.as_deref())
        {
            entry.size = None;
        }
        visible.push(entry);
        if visible.len() >= max_results {
            break;
        }
    }

    let blocks = inner
        .finish_json_with_jq(
            json!({
                "query": query,
                "entries": visible,
            }),
            jq_filter.as_ref(),
        )
        .await?;
    record_fail_closed(
        inner,
        journal_entry(inner, "search", &target_str, JournalOutcome::Allowed)
            .with_items(visible.len()),
    )?;
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// 16. download_to_local
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadToLocalArgs {
    path: Option<String>,
    id: Option<String>,
    local_path: String,
    #[serde(default)]
    overwrite: bool,
    export_mime: Option<String>,
}

pub(crate) async fn download_to_local(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: DownloadToLocalArgs = parse_args(args)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;

    // Refuse immediately when local filesystem exchange is disabled (never touch provider).
    if inner.local_files.is_disabled() {
        let err = inner
            .local_files
            .resolve_download_target(&args.local_path, None, args.overwrite)
            .unwrap_err();
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "download_to_local",
                target_label(&target),
                JournalOutcome::Denied,
            )
            .with_detail(err.message()),
        );
        return Err(err);
    }

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "download_to_local",
        AccessLevel::Read,
        false,
    )?;

    let provider = get_provider(inner, "download_to_local", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "download_to_local",
        AccessLevel::Read,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.kind == EntryKind::Folder {
        let err = ToolError::new("cannot download a folder; specify a file or virtual document");
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "download_to_local",
                &target_str,
                JournalOutcome::Error,
            )
            .with_detail(err.message()),
        );
        return Err(err);
    }

    // Validate local destination path BEFORE downloading content from cloud.
    let dest = inner
        .local_files
        .resolve_download_target(&args.local_path, Some(&resolved.entry.name), args.overwrite)
        .inspect_err(|err| {
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    "download_to_local",
                    &target_str,
                    JournalOutcome::Denied,
                )
                .with_detail(err.message()),
            );
        })?;

    let max_read = inner.max_read_bytes();
    if let Some(size) = resolved.entry.size
        && size > max_read
    {
        let err = ToolError::new(format!(
            "file size ({size} bytes) exceeds maximum read limit of {max_read} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "download_to_local",
                &target_str,
                JournalOutcome::Error,
            )
            .with_bytes(size)
            .with_detail("exceeds max_read_bytes"),
        );
        return Err(err);
    }

    let read = provider
        .read_content(
            &resolved.effective_ref,
            max_read,
            args.export_mime.as_deref(),
        )
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    "download_to_local",
                    &target_str,
                    JournalOutcome::Error,
                )
                .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let byte_len = read.bytes.len() as u64;
    if byte_len > max_read {
        let err = ToolError::new(format!(
            "content size ({byte_len} bytes) exceeds maximum read limit of {max_read} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(
                inner,
                "download_to_local",
                &target_str,
                JournalOutcome::Error,
            )
            .with_bytes(byte_len)
            .with_detail("exceeds max_read_bytes"),
        );
        return Err(err);
    }

    let saved_to = display_path(&dest);
    let effective_mime = read
        .mime_type
        .clone()
        .or_else(|| resolved.entry.mime_type.clone());

    // Fail-closed before writing to the local filesystem.
    record_fail_closed(
        inner,
        journal_entry(
            inner,
            "download_to_local",
            &target_str,
            JournalOutcome::Allowed,
        )
        .with_destination(&saved_to)
        .with_bytes(byte_len),
    )?;

    LocalFilePolicy::write_file(&dest, &read.bytes, args.overwrite)
        .await
        .inspect_err(|err| {
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    "download_to_local",
                    &target_str,
                    JournalOutcome::Error,
                )
                .with_destination(&saved_to)
                .with_detail(err.message()),
            );
        })?;

    inner.finish_json(&json!({
        "saved_to": saved_to,
        "bytes": byte_len,
        "mime_type": effective_mime,
        "exported_as": read.exported_as,
    }))
}

// ---------------------------------------------------------------------------
// 17. upload_from_local
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadFromLocalArgs {
    local_path: String,
    parent_path: Option<String>,
    parent_id: Option<String>,
    name: Option<String>,
    content_type: Option<String>,
    #[serde(default)]
    overwrite: bool,
}

pub(crate) async fn upload_from_local(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: UploadFromLocalArgs = parse_args(args)?;
    let parent = parse_target(
        args.parent_path,
        args.parent_id,
        "parent_path",
        "parent_id",
        false,
    )?;

    let src = inner
        .local_files
        .resolve_upload_source(&args.local_path)
        .inspect_err(|err| {
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    "upload_from_local",
                    &args.local_path,
                    JournalOutcome::Denied,
                )
                .with_detail(err.message()),
            );
        })?;

    let raw_name = match args.name {
        Some(n) => n,
        None => src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ToolError::new("cannot determine file name from `local_path`"))?
            .to_owned(),
    };
    let name = validate_entry_name(&raw_name).map_err(ToolError::from_storage)?;

    let policy = inner.policy.load_policy();
    if policy.is_denied_by_pattern(&name, None) {
        record_best_effort(
            inner,
            journal_entry(inner, "upload_from_local", &name, JournalOutcome::Denied)
                .with_detail("target name denied by deny_pattern mask"),
        );
        return Err(ToolError::not_found_or_denied());
    }
    precheck_policy_without_provider(
        inner,
        &policy,
        &parent,
        "upload_from_local",
        AccessLevel::Write,
        false,
    )?;

    let bytes = LocalFilePolicy::read_file_limited(&src, inner.max_write_bytes()).await?;
    let byte_len = bytes.len() as u64;

    let provider = get_provider(inner, "upload_from_local", &target_label(&parent)).await?;
    let resolved_parent = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &parent,
        "upload_from_local",
        AccessLevel::Write,
        false,
    )
    .await?;

    if resolved_parent.entry.kind != EntryKind::Folder {
        return Err(ToolError::new("parent is not a folder"));
    }

    let child_path = verify_child_write_target(
        inner,
        provider.as_ref(),
        &policy,
        &resolved_parent,
        &name,
        "upload_from_local",
        args.overwrite,
    )
    .await?;
    let src_shown = display_path(&src);
    let journal_dest = child_path
        .unwrap_or_else(|| format!("{}/{}", entry_label(&resolved_parent.entry, &parent), name));

    record_fail_closed(
        inner,
        journal_entry(
            inner,
            "upload_from_local",
            &src_shown,
            JournalOutcome::Allowed,
        )
        .with_destination(&journal_dest)
        .with_bytes(byte_len)
        .with_detail(format!("overwrite={}", args.overwrite)),
    )?;

    let written = provider
        .write_content(
            &resolved_parent.effective_ref,
            &name,
            &bytes,
            args.content_type.as_deref(),
            args.overwrite,
        )
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(
                    inner,
                    "upload_from_local",
                    &src_shown,
                    JournalOutcome::Error,
                )
                .with_destination(&journal_dest)
                .with_bytes(byte_len)
                .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    inner.finish_json(&json!(written))
}

// ---------------------------------------------------------------------------
// 18-20. list_trash, restore_trash, purge_trash
// ---------------------------------------------------------------------------

fn trash_entry_grant(policy: &Policy, entry: &TrashEntry) -> NodeGrant {
    if policy.is_denied_by_pattern(&entry.name, entry.original_path.as_deref()) {
        return NodeGrant::NONE;
    }
    match policy.mode {
        PolicyMode::AllDisk { level, share } => NodeGrant::new(level, share),
        PolicyMode::Tree => match entry.original_path.as_deref() {
            Some(orig) => policy.effective_for_path(orig),
            None => NodeGrant::NONE,
        },
    }
}

async fn find_trash_entry(
    provider: &dyn StorageProvider,
    trash_id: &str,
) -> Result<Option<TrashEntry>, StorageError> {
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_FILTER_PAGES {
        let page = provider
            .list_trash(cursor.as_deref(), MAX_TRASH_LIMIT)
            .await?;
        if let Some(found) = page.entries.into_iter().find(|e| e.id == trash_id) {
            return Ok(Some(found));
        }
        match page.next_cursor {
            Some(next) if !next.is_empty() => cursor = Some(next),
            _ => break,
        }
    }
    Ok(None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListTrashArgs {
    cursor: Option<String>,
    limit: Option<usize>,
    jq: Option<String>,
}

pub(crate) async fn list_trash(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ListTrashArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let limit = args
        .limit
        .unwrap_or(DEFAULT_TRASH_LIMIT)
        .clamp(1, MAX_TRASH_LIMIT);
    let policy = inner.policy.load_policy();

    let scope = "trash".to_owned();
    let mut provider_cursor = match args.cursor.as_deref() {
        Some(tok) => Some(inner.cursors.decode(tok, &scope)?.provider_cursor),
        None => None,
    };

    let provider = get_provider(inner, "list_trash", "trash").await?;

    let mut visible = Vec::new();
    let mut pages_fetched = 0usize;
    let mut next_provider_cursor = None;

    while visible.len() < limit && pages_fetched < MAX_FILTER_PAGES {
        pages_fetched += 1;
        let remaining = limit - visible.len();
        let page = provider
            .list_trash(provider_cursor.as_deref(), remaining)
            .await
            .map_err(|err| {
                let tool_err = ToolError::from_storage(err);
                record_best_effort(
                    inner,
                    journal_entry(inner, "list_trash", "trash", JournalOutcome::Error)
                        .with_detail(tool_err.message()),
                );
                tool_err
            })?;

        for entry in page.entries {
            let grant = trash_entry_grant(&policy, &entry);
            if grant.allows_level(AccessLevel::List) {
                visible.push(entry);
            }
        }

        next_provider_cursor = page.next_cursor;
        if next_provider_cursor.is_none() {
            break;
        }
        provider_cursor = next_provider_cursor.clone();
    }

    let signed_cursor = match next_provider_cursor {
        Some(pc) => Some(inner.cursors.encode(&CursorPayload {
            scope,
            provider_cursor: pc,
        })?),
        None => None,
    };

    let mut response = json!({ "entries": visible });
    if let Some(c) = signed_cursor {
        response["next_cursor"] = json!(c);
    }
    let blocks = inner
        .finish_json_with_jq(response, jq_filter.as_ref())
        .await?;
    record_fail_closed(
        inner,
        journal_entry(inner, "list_trash", "trash", JournalOutcome::Allowed)
            .with_items(visible.len()),
    )?;
    Ok(blocks)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreTrashArgs {
    trash_id: String,
    expected_path: Option<String>,
}

pub(crate) async fn restore_trash(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: RestoreTrashArgs = parse_args(args)?;
    let trash_id = validate_opaque_id(&args.trash_id, "trash_id")?;
    let expected_path = match args.expected_path {
        Some(p) => Some(normalize_path(&p).map_err(ToolError::from_storage)?),
        None => None,
    };

    let policy = inner.policy.load_policy();
    let provider = get_provider(inner, "restore_trash", &trash_id).await?;

    let entry = find_trash_entry(provider.as_ref(), &trash_id)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "restore_trash", &trash_id, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let Some(entry) = entry else {
        record_best_effort(
            inner,
            journal_entry(inner, "restore_trash", &trash_id, JournalOutcome::Denied)
                .with_detail("trash entry not found"),
        );
        return Err(ToolError::not_found_or_denied());
    };

    let target_str = entry
        .original_path
        .clone()
        .unwrap_or_else(|| format!("trash:{trash_id}"));

    if let Some(ref expected) = expected_path {
        let actual_norm = entry
            .original_path
            .as_deref()
            .and_then(|p| normalize_path(p).ok());
        if actual_norm.as_deref() != Some(expected.as_str()) {
            record_best_effort(
                inner,
                journal_entry(inner, "restore_trash", &target_str, JournalOutcome::Denied)
                    .with_detail("expected_path mismatch"),
            );
            return Err(ToolError::not_found_or_denied());
        }
    }

    let grant = trash_entry_grant(&policy, &entry);
    if !grant.allows_level(AccessLevel::Write) {
        record_best_effort(
            inner,
            journal_entry(inner, "restore_trash", &target_str, JournalOutcome::Denied)
                .with_detail(format!("denied by policy (effective={})", grant.level)),
        );
        return Err(ToolError::not_found_or_denied());
    }

    record_fail_closed(
        inner,
        journal_entry(inner, "restore_trash", &target_str, JournalOutcome::Allowed)
            .with_detail(format!("trash_id={trash_id}")),
    )?;

    let restored = provider.restore_trash(&trash_id).await.map_err(|err| {
        let tool_err = ToolError::from_storage(err);
        record_best_effort(
            inner,
            journal_entry(inner, "restore_trash", &target_str, JournalOutcome::Error)
                .with_detail(tool_err.message()),
        );
        tool_err
    })?;

    inner.finish_json(&json!(restored))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurgeTrashArgs {
    trash_id: String,
    confirm: Option<bool>,
}

pub(crate) async fn purge_trash(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: PurgeTrashArgs = parse_args(args)?;
    let trash_id = validate_opaque_id(&args.trash_id, "trash_id")?;

    // Refuse without `confirm: true` BEFORE touching the provider.
    if args.confirm != Some(true) {
        record_best_effort(
            inner,
            journal_entry(inner, "purge_trash", &trash_id, JournalOutcome::Denied)
                .with_detail("missing confirm: true"),
        );
        return Err(ToolError::new(
            "permanently purging trash requires explicit confirmation: set `confirm: true`",
        ));
    }

    let policy = inner.policy.load_policy();
    let provider = get_provider(inner, "purge_trash", &trash_id).await?;

    let entry = find_trash_entry(provider.as_ref(), &trash_id)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "purge_trash", &trash_id, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let Some(entry) = entry else {
        record_best_effort(
            inner,
            journal_entry(inner, "purge_trash", &trash_id, JournalOutcome::Denied)
                .with_detail("trash entry not found"),
        );
        return Err(ToolError::not_found_or_denied());
    };

    let target_str = entry
        .original_path
        .clone()
        .unwrap_or_else(|| format!("trash:{trash_id}"));
    let grant = trash_entry_grant(&policy, &entry);
    if !grant.allows_level(AccessLevel::Delete) {
        record_best_effort(
            inner,
            journal_entry(inner, "purge_trash", &target_str, JournalOutcome::Denied)
                .with_detail(format!("denied by policy (effective={})", grant.level)),
        );
        return Err(ToolError::not_found_or_denied());
    }

    record_fail_closed(
        inner,
        journal_entry(inner, "purge_trash", &target_str, JournalOutcome::Allowed)
            .with_detail(format!("trash_id={trash_id}")),
    )?;

    provider.purge_trash(&trash_id).await.map_err(|err| {
        let tool_err = ToolError::from_storage(err);
        record_best_effort(
            inner,
            journal_entry(inner, "purge_trash", &target_str, JournalOutcome::Error)
                .with_detail(tool_err.message()),
        );
        tool_err
    })?;

    inner.finish_json(&json!({
        "purged": true,
        "trash_id": trash_id,
        "target": target_str,
    }))
}

// ---------------------------------------------------------------------------
// 21-22. list_versions, read_version
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListVersionsArgs {
    path: Option<String>,
    id: Option<String>,
    limit: Option<usize>,
    jq: Option<String>,
}

pub(crate) async fn list_versions(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ListVersionsArgs = parse_args(args)?;
    let jq_filter = parse_optional_jq(args.jq)?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;
    let limit = args
        .limit
        .unwrap_or(DEFAULT_VERSIONS_LIMIT)
        .clamp(1, MAX_VERSIONS_LIMIT);

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "list_versions",
        AccessLevel::Meta,
        false,
    )?;

    let provider = get_provider(inner, "list_versions", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "list_versions",
        AccessLevel::Meta,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.kind == EntryKind::Folder {
        let err = ToolError::new("folders do not have file version history");
        record_best_effort(
            inner,
            journal_entry(inner, "list_versions", &target_str, JournalOutcome::Error)
                .with_detail(err.message()),
        );
        return Err(err);
    }

    let versions = provider
        .list_versions(&resolved.effective_ref, limit)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "list_versions", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let blocks = inner
        .finish_json_with_jq(
            json!({
                "target": target_str,
                "versions": versions,
            }),
            jq_filter.as_ref(),
        )
        .await?;
    record_fail_closed(
        inner,
        journal_entry(inner, "list_versions", &target_str, JournalOutcome::Allowed)
            .with_items(versions.len()),
    )?;
    Ok(blocks)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadVersionArgs {
    path: Option<String>,
    id: Option<String>,
    version_id: String,
    encoding: Option<String>,
}

pub(crate) async fn read_version(
    inner: &Inner,
    args: JsonObject,
) -> Result<Vec<ContentBlock>, ToolError> {
    let args: ReadVersionArgs = parse_args(args)?;
    let version_id = validate_opaque_id(&args.version_id, "version_id")?;
    let target = parse_target(args.path, args.id, "path", "id", false)?;

    let policy = inner.policy.load_policy();
    precheck_policy_without_provider(
        inner,
        &policy,
        &target,
        "read_version",
        AccessLevel::Read,
        false,
    )?;

    let provider = get_provider(inner, "read_version", &target_label(&target)).await?;
    let resolved = resolve_and_authorize(
        inner,
        provider.as_ref(),
        &policy,
        &target,
        "read_version",
        AccessLevel::Read,
        false,
    )
    .await?;

    let target_str = entry_label(&resolved.entry, &target);
    if resolved.entry.kind == EntryKind::Folder {
        let err = ToolError::new("cannot read version content of a folder");
        record_best_effort(
            inner,
            journal_entry(inner, "read_version", &target_str, JournalOutcome::Error)
                .with_detail(err.message()),
        );
        return Err(err);
    }

    let max_read = inner.max_read_bytes();
    let read = provider
        .read_version(&resolved.effective_ref, &version_id, max_read)
        .await
        .map_err(|err| {
            let tool_err = ToolError::from_storage(err);
            record_best_effort(
                inner,
                journal_entry(inner, "read_version", &target_str, JournalOutcome::Error)
                    .with_detail(tool_err.message()),
            );
            tool_err
        })?;

    let byte_len = read.bytes.len() as u64;
    if byte_len > max_read {
        let err = ToolError::new(format!(
            "content size ({byte_len} bytes) exceeds maximum read limit of {max_read} bytes"
        ));
        record_best_effort(
            inner,
            journal_entry(inner, "read_version", &target_str, JournalOutcome::Error)
                .with_bytes(byte_len)
                .with_detail("exceeds max_read_bytes"),
        );
        return Err(err);
    }

    let blocks = format_read_content(
        inner,
        &resolved.entry,
        read,
        args.encoding.as_deref(),
        Some(&version_id),
    )?;

    record_fail_closed(
        inner,
        journal_entry(inner, "read_version", &target_str, JournalOutcome::Allowed)
            .with_bytes(byte_len)
            .with_detail(format!("version_id={version_id}")),
    )?;
    Ok(blocks)
}
