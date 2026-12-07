use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rmcp::ServerHandler;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde_json::{Value, json};
use storage_api::mock::MockStorageProvider;
use storage_api::{ProviderKind, StorageError, StorageProvider};
use storage_mcp_core::{
    AccessLevel, CursorCodec, Journal, JournalOutcome, MemoryJournal, MemoryPolicySource,
    NOT_FOUND_OR_ACCESSIBLE, NodeGrant, NodeRule, Policy, ProviderSource, ServerConfig,
    StorageServer,
};

struct CountingProviderSource {
    provider: Arc<dyn StorageProvider>,
    calls: AtomicUsize,
}

impl CountingProviderSource {
    fn new(provider: Arc<dyn StorageProvider>) -> Self {
        Self {
            provider,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ProviderSource for CountingProviderSource {
    async fn provider(&self) -> Result<Arc<dyn StorageProvider>, StorageError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::clone(&self.provider))
    }
}

fn obj(v: Value) -> JsonObject {
    v.as_object().cloned().expect("expected JSON object")
}

fn first_text(res: &CallToolResult) -> &str {
    res.content
        .first()
        .and_then(|b| b.as_text())
        .map(|t| t.text.as_str())
        .expect("expected text content block")
}

fn parse_ok_json(res: &CallToolResult) -> Value {
    assert_ne!(
        res.is_error,
        Some(true),
        "unexpected error: {:?}",
        res.content
    );
    serde_json::from_str(first_text(res)).expect("valid JSON response")
}

fn assert_is_error(res: &CallToolResult) -> &str {
    assert_eq!(
        res.is_error,
        Some(true),
        "expected tool error, got: {:?}",
        res.content
    );
    first_text(res)
}

fn make_server(
    kind: ProviderKind,
    policy: Policy,
    config: ServerConfig,
) -> (
    StorageServer,
    Arc<MockStorageProvider>,
    Arc<CountingProviderSource>,
    Arc<MemoryPolicySource>,
    Arc<MemoryJournal>,
) {
    let mock = Arc::new(MockStorageProvider::new(kind));
    let source = Arc::new(CountingProviderSource::new(
        Arc::clone(&mock) as Arc<dyn StorageProvider>
    ));
    let policy_source = Arc::new(MemoryPolicySource::new(policy));
    let journal = Arc::new(MemoryJournal::new());
    let server = StorageServer::with_cursor_codec(
        config,
        Arc::clone(&source) as Arc<dyn ProviderSource>,
        Arc::clone(&policy_source) as Arc<dyn storage_mcp_core::PolicySource>,
        Arc::clone(&journal) as Arc<dyn Journal>,
        CursorCodec::from_key([7u8; 32]),
    );
    (server, mock, source, policy_source, journal)
}

fn default_config() -> ServerConfig {
    ServerConfig {
        profile: "test-profile".into(),
        provider_label: "mock".into(),
        ..ServerConfig::default()
    }
}

#[tokio::test]
async fn initialize_and_tools_list_are_lazy_and_cloud_only() {
    let (server, _mock, source, _policy, _journal) = make_server(
        ProviderKind::YandexDisk,
        Policy::default(),
        default_config(),
    );

    let info = server.get_info();
    assert_eq!(info.server_info.name, "storage-mcp");
    assert!(info.instructions.as_deref().unwrap().contains("Cloud-only"));

    let tools = server.tools();
    assert_eq!(tools.len(), 22);
    assert_eq!(
        source.call_count(),
        0,
        "provider must not be called on initialize/tools"
    );

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    for expected in [
        "list_entries",
        "get_size",
        "get_metadata",
        "read_file",
        "create_folder",
        "write_file",
        "move_entry",
        "copy_entry",
        "rename_entry",
        "delete_entry",
        "list_shares",
        "create_share",
        "revoke_share",
        "compute_hash",
        "search_entries",
        "download_to_local",
        "upload_from_local",
        "list_trash",
        "restore_trash",
        "purge_trash",
        "list_versions",
        "read_version",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    assert!(
        server
            .call("nonexistent_tool", obj(json!({})))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn transit_folders_hide_siblings_and_list_only_basic_fields() {
    let policy = Policy::tree(vec![
        NodeRule::path(
            "/Work/Projects/Alpha",
            NodeGrant::new(AccessLevel::List, false),
        ),
        NodeRule::path("/Work/Projects/Alpha/Hidden", NodeGrant::NONE),
    ]);
    let (server, mock, source, _policy_src, journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/Personal");
    mock.add_file("/Personal/bank.txt", b"secret", "text/plain");
    mock.add_folder("/Work");
    mock.add_folder("/Work/HR");
    mock.add_folder("/Work/Projects");
    mock.add_folder("/Work/Projects/Beta");
    mock.add_folder("/Work/Projects/Alpha");
    mock.add_file(
        "/Work/Projects/Alpha/readme.md",
        b"# Hello",
        "text/markdown",
    );
    mock.add_folder("/Work/Projects/Alpha/Hidden");
    mock.add_file(
        "/Work/Projects/Alpha/Hidden/key.pem",
        b"private",
        "text/plain",
    );

    // Transit folder `/` synthesizes ONLY `Work`, never touches provider!
    let res = server.call("list_entries", obj(json!({}))).await.unwrap();
    let v = parse_ok_json(&res);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "Work");
    assert_eq!(entries[0]["kind"], "folder");
    assert_eq!(entries[0]["path"], "/Work");
    assert_eq!(source.call_count(), 0);

    // Transit folder `/Work` synthesizes ONLY `Projects` (never reveals `HR`).
    let res = server
        .call("list_entries", obj(json!({ "path": "/Work" })))
        .await
        .unwrap();
    let v = parse_ok_json(&res);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "Projects");

    // Granted folder `/Work/Projects/Alpha` hides `Hidden` and returns ONLY {name, kind, id, path, size}.
    let res = server
        .call(
            "list_entries",
            obj(json!({ "path": "/Work/Projects/Alpha" })),
        )
        .await
        .unwrap();
    let v = parse_ok_json(&res);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let item = entries[0].as_object().unwrap();
    assert_eq!(item["name"], "readme.md");
    assert_eq!(item["size"], 7);
    assert!(!item.contains_key("hashes"));
    assert!(!item.contains_key("mime_type"));
    assert!(!item.contains_key("created_at"));
    assert!(!item.contains_key("modified_at"));
    assert!(!item.contains_key("export_formats"));

    // Denied and missing folders return the exact same neutral error.
    let denied = server
        .call("list_entries", obj(json!({ "path": "/Personal" })))
        .await
        .unwrap();
    let missing = server
        .call("list_entries", obj(json!({ "path": "/DoesNotExist" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied), NOT_FOUND_OR_ACCESSIBLE);
    assert_eq!(assert_is_error(&missing), NOT_FOUND_OR_ACCESSIBLE);

    // Journal recorded all calls.
    let logs = journal.entries();
    assert_eq!(logs.len(), 5);
    assert_eq!(logs[0].operation, "list");
    assert_eq!(logs[3].outcome, JournalOutcome::Denied);
}

#[tokio::test]
async fn list_entries_signed_cursor_pagination_and_scope_validation() {
    let policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::List, false)),
        NodeRule::path("/Other", NodeGrant::new(AccessLevel::List, false)),
    ]);
    let (server, mock, _src, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/Work");
    mock.add_folder("/Other");
    mock.add_file("/Work/a.txt", b"a", "text/plain");
    mock.add_file("/Work/b.txt", b"bb", "text/plain");
    mock.add_file("/Work/c.txt", b"ccc", "text/plain");

    let page1 = parse_ok_json(
        &server
            .call("list_entries", obj(json!({ "path": "/Work", "limit": 2 })))
            .await
            .unwrap(),
    );
    assert_eq!(page1["entries"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().unwrap().to_owned();

    // Valid next page
    let page2 = parse_ok_json(
        &server
            .call(
                "list_entries",
                obj(json!({ "path": "/Work", "limit": 2, "cursor": cursor })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(page2["entries"].as_array().unwrap().len(), 1);
    assert_eq!(page2["entries"][0]["name"], "c.txt");
    assert!(page2.get("next_cursor").is_none());

    // Replaying cursor on another folder fails
    let cross = server
        .call(
            "list_entries",
            obj(json!({ "path": "/Other", "cursor": cursor })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&cross).contains("cursor"));

    // Tampered cursor fails
    let tampered = server
        .call(
            "list_entries",
            obj(json!({ "path": "/Work", "cursor": "tampered.token" })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&tampered).contains("cursor"));
}

#[tokio::test]
async fn get_size_skips_hidden_subtrees_and_respects_scan_cap() {
    let policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::List, false)),
        NodeRule::path("/Work/Secret", NodeGrant::NONE),
    ]);
    let mut cfg = default_config();
    cfg.max_size_scan_entries = 100;
    let (server, mock, _src, _pol, _journal) =
        make_server(ProviderKind::OneDrivePersonal, policy.clone(), cfg);

    mock.add_folder("/Work");
    mock.add_file("/Work/a.bin", &[0u8; 100], "application/octet-stream");
    mock.add_folder("/Work/Sub");
    mock.add_file("/Work/Sub/b.bin", &[0u8; 250], "application/octet-stream");
    mock.add_folder("/Work/Secret");
    mock.add_file(
        "/Work/Secret/huge.bin",
        &[0u8; 9999],
        "application/octet-stream",
    );

    // Folder size excludes hidden subtree completely!
    let v = parse_ok_json(
        &server
            .call("get_size", obj(json!({ "path": "/Work" })))
            .await
            .unwrap(),
    );
    assert_eq!(v["total_bytes"], 350);
    assert_eq!(v["files"], 2);
    assert_eq!(v["folders"], 1);
    assert_eq!(v["truncated"], false);

    // File size works
    let fv = parse_ok_json(
        &server
            .call("get_size", obj(json!({ "path": "/Work/a.bin" })))
            .await
            .unwrap(),
    );
    assert_eq!(fv["total_bytes"], 100);
    assert_eq!(fv["files"], 1);

    // Transit folder `/` is NOT granted `List` -> denied
    let root_err = server
        .call("get_size", obj(json!({ "path": "/" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&root_err), NOT_FOUND_OR_ACCESSIBLE);

    // Scan cap sets `truncated: true`
    let mut small_cfg = default_config();
    small_cfg.max_size_scan_entries = 2;
    let (capped_server, capped_mock, _, _, _) =
        make_server(ProviderKind::YandexDisk, policy, small_cfg);
    capped_mock.add_folder("/Work");
    capped_mock.add_file("/Work/1.txt", b"111", "text/plain");
    capped_mock.add_file("/Work/2.txt", b"222", "text/plain");
    capped_mock.add_file("/Work/3.txt", b"333", "text/plain");
    let capped = parse_ok_json(
        &capped_server
            .call("get_size", obj(json!({ "path": "/Work" })))
            .await
            .unwrap(),
    );
    assert_eq!(capped["truncated"], true);
}

#[tokio::test]
async fn access_level_progression_meta_read_and_virtual_docs_and_images() {
    let (server, mock, _src, policy_src, journal) = make_server(
        ProviderKind::GoogleDrive,
        Policy::tree(vec![NodeRule::path(
            "/Docs",
            NodeGrant::new(AccessLevel::List, false),
        )]),
        default_config(),
    );

    mock.add_folder("/Docs");
    mock.add_file("/Docs/hello.txt", b"hello world", "text/plain");
    mock.add_file("/Docs/logo.png", &[0x89, 0x50, 0x4E, 0x47], "image/png");
    mock.add_file(
        "/Docs/bin.dat",
        &[0x00, 0xFF, 0xFE, 0x01],
        "application/octet-stream",
    );
    mock.add_virtual_doc("/Docs/Spec", "# Architecture\nDetails");

    // At List: get_metadata and read_file denied
    assert_eq!(
        assert_is_error(
            &server
                .call("get_metadata", obj(json!({ "path": "/Docs/hello.txt" })))
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // Live policy reload -> Meta
    policy_src.set_policy(Policy::tree(vec![NodeRule::path(
        "/Docs",
        NodeGrant::new(AccessLevel::Meta, false),
    )]));
    let meta = parse_ok_json(
        &server
            .call("get_metadata", obj(json!({ "path": "/Docs/hello.txt" })))
            .await
            .unwrap(),
    );
    assert!(meta["hashes"]["sha256"].as_str().unwrap().len() == 64);
    assert_eq!(meta["mime_type"], "text/plain");
    assert_eq!(meta["capabilities"]["supports_virtual_docs"], true);

    // Still denied for read_file at Meta
    assert_eq!(
        assert_is_error(
            &server
                .call("read_file", obj(json!({ "path": "/Docs/hello.txt" })))
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // Live policy reload -> Read
    policy_src.set_policy(Policy::tree(vec![NodeRule::path(
        "/Docs",
        NodeGrant::new(AccessLevel::Read, false),
    )]));

    // UTF-8 auto read
    let txt = parse_ok_json(
        &server
            .call("read_file", obj(json!({ "path": "/Docs/hello.txt" })))
            .await
            .unwrap(),
    );
    assert_eq!(txt["content"], "hello world");
    assert_eq!(txt["encoding"], "utf8");

    // Image auto read -> returns text metadata + MCP image content block
    let img_res = server
        .call("read_file", obj(json!({ "path": "/Docs/logo.png" })))
        .await
        .unwrap();
    assert_ne!(img_res.is_error, Some(true));
    assert_eq!(img_res.content.len(), 2);
    match &img_res.content[1] {
        ContentBlock::Image(img) => {
            assert_eq!(img.mime_type, "image/png");
            assert_eq!(img.data, BASE64_STANDARD.encode([0x89u8, 0x50, 0x4E, 0x47]));
        }
        other => panic!("expected image block, got {other:?}"),
    }

    // Raw binary auto read rejected with helpful hint, base64 succeeds
    let bin_err = server
        .call("read_file", obj(json!({ "path": "/Docs/bin.dat" })))
        .await
        .unwrap();
    assert!(assert_is_error(&bin_err).contains("base64"));

    let bin_b64 = parse_ok_json(
        &server
            .call(
                "read_file",
                obj(json!({ "path": "/Docs/bin.dat", "encoding": "base64" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        bin_b64["content"],
        BASE64_STANDARD.encode([0x00u8, 0xFF, 0xFE, 0x01])
    );

    // Virtual cloud doc export
    let doc = parse_ok_json(
        &server
            .call(
                "read_file",
                obj(json!({ "path": "/Docs/Spec", "export_mime": "text/plain" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(doc["content"], "# Architecture\nDetails");
    assert_eq!(doc["exported_as"], "text/plain");

    // Journal NEVER stores file content!
    for entry in journal.entries() {
        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(!serialized.contains("hello world"));
        assert!(!serialized.contains("# Architecture"));
    }

    // Fail-closed journal: when journal write fails, file content is NOT returned!
    journal.set_failure(Some("journal unavailable".into()));
    let fail_res = server
        .call("read_file", obj(json!({ "path": "/Docs/hello.txt" })))
        .await
        .unwrap();
    let msg = assert_is_error(&fail_res);
    assert!(msg.contains("journal"));
    assert!(!msg.contains("hello world"));
}

#[tokio::test]
async fn write_mkdir_rename_and_fail_closed_mutations() {
    let policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/Work/Protected", NodeGrant::new(AccessLevel::Read, false)),
    ]);
    let mut cfg = default_config();
    cfg.max_write_bytes = Some(16);
    let (server, mock, _src, _pol, journal) = make_server(ProviderKind::YandexDisk, policy, cfg);

    mock.add_folder("/Work");
    mock.add_folder("/Work/Protected");

    // create_folder works under /Work
    let folder = parse_ok_json(
        &server
            .call(
                "create_folder",
                obj(json!({ "parent_path": "/Work", "name": "NewDir" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(folder["path"], "/Work/NewDir");

    // write_file UTF-8 & overwrite gate
    let created = parse_ok_json(
        &server
            .call(
                "write_file",
                obj(json!({
                    "parent_path": "/Work/NewDir",
                    "name": "note.txt",
                    "content": "hello",
                    "content_type": "text/plain"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(created["size"], 5);

    // Overwrite false fails on existing file
    let dup = server
        .call(
            "write_file",
            obj(json!({
                "parent_path": "/Work/NewDir",
                "name": "note.txt",
                "content": "new",
                "overwrite": false
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&dup).contains("already exists"));

    // Overwrite true succeeds with base64
    let updated = parse_ok_json(
        &server
            .call(
                "write_file",
                obj(json!({
                    "parent_path": "/Work/NewDir",
                    "name": "note.txt",
                    "content": BASE64_STANDARD.encode(b"updated!"),
                    "encoding": "base64",
                    "overwrite": true
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(updated["size"], 8);

    // Enforces max_write_bytes
    let too_big = server
        .call(
            "write_file",
            obj(json!({
                "parent_path": "/Work/NewDir",
                "name": "big.txt",
                "content": "01234567890123456789"
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&too_big).contains("maximum write limit"));

    // Cannot create/write inside Read-only Protected child
    let denied_child = server
        .call(
            "write_file",
            obj(json!({
                "parent_path": "/Work/Protected",
                "name": "x.txt",
                "content": "no"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_child), NOT_FOUND_OR_ACCESSIBLE);

    // Rename works
    let renamed = parse_ok_json(
        &server
            .call(
                "rename_entry",
                obj(json!({ "path": "/Work/NewDir/note.txt", "new_name": "renamed.txt" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(renamed["path"], "/Work/NewDir/renamed.txt");

    // Fail-closed mutation: when journal fails, write_file does NOT touch provider!
    journal.set_failure(Some("journal broken".into()));
    let blocked = server
        .call(
            "write_file",
            obj(json!({
                "parent_path": "/Work/NewDir",
                "name": "should_not_exist.txt",
                "content": "nope"
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&blocked).contains("journal"));
    assert!(
        mock.get_metadata(&storage_api::NodeRef::Path(
            "/Work/NewDir/should_not_exist.txt".into()
        ))
        .await
        .is_err()
    );
}

#[tokio::test]
async fn move_and_copy_enforce_cross_boundary_and_hidden_descendant_rules() {
    let policy = Policy::tree(vec![
        NodeRule::path("/ReadOnly", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::path("/MetaOnly", NodeGrant::new(AccessLevel::Meta, false)),
        NodeRule::path("/Writable", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path(
            "/Writable/WithHidden",
            NodeGrant::new(AccessLevel::Write, false),
        ),
        NodeRule::path("/Writable/WithHidden/Secret", NodeGrant::NONE),
    ]);
    let (server, mock, _src, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/ReadOnly");
    mock.add_file("/ReadOnly/a.txt", b"alpha", "text/plain");
    mock.add_folder("/MetaOnly");
    mock.add_file("/MetaOnly/m.txt", b"meta", "text/plain");
    mock.add_folder("/Writable");
    mock.add_file("/Writable/w.txt", b"write", "text/plain");
    mock.add_folder("/Writable/Sub");
    mock.add_folder("/Writable/WithHidden");
    mock.add_folder("/Writable/WithHidden/Secret");
    mock.add_file(
        "/Writable/WithHidden/Secret/s.txt",
        b"top-secret",
        "text/plain",
    );

    // move ReadOnly -> Writable is DENIED (source needs Write!)
    let bad_move = server
        .call(
            "move_entry",
            obj(json!({
                "path": "/ReadOnly/a.txt",
                "dest_parent_path": "/Writable"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&bad_move), NOT_FOUND_OR_ACCESSIBLE);

    // move Writable -> ReadOnly is DENIED (dest needs Write!)
    let bad_move2 = server
        .call(
            "move_entry",
            obj(json!({
                "path": "/Writable/w.txt",
                "dest_parent_path": "/ReadOnly"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&bad_move2), NOT_FOUND_OR_ACCESSIBLE);

    // copy ReadOnly -> Writable SUCCEEDS (source needs Read, dest needs Write!)
    let good_copy = parse_ok_json(
        &server
            .call(
                "copy_entry",
                obj(json!({
                    "path": "/ReadOnly/a.txt",
                    "dest_parent_path": "/Writable",
                    "new_name": "a_copy.txt"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(good_copy["path"], "/Writable/a_copy.txt");

    // copy MetaOnly -> Writable is DENIED (source needs Read!)
    let bad_copy = server
        .call(
            "copy_entry",
            obj(json!({
                "path": "/MetaOnly/m.txt",
                "dest_parent_path": "/Writable"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&bad_copy), NOT_FOUND_OR_ACCESSIBLE);

    // move Writable -> Writable/Sub SUCCEEDS
    let good_move = parse_ok_json(
        &server
            .call(
                "move_entry",
                obj(json!({
                    "path": "/Writable/w.txt",
                    "dest_parent_path": "/Writable/Sub"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(good_move["path"], "/Writable/Sub/w.txt");

    // move or copy folder containing hidden descendants is DENIED!
    let escape_move = server
        .call(
            "move_entry",
            obj(json!({
                "path": "/Writable/WithHidden",
                "dest_parent_path": "/Writable/Sub"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&escape_move), NOT_FOUND_OR_ACCESSIBLE);
}

#[tokio::test]
async fn delete_requires_confirm_true_and_delete_level() {
    let policy = Policy::tree(vec![
        NodeRule::path("/WriteOnly", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/Deletable", NodeGrant::new(AccessLevel::Delete, false)),
    ]);
    let (server, mock, source, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/WriteOnly");
    mock.add_file("/WriteOnly/keep.txt", b"keep", "text/plain");
    mock.add_folder("/Deletable");
    mock.add_file("/Deletable/trash.txt", b"bye", "text/plain");

    // Refuses without confirm: true BEFORE calling provider!
    let no_confirm = server
        .call(
            "delete_entry",
            obj(json!({ "path": "/Deletable/trash.txt", "confirm": false })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&no_confirm).contains("confirm: true"));
    assert_eq!(source.call_count(), 0);

    // Write level is NOT enough even with confirm: true
    let write_only = server
        .call(
            "delete_entry",
            obj(json!({ "path": "/WriteOnly/keep.txt", "confirm": true })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&write_only), NOT_FOUND_OR_ACCESSIBLE);

    // Delete level + confirm: true succeeds
    let deleted = parse_ok_json(
        &server
            .call(
                "delete_entry",
                obj(json!({ "path": "/Deletable/trash.txt", "confirm": true })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(deleted["deleted"], true);
    assert!(
        mock.get_metadata(&storage_api::NodeRef::Path("/Deletable/trash.txt".into()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn share_tools_enforce_orthogonal_share_permission() {
    let policy = Policy::tree(vec![
        NodeRule::path("/NoShare", NodeGrant::new(AccessLevel::Delete, false)),
        NodeRule::path("/Shareable", NodeGrant::new(AccessLevel::List, true)),
    ]);
    let (server, mock, _src, _pol, journal) =
        make_server(ProviderKind::S3, policy, default_config());

    mock.add_folder("/NoShare");
    mock.add_file("/NoShare/a.txt", b"a", "text/plain");
    mock.add_folder("/Shareable");
    mock.add_file("/Shareable/pub.txt", b"public", "text/plain");

    // Delete level WITHOUT share=true is DENIED for all share tools
    for tool in ["list_shares", "create_share", "revoke_share"] {
        let res = server
            .call(tool, obj(json!({ "path": "/NoShare/a.txt" })))
            .await
            .unwrap();
        assert_eq!(assert_is_error(&res), NOT_FOUND_OR_ACCESSIBLE);
    }

    // List level WITH share=true succeeds across create -> list -> revoke -> list
    let link = parse_ok_json(
        &server
            .call(
                "create_share",
                obj(json!({ "path": "/Shareable/pub.txt", "expires_in_secs": 3600 })),
            )
            .await
            .unwrap(),
    );
    let share_id = link["id"].as_str().unwrap().to_owned();
    assert_eq!(link["is_presigned"], true);

    let listed = parse_ok_json(
        &server
            .call("list_shares", obj(json!({ "path": "/Shareable/pub.txt" })))
            .await
            .unwrap(),
    );
    assert_eq!(listed["shares"].as_array().unwrap().len(), 1);

    let revoked = parse_ok_json(
        &server
            .call(
                "revoke_share",
                obj(json!({ "path": "/Shareable/pub.txt", "share_id": share_id })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(revoked["revoked"], true);

    let after = parse_ok_json(
        &server
            .call("list_shares", obj(json!({ "path": "/Shareable/pub.txt" })))
            .await
            .unwrap(),
    );
    assert!(after["shares"].as_array().unwrap().is_empty());

    let ops: Vec<String> = journal
        .entries()
        .into_iter()
        .filter(|e| e.outcome == JournalOutcome::Allowed)
        .map(|e| e.operation)
        .collect();
    assert_eq!(
        ops,
        vec!["share_create", "share_list", "share_revoke", "share_list"]
    );
}

#[tokio::test]
async fn ambiguous_path_filters_hidden_siblings_through_policy() {
    let (server, mock, _src, policy_src, _journal) = make_server(
        ProviderKind::GoogleDrive,
        Policy::default(),
        default_config(),
    );

    mock.add_folder("/Work");
    let visible_id_1 = mock.add_file("/Work/dup.txt", b"visible one", "text/plain");
    let hidden_id = mock.add_file("/Work/dup.txt", b"secret sibling", "text/plain");

    // Policy grants /Work Read, but explicitly hides `hidden_id`.
    policy_src.set_policy(Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::id(hidden_id.clone(), None, NodeGrant::NONE),
    ]));

    // Only one candidate is visible -> transparently resolves and reads `visible_id_1`!
    let res = parse_ok_json(
        &server
            .call("read_file", obj(json!({ "path": "/Work/dup.txt" })))
            .await
            .unwrap(),
    );
    assert_eq!(res["id"], visible_id_1);
    assert_eq!(res["content"], "visible one");

    // Add a second visible duplicate -> error mentions ONLY the two visible IDs, NEVER `hidden_id`!
    let visible_id_2 = mock.add_file("/Work/dup.txt", b"visible two", "text/plain");
    let ambig = server
        .call("read_file", obj(json!({ "path": "/Work/dup.txt" })))
        .await
        .unwrap();
    let msg = assert_is_error(&ambig);
    assert!(msg.contains("2 matching entries"));
    assert!(msg.contains(&visible_id_1));
    assert!(msg.contains(&visible_id_2));
    assert!(!msg.contains(&hidden_id));

    // Hide all remaining duplicates -> returns neutral "not found or not accessible"
    policy_src.set_policy(Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::id(visible_id_1, None, NodeGrant::NONE),
        NodeRule::id(visible_id_2, None, NodeGrant::NONE),
        NodeRule::id(hidden_id, None, NodeGrant::NONE),
    ]));
    let all_hidden = server
        .call("read_file", obj(json!({ "path": "/Work/dup.txt" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&all_hidden), NOT_FOUND_OR_ACCESSIBLE);
}

#[tokio::test]
async fn compute_hash_native_streamed_and_meta_gating() {
    let mut policy = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Meta, false),
    )]);
    policy.add_deny_pattern("*.kdbx").unwrap();

    // Default: allow_hash_on_meta = false -> Meta is denied!
    let (server, mock, _src, policy_src, journal) =
        make_server(ProviderKind::YandexDisk, policy.clone(), default_config());
    mock.add_folder("/Work");
    mock.add_file("/Work/data.txt", b"hello hash", "text/plain");
    mock.add_file("/Work/vault.kdbx", b"secret", "application/octet-stream");

    let denied_meta = server
        .call("compute_hash", obj(json!({ "path": "/Work/data.txt" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_meta), NOT_FOUND_OR_ACCESSIBLE);

    // Upgrade to Read -> native sha256 returned without streaming.
    let mut read_policy = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Read, false),
    )]);
    read_policy.add_deny_pattern("*.kdbx").unwrap();
    policy_src.set_policy(read_policy);

    let native = parse_ok_json(
        &server
            .call("compute_hash", obj(json!({ "path": "/Work/data.txt" })))
            .await
            .unwrap(),
    );
    assert_eq!(native["source"], "native");
    assert_eq!(native["bytes"], 10);
    let sha_native = native["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha_native.len(), 64);

    // force_stream: true streams and yields identical sha256, never returning file bytes.
    let streamed = parse_ok_json(
        &server
            .call(
                "compute_hash",
                obj(json!({ "path": "/Work/data.txt", "force_stream": true })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(streamed["source"], "streamed");
    assert_eq!(streamed["bytes"], 10);
    assert_eq!(streamed["sha256"], sha_native);
    assert!(streamed.get("content").is_none());

    // Deny pattern blocks compute_hash even under Read.
    let denied_mask = server
        .call("compute_hash", obj(json!({ "path": "/Work/vault.kdbx" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_mask), NOT_FOUND_OR_ACCESSIBLE);

    // Folder is rejected.
    let folder_err = server
        .call("compute_hash", obj(json!({ "path": "/Work" })))
        .await
        .unwrap();
    assert!(assert_is_error(&folder_err).contains("folder"));

    // With allow_hash_on_meta = true, Meta succeeds (while List is still denied).
    let mut meta_cfg = default_config();
    meta_cfg.allow_hash_on_meta = true;
    let (meta_server, meta_mock, _src2, meta_pol, _j2) =
        make_server(ProviderKind::YandexDisk, policy, meta_cfg);
    meta_mock.add_folder("/Work");
    meta_mock.add_file("/Work/data.txt", b"hello hash", "text/plain");

    let ok_meta = parse_ok_json(
        &meta_server
            .call(
                "compute_hash",
                obj(json!({ "path": "/Work/data.txt", "force_stream": true })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(ok_meta["source"], "streamed");
    assert_eq!(ok_meta["sha256"], sha_native);

    meta_pol.set_policy(Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::List, false),
    )]));
    let denied_list = meta_server
        .call("compute_hash", obj(json!({ "path": "/Work/data.txt" })))
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_list), NOT_FOUND_OR_ACCESSIBLE);

    assert!(
        journal
            .entries()
            .iter()
            .any(|e| e.operation == "compute_hash")
    );
}

#[tokio::test]
async fn search_entries_filters_policy_deny_patterns_and_strips_list_metadata() {
    let mut policy = Policy::tree(vec![
        NodeRule::path("/ListOnly", NodeGrant::new(AccessLevel::List, false)),
        NodeRule::path("/MetaOk", NodeGrant::new(AccessLevel::Meta, false)),
        NodeRule::path("/MetaOk/Hidden", NodeGrant::NONE),
    ]);
    policy.add_deny_pattern(".env*").unwrap();
    policy.add_deny_pattern("secrets").unwrap();

    let (server, mock, _src, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/ListOnly");
    mock.add_file("/ListOnly/report_q1.txt", b"list-report", "text/plain");
    mock.add_folder("/MetaOk");
    mock.add_file("/MetaOk/report_q2.txt", b"meta-report", "text/plain");
    mock.add_file("/MetaOk/.env.report", b"secret-env", "text/plain");
    mock.add_folder("/MetaOk/secrets");
    mock.add_file("/MetaOk/secrets/report_secret.txt", b"top", "text/plain");
    mock.add_folder("/MetaOk/Hidden");
    mock.add_file("/MetaOk/Hidden/report_hidden.txt", b"hidden", "text/plain");
    mock.add_folder("/Private");
    mock.add_file("/Private/report_private.txt", b"private", "text/plain");

    // Search from root `/` returns ONLY /ListOnly/report_q1.txt and /MetaOk/report_q2.txt.
    let res = parse_ok_json(
        &server
            .call("search_entries", obj(json!({ "query": "report" })))
            .await
            .unwrap(),
    );
    let entries = res["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "unexpected entries: {entries:?}");

    let list_entry = entries
        .iter()
        .find(|e| e["name"] == "report_q1.txt")
        .unwrap()
        .as_object()
        .unwrap();
    assert!(!list_entry.contains_key("size"));
    assert!(!list_entry.contains_key("created_at"));
    assert!(!list_entry.contains_key("modified_at"));
    assert!(!list_entry.contains_key("mime_type"));
    assert!(!list_entry.contains_key("hashes"));
    assert!(!list_entry.contains_key("export_formats"));

    let meta_entry = entries
        .iter()
        .find(|e| e["name"] == "report_q2.txt")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(meta_entry["size"], 11);
    assert_eq!(meta_entry["mime_type"], "text/plain");
    assert!(meta_entry.contains_key("hashes"));

    // Searching inside denied subtree /Private returns empty without leaking anything.
    let denied_root = parse_ok_json(
        &server
            .call(
                "search_entries",
                obj(json!({ "query": "report", "path": "/Private" })),
            )
            .await
            .unwrap(),
    );
    assert!(denied_root["entries"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn local_exchange_download_and_upload_enforce_allow_path_symlinks_and_policy() {
    let allowed = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();

    // 1. Disabled when allowed_dirs is empty -> fails BEFORE touching provider!
    let (disabled_server, _mock0, disabled_src, _pol0, _j0) = make_server(
        ProviderKind::YandexDisk,
        Policy::all_disk(AccessLevel::Write, false),
        default_config(),
    );
    let dl_disabled = disabled_server
        .call(
            "download_to_local",
            obj(json!({
                "path": "/Work/a.txt",
                "local_path": allowed.path().join("a.txt").to_str().unwrap()
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&dl_disabled).contains("storage-mcp ui"));
    assert_eq!(disabled_src.call_count(), 0);

    let ul_disabled = disabled_server
        .call(
            "upload_from_local",
            obj(json!({
                "local_path": allowed.path().join("a.txt").to_str().unwrap(),
                "parent_path": "/Work"
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&ul_disabled).contains("storage-mcp ui"));
    assert_eq!(disabled_src.call_count(), 0);

    // 2. Enabled with allowed_dirs = [allowed]
    let mut cfg = default_config();
    cfg.allowed_dirs = vec![allowed.path().to_path_buf()];
    let mut policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/MetaOnly", NodeGrant::new(AccessLevel::Meta, false)),
    ]);
    policy.add_deny_pattern(".env").unwrap();

    let (server, mock, _src, _pol, journal) = make_server(ProviderKind::YandexDisk, policy, cfg);
    mock.add_folder("/Work");
    mock.add_file("/Work/doc.txt", b"cloud-content", "text/plain");
    mock.add_file("/Work/.env", b"SECRET=1", "text/plain");
    mock.add_folder("/MetaOnly");
    mock.add_file("/MetaOnly/locked.txt", b"no-read", "text/plain");

    // Download into allowed directory using directory target (uses cloud basename).
    let dl = parse_ok_json(
        &server
            .call(
                "download_to_local",
                obj(json!({
                    "path": "/Work/doc.txt",
                    "local_path": allowed.path().to_str().unwrap()
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(dl["bytes"], 13);
    assert_eq!(dl["mime_type"], "text/plain");
    let downloaded_file = allowed.path().join("doc.txt");
    assert_eq!(std::fs::read(&downloaded_file).unwrap(), b"cloud-content");

    // Default overwrite=false refuses to overwrite existing local file.
    let no_ow = server
        .call(
            "download_to_local",
            obj(json!({
                "path": "/Work/doc.txt",
                "local_path": downloaded_file.to_str().unwrap()
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&no_ow).contains("already exists"));

    // overwrite=true succeeds.
    let ow = parse_ok_json(
        &server
            .call(
                "download_to_local",
                obj(json!({
                    "path": "/Work/doc.txt",
                    "local_path": downloaded_file.to_str().unwrap(),
                    "overwrite": true
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(ow["bytes"], 13);

    // Cloud Read policy & deny_patterns enforced on download_to_local.
    let denied_meta = server
        .call(
            "download_to_local",
            obj(json!({
                "path": "/MetaOnly/locked.txt",
                "local_path": allowed.path().join("locked.txt").to_str().unwrap()
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_meta), NOT_FOUND_OR_ACCESSIBLE);

    let denied_env = server
        .call(
            "download_to_local",
            obj(json!({
                "path": "/Work/.env",
                "local_path": allowed.path().join("env.txt").to_str().unwrap()
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&denied_env), NOT_FOUND_OR_ACCESSIBLE);

    // Outside allowed_dirs blocked for both download & upload.
    let outside_file = outside.path().join("outside.txt");
    std::fs::write(&outside_file, b"outside").unwrap();
    let dl_outside = server
        .call(
            "download_to_local",
            obj(json!({
                "path": "/Work/doc.txt",
                "local_path": outside.path().join("dl.txt").to_str().unwrap()
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&dl_outside).contains("outside the allowed"));

    let ul_outside = server
        .call(
            "upload_from_local",
            obj(json!({
                "local_path": outside_file.to_str().unwrap(),
                "parent_path": "/Work"
            })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&ul_outside).contains("outside the allowed"));

    // Symlink escape blocked for both download (even overwrite=true) and upload.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = allowed.path().join("link.txt");
        symlink(&outside_file, &escape_link).unwrap();

        let dl_sym = server
            .call(
                "download_to_local",
                obj(json!({
                    "path": "/Work/doc.txt",
                    "local_path": escape_link.to_str().unwrap(),
                    "overwrite": true
                })),
            )
            .await
            .unwrap();
        assert!(assert_is_error(&dl_sym).contains("symbolic link"));

        let ul_sym = server
            .call(
                "upload_from_local",
                obj(json!({
                    "local_path": escape_link.to_str().unwrap(),
                    "parent_path": "/Work"
                })),
            )
            .await
            .unwrap();
        assert!(assert_is_error(&ul_sym).contains("outside the allowed"));
    }

    // Valid upload_from_local succeeds and defaults cloud name to basename.
    let local_src = allowed.path().join("local_note.txt");
    std::fs::write(&local_src, b"from-local").unwrap();
    let uploaded = parse_ok_json(
        &server
            .call(
                "upload_from_local",
                obj(json!({
                    "local_path": local_src.to_str().unwrap(),
                    "parent_path": "/Work",
                    "content_type": "text/plain"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(uploaded["path"], "/Work/local_note.txt");
    assert_eq!(uploaded["size"], 10);

    // Upload targeting a deny_pattern name (`.env`) is denied!
    let ul_denied_mask = server
        .call(
            "upload_from_local",
            obj(json!({
                "local_path": local_src.to_str().unwrap(),
                "parent_path": "/Work",
                "name": ".env"
            })),
        )
        .await
        .unwrap();
    assert_eq!(assert_is_error(&ul_denied_mask), NOT_FOUND_OR_ACCESSIBLE);

    // Audit journal recorded both local exchange operations.
    let ops: Vec<String> = journal
        .entries()
        .into_iter()
        .filter(|e| e.outcome == JournalOutcome::Allowed)
        .map(|e| e.operation)
        .collect();
    assert!(ops.contains(&"download_to_local".to_owned()));
    assert!(ops.contains(&"upload_from_local".to_owned()));
}

#[tokio::test]
async fn trash_tools_enforce_fail_closed_policy_deny_patterns_and_confirm() {
    let mut policy = Policy::tree(vec![
        NodeRule::path("/WriteDir", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/DelDir", NodeGrant::new(AccessLevel::Delete, false)),
    ]);
    policy.add_deny_pattern(".env").unwrap();

    let (server, mock, source, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());

    mock.add_folder("/WriteDir");
    mock.add_folder("/DelDir");
    mock.add_folder("/Secret");

    let w_id = mock.add_file("/WriteDir/a.txt", b"aaa", "text/plain");
    let d_id = mock.add_file("/DelDir/b.txt", b"bbb", "text/plain");
    let env_id = mock.add_file("/DelDir/.env", b"SECRET", "text/plain");
    let s_id = mock.add_file("/Secret/hidden.txt", b"hid", "text/plain");

    // Seed trash via mock delete_entry directly.
    mock.delete_entry(&storage_api::NodeRef::Path("/WriteDir/a.txt".into()))
        .await
        .unwrap();
    mock.delete_entry(&storage_api::NodeRef::Path("/DelDir/b.txt".into()))
        .await
        .unwrap();
    mock.delete_entry(&storage_api::NodeRef::Path("/DelDir/.env".into()))
        .await
        .unwrap();
    mock.delete_entry(&storage_api::NodeRef::Path("/Secret/hidden.txt".into()))
        .await
        .unwrap();

    // list_trash hides /Secret/hidden.txt AND /DelDir/.env!
    let trash = parse_ok_json(&server.call("list_trash", obj(json!({}))).await.unwrap());
    let ids: Vec<&str> = trash["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&w_id.as_str()));
    assert!(ids.contains(&d_id.as_str()));
    assert!(!ids.contains(&env_id.as_str()));
    assert!(!ids.contains(&s_id.as_str()));

    // restore_trash denies hidden /Secret and .env entries, and mismatches expected_path.
    assert_eq!(
        assert_is_error(
            &server
                .call("restore_trash", obj(json!({ "trash_id": s_id })))
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );
    assert_eq!(
        assert_is_error(
            &server
                .call("restore_trash", obj(json!({ "trash_id": env_id })))
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );
    assert_eq!(
        assert_is_error(
            &server
                .call(
                    "restore_trash",
                    obj(json!({ "trash_id": w_id, "expected_path": "/DelDir/wrong.txt" }))
                )
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // restore_trash succeeds on WriteDir entry with matching expected_path.
    let restored = parse_ok_json(
        &server
            .call(
                "restore_trash",
                obj(json!({ "trash_id": w_id, "expected_path": "/WriteDir/a.txt" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(restored["path"], "/WriteDir/a.txt");

    // Delete /WriteDir/a.txt again to test purge_trash permission check.
    mock.delete_entry(&storage_api::NodeRef::Path("/WriteDir/a.txt".into()))
        .await
        .unwrap();

    // purge_trash refuses without confirm: true BEFORE calling provider!
    let calls_before = source.call_count();
    let no_confirm = server
        .call(
            "purge_trash",
            obj(json!({ "trash_id": d_id, "confirm": false })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&no_confirm).contains("confirm: true"));
    assert_eq!(source.call_count(), calls_before);

    // purge_trash denies Write-only entry even with confirm: true.
    assert_eq!(
        assert_is_error(
            &server
                .call(
                    "purge_trash",
                    obj(json!({ "trash_id": w_id, "confirm": true }))
                )
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // purge_trash denies .env even inside DelDir.
    assert_eq!(
        assert_is_error(
            &server
                .call(
                    "purge_trash",
                    obj(json!({ "trash_id": env_id, "confirm": true }))
                )
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // purge_trash succeeds on DelDir entry with confirm: true.
    let purged = parse_ok_json(
        &server
            .call(
                "purge_trash",
                obj(json!({ "trash_id": d_id, "confirm": true })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(purged["purged"], true);
}

#[tokio::test]
async fn version_tools_list_and_read_historical_versions_with_policy_gating() {
    let policy = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Write, false),
    )]);
    let (server, mock, _src, policy_src, _journal) =
        make_server(ProviderKind::YandexDisk, policy, default_config());
    mock.add_folder("/Work");

    // Write v1 then overwrite with v2 via write_file.
    parse_ok_json(
        &server
            .call(
                "write_file",
                obj(json!({
                    "parent_path": "/Work",
                    "name": "notes.txt",
                    "content": "version-one"
                })),
            )
            .await
            .unwrap(),
    );
    parse_ok_json(
        &server
            .call(
                "write_file",
                obj(json!({
                    "parent_path": "/Work",
                    "name": "notes.txt",
                    "content": "version-two",
                    "overwrite": true
                })),
            )
            .await
            .unwrap(),
    );

    // At List level: list_versions is denied.
    policy_src.set_policy(Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::List, false),
    )]));
    assert_eq!(
        assert_is_error(
            &server
                .call("list_versions", obj(json!({ "path": "/Work/notes.txt" })))
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // At Meta level: list_versions succeeds, read_version is denied.
    policy_src.set_policy(Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Meta, false),
    )]));
    let versions = parse_ok_json(
        &server
            .call("list_versions", obj(json!({ "path": "/Work/notes.txt" })))
            .await
            .unwrap(),
    );
    let list = versions["versions"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["version_id"], "latest");
    assert_eq!(list[0]["is_latest"], true);
    assert_eq!(list[1]["version_id"], "v1");
    assert_eq!(list[1]["is_latest"], false);

    assert_eq!(
        assert_is_error(
            &server
                .call(
                    "read_version",
                    obj(json!({ "path": "/Work/notes.txt", "version_id": "v1" }))
                )
                .await
                .unwrap()
        ),
        NOT_FOUND_OR_ACCESSIBLE
    );

    // At Read level: read_version returns historical v1 content and supports base64.
    policy_src.set_policy(Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Read, false),
    )]));
    let v1 = parse_ok_json(
        &server
            .call(
                "read_version",
                obj(json!({
                    "path": "/Work/notes.txt",
                    "version_id": "v1",
                    "encoding": "auto"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(v1["content"], "version-one");
    assert_eq!(v1["version_id"], "v1");

    let latest_b64 = parse_ok_json(
        &server
            .call(
                "read_version",
                obj(json!({
                    "path": "/Work/notes.txt",
                    "version_id": "latest",
                    "encoding": "base64"
                })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        latest_b64["content"],
        BASE64_STANDARD.encode(b"version-two")
    );
}

#[tokio::test]
async fn jq_filtering_validates_before_provider_filters_responses_and_truncates() {
    let mut policy = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Meta, true),
    )]);
    policy.add_deny_pattern(".env").unwrap();

    let mut cfg = default_config();
    cfg.max_response_bytes = Some(4096);
    let (server, mock, source, _pol, _journal) =
        make_server(ProviderKind::YandexDisk, policy.clone(), cfg);

    mock.add_folder("/Work");
    mock.add_file("/Work/a.txt", b"1", "text/plain");
    mock.add_file("/Work/b.txt", b"22", "text/plain");
    mock.add_file("/Work/.env", b"SECRET", "text/plain");

    // 1. Invalid syntax and disallowed `env` are rejected BEFORE calling provider!
    let bad_syn = server
        .call(
            "list_entries",
            obj(json!({ "path": "/Work", "jq": ".entries |" })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&bad_syn).contains("syntax error"));
    assert_eq!(source.call_count(), 0);

    let bad_env = server
        .call(
            "get_metadata",
            obj(json!({ "path": "/Work/a.txt", "jq": "env" })),
        )
        .await
        .unwrap();
    assert!(assert_is_error(&bad_env).contains("undefined filter `env/0`"));
    assert_eq!(source.call_count(), 0);

    // 2. Valid jq filter on list_entries sees ONLY policy-allowed entries (never .env).
    let filtered_list = parse_ok_json(
        &server
            .call(
                "list_entries",
                obj(json!({ "path": "/Work", "jq": "[.entries[].name]" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(filtered_list, json!(["a.txt", "b.txt"]));

    // 3. Valid jq filter on get_metadata and search_entries.
    let filtered_meta = parse_ok_json(
        &server
            .call(
                "get_metadata",
                obj(json!({ "path": "/Work/b.txt", "jq": "{name, size}" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(filtered_meta, json!({"name": "b.txt", "size": 2}));

    let filtered_search = parse_ok_json(
        &server
            .call(
                "search_entries",
                obj(json!({ "query": "txt", "jq": ".entries | length" })),
            )
            .await
            .unwrap(),
    );
    assert_eq!(filtered_search, json!(2));

    // 4. Truncation when jq output exceeds max_response_bytes.
    let mut tiny_cfg = default_config();
    tiny_cfg.max_response_bytes = Some(24);
    let (tiny_server, tiny_mock, _s2, _p2, _j2) =
        make_server(ProviderKind::YandexDisk, policy, tiny_cfg);
    tiny_mock.add_folder("/Work");
    tiny_mock.add_file("/Work/a.txt", b"1", "text/plain");
    let trunc_res = tiny_server
        .call(
            "list_entries",
            obj(json!({ "path": "/Work", "jq": "range(1000)" })),
        )
        .await
        .unwrap();
    assert_ne!(trunc_res.is_error, Some(true));
    let txt = first_text(&trunc_res);
    assert!(txt.contains("truncated"), "expected truncation note: {txt}");
}
