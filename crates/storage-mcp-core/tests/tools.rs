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
    assert_eq!(tools.len(), 13);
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
