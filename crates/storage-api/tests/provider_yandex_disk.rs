//! Wiremock integration tests for `YandexDiskProvider`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use storage_api::providers::yandex_disk::YandexDiskProvider;
use storage_api::{
    AddressingMode, EntryKind, NodeRef, ProviderKind, StorageError, StorageProvider,
};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

const TEST_TOKEN: &str = "y0_secret_test_token_987654";

struct NoAuthorizationHeader;

impl Match for NoAuthorizationHeader {
    fn matches(&self, request: &Request) -> bool {
        !request.headers.contains_key("authorization")
    }
}

async fn setup() -> (MockServer, YandexDiskProvider) {
    let server = MockServer::start().await;
    let base = format!("{}/v1/disk", server.uri());
    let provider = YandexDiskProvider::new_for_test(&base, TEST_TOKEN).unwrap();
    (server, provider)
}

#[tokio::test]
async fn check_connection_returns_quota_and_user_label() {
    let (server, provider) = setup().await;
    assert_eq!(provider.kind(), ProviderKind::YandexDisk);
    let caps = provider.capabilities();
    assert_eq!(caps.addressing, AddressingMode::PathBased);
    assert!(caps.supports_share);
    assert!(!caps.share_is_presigned);
    assert!(!caps.supports_virtual_docs);
    assert_eq!(caps.native_hashes, vec!["md5", "sha256"]);

    Mock::given(method("GET"))
        .and(path("/v1/disk"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "used_space": 1_048_576,
            "total_space": 10_737_418_240u64,
            "user": {
                "display_name": "Ivan Petrov",
                "login": "ipetrov"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::YandexDisk);
    assert_eq!(info.account_label.as_deref(), Some("Ivan Petrov"));
    assert_eq!(info.used_bytes, Some(1_048_576));
    assert_eq!(info.total_bytes, Some(10_737_418_240));
}

#[tokio::test]
async fn list_children_paginates_and_normalizes_paths_and_hashes() {
    let (server, provider) = setup().await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/"))
        .and(query_param("limit", "2"))
        .and(query_param("offset", "0"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "disk",
            "path": "disk:/",
            "type": "dir",
            "_embedded": {
                "total": 3,
                "offset": 0,
                "limit": 2,
                "items": [
                    {
                        "name": "Work",
                        "path": "disk:/Work",
                        "type": "dir",
                        "resource_id": "res-dir-1",
                        "created": "2026-01-01T10:00:00+00:00",
                        "modified": "2026-01-02T10:00:00+00:00"
                    },
                    {
                        "name": "report.pdf",
                        "path": "disk:/report.pdf",
                        "type": "file",
                        "resource_id": "res-file-1",
                        "size": 4096,
                        "mime_type": "application/pdf",
                        "md5": "d41d8cd98f00b204e9800998ecf8427e",
                        "sha256": "e3b0c44298fc1c149afbf4c8996fb924",
                        "created": "2026-01-03T10:00:00+00:00",
                        "modified": "2026-01-04T10:00:00+00:00"
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/"))
        .and(query_param("limit", "2"))
        .and(query_param("offset", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "disk",
            "path": "disk:/",
            "type": "dir",
            "_embedded": {
                "total": 3,
                "offset": 2,
                "limit": 2,
                "items": [
                    {
                        "name": "notes.txt",
                        "path": "disk:/notes.txt",
                        "type": "file",
                        "resource_id": "res-file-2",
                        "size": 12
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    let page1 = provider
        .list_children(&NodeRef::root_path(), None, 2)
        .await
        .unwrap();
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.next_cursor.as_deref(), Some("2"));

    assert_eq!(page1.entries[0].kind, EntryKind::Folder);
    assert_eq!(page1.entries[0].path.as_deref(), Some("/Work"));
    assert_eq!(page1.entries[0].id.as_deref(), Some("res-dir-1"));

    assert_eq!(page1.entries[1].kind, EntryKind::File);
    assert_eq!(page1.entries[1].path.as_deref(), Some("/report.pdf"));
    assert_eq!(page1.entries[1].size, Some(4096));
    assert_eq!(
        page1.entries[1].hashes.md5.as_deref(),
        Some("d41d8cd98f00b204e9800998ecf8427e")
    );
    assert_eq!(
        page1.entries[1].hashes.sha256.as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb924")
    );

    let page2 = provider
        .list_children(&NodeRef::root_path(), page1.next_cursor.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].name, "notes.txt");
    assert_eq!(page2.next_cursor, None);
}

#[tokio::test]
async fn get_metadata_supports_root_path_and_rejects_id_ref() {
    let (server, provider) = setup().await;
    let provider = provider.with_root_path("/Projects").unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Projects/docs/spec.md"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "spec.md",
            "path": "disk:/Projects/docs/spec.md",
            "type": "file",
            "resource_id": "res-spec",
            "size": 512,
            "mime_type": "text/markdown",
            "md5": "abc123",
            "sha256": "def456"
        })))
        .mount(&server)
        .await;

    let entry = provider
        .get_metadata(&NodeRef::path("/docs/spec.md").unwrap())
        .await
        .unwrap();
    assert_eq!(entry.path.as_deref(), Some("/docs/spec.md"));
    assert_eq!(entry.id.as_deref(), Some("res-spec"));
    assert_eq!(entry.hashes.md5.as_deref(), Some("abc123"));
    assert_eq!(entry.hashes.sha256.as_deref(), Some("def456"));

    let err = provider
        .get_metadata(&NodeRef::id("res-spec").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Unsupported(_)));
}

#[tokio::test]
async fn read_content_follows_href_without_auth_enforces_limit_and_redacts_query() {
    let (server, provider) = setup().await;
    let signed_href = format!(
        "{}/dl/file?sig=secret_sig_999&tknv=temp_secret_val",
        server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources/download"))
        .and(query_param("path", "/hello.txt"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": signed_href,
            "method": "GET",
            "templated": false
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/dl/file"))
        .and(NoAuthorizationHeader)
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain; charset=utf-8")
                .set_body_bytes(b"hello yandex disk!".to_vec()),
        )
        .mount(&server)
        .await;

    let content = provider
        .read_content(&NodeRef::path("/hello.txt").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(content.bytes, b"hello yandex disk!");
    assert_eq!(content.mime_type.as_deref(), Some("text/plain"));
    assert_eq!(content.exported_as, None);

    // Exceeds max_bytes -> StorageError::TooLarge
    let too_large = provider
        .read_content(&NodeRef::path("/hello.txt").unwrap(), 5, None)
        .await
        .unwrap_err();
    assert!(matches!(too_large, StorageError::TooLarge { limit: 5, .. }));

    // Failing download redacts all signed query parameters from the href
    let broken_href = format!(
        "{}/dl/broken?sig=do_not_leak_sig&custom_key=do_not_leak_val",
        server.uri()
    );
    Mock::given(method("GET"))
        .and(path("/v1/disk/resources/download"))
        .and(query_param("path", "/broken.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": broken_href,
            "method": "GET",
            "templated": false
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/broken"))
        .and(NoAuthorizationHeader)
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(&server)
        .await;

    let err = provider
        .read_content(&NodeRef::path("/broken.txt").unwrap(), 1024, None)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("do_not_leak_sig"), "leaked sig in: {msg}");
    assert!(!msg.contains("do_not_leak_val"), "leaked param in: {msg}");
}

#[tokio::test]
async fn create_folder_and_write_content_roundtrip() {
    let (server, provider) = setup().await;

    // create_folder
    Mock::given(method("PUT"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Docs"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=%2FDocs", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Docs"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "Docs",
            "path": "disk:/Docs",
            "type": "dir",
            "resource_id": "dir-docs"
        })))
        .mount(&server)
        .await;

    let folder = provider
        .create_folder(&NodeRef::root_path(), "Docs")
        .await
        .unwrap();
    assert_eq!(folder.kind, EntryKind::Folder);
    assert_eq!(folder.path.as_deref(), Some("/Docs"));

    // write_content
    let upload_href = format!("{}/upload/put?ticket=secret_ticket", server.uri());
    Mock::given(method("GET"))
        .and(path("/v1/disk/resources/upload"))
        .and(query_param("path", "/Docs/readme.md"))
        .and(query_param("overwrite", "true"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": upload_href,
            "method": "PUT",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/upload/put"))
        .and(NoAuthorizationHeader)
        .and(header("content-type", "text/markdown"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Docs/readme.md"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "readme.md",
            "path": "disk:/Docs/readme.md",
            "type": "file",
            "resource_id": "file-readme",
            "size": 7,
            "mime_type": "text/markdown",
            "sha256": "deadbeef"
        })))
        .mount(&server)
        .await;

    let written = provider
        .write_content(
            &NodeRef::path("/Docs").unwrap(),
            "readme.md",
            b"# Hello",
            Some("text/markdown"),
            true,
        )
        .await
        .unwrap();
    assert_eq!(written.path.as_deref(), Some("/Docs/readme.md"));
    assert_eq!(written.size, Some(7));
    assert_eq!(written.hashes.sha256.as_deref(), Some("deadbeef"));
}

#[tokio::test]
async fn move_copy_rename_delete_handle_202_operation_polling() {
    let (server, provider) = setup().await;

    // Move returns HTTP 202 and polls operation twice: in-progress -> success
    let op_move_href = format!("{}/v1/disk/operations/op-move-1", server.uri());
    Mock::given(method("POST"))
        .and(path("/v1/disk/resources/move"))
        .and(query_param("from", "/a.txt"))
        .and(query_param("path", "/Archive/b.txt"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "href": op_move_href,
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    let move_polls = Arc::new(AtomicUsize::new(0));
    let move_polls_clone = move_polls.clone();
    Mock::given(method("GET"))
        .and(path("/v1/disk/operations/op-move-1"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(move |_req: &Request| {
            let n = move_polls_clone.fetch_add(1, Ordering::SeqCst);
            let status = if n == 0 { "in-progress" } else { "success" };
            ResponseTemplate::new(200).set_body_json(json!({ "status": status }))
        })
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Archive/b.txt"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b.txt",
            "path": "disk:/Archive/b.txt",
            "type": "file",
            "size": 10
        })))
        .mount(&server)
        .await;

    let moved = provider
        .move_entry(
            &NodeRef::path("/a.txt").unwrap(),
            &NodeRef::path("/Archive").unwrap(),
            Some("b.txt"),
        )
        .await
        .unwrap();
    assert_eq!(moved.path.as_deref(), Some("/Archive/b.txt"));
    assert_eq!(move_polls.load(Ordering::SeqCst), 2);

    // Copy returns HTTP 201 immediately
    Mock::given(method("POST"))
        .and(path("/v1/disk/resources/copy"))
        .and(query_param("from", "/Archive/b.txt"))
        .and(query_param("path", "/Backup/b.txt"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=%2FBackup%2Fb.txt", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Backup/b.txt"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b.txt",
            "path": "disk:/Backup/b.txt",
            "type": "file",
            "size": 10
        })))
        .mount(&server)
        .await;

    let copied = provider
        .copy_entry(
            &NodeRef::path("/Archive/b.txt").unwrap(),
            &NodeRef::path("/Backup").unwrap(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(copied.path.as_deref(), Some("/Backup/b.txt"));

    // Rename delegates to /resources/move within the same parent
    Mock::given(method("POST"))
        .and(path("/v1/disk/resources/move"))
        .and(query_param("from", "/Backup/b.txt"))
        .and(query_param("path", "/Backup/c.txt"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=%2FBackup%2Fc.txt", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Backup/c.txt"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "c.txt",
            "path": "disk:/Backup/c.txt",
            "type": "file",
            "size": 10
        })))
        .mount(&server)
        .await;

    let renamed = provider
        .rename_entry(&NodeRef::path("/Backup/b.txt").unwrap(), "c.txt")
        .await
        .unwrap();
    assert_eq!(renamed.path.as_deref(), Some("/Backup/c.txt"));
    assert_eq!(renamed.name, "c.txt");

    // Delete returns 202 and polls until success
    let op_del_href = format!("{}/v1/disk/operations/op-del-1", server.uri());
    Mock::given(method("DELETE"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Backup/c.txt"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "href": op_del_href,
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/operations/op-del-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "success" })))
        .expect(1)
        .mount(&server)
        .await;

    provider
        .delete_entry(&NodeRef::path("/Backup/c.txt").unwrap())
        .await
        .unwrap();

    // Failed async operation returns StorageError::Provider
    let op_fail_href = format!("{}/v1/disk/operations/op-fail-1", server.uri());
    Mock::given(method("DELETE"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/bad.txt"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "href": op_fail_href,
            "method": "GET",
            "templated": false
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/disk/operations/op-fail-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "failed" })))
        .mount(&server)
        .await;

    let fail_err = provider
        .delete_entry(&NodeRef::path("/bad.txt").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(fail_err, StorageError::Provider(_)));
}

#[tokio::test]
async fn sharing_list_create_and_revoke() {
    let (server, provider) = setup().await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/private.pdf"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "private.pdf",
            "path": "disk:/private.pdf",
            "type": "file"
        })))
        .mount(&server)
        .await;

    let empty = provider
        .list_shares(&NodeRef::path("/private.pdf").unwrap())
        .await
        .unwrap();
    assert!(empty.is_empty());

    Mock::given(method("PUT"))
        .and(path("/v1/disk/resources/publish"))
        .and(query_param("path", "/shared.pdf"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=%2Fshared.pdf", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/shared.pdf"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shared.pdf",
            "path": "disk:/shared.pdf",
            "type": "file",
            "public_url": "https://yadi.sk/i/abc123XYZ",
            "public_key": "pub-key-1"
        })))
        .mount(&server)
        .await;

    let link = provider
        .create_share(&NodeRef::path("/shared.pdf").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(link.url, "https://yadi.sk/i/abc123XYZ");
    assert_eq!(link.id.as_deref(), Some("pub-key-1"));
    assert_eq!(link.role, "reader");
    assert!(!link.is_presigned);

    let listed = provider
        .list_shares(&NodeRef::path("/shared.pdf").unwrap())
        .await
        .unwrap();
    assert_eq!(listed, vec![link]);

    Mock::given(method("PUT"))
        .and(path("/v1/disk/resources/unpublish"))
        .and(query_param("path", "/shared.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=%2Fshared.pdf", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    provider
        .revoke_share(&NodeRef::path("/shared.pdf").unwrap(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn maps_yandex_error_codes_and_redacts_secrets() {
    let (server, provider) = setup().await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": "DiskNotFoundError",
            "description": "Resource not found."
        })))
        .mount(&server)
        .await;
    assert!(matches!(
        provider
            .get_metadata(&NodeRef::path("/missing").unwrap())
            .await
            .unwrap_err(),
        StorageError::NotFound(_)
    ));

    Mock::given(method("PUT"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/existing"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "DiskPathAlreadyExistsError",
            "description": "Already exists."
        })))
        .mount(&server)
        .await;
    assert!(matches!(
        provider
            .create_folder(&NodeRef::root_path(), "existing")
            .await
            .unwrap_err(),
        StorageError::AlreadyExists(_)
    ));

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources/upload"))
        .and(query_param("path", "/huge.bin"))
        .respond_with(ResponseTemplate::new(507).set_body_json(json!({
            "error": "DiskResourceUploadLimitExceededError",
            "description": "Quota exceeded."
        })))
        .mount(&server)
        .await;
    assert!(matches!(
        provider
            .write_content(&NodeRef::root_path(), "huge.bin", b"x", None, true)
            .await
            .unwrap_err(),
        StorageError::QuotaExceeded(_)
    ));

    Mock::given(method("GET"))
        .and(path("/v1/disk"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "UnauthorizedError",
            "description": format!("Bad token OAuth {TEST_TOKEN}")
        })))
        .mount(&server)
        .await;
    let err = provider.check_connection().await.unwrap_err();
    assert!(matches!(err, StorageError::Unauthorized(_)));
    assert!(!err.to_string().contains(TEST_TOKEN));

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/throttled"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "45")
                .set_body_json(json!({
                    "error": "TooManyRequestsError",
                    "description": "Too many requests"
                })),
        )
        .mount(&server)
        .await;
    let rate_err = provider
        .get_metadata(&NodeRef::path("/throttled").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        rate_err,
        StorageError::RateLimited {
            retry_after_secs: Some(45),
            ..
        }
    ));
}

#[tokio::test]
async fn stream_sha256_streams_without_auth_and_enforces_limit() {
    let (server, provider) = setup().await;
    let payload = b"hello yandex stream";
    // SHA-256("hello yandex stream") computed offline
    let expected_sha256 = {
        use sha2::{Digest as _, Sha256};
        hex::encode(Sha256::digest(payload))
    };

    let signed_href = format!("{}/dl/hash-file?sig=secret_hash_sig", server.uri());
    Mock::given(method("GET"))
        .and(path("/v1/disk/resources/download"))
        .and(query_param("path", "/archive.bin"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "href": signed_href,
            "method": "GET",
            "templated": false
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/dl/hash-file"))
        .and(NoAuthorizationHeader)
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.to_vec()))
        .mount(&server)
        .await;

    let res = provider
        .stream_sha256(&NodeRef::path("/archive.bin").unwrap(), 1024)
        .await
        .unwrap();
    assert_eq!(res.sha256, expected_sha256);
    assert_eq!(res.bytes, payload.len() as u64);

    let err = provider
        .stream_sha256(&NodeRef::path("/archive.bin").unwrap(), 5)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::TooLarge { limit: 5, .. }));
}

#[tokio::test]
async fn trash_list_restore_and_purge() {
    let (server, provider) = setup().await;

    // list_trash page 1
    Mock::given(method("GET"))
        .and(path("/v1/disk/trash/resources"))
        .and(query_param("path", "trash:/"))
        .and(query_param("limit", "2"))
        .and(query_param("offset", "0"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "trash",
            "path": "trash:/",
            "type": "dir",
            "_embedded": {
                "total": 3,
                "offset": 0,
                "limit": 2,
                "items": [
                    {
                        "name": "old.txt",
                        "path": "trash:/old.txt_abc",
                        "origin_path": "disk:/Work/old.txt",
                        "type": "file",
                        "size": 128,
                        "deleted": "2026-03-01T10:00:00+00:00",
                        "modified": "2026-02-01T10:00:00+00:00"
                    },
                    {
                        "name": "OldDir",
                        "path": "trash:/OldDir_def",
                        "origin_path": "disk:/OldDir",
                        "type": "dir",
                        "modified": "2026-03-02T12:00:00+00:00"
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    // list_trash page 2
    Mock::given(method("GET"))
        .and(path("/v1/disk/trash/resources"))
        .and(query_param("path", "trash:/"))
        .and(query_param("limit", "2"))
        .and(query_param("offset", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "trash",
            "path": "trash:/",
            "type": "dir",
            "_embedded": {
                "total": 3,
                "offset": 2,
                "limit": 2,
                "items": [
                    {
                        "name": "last.log",
                        "path": "trash:/last.log_xyz",
                        "origin_path": "disk:/logs/last.log",
                        "type": "file",
                        "size": 42,
                        "deleted": "2026-03-03T15:00:00+00:00"
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    let p1 = provider.list_trash(None, 2).await.unwrap();
    assert_eq!(p1.entries.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some("2"));
    assert_eq!(p1.entries[0].id, "trash:/old.txt_abc");
    assert_eq!(p1.entries[0].name, "old.txt");
    assert_eq!(
        p1.entries[0].original_path.as_deref(),
        Some("/Work/old.txt")
    );
    assert_eq!(p1.entries[0].kind, EntryKind::File);
    assert_eq!(p1.entries[0].size, Some(128));
    assert_eq!(
        p1.entries[0].deleted_at.as_deref(),
        Some("2026-03-01T10:00:00+00:00")
    );
    assert_eq!(p1.entries[1].kind, EntryKind::Folder);
    assert_eq!(p1.entries[1].size, None);
    assert_eq!(p1.entries[1].original_path.as_deref(), Some("/OldDir"));
    assert_eq!(
        p1.entries[1].deleted_at.as_deref(),
        Some("2026-03-02T12:00:00+00:00")
    );

    let p2 = provider
        .list_trash(p1.next_cursor.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(p2.entries.len(), 1);
    assert_eq!(p2.next_cursor, None);
    assert_eq!(p2.entries[0].name, "last.log");

    // restore_trash returning 201 Created -> fetches restored entry
    Mock::given(method("PUT"))
        .and(path("/v1/disk/trash/resources/restore"))
        .and(query_param("path", "trash:/old.txt_abc"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "href": format!("{}/v1/disk/resources?path=disk%3A%2FWork%2Fold.txt", server.uri()),
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/resources"))
        .and(query_param("path", "/Work/old.txt"))
        .and(query_param("limit", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "old.txt",
            "path": "disk:/Work/old.txt",
            "type": "file",
            "resource_id": "res-restored-1",
            "size": 128
        })))
        .mount(&server)
        .await;

    let restored = provider.restore_trash("trash:/old.txt_abc").await.unwrap();
    assert_eq!(restored.path.as_deref(), Some("/Work/old.txt"));
    assert_eq!(restored.id.as_deref(), Some("res-restored-1"));
    assert_eq!(restored.size, Some(128));

    // restore_trash returning 202 Accepted -> polls async operation
    let op_restore_href = format!("{}/v1/disk/operations/op-restore-1", server.uri());
    Mock::given(method("PUT"))
        .and(path("/v1/disk/trash/resources/restore"))
        .and(query_param("path", "trash:/big.zip"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "href": op_restore_href,
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    let restore_polls = Arc::new(AtomicUsize::new(0));
    let restore_polls_clone = restore_polls.clone();
    Mock::given(method("GET"))
        .and(path("/v1/disk/operations/op-restore-1"))
        .respond_with(move |_req: &Request| {
            let n = restore_polls_clone.fetch_add(1, Ordering::SeqCst);
            let status = if n == 0 { "in-progress" } else { "success" };
            ResponseTemplate::new(200).set_body_json(json!({ "status": status }))
        })
        .expect(2)
        .mount(&server)
        .await;

    let async_restored = provider.restore_trash("trash:/big.zip").await.unwrap();
    assert_eq!(async_restored.name, "big.zip");
    assert_eq!(restore_polls.load(Ordering::SeqCst), 2);

    // purge_trash 204 No Content
    Mock::given(method("DELETE"))
        .and(path("/v1/disk/trash/resources"))
        .and(query_param("path", "trash:/old.txt_abc"))
        .and(header("authorization", format!("OAuth {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    provider.purge_trash("trash:/old.txt_abc").await.unwrap();

    // purge_trash 202 Accepted with polling
    let op_purge_href = format!("{}/v1/disk/operations/op-purge-1", server.uri());
    Mock::given(method("DELETE"))
        .and(path("/v1/disk/trash/resources"))
        .and(query_param("path", "trash:/OldDir_def"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "href": op_purge_href,
            "method": "GET",
            "templated": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/disk/operations/op-purge-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "success" })))
        .expect(1)
        .mount(&server)
        .await;

    provider.purge_trash("trash:/OldDir_def").await.unwrap();

    // Never allow wiping the entire trash root
    for bad in ["", "   ", "/", "trash:/", "trash:///", "trash:"] {
        assert!(
            matches!(
                provider.purge_trash(bad).await.unwrap_err(),
                StorageError::InvalidInput(_)
            ),
            "expected InvalidInput for purge_trash({bad:?})"
        );
        assert!(
            matches!(
                provider.restore_trash(bad).await.unwrap_err(),
                StorageError::InvalidInput(_)
            ),
            "expected InvalidInput for restore_trash({bad:?})"
        );
    }
}
