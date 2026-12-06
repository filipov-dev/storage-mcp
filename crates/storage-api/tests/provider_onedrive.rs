//! Integration tests for `OneDriveProvider` using `wiremock`.

use std::sync::Arc;

use serde_json::json;
use storage_api::config::{ProviderKind, StorageAccountConfig};
use storage_api::credentials::{MemoryCredentialStore, SecretKind};
use storage_api::error::StorageError;
use storage_api::model::{AddressingMode, EntryKind, NodeRef};
use storage_api::provider::StorageProvider;
use storage_api::providers::onedrive::{OneDriveProvider, SIMPLE_UPLOAD_MAX_BYTES};
use wiremock::matchers::{body_json, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

#[tokio::test]
async fn check_connection_returns_owner_and_quota() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/me/drive"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "drv-1",
            "owner": {
                "user": {
                    "displayName": "Jane Doe"
                }
            },
            "quota": {
                "used": 1048576,
                "total": 5368709120_u64
            }
        })))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "test-token").unwrap();
    assert_eq!(provider.kind(), ProviderKind::OneDrivePersonal);
    assert_eq!(provider.capabilities().addressing, AddressingMode::IdBased);
    assert!(!provider.capabilities().folder_size_is_native);

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::OneDrivePersonal);
    assert_eq!(info.account_label.as_deref(), Some("Jane Doe"));
    assert_eq!(info.used_bytes, Some(1048576));
    assert_eq!(info.total_bytes, Some(5368709120));
}

#[test]
fn item_url_formats_ids_root_and_encoded_paths() {
    let provider = OneDriveProvider::new_for_test("http://127.0.0.1:8080/v1.0", "tok").unwrap();
    assert_eq!(
        provider.item_url(&NodeRef::Id("root".into())).unwrap(),
        "http://127.0.0.1:8080/v1.0/me/drive/root"
    );
    assert_eq!(
        provider.item_url(&NodeRef::Id("ITEM_123".into())).unwrap(),
        "http://127.0.0.1:8080/v1.0/me/drive/items/ITEM_123"
    );
    assert_eq!(
        provider.item_url(&NodeRef::Path("/".into())).unwrap(),
        "http://127.0.0.1:8080/v1.0/me/drive/root"
    );
    assert_eq!(
        provider
            .item_url(&NodeRef::Path("/Work/Report 2026:v1.pdf".into()))
            .unwrap(),
        "http://127.0.0.1:8080/v1.0/me/drive/root:/Work/Report%202026%3Av1.pdf:"
    );
}

#[tokio::test]
async fn list_children_paginates_maps_hashes_and_blocks_ssrf_cursor() {
    let server = MockServer::start().await;
    let next_link = format!("{}/me/drive/root/children?$skiptoken=page2", server.uri());

    Mock::given(method("GET"))
        .and(path("/me/drive/root/children"))
        .and(query_param("$top", "2"))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {
                    "id": "folder-1",
                    "name": "Projects",
                    "size": 999999,
                    "folder": { "childCount": 3 },
                    "createdDateTime": "2026-01-01T10:00:00Z",
                    "lastModifiedDateTime": "2026-01-02T10:00:00Z",
                    "parentReference": { "id": "root-id", "path": "/drive/root:" }
                },
                {
                    "id": "file-1",
                    "name": "spec.pdf",
                    "size": 4096,
                    "file": {
                        "mimeType": "application/pdf",
                        "hashes": {
                            "quickXorHash": "qxh-abc=",
                            "sha1Hash": "SHA1VALUE",
                            "sha256Hash": "SHA256VALUE"
                        }
                    },
                    "parentReference": { "id": "root-id", "path": "/drive/root:" }
                }
            ],
            "@odata.nextLink": next_link
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/me/drive/root/children"))
        .and(query_param("$skiptoken", "page2"))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {
                    "id": "file-2",
                    "name": "notes.txt",
                    "size": 12,
                    "file": { "mimeType": "text/plain" },
                    "parentReference": { "id": "root-id", "path": "/drive/root:" }
                }
            ]
        })))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();

    let page1 = provider
        .list_children(&NodeRef::root_path(), None, 2)
        .await
        .unwrap();
    assert_eq!(page1.entries.len(), 2);

    // Folder must NEVER expose Graph's recursive folder.size!
    let folder = &page1.entries[0];
    assert_eq!(folder.kind, EntryKind::Folder);
    assert_eq!(folder.name, "Projects");
    assert_eq!(folder.path.as_deref(), Some("/Projects"));
    assert_eq!(folder.size, None);
    assert_eq!(folder.parent_ids, vec!["root-id"]);

    let file = &page1.entries[1];
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(file.size, Some(4096));
    assert_eq!(file.mime_type.as_deref(), Some("application/pdf"));
    assert_eq!(file.hashes.quick_xor.as_deref(), Some("qxh-abc="));
    assert_eq!(file.hashes.sha1.as_deref(), Some("SHA1VALUE"));
    assert_eq!(file.hashes.sha256.as_deref(), Some("SHA256VALUE"));

    let cursor = page1.next_cursor.as_deref().expect("expected next_cursor");
    let page2 = provider
        .list_children(&NodeRef::root_path(), Some(cursor), 2)
        .await
        .unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].name, "notes.txt");
    assert!(page2.next_cursor.is_none());

    // SSRF protection: cursor pointing to another origin must be rejected!
    let ssrf_err = provider
        .list_children(
            &NodeRef::root_path(),
            Some("https://evil.example.com/me/drive/root/children"),
            10,
        )
        .await
        .unwrap_err();
    assert!(matches!(ssrf_err, StorageError::InvalidInput(_)));
}

#[tokio::test]
async fn get_metadata_hides_folder_size_and_maps_file_hashes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/me/drive/items/dir-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dir-1",
            "name": "ConfidentialParent",
            "size": 12345678,
            "folder": { "childCount": 2 },
            "parentReference": { "id": "root-id", "path": "/drive/root:" }
        })))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();
    let entry = provider
        .get_metadata(&NodeRef::Id("dir-1".into()))
        .await
        .unwrap();
    assert_eq!(entry.kind, EntryKind::Folder);
    assert_eq!(entry.size, None);
    assert_eq!(entry.path.as_deref(), Some("/ConfidentialParent"));
}

#[tokio::test]
async fn read_content_follows_302_without_leaking_authorization_and_enforces_limit() {
    let api_server = MockServer::start().await;
    let cdn_server = MockServer::start().await;

    let preauth_url = format!(
        "{}/download/blob?temp_auth_token=secret123",
        cdn_server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/me/drive/items/f-1/content"))
        .and(header("authorization", "Bearer secret-graph-token"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", preauth_url.as_str()))
        .mount(&api_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/download/blob"))
        .respond_with(|req: &Request| {
            // Assert Authorization header is NOT forwarded to pre-authenticated download URL!
            if req.headers.contains_key("authorization") {
                return ResponseTemplate::new(400)
                    .set_body_string("Authorization header leaked to CDN!");
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain")
                .set_body_bytes(b"hello from onedrive cdn".to_vec())
        })
        .mount(&cdn_server)
        .await;

    let provider = OneDriveProvider::new_for_test(&api_server.uri(), "secret-graph-token").unwrap();
    let content = provider
        .read_content(&NodeRef::Id("f-1".into()), 1024, None)
        .await
        .unwrap();
    assert_eq!(content.bytes, b"hello from onedrive cdn");
    assert_eq!(content.mime_type.as_deref(), Some("text/plain"));

    // Enforce max_bytes limit
    let err = provider
        .read_content(&NodeRef::Id("f-1".into()), 5, None)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::TooLarge { limit: 5, .. }));
}

#[tokio::test]
async fn create_folder_and_conflict_handling() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/me/drive/items/parent-1/children"))
        .and(body_json(json!({
            "name": "Reports",
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "new-folder-id",
            "name": "Reports",
            "folder": { "childCount": 0 },
            "parentReference": { "id": "parent-1", "path": "/drive/root:/Work" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/me/drive/root/children"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": { "code": "nameAlreadyExists", "message": "Name already exists" }
        })))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();
    let created = provider
        .create_folder(&NodeRef::Id("parent-1".into()), "Reports")
        .await
        .unwrap();
    assert_eq!(created.id.as_deref(), Some("new-folder-id"));
    assert_eq!(created.kind, EntryKind::Folder);
    assert_eq!(created.path.as_deref(), Some("/Work/Reports"));

    let err = provider
        .create_folder(&NodeRef::root_path(), "Existing")
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::AlreadyExists(_)));
}

#[tokio::test]
async fn write_content_simple_and_conflict() {
    let server = MockServer::start().await;

    Mock::given(method("PUT"))
        .and(path("/me/drive/items/dir-1:/hello.txt:/content"))
        .and(header("authorization", "Bearer tok"))
        .and(header("content-type", "text/plain"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "uploaded-1",
            "name": "hello.txt",
            "size": 5,
            "file": { "mimeType": "text/plain" },
            "parentReference": { "id": "dir-1", "path": "/drive/root:/Docs" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/me/drive/root:/dup.txt:/content"))
        .and(header("if-none-match", "*"))
        .respond_with(ResponseTemplate::new(412))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();
    let entry = provider
        .write_content(
            &NodeRef::Id("dir-1".into()),
            "hello.txt",
            b"hello",
            Some("text/plain"),
            true,
        )
        .await
        .unwrap();
    assert_eq!(entry.id.as_deref(), Some("uploaded-1"));
    assert_eq!(entry.size, Some(5));

    let err = provider
        .write_content(&NodeRef::root_path(), "dup.txt", b"data", None, false)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::AlreadyExists(_)));
}

#[tokio::test]
async fn write_content_chunked_upload_session_over_4mib() {
    let api_server = MockServer::start().await;
    let upload_server = MockServer::start().await;

    let upload_url = format!("{}/upload/session-123?sig=secret", upload_server.uri());
    let total_len = SIMPLE_UPLOAD_MAX_BYTES + 2 * 1024 * 1024; // 6 MiB -> 2 chunks (5 MiB + 1 MiB)
    let chunk1_range = format!("bytes 0-5242879/{total_len}");
    let chunk2_range = format!("bytes 5242880-{}/{total_len}", total_len - 1);

    Mock::given(method("POST"))
        .and(path("/me/drive/items/dir-1:/big.bin:/createUploadSession"))
        .and(header("authorization", "Bearer tok"))
        .and(body_json(json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace",
                "name": "big.bin"
            }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uploadUrl": upload_url
        })))
        .mount(&api_server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/upload/session-123"))
        .and(header("content-range", chunk1_range.as_str()))
        .respond_with(|req: &Request| {
            if req.headers.contains_key("authorization") {
                return ResponseTemplate::new(400).set_body_string("Auth leaked to uploadUrl");
            }
            ResponseTemplate::new(202).set_body_json(json!({
                "nextExpectedRanges": ["5242880-"]
            }))
        })
        .mount(&upload_server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/upload/session-123"))
        .and(header("content-range", chunk2_range.as_str()))
        .respond_with(move |req: &Request| {
            if req.headers.contains_key("authorization") {
                return ResponseTemplate::new(400).set_body_string("Auth leaked to uploadUrl");
            }
            ResponseTemplate::new(201).set_body_json(json!({
                "id": "big-file-id",
                "name": "big.bin",
                "size": total_len,
                "file": { "mimeType": "application/octet-stream" },
                "parentReference": { "id": "dir-1", "path": "/drive/root:/Docs" }
            }))
        })
        .mount(&upload_server)
        .await;

    let provider = OneDriveProvider::new_for_test(&api_server.uri(), "tok").unwrap();
    let payload = vec![0xABu8; total_len];
    let entry = provider
        .write_content(
            &NodeRef::Id("dir-1".into()),
            "big.bin",
            &payload,
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(entry.id.as_deref(), Some("big-file-id"));
    assert_eq!(entry.size, Some(total_len as u64));
}

#[tokio::test]
async fn async_copy_polls_monitor_without_auth_and_fetches_resource() {
    let api_server = MockServer::start().await;
    let monitor_server = MockServer::start().await;
    let monitor_url = format!("{}/monitor/op-42", monitor_server.uri());

    // Resolve dest_parent path to ID
    Mock::given(method("GET"))
        .and(path("/me/drive/root:/Archive:"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "archive-id",
            "name": "Archive",
            "folder": { "childCount": 0 }
        })))
        .mount(&api_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/me/drive/items/src-1/copy"))
        .and(body_json(json!({
            "parentReference": { "id": "archive-id" },
            "name": "copied.txt"
        })))
        .respond_with(ResponseTemplate::new(202).insert_header("Location", monitor_url.as_str()))
        .mount(&api_server)
        .await;

    // First poll: inProgress, second poll: completed
    Mock::given(method("GET"))
        .and(path("/monitor/op-42"))
        .respond_with(|req: &Request| {
            if req.headers.contains_key("authorization") {
                return ResponseTemplate::new(400).set_body_string("Auth leaked to monitor URL");
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "status": "inProgress",
                "percentageComplete": 50.0
            }))
        })
        .up_to_n_times(1)
        .mount(&monitor_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/monitor/op-42"))
        .respond_with(|req: &Request| {
            if req.headers.contains_key("authorization") {
                return ResponseTemplate::new(400).set_body_string("Auth leaked to monitor URL");
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "status": "completed",
                "resourceId": "copied-item-id"
            }))
        })
        .mount(&monitor_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/me/drive/items/copied-item-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "copied-item-id",
            "name": "copied.txt",
            "size": 42,
            "file": { "mimeType": "text/plain" },
            "parentReference": { "id": "archive-id", "path": "/drive/root:/Archive" }
        })))
        .mount(&api_server)
        .await;

    let provider = OneDriveProvider::new_for_test(&api_server.uri(), "tok").unwrap();
    let copied = provider
        .copy_entry(
            &NodeRef::Id("src-1".into()),
            &NodeRef::Path("/Archive".into()),
            Some("copied.txt"),
        )
        .await
        .unwrap();
    assert_eq!(copied.id.as_deref(), Some("copied-item-id"));
    assert_eq!(copied.name, "copied.txt");
    assert_eq!(copied.path.as_deref(), Some("/Archive/copied.txt"));
}

#[tokio::test]
async fn move_rename_and_delete_entry() {
    let server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/me/drive/items/item-1"))
        .and(body_json(json!({
            "parentReference": { "id": "dest-dir-id" },
            "name": "moved.txt"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-1",
            "name": "moved.txt",
            "size": 10,
            "file": { "mimeType": "text/plain" },
            "parentReference": { "id": "dest-dir-id", "path": "/drive/root:/Dest" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/me/drive/items/item-2"))
        .and(body_json(json!({ "name": "renamed.txt" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-2",
            "name": "renamed.txt",
            "size": 10,
            "file": { "mimeType": "text/plain" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/me/drive/items/item-2"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();
    let moved = provider
        .move_entry(
            &NodeRef::Id("item-1".into()),
            &NodeRef::Id("dest-dir-id".into()),
            Some("moved.txt"),
        )
        .await
        .unwrap();
    assert_eq!(moved.name, "moved.txt");
    assert_eq!(moved.path.as_deref(), Some("/Dest/moved.txt"));

    let renamed = provider
        .rename_entry(&NodeRef::Id("item-2".into()), "renamed.txt")
        .await
        .unwrap();
    assert_eq!(renamed.name, "renamed.txt");

    provider
        .delete_entry(&NodeRef::Id("item-2".into()))
        .await
        .unwrap();
}

#[tokio::test]
async fn create_list_and_revoke_shares() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/me/drive/items/f-1/createLink"))
        .and(body_json(json!({
            "type": "view",
            "scope": "anonymous"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "perm-1",
            "roles": ["read"],
            "link": {
                "type": "view",
                "scope": "anonymous",
                "webUrl": "https://1drv.ms/u/s!example1"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/me/drive/items/f-1/permissions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {
                    "id": "perm-1",
                    "roles": ["read"],
                    "link": {
                        "type": "view",
                        "scope": "anonymous",
                        "webUrl": "https://1drv.ms/u/s!example1"
                    }
                },
                {
                    "id": "perm-org",
                    "roles": ["read"],
                    "link": {
                        "type": "view",
                        "scope": "organization",
                        "webUrl": "https://1drv.ms/u/s!orgonly"
                    }
                },
                {
                    "id": "perm-owner",
                    "roles": ["owner"]
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/me/drive/items/f-1/permissions/perm-1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(2)
        .mount(&server)
        .await;

    let provider = OneDriveProvider::new_for_test(&server.uri(), "tok").unwrap();

    let link = provider
        .create_share(&NodeRef::Id("f-1".into()), None)
        .await
        .unwrap();
    assert_eq!(link.id.as_deref(), Some("perm-1"));
    assert_eq!(link.url, "https://1drv.ms/u/s!example1");
    assert_eq!(link.role, "reader");
    assert!(!link.is_presigned);

    let shares = provider
        .list_shares(&NodeRef::Id("f-1".into()))
        .await
        .unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].id.as_deref(), Some("perm-1"));

    // Revoke by explicit ID
    provider
        .revoke_share(&NodeRef::Id("f-1".into()), Some("perm-1"))
        .await
        .unwrap();

    // Revoke all anonymous shares when share_id is None
    provider
        .revoke_share(&NodeRef::Id("f-1".into()), None)
        .await
        .unwrap();
}

#[test]
fn from_account_validates_config() {
    let mut cfg = StorageAccountConfig::for_provider(ProviderKind::OneDrivePersonal);
    cfg.oauth_client_id = Some("00000000-0000-0000-0000-000000000001".into());
    let store = Arc::new(MemoryCredentialStore::default().with_secret(
        "od",
        SecretKind::OAuthRefreshToken,
        "rt-123",
    ));
    let provider = OneDriveProvider::from_account("od", &cfg, store).unwrap();
    assert_eq!(provider.kind(), ProviderKind::OneDrivePersonal);
}
