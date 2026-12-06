//! Wiremock integration tests for `GoogleDriveProvider`.

use serde_json::json;
use storage_api::providers::google_drive::GoogleDriveProvider;
use storage_api::{
    AddressingMode, EntryKind, NodeRef, ProviderKind, StorageError, StorageProvider,
};
use wiremock::matchers::{
    body_json, body_string_contains, header, header_exists, method, path, query_param,
    query_param_is_missing,
};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

const TEST_TOKEN: &str = "ya29.secret_gdrive_token_123456";

struct MultipartRelatedContains {
    expected_snippets: Vec<String>,
}

impl Match for MultipartRelatedContains {
    fn matches(&self, request: &Request) -> bool {
        let ct = request
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct.starts_with("multipart/related; boundary=") {
            return false;
        }
        let body = String::from_utf8_lossy(&request.body);
        self.expected_snippets
            .iter()
            .all(|snippet| body.contains(snippet.as_str()))
    }
}

async fn setup() -> (MockServer, GoogleDriveProvider) {
    let server = MockServer::start().await;
    let provider = GoogleDriveProvider::new_for_test(&server.uri(), TEST_TOKEN).unwrap();
    (server, provider)
}

#[tokio::test]
async fn check_connection_and_capabilities() {
    let (server, provider) = setup().await;
    assert_eq!(provider.kind(), ProviderKind::GoogleDrive);
    let caps = provider.capabilities();
    assert_eq!(caps.addressing, AddressingMode::IdBased);
    assert!(caps.supports_share);
    assert!(!caps.share_is_presigned);
    assert!(caps.supports_virtual_docs);
    assert_eq!(caps.native_hashes, vec!["md5", "sha1", "sha256"]);

    Mock::given(method("GET"))
        .and(path("/drive/v3/about"))
        .and(query_param("fields", "user,storageQuota"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": {
                "displayName": "Alice Smith",
                "emailAddress": "alice@gmail.com"
            },
            "storageQuota": {
                "usage": "2048000",
                "limit": "16106127360"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::GoogleDrive);
    assert_eq!(info.account_label.as_deref(), Some("alice@gmail.com"));
    assert_eq!(info.used_bytes, Some(2_048_000));
    assert_eq!(info.total_bytes, Some(16_106_127_360));
}

#[tokio::test]
async fn resolve_path_walks_segments_and_reports_ambiguous_path() {
    let (server, provider) = setup().await;

    // Segment 1: Work under root
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'root' in parents and name = 'Work' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{
                "id": "folder-work",
                "name": "Work",
                "mimeType": "application/vnd.google-apps.folder",
                "parents": ["root"]
            }]
        })))
        .mount(&server)
        .await;

    // Segment 2: O'Connor (tests escaping single quotes in Drive q)
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'folder-work' in parents and name = 'O\\'Connor' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{
                "id": "folder-oconnor",
                "name": "O'Connor",
                "mimeType": "application/vnd.google-apps.folder",
                "parents": ["folder-work"]
            }]
        })))
        .mount(&server)
        .await;

    // Segment 3: report.pdf (single match)
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'folder-oconnor' in parents and name = 'report.pdf' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{
                "id": "file-report-1",
                "name": "report.pdf",
                "mimeType": "application/pdf",
                "size": "8192",
                "modifiedTime": "2026-02-01T12:00:00Z",
                "md5Checksum": "md5abc",
                "sha1Checksum": "sha1def",
                "sha256Checksum": "sha256ghi",
                "parents": ["folder-oconnor"]
            }]
        })))
        .mount(&server)
        .await;

    let entry = provider
        .resolve_path("/Work/O'Connor/report.pdf")
        .await
        .unwrap();
    assert_eq!(entry.id.as_deref(), Some("file-report-1"));
    assert_eq!(entry.path.as_deref(), Some("/Work/O'Connor/report.pdf"));
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.size, Some(8192));
    assert_eq!(entry.hashes.md5.as_deref(), Some("md5abc"));
    assert_eq!(entry.hashes.sha1.as_deref(), Some("sha1def"));
    assert_eq!(entry.hashes.sha256.as_deref(), Some("sha256ghi"));

    // Ambiguous duplicate names in /Work/dup.txt
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'folder-work' in parents and name = 'dup.txt' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [
                {
                    "id": "dup-id-1",
                    "name": "dup.txt",
                    "mimeType": "text/plain",
                    "size": "100",
                    "modifiedTime": "2026-01-01T00:00:00Z",
                    "parents": ["folder-work"]
                },
                {
                    "id": "dup-id-2",
                    "name": "dup.txt",
                    "mimeType": "text/plain",
                    "size": "250",
                    "modifiedTime": "2026-02-01T00:00:00Z",
                    "parents": ["folder-work"]
                }
            ]
        })))
        .mount(&server)
        .await;

    let err = provider.resolve_path("/Work/dup.txt").await.unwrap_err();
    match err {
        StorageError::AmbiguousPath { path, candidates } => {
            assert_eq!(path, "/Work/dup.txt");
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].id.as_deref(), Some("dup-id-1"));
            assert_eq!(candidates[0].size, Some(100));
            assert_eq!(
                candidates[0].modified_at.as_deref(),
                Some("2026-01-01T00:00:00Z")
            );
            assert_eq!(candidates[0].mime_type.as_deref(), Some("text/plain"));
            assert_eq!(candidates[1].id.as_deref(), Some("dup-id-2"));
            assert_eq!(candidates[1].size, Some(250));
        }
        other => panic!("expected AmbiguousPath, got {other:?}"),
    }

    // Missing file -> NotFound
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'folder-work' in parents and name = 'absent.txt' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "files": [] })))
        .mount(&server)
        .await;

    let nf = provider.resolve_path("/Work/absent.txt").await.unwrap_err();
    assert!(matches!(nf, StorageError::NotFound(_)));
}

#[tokio::test]
async fn list_children_paginates_and_get_metadata_by_id() {
    let (server, provider) = setup().await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param("q", "'root' in parents and trashed = false"))
        .and(query_param("pageSize", "2"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nextPageToken": "tok-page-2",
            "files": [
                {
                    "id": "f1",
                    "name": "Projects",
                    "mimeType": "application/vnd.google-apps.folder",
                    "parents": ["root"]
                },
                {
                    "id": "f2",
                    "name": "Budget",
                    "mimeType": "application/vnd.google-apps.spreadsheet",
                    "parents": ["root"]
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param("q", "'root' in parents and trashed = false"))
        .and(query_param("pageSize", "2"))
        .and(query_param("pageToken", "tok-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [
                {
                    "id": "f3",
                    "name": "photo.jpg",
                    "mimeType": "image/jpeg",
                    "size": "42000",
                    "md5Checksum": "111222",
                    "parents": ["root"]
                }
            ]
        })))
        .mount(&server)
        .await;

    let p1 = provider
        .list_children(&NodeRef::root_path(), None, 2)
        .await
        .unwrap();
    assert_eq!(p1.entries.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some("tok-page-2"));
    assert_eq!(p1.entries[0].kind, EntryKind::Folder);
    assert_eq!(p1.entries[1].kind, EntryKind::VirtualDocument);
    assert_eq!(p1.entries[1].export_formats[0].mime_type, "text/csv");

    let p2 = provider
        .list_children(&NodeRef::root_path(), p1.next_cursor.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(p2.entries.len(), 1);
    assert_eq!(p2.next_cursor, None);
    assert_eq!(p2.entries[0].hashes.md5.as_deref(), Some("111222"));

    // get_metadata by ID
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/f3"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f3",
            "name": "photo.jpg",
            "mimeType": "image/jpeg",
            "size": "42000",
            "createdTime": "2026-01-01T00:00:00Z",
            "modifiedTime": "2026-01-02T00:00:00Z",
            "md5Checksum": "111222",
            "sha1Checksum": "333444",
            "sha256Checksum": "555666",
            "parents": ["root"]
        })))
        .mount(&server)
        .await;

    let meta = provider
        .get_metadata(&NodeRef::id("f3").unwrap())
        .await
        .unwrap();
    assert_eq!(meta.id.as_deref(), Some("f3"));
    assert_eq!(meta.size, Some(42000));
    assert_eq!(meta.hashes.md5.as_deref(), Some("111222"));
    assert_eq!(meta.hashes.sha1.as_deref(), Some("333444"));
    assert_eq!(meta.hashes.sha256.as_deref(), Some("555666"));
}

#[tokio::test]
async fn virtual_google_docs_export_and_regular_file_read_with_limit() {
    let (server, provider) = setup().await;

    // Google Doc metadata + export
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/doc-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "doc-1",
            "name": "Spec",
            "mimeType": "application/vnd.google-apps.document",
            "parents": ["root"]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files/doc-1/export"))
        .and(query_param("mimeType", "text/markdown"))
        .respond_with(ResponseTemplate::new(200).set_body_string("# Specification\n"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files/doc-1/export"))
        .and(query_param("mimeType", "application/pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"%PDF-1.7".to_vec()))
        .mount(&server)
        .await;

    let doc_meta = provider
        .get_metadata(&NodeRef::id("doc-1").unwrap())
        .await
        .unwrap();
    assert_eq!(doc_meta.kind, EntryKind::VirtualDocument);
    let doc_mimes: Vec<&str> = doc_meta
        .export_formats
        .iter()
        .map(|f| f.mime_type.as_str())
        .collect();
    assert_eq!(
        doc_mimes,
        vec!["text/markdown", "text/plain", "application/pdf"]
    );

    let md = provider
        .read_content(&NodeRef::id("doc-1").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(md.bytes, b"# Specification\n");
    assert_eq!(md.exported_as.as_deref(), Some("text/markdown"));

    let pdf = provider
        .read_content(
            &NodeRef::id("doc-1").unwrap(),
            1024,
            Some("application/pdf"),
        )
        .await
        .unwrap();
    assert_eq!(pdf.bytes, b"%PDF-1.7");
    assert_eq!(pdf.exported_as.as_deref(), Some("application/pdf"));

    // Google Sheet default export -> text/csv
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/sheet-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "sheet-1",
            "name": "Q1",
            "mimeType": "application/vnd.google-apps.spreadsheet"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/sheet-1/export"))
        .and(query_param("mimeType", "text/csv"))
        .respond_with(ResponseTemplate::new(200).set_body_string("a,b\n1,2\n"))
        .mount(&server)
        .await;

    let csv = provider
        .read_content(&NodeRef::id("sheet-1").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(csv.bytes, b"a,b\n1,2\n");
    assert_eq!(csv.exported_as.as_deref(), Some("text/csv"));

    // Google Slides default export -> text/plain
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/slides-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "slides-1",
            "name": "Deck",
            "mimeType": "application/vnd.google-apps.presentation"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/slides-1/export"))
        .and(query_param("mimeType", "text/plain"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Slide 1"))
        .mount(&server)
        .await;

    let slides = provider
        .read_content(&NodeRef::id("slides-1").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(slides.bytes, b"Slide 1");
    assert_eq!(slides.exported_as.as_deref(), Some("text/plain"));

    // Regular file download + max_bytes enforcement
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/bin-1"))
        .and(query_param_is_missing("alt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "bin-1",
            "name": "data.txt",
            "mimeType": "text/plain",
            "size": "11"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/bin-1"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_string("hello world"))
        .mount(&server)
        .await;

    let file_data = provider
        .read_content(&NodeRef::id("bin-1").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(file_data.bytes, b"hello world");
    assert_eq!(file_data.exported_as, None);

    let too_large = provider
        .read_content(&NodeRef::id("bin-1").unwrap(), 4, None)
        .await
        .unwrap_err();
    assert!(matches!(too_large, StorageError::TooLarge { limit: 4, .. }));
}

#[tokio::test]
async fn create_folder_and_write_content_create_conflict_and_overwrite() {
    let (server, provider) = setup().await;

    // create_folder
    Mock::given(method("POST"))
        .and(path("/drive/v3/files"))
        .and(body_json(json!({
            "name": "Reports",
            "mimeType": "application/vnd.google-apps.folder",
            "parents": ["root"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dir-reports",
            "name": "Reports",
            "mimeType": "application/vnd.google-apps.folder",
            "parents": ["root"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let folder = provider
        .create_folder(&NodeRef::root_path(), "Reports")
        .await
        .unwrap();
    assert_eq!(folder.id.as_deref(), Some("dir-reports"));
    assert_eq!(folder.kind, EntryKind::Folder);

    // write_content (new file -> multipart/related)
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'dir-reports' in parents and name = 'new.txt' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "files": [] })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/upload/drive/v3/files"))
        .and(query_param("uploadType", "multipart"))
        .and(MultipartRelatedContains {
            expected_snippets: vec![
                "\"name\":\"new.txt\"".into(),
                "\"parents\":[\"dir-reports\"]".into(),
                "Content-Type: text/plain".into(),
                "fresh content".into(),
            ],
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-new-1",
            "name": "new.txt",
            "mimeType": "text/plain",
            "size": "13",
            "parents": ["dir-reports"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let created = provider
        .write_content(
            &NodeRef::id("dir-reports").unwrap(),
            "new.txt",
            b"fresh content",
            Some("text/plain"),
            false,
        )
        .await
        .unwrap();
    assert_eq!(created.id.as_deref(), Some("file-new-1"));
    assert_eq!(created.size, Some(13));

    // write_content (existing file): overwrite=false -> AlreadyExists; overwrite=true -> PATCH media
    Mock::given(method("GET"))
        .and(path("/drive/v3/files"))
        .and(query_param(
            "q",
            "'dir-reports' in parents and name = 'existing.txt' and trashed = false",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{
                "id": "file-exist-1",
                "name": "existing.txt",
                "mimeType": "text/plain",
                "parents": ["dir-reports"]
            }]
        })))
        .mount(&server)
        .await;

    let conflict = provider
        .write_content(
            &NodeRef::id("dir-reports").unwrap(),
            "existing.txt",
            b"v2",
            Some("text/plain"),
            false,
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, StorageError::AlreadyExists(_)));

    Mock::given(method("PATCH"))
        .and(path("/upload/drive/v3/files/file-exist-1"))
        .and(query_param("uploadType", "media"))
        .and(header("content-type", "text/plain"))
        .and(body_string_contains("updated-v2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-exist-1",
            "name": "existing.txt",
            "mimeType": "text/plain",
            "size": "10",
            "parents": ["dir-reports"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let updated = provider
        .write_content(
            &NodeRef::id("dir-reports").unwrap(),
            "existing.txt",
            b"updated-v2",
            Some("text/plain"),
            true,
        )
        .await
        .unwrap();
    assert_eq!(updated.id.as_deref(), Some("file-exist-1"));
    assert_eq!(updated.size, Some(10));
}

#[tokio::test]
async fn move_rename_copy_and_delete_to_trash() {
    let (server, provider) = setup().await;

    // Move: get source metadata -> PATCH with addParents/removeParents and new name
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/item-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-1",
            "name": "orig.txt",
            "mimeType": "text/plain",
            "parents": ["dir-old"]
        })))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/drive/v3/files/item-1"))
        .and(query_param("addParents", "dir-new"))
        .and(query_param("removeParents", "dir-old"))
        .and(body_json(json!({ "name": "moved.txt" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-1",
            "name": "moved.txt",
            "mimeType": "text/plain",
            "parents": ["dir-new"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let moved = provider
        .move_entry(
            &NodeRef::id("item-1").unwrap(),
            &NodeRef::id("dir-new").unwrap(),
            Some("moved.txt"),
        )
        .await
        .unwrap();
    assert_eq!(moved.name, "moved.txt");
    assert_eq!(moved.parent_ids, vec!["dir-new"]);

    // Rename
    Mock::given(method("PATCH"))
        .and(path("/drive/v3/files/item-2"))
        .and(body_json(json!({ "name": "renamed.txt" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-2",
            "name": "renamed.txt",
            "mimeType": "text/plain",
            "parents": ["dir-new"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let renamed = provider
        .rename_entry(&NodeRef::id("item-2").unwrap(), "renamed.txt")
        .await
        .unwrap();
    assert_eq!(renamed.name, "renamed.txt");

    // Copy
    Mock::given(method("POST"))
        .and(path("/drive/v3/files/item-2/copy"))
        .and(body_json(json!({
            "parents": ["dir-backup"],
            "name": "copy.txt"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "item-2-copy",
            "name": "copy.txt",
            "mimeType": "text/plain",
            "parents": ["dir-backup"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let copied = provider
        .copy_entry(
            &NodeRef::id("item-2").unwrap(),
            &NodeRef::id("dir-backup").unwrap(),
            Some("copy.txt"),
        )
        .await
        .unwrap();
    assert_eq!(copied.id.as_deref(), Some("item-2-copy"));
    assert_eq!(copied.name, "copy.txt");

    // Delete (moves to trash)
    Mock::given(method("PATCH"))
        .and(path("/drive/v3/files/item-2-copy"))
        .and(body_json(json!({ "trashed": true })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "item-2-copy" })))
        .expect(1)
        .mount(&server)
        .await;

    provider
        .delete_entry(&NodeRef::id("item-2-copy").unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn sharing_list_create_and_revoke() {
    let (server, provider) = setup().await;

    // list_shares filters to type == "anyone"
    Mock::given(method("GET"))
        .and(path("/drive/v3/files/share-file/permissions"))
        .and(query_param("fields", "permissions(id,type,role)"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "permissions": [
                { "id": "owner-perm", "type": "user", "role": "owner" },
                { "id": "anyoneWithLink", "type": "anyone", "role": "reader" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files/share-file"))
        .and(query_param("fields", "webViewLink"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "webViewLink": "https://drive.google.com/file/d/share-file/view?usp=drivesdk"
        })))
        .mount(&server)
        .await;

    let shares = provider
        .list_shares(&NodeRef::id("share-file").unwrap())
        .await
        .unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].id.as_deref(), Some("anyoneWithLink"));
    assert_eq!(shares[0].role, "reader");
    assert_eq!(
        shares[0].url,
        "https://drive.google.com/file/d/share-file/view?usp=drivesdk"
    );
    assert!(!shares[0].is_presigned);

    // create_share
    Mock::given(method("POST"))
        .and(path("/drive/v3/files/share-file/permissions"))
        .and(body_json(json!({ "type": "anyone", "role": "reader" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "anyoneWithLink",
            "type": "anyone",
            "role": "reader"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let created = provider
        .create_share(&NodeRef::id("share-file").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(created.id.as_deref(), Some("anyoneWithLink"));
    assert_eq!(created.role, "reader");

    // revoke_share with specific permission id
    Mock::given(method("DELETE"))
        .and(path("/drive/v3/files/share-file/permissions/perm-specific"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    provider
        .revoke_share(&NodeRef::id("share-file").unwrap(), Some("perm-specific"))
        .await
        .unwrap();

    // revoke_share with None deletes only type == "anyone" permissions
    Mock::given(method("DELETE"))
        .and(path(
            "/drive/v3/files/share-file/permissions/anyoneWithLink",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    provider
        .revoke_share(&NodeRef::id("share-file").unwrap(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn maps_google_drive_errors_and_redacts_token() {
    let (server, provider) = setup().await;

    Mock::given(method("GET"))
        .and(path("/drive/v3/files/no-such-id"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": {
                "code": 404,
                "message": "File not found: no-such-id",
                "errors": [{ "reason": "notFound" }]
            }
        })))
        .mount(&server)
        .await;
    assert!(matches!(
        provider
            .get_metadata(&NodeRef::id("no-such-id").unwrap())
            .await
            .unwrap_err(),
        StorageError::NotFound(_)
    ));

    Mock::given(method("POST"))
        .and(path("/drive/v3/files"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "The user's Drive storage quota has been exceeded.",
                "errors": [{ "reason": "storageQuotaExceeded" }]
            }
        })))
        .mount(&server)
        .await;
    assert!(matches!(
        provider
            .create_folder(&NodeRef::root_path(), "Full")
            .await
            .unwrap_err(),
        StorageError::QuotaExceeded(_)
    ));

    Mock::given(method("GET"))
        .and(path("/drive/v3/about"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {
                "code": 401,
                "message": format!("Invalid Credentials Bearer {TEST_TOKEN}"),
                "errors": [{ "reason": "authError" }]
            }
        })))
        .mount(&server)
        .await;
    let err = provider.check_connection().await.unwrap_err();
    assert!(matches!(err, StorageError::Unauthorized(_)));
    assert!(!err.to_string().contains(TEST_TOKEN));

    Mock::given(method("GET"))
        .and(path("/drive/v3/files/rate-limited"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "12")
                .set_body_json(json!({
                    "error": {
                        "code": 429,
                        "message": "Rate limit exceeded",
                        "errors": [{ "reason": "userRateLimitExceeded" }]
                    }
                })),
        )
        .mount(&server)
        .await;
    let rate_err = provider
        .get_metadata(&NodeRef::id("rate-limited").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        rate_err,
        StorageError::RateLimited {
            retry_after_secs: Some(12),
            ..
        }
    ));
}
