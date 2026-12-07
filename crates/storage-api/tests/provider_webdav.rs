//! Integration tests for `WebDavProvider` using `wiremock`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256};
use storage_api::config::{ProviderKind, StorageAccountConfig, WebDavAuthMethod};
use storage_api::credentials::{MemoryCredentialStore, SecretKind, SecretString};
use storage_api::error::StorageError;
use storage_api::model::{AddressingMode, EntryKind, NodeRef};
use storage_api::provider::StorageProvider;
use storage_api::providers::webdav::{WebDavCredentials, WebDavProvider};
use wiremock::matchers::{body_string_contains, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn basic_auth_header(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())
    )
}

fn test_basic_provider(server: &MockServer, root_path: Option<String>) -> WebDavProvider {
    WebDavProvider::new_for_test(
        &server.uri(),
        root_path,
        WebDavCredentials::Basic {
            username: "alice".into(),
            password: SecretString::new("s3cr3t-pass"),
        },
        ProviderKind::WebDav,
    )
    .expect("valid test provider")
}

#[test]
fn from_account_enforces_https_and_loads_credentials() {
    let store = MemoryCredentialStore::default()
        .with_secret("basic-prof", SecretKind::Password, "pw-12345")
        .with_secret("bearer-prof", SecretKind::BearerToken, "tok-98765");

    let mut cfg = StorageAccountConfig::for_provider(ProviderKind::WebDav);
    cfg.endpoint = Some("http://insecure.example.com/dav".into());
    cfg.username = Some("alice".into());
    assert!(matches!(
        WebDavProvider::from_account("basic-prof", &cfg, &store),
        Err(StorageError::InvalidInput(_))
    ));

    cfg.endpoint = Some("https://cloud.example.com/remote.php/dav/files/alice".into());
    let provider = WebDavProvider::from_account("basic-prof", &cfg, &store).unwrap();
    assert_eq!(provider.kind(), ProviderKind::WebDav);
    let caps = provider.capabilities();
    assert_eq!(caps.addressing, AddressingMode::PathBased);
    assert_eq!(caps.native_hashes, vec!["etag"]);
    assert!(!caps.supports_share);

    // Missing secret in keychain
    assert!(matches!(
        WebDavProvider::from_account("unknown-prof", &cfg, &store),
        Err(StorageError::Credentials(_))
    ));

    // Bearer auth
    let mut bearer_cfg = StorageAccountConfig::for_provider(ProviderKind::WebDav);
    bearer_cfg.endpoint = Some("https://cloud.example.com/dav".into());
    bearer_cfg.webdav_auth = Some(WebDavAuthMethod::Bearer);
    let bearer_provider = WebDavProvider::from_account("bearer-prof", &bearer_cfg, &store).unwrap();
    assert!(!format!("{bearer_provider:?}").contains("tok-98765"));
}

#[tokio::test]
async fn check_connection_parses_quota_and_basic_auth() {
    let server = MockServer::start().await;
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>/</D:href>
        <D:propstat>
          <D:prop>
            <D:resourcetype><D:collection/></D:resourcetype>
            <D:quota-used-bytes>1048576</D:quota-used-bytes>
            <D:quota-available-bytes>9437184</D:quota-available-bytes>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/"))
        .and(header("Depth", "0"))
        .and(header(
            "Authorization",
            basic_auth_header("alice", "s3cr3t-pass").as_str(),
        ))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml))
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);
    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::WebDav);
    assert_eq!(info.account_label.as_deref(), Some("alice"));
    assert_eq!(info.used_bytes, Some(1_048_576));
    assert_eq!(info.total_bytes, Some(10_485_760));
}

#[tokio::test]
async fn bearer_auth_header_is_sent() {
    let server = MockServer::start().await;
    let xml = r#"<?xml version="1.0"?>
    <multistatus xmlns="DAV:">
      <response>
        <href>/</href>
        <propstat>
          <prop><resourcetype><collection/></resourcetype></prop>
          <status>HTTP/1.1 200 OK</status>
        </propstat>
      </response>
    </multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/"))
        .and(header("Authorization", "Bearer my-bearer-token-xyz"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml))
        .expect(1)
        .mount(&server)
        .await;

    let provider = WebDavProvider::new_for_test(
        &server.uri(),
        None,
        WebDavCredentials::Bearer(SecretString::new("my-bearer-token-xyz")),
        ProviderKind::WebDav,
    )
    .unwrap();

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.used_bytes, None);
    assert_eq!(info.total_bytes, None);
}

#[tokio::test]
async fn list_children_handles_d_uppercase_lowercase_default_ns_cyrillic_and_pagination() {
    let server = MockServer::start().await;

    // Mix of D: prefix, multi-propstat (200 + 404), Cyrillic & spaces, and XML entities.
    let xml_upper = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>/dav/Work/</D:href>
        <D:propstat>
          <D:prop>
            <D:resourcetype><D:collection/></D:resourcetype>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>/dav/Work/%D0%9E%D1%82%D1%87%D1%91%D1%82%202026%20%26%20%D0%BF%D0%BB%D0%B0%D0%BD.pdf</D:href>
        <D:propstat>
          <D:prop>
            <D:displayname>Отчёт 2026 &amp; план.pdf</D:displayname>
            <D:getcontentlength>4096</D:getcontentlength>
            <D:getlastmodified>Mon, 01 Dec 2025 12:34:56 GMT</D:getlastmodified>
            <D:getcontenttype>application/pdf; charset=binary</D:getcontenttype>
            <D:getetag>"etag-pdf-1"</D:getetag>
            <D:resourcetype/>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
        <D:propstat>
          <D:prop>
            <D:creationdate/>
          </D:prop>
          <D:status>HTTP/1.1 404 Not Found</D:status>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>/dav/Work/Alpha%20Folder/</D:href>
        <D:propstat>
          <D:prop>
            <D:resourcetype><D:collection/></D:resourcetype>
            <D:getetag>"etag-dir"</D:getetag>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>/dav/Work/notes.txt</D:href>
        <D:propstat>
          <D:prop>
            <D:getcontentlength>42</D:getcontentlength>
            <D:getcontenttype>text/plain</D:getcontenttype>
            <D:resourcetype/>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/dav/Work"))
        .and(header("Depth", "1"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml_upper))
        .mount(&server)
        .await;

    let provider = WebDavProvider::new_for_test(
        &format!("{}/dav", server.uri()),
        Some("/Work".into()),
        WebDavCredentials::Basic {
            username: "alice".into(),
            password: SecretString::new("s3cr3t-pass"),
        },
        ProviderKind::WebDav,
    )
    .unwrap();

    let page1 = provider
        .list_children(&NodeRef::root_path(), None, 2)
        .await
        .unwrap();
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.next_cursor.as_deref(), Some("2"));
    assert_eq!(page1.entries[0].name, "Alpha Folder");
    assert_eq!(page1.entries[0].kind, EntryKind::Folder);
    assert_eq!(page1.entries[0].path.as_deref(), Some("/Alpha Folder"));
    assert_eq!(page1.entries[1].name, "notes.txt");
    assert_eq!(page1.entries[1].kind, EntryKind::File);
    assert_eq!(page1.entries[1].size, Some(42));

    let page2 = provider
        .list_children(&NodeRef::root_path(), page1.next_cursor.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.next_cursor, None);
    let pdf = &page2.entries[0];
    assert_eq!(pdf.name, "Отчёт 2026 & план.pdf");
    assert_eq!(pdf.path.as_deref(), Some("/Отчёт 2026 & план.pdf"));
    assert_eq!(pdf.kind, EntryKind::File);
    assert_eq!(pdf.size, Some(4096));
    assert_eq!(pdf.mime_type.as_deref(), Some("application/pdf"));
    assert_eq!(pdf.hashes.etag.as_deref(), Some("\"etag-pdf-1\""));
    assert_eq!(
        pdf.modified_at.as_deref(),
        Some("Mon, 01 Dec 2025 12:34:56 GMT")
    );
}

#[tokio::test]
async fn get_metadata_supports_lowercase_and_default_namespaces() {
    let server = MockServer::start().await;

    // Lowercase d: prefix
    let xml_lower = r#"<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
      <d:response>
        <d:href>/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/%D1%84%D0%B0%D0%B9%D0%BB%201.txt</d:href>
        <d:propstat>
          <d:prop>
            <d:getcontentlength>128</d:getcontentlength>
            <d:getlastmodified>Tue, 02 Dec 2025 10:00:00 GMT</d:getlastmodified>
            <d:getcontenttype>text/plain</d:getcontenttype>
            <d:getetag>"low-etag"</d:getetag>
            <d:resourcetype/>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
    </d:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path(
            "/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/%D1%84%D0%B0%D0%B9%D0%BB%201.txt",
        ))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml_lower))
        .expect(1)
        .mount(&server)
        .await;

    // Default namespace (no prefix) with entity in href
    let xml_default = r#"<?xml version="1.0" encoding="utf-8"?>
    <multistatus xmlns="DAV:">
      <response>
        <href>/R%26D%20Docs/</href>
        <propstat>
          <prop>
            <resourcetype><collection/></resourcetype>
            <getetag>"def-etag"</getetag>
          </prop>
          <status>HTTP/1.1 200 OK</status>
        </propstat>
      </response>
    </multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/R%26D%20Docs"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml_default))
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);

    let file = provider
        .get_metadata(&NodeRef::path("/Документы/файл 1.txt").unwrap())
        .await
        .unwrap();
    assert_eq!(file.name, "файл 1.txt");
    assert_eq!(file.path.as_deref(), Some("/Документы/файл 1.txt"));
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(file.size, Some(128));
    assert_eq!(file.hashes.etag.as_deref(), Some("\"low-etag\""));

    let dir = provider
        .get_metadata(&NodeRef::path("/R&D Docs").unwrap())
        .await
        .unwrap();
    assert_eq!(dir.name, "R&D Docs");
    assert_eq!(dir.kind, EntryKind::Folder);
    assert_eq!(dir.size, None);
    assert_eq!(dir.hashes.etag.as_deref(), Some("\"def-etag\""));
}

#[tokio::test]
async fn read_content_strips_authorization_on_cross_origin_redirect_and_keeps_on_same_origin() {
    let origin = MockServer::start().await;
    let cdn = MockServer::start().await;

    let expected_auth = basic_auth_header("alice", "s3cr3t-pass");
    let cdn_download_url = format!("{}/cdn/blob-123", cdn.uri());

    // Origin redirects to CDN on a different port (different origin)
    Mock::given(method("GET"))
        .and(path("/files/report.bin"))
        .and(header("Authorization", expected_auth.as_str()))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", cdn_download_url.as_str()),
        )
        .expect(1)
        .mount(&origin)
        .await;

    // CDN must NOT receive an Authorization header
    Mock::given(method("GET"))
        .and(path("/cdn/blob-123"))
        .respond_with(|req: &Request| {
            if req.headers.contains_key("authorization") {
                ResponseTemplate::new(500).set_body_string("Authorization leaked to CDN!")
            } else {
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/octet-stream")
                    .set_body_bytes(b"hello-from-cdn".to_vec())
            }
        })
        .expect(1)
        .mount(&cdn)
        .await;

    let provider = test_basic_provider(&origin, None);
    let content = provider
        .read_content(&NodeRef::path("/files/report.bin").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(content.bytes, b"hello-from-cdn");
    assert_eq!(
        content.mime_type.as_deref(),
        Some("application/octet-stream")
    );

    // Same-origin redirect SHOULD preserve Authorization
    Mock::given(method("GET"))
        .and(path("/files/old.txt"))
        .and(header("Authorization", expected_auth.as_str()))
        .respond_with(ResponseTemplate::new(307).insert_header("Location", "/files/new.txt"))
        .expect(1)
        .mount(&origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/files/new.txt"))
        .and(header("Authorization", expected_auth.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "text/plain; charset=utf-8")
                .set_body_string("same-origin-data"),
        )
        .expect(1)
        .mount(&origin)
        .await;

    let same = provider
        .read_content(&NodeRef::path("/files/old.txt").unwrap(), 1024, None)
        .await
        .unwrap();
    assert_eq!(same.bytes, b"same-origin-data");
    assert_eq!(same.mime_type.as_deref(), Some("text/plain"));
}

#[tokio::test]
async fn read_content_rejects_excessive_redirects_insecure_redirect_and_too_large() {
    let server = MockServer::start().await;

    // Too large response
    Mock::given(method("GET"))
        .and(path("/big.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 200]))
        .expect(1)
        .mount(&server)
        .await;

    // Infinite redirect loop
    Mock::given(method("GET"))
        .and(path("/loop"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/loop"))
        .mount(&server)
        .await;

    // Redirect to non-loopback plain http://
    Mock::given(method("GET"))
        .and(path("/downgrade"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", "http://insecure.example.com/file"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);

    let err = provider
        .read_content(&NodeRef::path("/big.bin").unwrap(), 100, None)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::TooLarge { limit: 100, .. }));

    let loop_err = provider
        .read_content(&NodeRef::path("/loop").unwrap(), 1024, None)
        .await
        .unwrap_err();
    assert!(matches!(loop_err, StorageError::Transport(_)));

    let downgrade_err = provider
        .read_content(&NodeRef::path("/downgrade").unwrap(), 1024, None)
        .await
        .unwrap_err();
    assert!(matches!(
        downgrade_err,
        StorageError::InvalidInput(_) | StorageError::Transport(_)
    ));
}

#[tokio::test]
async fn mkcol_put_move_copy_rename_delete_with_cyrillic_and_spaces() {
    let server = MockServer::start().await;

    // MKCOL success + 405/409 AlreadyExists
    Mock::given(method("MKCOL"))
        .and(path("/%D0%9F%D0%B0%D0%BF%D0%BA%D0%B0%201"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("MKCOL"))
        .and(path("/exists-405"))
        .respond_with(ResponseTemplate::new(405))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("MKCOL"))
        .and(path("/exists-409"))
        .respond_with(ResponseTemplate::new(409))
        .expect(1)
        .mount(&server)
        .await;

    // PUT with overwrite=true (Cyrillic + space)
    Mock::given(method("PUT"))
        .and(path(
            "/%D0%9F%D0%B0%D0%BF%D0%BA%D0%B0%201/%D0%A4%D0%B0%D0%B9%D0%BB%20%D0%BE%D1%82%D1%87%D1%91%D1%82.txt",
        ))
        .and(header("Content-Type", "text/plain"))
        .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"put-etag-1\""))
        .expect(1)
        .mount(&server)
        .await;

    // PUT with overwrite=false when file already exists -> PROPFIND returns 207
    Mock::given(method("PROPFIND"))
        .and(path("/existing.txt"))
        .and(header("Depth", "0"))
        .respond_with(
            ResponseTemplate::new(207).set_body_string(
                r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/existing.txt</D:href><D:propstat><D:prop><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    // PUT with overwrite=false when file does not exist -> PROPFIND 404 then PUT with If-None-Match: *
    Mock::given(method("PROPFIND"))
        .and(path("/brand-new.txt"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/brand-new.txt"))
        .and(header("If-None-Match", "*"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    // MOVE with percent-encoded Cyrillic & spaces in Destination
    let expected_move_dest = format!(
        "{}/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%9D%D0%BE%D0%B2%D0%BE%D0%B5%20%D0%B8%D0%BC%D1%8F.txt",
        server.uri()
    );
    Mock::given(method("MOVE"))
        .and(path(
            "/%D0%9F%D0%B0%D0%BF%D0%BA%D0%B0%201/%D0%A4%D0%B0%D0%B9%D0%BB%20%D0%BE%D1%82%D1%87%D1%91%D1%82.txt",
        ))
        .and(header("Destination", expected_move_dest.as_str()))
        .and(header("Overwrite", "T"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    // COPY
    let expected_copy_dest = format!(
        "{}/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%9A%D0%BE%D0%BF%D0%B8%D1%8F%201.txt",
        server.uri()
    );
    Mock::given(method("COPY"))
        .and(path(
            "/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%9D%D0%BE%D0%B2%D0%BE%D0%B5%20%D0%B8%D0%BC%D1%8F.txt",
        ))
        .and(header("Destination", expected_copy_dest.as_str()))
        .and(header("Overwrite", "T"))
        .and(header_exists("Depth"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    // RENAME (uses MOVE within same parent)
    let expected_rename_dest = format!(
        "{}/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%A4%D0%B8%D0%BD%D0%B0%D0%BB.txt",
        server.uri()
    );
    Mock::given(method("MOVE"))
        .and(path(
            "/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%9A%D0%BE%D0%BF%D0%B8%D1%8F%201.txt",
        ))
        .and(header("Destination", expected_rename_dest.as_str()))
        .and(header("Overwrite", "T"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    // DELETE
    Mock::given(method("DELETE"))
        .and(path(
            "/%D0%90%D1%80%D1%85%D0%B8%D0%B2/%D0%A4%D0%B8%D0%BD%D0%B0%D0%BB.txt",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);

    let folder = provider
        .create_folder(&NodeRef::root_path(), "Папка 1")
        .await
        .unwrap();
    assert_eq!(folder.kind, EntryKind::Folder);
    assert_eq!(folder.path.as_deref(), Some("/Папка 1"));

    assert!(matches!(
        provider
            .create_folder(&NodeRef::root_path(), "exists-405")
            .await,
        Err(StorageError::AlreadyExists(_))
    ));
    assert!(matches!(
        provider
            .create_folder(&NodeRef::root_path(), "exists-409")
            .await,
        Err(StorageError::AlreadyExists(_))
    ));

    let written = provider
        .write_content(
            &NodeRef::path("/Папка 1").unwrap(),
            "Файл отчёт.txt",
            b"hello",
            Some("text/plain"),
            true,
        )
        .await
        .unwrap();
    assert_eq!(written.path.as_deref(), Some("/Папка 1/Файл отчёт.txt"));
    assert_eq!(written.size, Some(5));
    assert_eq!(written.hashes.etag.as_deref(), Some("\"put-etag-1\""));

    assert!(matches!(
        provider
            .write_content(&NodeRef::root_path(), "existing.txt", b"x", None, false)
            .await,
        Err(StorageError::AlreadyExists(_))
    ));

    let new_file = provider
        .write_content(&NodeRef::root_path(), "brand-new.txt", b"ok", None, false)
        .await
        .unwrap();
    assert_eq!(new_file.path.as_deref(), Some("/brand-new.txt"));

    let moved = provider
        .move_entry(
            &NodeRef::path("/Папка 1/Файл отчёт.txt").unwrap(),
            &NodeRef::path("/Архив").unwrap(),
            Some("Новое имя.txt"),
        )
        .await
        .unwrap();
    assert_eq!(moved.path.as_deref(), Some("/Архив/Новое имя.txt"));

    let copied = provider
        .copy_entry(
            &NodeRef::path("/Архив/Новое имя.txt").unwrap(),
            &NodeRef::path("/Архив").unwrap(),
            Some("Копия 1.txt"),
        )
        .await
        .unwrap();
    assert_eq!(copied.path.as_deref(), Some("/Архив/Копия 1.txt"));

    let renamed = provider
        .rename_entry(&NodeRef::path("/Архив/Копия 1.txt").unwrap(), "Финал.txt")
        .await
        .unwrap();
    assert_eq!(renamed.path.as_deref(), Some("/Архив/Финал.txt"));

    provider
        .delete_entry(&NodeRef::path("/Архив/Финал.txt").unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn shares_return_unsupported_and_errors_redact_secrets() {
    let server = MockServer::start().await;

    Mock::given(method("DELETE"))
        .and(path("/secret.txt"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string("upstream error for password s3cr3t-pass and Bearer tok123"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);
    let target = NodeRef::path("/secret.txt").unwrap();

    assert!(matches!(
        provider.list_shares(&target).await,
        Err(StorageError::Unsupported(_))
    ));
    assert!(matches!(
        provider.create_share(&target, Some(3600)).await,
        Err(StorageError::Unsupported(_))
    ));
    assert!(matches!(
        provider.revoke_share(&target, None).await,
        Err(StorageError::Unsupported(_))
    ));

    let err = provider.delete_entry(&target).await.unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("s3cr3t-pass"), "password leaked: {msg}");
    assert!(!msg.contains("tok123"), "bearer token leaked: {msg}");
    assert!(msg.contains("[redacted]"));
}

#[tokio::test]
async fn stream_sha256_computes_digest_across_redirect_and_enforces_limit() {
    let origin = MockServer::start().await;
    let cdn = MockServer::start().await;

    let expected_auth = basic_auth_header("alice", "s3cr3t-pass");
    let payload = b"streaming sha256 payload over webdav";
    let expected_sha256 = hex::encode(Sha256::digest(payload));
    let cdn_url = format!("{}/blob/payload.bin", cdn.uri());

    Mock::given(method("GET"))
        .and(path("/files/payload.bin"))
        .and(header("Authorization", expected_auth.as_str()))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", cdn_url.as_str()))
        .expect(1)
        .mount(&origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/blob/payload.bin"))
        .respond_with(move |req: &Request| {
            if req.headers.contains_key("authorization") {
                ResponseTemplate::new(500).set_body_string("Authorization leaked to CDN")
            } else {
                ResponseTemplate::new(200).set_body_bytes(payload.to_vec())
            }
        })
        .expect(1)
        .mount(&cdn)
        .await;

    Mock::given(method("GET"))
        .and(path("/files/oversized.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 128]))
        .expect(1)
        .mount(&origin)
        .await;

    let provider = test_basic_provider(&origin, None);

    let hashed = provider
        .stream_sha256(&NodeRef::path("/files/payload.bin").unwrap(), 1024)
        .await
        .unwrap();
    assert_eq!(hashed.sha256, expected_sha256);
    assert_eq!(hashed.bytes, payload.len() as u64);

    let too_large = provider
        .stream_sha256(&NodeRef::path("/files/oversized.bin").unwrap(), 64)
        .await
        .unwrap_err();
    assert!(matches!(
        too_large,
        StorageError::TooLarge { limit: 64, .. }
    ));

    let root_err = provider
        .stream_sha256(&NodeRef::root_path(), 1024)
        .await
        .unwrap_err();
    assert!(matches!(root_err, StorageError::InvalidInput(_)));
}

#[tokio::test]
async fn propfind_requests_and_parses_nextcloud_oc_checksums() {
    let server = MockServer::start().await;

    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
      <d:response>
        <d:href>/Docs/</d:href>
        <d:propstat>
          <d:prop>
            <d:resourcetype><d:collection/></d:resourcetype>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
      <d:response>
        <d:href>/Docs/nested.bin</d:href>
        <d:propstat>
          <d:prop>
            <d:getcontentlength>512</d:getcontentlength>
            <d:getetag>"nc-etag-1"</d:getetag>
            <d:resourcetype/>
            <oc:checksums>
              <oc:checksum>SHA1:A94A8FE5CCB19BA61C4C0873D391E987982FBBD3 MD5:098F6BCD4621D373CADE4E832627B4F6 SHA256:9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08</oc:checksum>
            </oc:checksums>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
      <d:response>
        <d:href>/Docs/inline.bin</d:href>
        <d:propstat>
          <d:prop>
            <d:getcontentlength>16</d:getcontentlength>
            <d:resourcetype/>
            <oc:checksums>SHA256:ABCDEF0123456789 MD5:DEADBEEF</oc:checksums>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
    </d:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/Docs"))
        .and(header("Depth", "1"))
        .and(body_string_contains("oc:checksums"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml))
        .expect(1)
        .mount(&server)
        .await;

    let provider = test_basic_provider(&server, None);
    let page = provider
        .list_children(&NodeRef::path("/Docs").unwrap(), None, 50)
        .await
        .unwrap();

    assert_eq!(page.entries.len(), 2);

    let inline = &page.entries[0];
    assert_eq!(inline.name, "inline.bin");
    assert_eq!(inline.hashes.sha256.as_deref(), Some("abcdef0123456789"));
    assert_eq!(inline.hashes.md5.as_deref(), Some("deadbeef"));
    assert_eq!(inline.hashes.sha1, None);

    let nested = &page.entries[1];
    assert_eq!(nested.name, "nested.bin");
    assert_eq!(nested.hashes.etag.as_deref(), Some("\"nc-etag-1\""));
    assert_eq!(
        nested.hashes.sha1.as_deref(),
        Some("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3")
    );
    assert_eq!(
        nested.hashes.md5.as_deref(),
        Some("098f6bcd4621d373cade4e832627b4f6")
    );
    assert_eq!(
        nested.hashes.sha256.as_deref(),
        Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
    );
}

#[tokio::test]
async fn nextcloud_ocs_list_create_and_revoke_shares() {
    let server = MockServer::start().await;
    let expected_auth = basic_auth_header("alice", "s3cr3t-pass");

    // Verify from_account reflects webdav_nextcloud_ocs in capabilities().
    let store = MemoryCredentialStore::default().with_secret("nc", SecretKind::Password, "pw");
    let mut nc_cfg = StorageAccountConfig::for_provider(ProviderKind::WebDav);
    nc_cfg.endpoint = Some("https://cloud.example.com/nextcloud/remote.php/dav/files/alice".into());
    nc_cfg.username = Some("alice".into());
    nc_cfg.webdav_nextcloud_ocs = Some(true);
    let nc_from_cfg = WebDavProvider::from_account("nc", &nc_cfg, &store).unwrap();
    assert!(nc_from_cfg.capabilities().supports_share);

    // Mount OCS Share API endpoints under `/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares`
    let list_json = r#"{
      "ocs": {
        "meta": { "status": "ok", "statuscode": 200, "message": "OK" },
        "data": [
          {
            "id": "10",
            "share_type": 3,
            "permissions": 1,
            "url": "https://cloud.example.com/nextcloud/s/readToken",
            "expiration": "2027-01-15 00:00:00"
          },
          {
            "id": 22,
            "share_type": 3,
            "permissions": 15,
            "url": "https://cloud.example.com/nextcloud/s/editToken",
            "expiration": null
          },
          {
            "id": "33",
            "share_type": 0,
            "permissions": 1,
            "url": null
          }
        ]
      }
    }"#;

    Mock::given(method("GET"))
        .and(path(
            "/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares",
        ))
        .and(query_param("format", "json"))
        .and(query_param("path", "/Docs/report.pdf"))
        .and(header("OCS-APIRequest", "true"))
        .and(header("Authorization", expected_auth.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string(list_json))
        .expect(2)
        .mount(&server)
        .await;

    let create_json = r#"{
      "ocs": {
        "meta": { "status": "ok", "statuscode": 200, "message": "OK" },
        "data": {
          "id": "99",
          "share_type": 3,
          "permissions": 1,
          "url": "https://cloud.example.com/nextcloud/s/newShare99",
          "expiration": "2027-02-01 00:00:00"
        }
      }
    }"#;

    Mock::given(method("POST"))
        .and(path(
            "/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares",
        ))
        .and(query_param("format", "json"))
        .and(header("OCS-APIRequest", "true"))
        .and(header("Authorization", expected_auth.as_str()))
        .and(body_string_contains("shareType=3"))
        .and(body_string_contains("permissions=1"))
        .and(body_string_contains("expireDate="))
        .respond_with(ResponseTemplate::new(200).set_body_string(create_json))
        .expect(1)
        .mount(&server)
        .await;

    let ok_delete_json =
        r#"{"ocs":{"meta":{"status":"ok","statuscode":200,"message":"OK"},"data":[]}}"#;

    for share_id in ["99", "10", "22"] {
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares/{share_id}"
            )))
            .and(query_param("format", "json"))
            .and(header("OCS-APIRequest", "true"))
            .and(header("Authorization", expected_auth.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string(ok_delete_json))
            .expect(1)
            .mount(&server)
            .await;
    }

    // OCS failure returned inside HTTP 200 envelope
    Mock::given(method("GET"))
        .and(path(
            "/nextcloud/ocs/v2.php/apps/files_sharing/api/v1/shares",
        ))
        .and(query_param("format", "json"))
        .and(query_param("path", "/Docs/missing.pdf"))
        .and(header("OCS-APIRequest", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"ocs":{"meta":{"status":"failure","statuscode":404,"message":"File does not exist"},"data":[]}}"#,
        ))
        .expect(1)
        .mount(&server)
        .await;

    let provider = WebDavProvider::new_for_test(
        &format!("{}/nextcloud/remote.php/dav/files/alice", server.uri()),
        None,
        WebDavCredentials::Basic {
            username: "alice".into(),
            password: SecretString::new("s3cr3t-pass"),
        },
        ProviderKind::WebDav,
    )
    .unwrap()
    .with_nextcloud_ocs(true);

    assert!(provider.capabilities().supports_share);

    let target = NodeRef::path("/Docs/report.pdf").unwrap();

    // list_shares filters out non-link shares (no url) and maps roles
    let shares = provider.list_shares(&target).await.unwrap();
    assert_eq!(shares.len(), 2);
    assert_eq!(shares[0].id.as_deref(), Some("10"));
    assert_eq!(
        shares[0].url,
        "https://cloud.example.com/nextcloud/s/readToken"
    );
    assert_eq!(shares[0].role, "reader");
    assert_eq!(shares[0].expires_at.as_deref(), Some("2027-01-15 00:00:00"));
    assert!(!shares[0].is_presigned);

    assert_eq!(shares[1].id.as_deref(), Some("22"));
    assert_eq!(shares[1].role, "editor");
    assert_eq!(shares[1].expires_at, None);

    // create_share with expiration
    let created = provider.create_share(&target, Some(86_400)).await.unwrap();
    assert_eq!(created.id.as_deref(), Some("99"));
    assert_eq!(
        created.url,
        "https://cloud.example.com/nextcloud/s/newShare99"
    );
    assert_eq!(created.role, "reader");

    // revoke_share by explicit id
    provider.revoke_share(&target, Some("99")).await.unwrap();

    // revoke_share with None lists and deletes all public shares ("10" and "22")
    provider.revoke_share(&target, None).await.unwrap();

    // OCS failure status maps to NotFound
    let missing = provider
        .list_shares(&NodeRef::path("/Docs/missing.pdf").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(missing, StorageError::NotFound(_)));
}
