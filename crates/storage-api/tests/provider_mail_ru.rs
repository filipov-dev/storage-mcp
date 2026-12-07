//! Integration tests for `MailRuProvider` using `wiremock`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256};
use storage_api::config::{ProviderKind, StorageAccountConfig};
use storage_api::credentials::{MemoryCredentialStore, SecretKind};
use storage_api::error::StorageError;
use storage_api::model::{AddressingMode, EntryKind, NodeRef};
use storage_api::provider::StorageProvider;
use storage_api::providers::mail_ru::MailRuProvider;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn basic_auth_header(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes())
    )
}

#[test]
fn from_account_defaults_endpoint_and_validates_mail_ru() {
    let store = MemoryCredentialStore::default().with_secret(
        "mailru-work",
        SecretKind::Password,
        "app-password-secret",
    );

    let mut cfg = StorageAccountConfig::for_provider(ProviderKind::MailRu);
    cfg.endpoint = None; // should default to MAIL_RU_WEBDAV_URL
    cfg.username = Some("user@mail.ru".into());

    let provider = MailRuProvider::from_account("mailru-work", &cfg, &store).unwrap();
    assert_eq!(provider.kind(), ProviderKind::MailRu);
    let caps = provider.capabilities();
    assert_eq!(caps.addressing, AddressingMode::PathBased);
    assert_eq!(caps.native_hashes, vec!["etag"]);
    assert!(!caps.supports_share);
    assert!(!format!("{provider:?}").contains("app-password-secret"));

    // Wrong provider kind rejected
    let mut wrong = StorageAccountConfig::for_provider(ProviderKind::WebDav);
    wrong.endpoint = Some("https://webdav.example.com".into());
    wrong.username = Some("user@mail.ru".into());
    assert!(matches!(
        MailRuProvider::from_account("mailru-work", &wrong, &store),
        Err(StorageError::InvalidInput(_))
    ));

    // Insecure custom endpoint rejected
    cfg.endpoint = Some("http://webdav.cloud.mail.ru".into());
    assert!(matches!(
        MailRuProvider::from_account("mailru-work", &cfg, &store),
        Err(StorageError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn check_connection_and_cyrillic_listing() {
    let server = MockServer::start().await;
    let auth = basic_auth_header("user@mail.ru", "app-pass-xyz");

    let quota_xml = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>/</D:href>
        <D:propstat>
          <D:prop>
            <D:resourcetype><D:collection/></D:resourcetype>
            <D:quota-used-bytes>5000</D:quota-used-bytes>
            <D:quota-available-bytes>95000</D:quota-available-bytes>
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/"))
        .and(header("Depth", "0"))
        .and(header("Authorization", auth.as_str()))
        .respond_with(ResponseTemplate::new(207).set_body_string(quota_xml))
        .expect(1)
        .mount(&server)
        .await;

    let list_xml = r#"<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
      <d:response>
        <d:href>/</d:href>
        <d:propstat>
          <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
      <d:response>
        <d:href>/%D0%A4%D0%BE%D1%82%D0%BE%202026/</d:href>
        <d:propstat>
          <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
      <d:response>
        <d:href>/%D0%94%D0%BE%D0%B3%D0%BE%D0%B2%D0%BE%D1%80.docx</d:href>
        <d:propstat>
          <d:prop>
            <d:getcontentlength>2048</d:getcontentlength>
            <d:getetag>"mr-etag"</d:getetag>
            <d:resourcetype/>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
    </d:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/"))
        .and(header("Depth", "1"))
        .and(header("Authorization", auth.as_str()))
        .respond_with(ResponseTemplate::new(207).set_body_string(list_xml))
        .expect(1)
        .mount(&server)
        .await;

    let provider = MailRuProvider::new_for_test(&server.uri(), "user@mail.ru", "app-pass-xyz")
        .expect("valid mail.ru test provider");

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::MailRu);
    assert_eq!(info.account_label.as_deref(), Some("user@mail.ru"));
    assert_eq!(info.used_bytes, Some(5_000));
    assert_eq!(info.total_bytes, Some(100_000));

    let page = provider
        .list_children(&NodeRef::root_path(), None, 50)
        .await
        .unwrap();
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].name, "Договор.docx");
    assert_eq!(page.entries[0].kind, EntryKind::File);
    assert_eq!(page.entries[0].size, Some(2048));
    assert_eq!(page.entries[1].name, "Фото 2026");
    assert_eq!(page.entries[1].kind, EntryKind::Folder);
}

#[tokio::test]
async fn unauthorized_and_forbidden_include_mail_ru_guidance_and_redact_password() {
    let server = MockServer::start().await;

    Mock::given(method("PROPFIND"))
        .and(path("/"))
        .and(header("Depth", "0"))
        .respond_with(
            ResponseTemplate::new(401).set_body_string("invalid credentials secret-app-pw"),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PROPFIND"))
        .and(path("/forbidden"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(403).set_body_string("WebDAV disabled"))
        .expect(1)
        .mount(&server)
        .await;

    let provider =
        MailRuProvider::new_for_test(&server.uri(), "user@mail.ru", "secret-app-pw").unwrap();

    let err401 = provider.check_connection().await.unwrap_err();
    match &err401 {
        StorageError::Unauthorized(msg) => {
            assert!(
                msg.contains("app password"),
                "missing app password hint: {msg}"
            );
            assert!(msg.contains("Mail Space"), "missing Mail Space hint: {msg}");
            assert!(!msg.contains("secret-app-pw"), "password leaked: {msg}");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }

    let err403 = provider
        .get_metadata(&NodeRef::path("/forbidden").unwrap())
        .await
        .unwrap_err();
    match &err403 {
        StorageError::Forbidden(msg) => {
            assert!(
                msg.contains("app password"),
                "missing app password hint: {msg}"
            );
            assert!(msg.contains("Mail Space"), "missing Mail Space hint: {msg}");
        }
        other => panic!("expected Forbidden, got {other:?}"),
    }
}

#[tokio::test]
async fn cdn_redirect_strips_authorization_and_shares_are_unsupported() {
    let mailru = MockServer::start().await;
    let cdn = MockServer::start().await;

    let auth = basic_auth_header("user@mail.ru", "app-pass-xyz");
    let cdn_url = format!("{}/get/download-blob", cdn.uri());

    Mock::given(method("GET"))
        .and(path("/%D0%90%D1%80%D1%85%D0%B8%D0%B2.zip"))
        .and(header("Authorization", auth.as_str()))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", cdn_url.as_str()))
        .expect(1)
        .mount(&mailru)
        .await;

    Mock::given(method("GET"))
        .and(path("/get/download-blob"))
        .respond_with(|req: &Request| {
            if req.headers.contains_key("authorization") {
                ResponseTemplate::new(500).set_body_string("leaked auth header")
            } else {
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/zip")
                    .set_body_bytes(b"PK\x03\x04mailru".to_vec())
            }
        })
        .expect(1)
        .mount(&cdn)
        .await;

    let provider =
        MailRuProvider::new_for_test(&mailru.uri(), "user@mail.ru", "app-pass-xyz").unwrap();
    let target = NodeRef::path("/Архив.zip").unwrap();

    let read = provider.read_content(&target, 1024, None).await.unwrap();
    assert_eq!(read.bytes, b"PK\x03\x04mailru");
    assert_eq!(read.mime_type.as_deref(), Some("application/zip"));

    assert!(matches!(
        provider.list_shares(&target).await,
        Err(StorageError::Unsupported(_))
    ));
    assert!(matches!(
        provider.create_share(&target, None).await,
        Err(StorageError::Unsupported(_))
    ));
    assert!(matches!(
        provider.revoke_share(&target, None).await,
        Err(StorageError::Unsupported(_))
    ));
}

#[tokio::test]
async fn stream_sha256_delegates_to_webdav_and_enriches_auth_errors() {
    let mailru = MockServer::start().await;
    let cdn = MockServer::start().await;

    let auth = basic_auth_header("user@mail.ru", "app-pass-xyz");
    let payload = b"mailru-streaming-sha256-content";
    let expected_sha256 = hex::encode(Sha256::digest(payload));
    let cdn_url = format!("{}/cdn/blob.dat", cdn.uri());

    Mock::given(method("GET"))
        .and(path("/blob.dat"))
        .and(header("Authorization", auth.as_str()))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", cdn_url.as_str()))
        .expect(1)
        .mount(&mailru)
        .await;

    Mock::given(method("GET"))
        .and(path("/cdn/blob.dat"))
        .respond_with(move |req: &Request| {
            if req.headers.contains_key("authorization") {
                ResponseTemplate::new(500).set_body_string("leaked auth header")
            } else {
                ResponseTemplate::new(200).set_body_bytes(payload.to_vec())
            }
        })
        .expect(1)
        .mount(&cdn)
        .await;

    Mock::given(method("GET"))
        .and(path("/too-big.dat"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'z'; 100]))
        .expect(1)
        .mount(&mailru)
        .await;

    Mock::given(method("GET"))
        .and(path("/unauth.dat"))
        .respond_with(ResponseTemplate::new(401).set_body_string("denied"))
        .expect(1)
        .mount(&mailru)
        .await;

    let provider =
        MailRuProvider::new_for_test(&mailru.uri(), "user@mail.ru", "app-pass-xyz").unwrap();

    let hashed = provider
        .stream_sha256(&NodeRef::path("/blob.dat").unwrap(), 1024)
        .await
        .unwrap();
    assert_eq!(hashed.sha256, expected_sha256);
    assert_eq!(hashed.bytes, payload.len() as u64);

    let too_large = provider
        .stream_sha256(&NodeRef::path("/too-big.dat").unwrap(), 32)
        .await
        .unwrap_err();
    assert!(matches!(
        too_large,
        StorageError::TooLarge { limit: 32, .. }
    ));

    let unauth = provider
        .stream_sha256(&NodeRef::path("/unauth.dat").unwrap(), 1024)
        .await
        .unwrap_err();
    match unauth {
        StorageError::Unauthorized(msg) => {
            assert!(msg.contains("app password"), "missing guidance: {msg}");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
}
