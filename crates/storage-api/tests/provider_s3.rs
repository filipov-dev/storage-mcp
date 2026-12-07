//! Integration tests for `S3Provider` using `wiremock` and AWS SigV4 vectors.

use chrono::{TimeZone as _, Utc};
use sha2::{Digest as _, Sha256};
use storage_api::config::{
    MAX_S3_PRESIGN_TTL_SECS, ProviderKind, S3AddressingStyle, StorageAccountConfig,
};
use storage_api::credentials::{MemoryCredentialStore, SecretKind};
use storage_api::error::StorageError;
use storage_api::model::{AddressingMode, EntryKind, NodeRef};
use storage_api::provider::StorageProvider;
use storage_api::providers::s3::{S3Provider, aws_uri_encode};
use storage_api::redact::redact_url;
use wiremock::matchers::{header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

#[test]
fn sigv4_matches_official_aws_s3_get_object_vector() {
    // Official AWS S3 SigV4 documentation example: GET Object
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    let provider = S3Provider::new_for_test(
        "https://s3.amazonaws.com",
        "us-east-1",
        "examplebucket",
        None,
        S3AddressingStyle::VirtualHosted,
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        3600,
    )
    .unwrap();

    let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let signed = provider
        .sign_request_at(
            "GET",
            Some("test.txt"),
            &[],
            &[("range", "bytes=0-9")],
            b"",
            ts,
        )
        .unwrap();

    assert_eq!(signed.host, "examplebucket.s3.amazonaws.com");
    assert_eq!(signed.canonical_uri, "/test.txt");
    assert_eq!(signed.amz_date, "20130524T000000Z");
    assert_eq!(
        signed.payload_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        signed.signed_headers,
        "host;range;x-amz-content-sha256;x-amz-date"
    );
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 \
         Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
         SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
         Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn sigv4_presigned_get_url_matches_official_aws_vector_and_redacts_cleanly() {
    // Official AWS S3 SigV4 documentation example: GET Object via Query Parameters
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
    let provider = S3Provider::new_for_test(
        "https://s3.amazonaws.com",
        "us-east-1",
        "examplebucket",
        None,
        S3AddressingStyle::VirtualHosted,
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        86400,
    )
    .unwrap();

    let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let url = provider.presign_get_url_at("test.txt", 86400, ts).unwrap();

    assert_eq!(
        url,
        "https://examplebucket.s3.amazonaws.com/test.txt?\
         X-Amz-Algorithm=AWS4-HMAC-SHA256&\
         X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
         X-Amz-Date=20130524T000000Z&\
         X-Amz-Expires=86400&\
         X-Amz-SignedHeaders=host&\
         X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );

    let redacted = redact_url(&url);
    assert!(!redacted.contains("aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"));
    assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(redacted.contains("X-Amz-Expires=86400"));
}

#[test]
fn path_style_and_virtual_hosted_url_building() {
    let path_style = S3Provider::new_for_test(
        "https://storage.yandexcloud.net",
        "ru-central1",
        "my-bucket",
        None,
        S3AddressingStyle::PathStyle,
        "ak",
        "sk",
        3600,
    )
    .unwrap();
    assert_eq!(
        path_style.build_object_url(None).unwrap().as_str(),
        "https://storage.yandexcloud.net/my-bucket"
    );
    assert_eq!(
        path_style
            .build_object_url(Some("dir/hello world.txt"))
            .unwrap()
            .as_str(),
        "https://storage.yandexcloud.net/my-bucket/dir/hello%20world.txt"
    );

    let vhost = S3Provider::new_for_test(
        "https://storage.yandexcloud.net",
        "ru-central1",
        "my-bucket",
        None,
        S3AddressingStyle::VirtualHosted,
        "ak",
        "sk",
        3600,
    )
    .unwrap();
    assert_eq!(
        vhost.build_object_url(None).unwrap().as_str(),
        "https://my-bucket.storage.yandexcloud.net/"
    );
    assert_eq!(
        vhost
            .build_object_url(Some("dir/hello world.txt"))
            .unwrap()
            .as_str(),
        "https://my-bucket.storage.yandexcloud.net/dir/hello%20world.txt"
    );

    assert_eq!(aws_uri_encode("a/b c~1.txt", false), "a/b%20c~1.txt");
    assert_eq!(aws_uri_encode("a/b c~1.txt", true), "a%2Fb%20c~1.txt");
}

#[tokio::test]
async fn check_connection_signs_list_objects_v2() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/test-bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("max-keys", "1"))
        .and(header_exists("x-amz-date"))
        .and(header_exists("x-amz-content-sha256"))
        .respond_with(|req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
                return ResponseTemplate::new(403).set_body_string("missing SigV4 auth");
            }
            ResponseTemplate::new(200).set_body_string(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                    <Name>test-bucket</Name>
                    <KeyCount>0</KeyCount>
                    <IsTruncated>false</IsTruncated>
                </ListBucketResult>"#,
            )
        })
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "test-bucket",
        None,
        S3AddressingStyle::PathStyle,
        "AKIA_TEST",
        "SECRET_TEST",
        3600,
    )
    .unwrap();
    assert_eq!(provider.kind(), ProviderKind::S3);
    assert_eq!(
        provider.capabilities().addressing,
        AddressingMode::PathBased
    );
    assert!(provider.capabilities().share_is_presigned);

    let info = provider.check_connection().await.unwrap();
    assert_eq!(info.provider, ProviderKind::S3);
    assert!(
        info.account_label
            .as_deref()
            .unwrap()
            .ends_with("/test-bucket")
    );
}

#[tokio::test]
async fn list_children_parses_common_prefixes_contents_entities_and_pagination() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("delimiter", "/"))
        .and(query_param("prefix", "docs/"))
        .and(query_param("max-keys", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Name>bucket</Name>
                <Prefix>docs/</Prefix>
                <Delimiter>/</Delimiter>
                <IsTruncated>true</IsTruncated>
                <NextContinuationToken>tok-page-2</NextContinuationToken>
                <CommonPrefixes>
                    <Prefix>docs/sub/</Prefix>
                </CommonPrefixes>
                <Contents>
                    <Key>docs/</Key>
                    <LastModified>2026-01-01T00:00:00.000Z</LastModified>
                    <ETag>"d41d8cd98f00b204e9800998ecf8427e"</ETag>
                    <Size>0</Size>
                </Contents>
                <Contents>
                    <Key>docs/R&amp;D report.pdf</Key>
                    <LastModified>2026-01-02T12:00:00.000Z</LastModified>
                    <ETag>"abc123etag"</ETag>
                    <Size>2048</Size>
                </Contents>
            </ListBucketResult>"#,
        ))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("delimiter", "/"))
        .and(query_param("prefix", "docs/"))
        .and(query_param("continuation-token", "tok-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Name>bucket</Name>
                <IsTruncated>false</IsTruncated>
                <Contents>
                    <Key>docs/readme.md</Key>
                    <LastModified>2026-01-03T00:00:00.000Z</LastModified>
                    <ETag>"fff999"</ETag>
                    <Size>128</Size>
                </Contents>
            </ListBucketResult>"#,
        ))
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "ak",
        "sk",
        3600,
    )
    .unwrap();

    let page1 = provider
        .list_children(&NodeRef::Path("/docs".into()), None, 2)
        .await
        .unwrap();
    // Exact folder marker `docs/` must be skipped -> 1 folder + 1 file
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].kind, EntryKind::Folder);
    assert_eq!(page1.entries[0].name, "sub");
    assert_eq!(page1.entries[0].path.as_deref(), Some("/docs/sub"));
    assert_eq!(page1.entries[0].size, None);

    assert_eq!(page1.entries[1].kind, EntryKind::File);
    assert_eq!(page1.entries[1].name, "R&D report.pdf");
    assert_eq!(
        page1.entries[1].path.as_deref(),
        Some("/docs/R&D report.pdf")
    );
    assert_eq!(page1.entries[1].size, Some(2048));
    assert_eq!(page1.entries[1].hashes.etag.as_deref(), Some("abc123etag"));
    assert_eq!(page1.next_cursor.as_deref(), Some("tok-page-2"));

    let page2 = provider
        .list_children(
            &NodeRef::Path("/docs".into()),
            page1.next_cursor.as_deref(),
            2,
        )
        .await
        .unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].name, "readme.md");
    assert!(page2.next_cursor.is_none());
}

#[tokio::test]
async fn get_metadata_reads_checksums_and_detects_virtual_folders() {
    let server = MockServer::start().await;

    // 1. Existing file with ETag + checksum headers
    Mock::given(method("HEAD"))
        .and(path("/bucket/data/file.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "4096")
                .insert_header("content-type", "application/octet-stream")
                .insert_header("last-modified", "Wed, 01 Jan 2026 00:00:00 GMT")
                .insert_header("etag", "\"0123456789abcdef0123456789abcdef\"")
                .insert_header("x-amz-checksum-sha256", "sha256-b64==")
                .insert_header("x-amz-checksum-sha1", "sha1-b64==")
                .insert_header("x-amz-checksum-crc32", "crc32-b64=="),
        )
        .mount(&server)
        .await;

    // 2. Virtual folder: HEAD returns 404, ListObjectsV2(prefix="virtual/", max-keys=1) returns item
    Mock::given(method("HEAD"))
        .and(path("/bucket/virtual"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("prefix", "virtual/"))
        .and(query_param("max-keys", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<ListBucketResult><Contents><Key>virtual/child.txt</Key><Size>1</Size></Contents></ListBucketResult>"#,
        ))
        .mount(&server)
        .await;

    // 3. Non-existent path: HEAD 404 + empty ListObjectsV2
    Mock::given(method("HEAD"))
        .and(path("/bucket/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("prefix", "missing/"))
        .and(query_param("max-keys", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult/>"))
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "ak",
        "sk",
        3600,
    )
    .unwrap();

    let root = provider.get_metadata(&NodeRef::root_path()).await.unwrap();
    assert_eq!(root.kind, EntryKind::Folder);
    assert_eq!(root.name, "/");
    assert_eq!(root.size, None);

    let file = provider
        .get_metadata(&NodeRef::Path("/data/file.bin".into()))
        .await
        .unwrap();
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(file.size, Some(4096));
    assert_eq!(file.mime_type.as_deref(), Some("application/octet-stream"));
    assert_eq!(
        file.hashes.etag.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    // Must never fake md5 from ETag (KMS / multipart safety)
    assert_eq!(file.hashes.md5, None);
    assert_eq!(file.hashes.sha256.as_deref(), Some("sha256-b64=="));
    assert_eq!(file.hashes.sha1.as_deref(), Some("sha1-b64=="));
    assert_eq!(file.hashes.crc32.as_deref(), Some("crc32-b64=="));

    let vdir = provider
        .get_metadata(&NodeRef::Path("/virtual".into()))
        .await
        .unwrap();
    assert_eq!(vdir.kind, EntryKind::Folder);
    assert_eq!(vdir.name, "virtual");
    assert_eq!(vdir.size, None);

    let err = provider
        .get_metadata(&NodeRef::Path("/missing".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::NotFound(_)));
}

#[tokio::test]
async fn read_write_create_folder_copy_move_delete_and_shares() {
    let server = MockServer::start().await;

    // create_folder -> PUT /bucket/newdir/
    Mock::given(method("PUT"))
        .and(path("/bucket/newdir/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    // write_content (overwrite = false) -> HEAD 404, then PUT
    Mock::given(method("HEAD"))
        .and(path("/bucket/newdir/hello.txt"))
        .respond_with(ResponseTemplate::new(404))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/bucket/newdir/hello.txt"))
        .and(header("content-type", "text/plain"))
        .and(header_exists("x-amz-content-sha256"))
        .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"etag-hello\""))
        .mount(&server)
        .await;

    // write_content (overwrite = false) conflict -> HEAD 200
    Mock::given(method("HEAD"))
        .and(path("/bucket/newdir/existing.txt"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "3"))
        .mount(&server)
        .await;

    // read_content -> GET
    Mock::given(method("GET"))
        .and(path("/bucket/newdir/hello.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain")
                .set_body_bytes(b"hello world".to_vec()),
        )
        .mount(&server)
        .await;

    // copy_entry -> PUT with x-amz-copy-source
    Mock::given(method("PUT"))
        .and(path("/bucket/archive/copied.txt"))
        .and(header("x-amz-copy-source", "/bucket/newdir/hello.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<CopyObjectResult><ETag>"etag-copy"</ETag><LastModified>2026-02-01T00:00:00Z</LastModified></CopyObjectResult>"#,
        ))
        .mount(&server)
        .await;

    // rename_entry (single file) -> PUT copy + DELETE source
    Mock::given(method("PUT"))
        .and(path("/bucket/archive/renamed.txt"))
        .and(header("x-amz-copy-source", "/bucket/archive/copied.txt"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                r#"<CopyObjectResult><ETag>"etag-renamed"</ETag></CopyObjectResult>"#,
            ),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/bucket/archive/copied.txt"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    // delete_entry (single file) -> HEAD 200 + DELETE
    Mock::given(method("HEAD"))
        .and(path("/bucket/archive/renamed.txt"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "11"))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/bucket/archive/renamed.txt"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    // delete_entry (folder prefix) -> HEAD 404 + ListObjectsV2 + DELETE each object
    Mock::given(method("HEAD"))
        .and(path("/bucket/oldfolder"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("prefix", "oldfolder/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<ListBucketResult>
                <IsTruncated>false</IsTruncated>
                <Contents><Key>oldfolder/</Key><Size>0</Size></Contents>
                <Contents><Key>oldfolder/a.txt</Key><Size>1</Size></Contents>
            </ListBucketResult>"#,
        ))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/bucket/oldfolder/"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/bucket/oldfolder/a.txt"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "ak",
        "sk",
        3600,
    )
    .unwrap();

    let dir = provider
        .create_folder(&NodeRef::root_path(), "newdir")
        .await
        .unwrap();
    assert_eq!(dir.kind, EntryKind::Folder);
    assert_eq!(dir.path.as_deref(), Some("/newdir"));

    let written = provider
        .write_content(
            &NodeRef::Path("/newdir".into()),
            "hello.txt",
            b"hello world",
            Some("text/plain"),
            false,
        )
        .await
        .unwrap();
    assert_eq!(written.size, Some(11));
    assert_eq!(written.hashes.etag.as_deref(), Some("etag-hello"));

    let conflict = provider
        .write_content(
            &NodeRef::Path("/newdir".into()),
            "existing.txt",
            b"abc",
            None,
            false,
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, StorageError::AlreadyExists(_)));

    let content = provider
        .read_content(&NodeRef::Path("/newdir/hello.txt".into()), 100, None)
        .await
        .unwrap();
    assert_eq!(content.bytes, b"hello world");
    assert_eq!(content.mime_type.as_deref(), Some("text/plain"));

    let too_large = provider
        .read_content(&NodeRef::Path("/newdir/hello.txt".into()), 4, None)
        .await
        .unwrap_err();
    assert!(matches!(too_large, StorageError::TooLarge { limit: 4, .. }));

    let copied = provider
        .copy_entry(
            &NodeRef::Path("/newdir/hello.txt".into()),
            &NodeRef::Path("/archive".into()),
            Some("copied.txt"),
        )
        .await
        .unwrap();
    assert_eq!(copied.path.as_deref(), Some("/archive/copied.txt"));
    assert_eq!(copied.hashes.etag.as_deref(), Some("etag-copy"));

    let renamed = provider
        .rename_entry(&NodeRef::Path("/archive/copied.txt".into()), "renamed.txt")
        .await
        .unwrap();
    assert_eq!(renamed.path.as_deref(), Some("/archive/renamed.txt"));

    provider
        .delete_entry(&NodeRef::Path("/archive/renamed.txt".into()))
        .await
        .unwrap();

    provider
        .delete_entry(&NodeRef::Path("/oldfolder".into()))
        .await
        .unwrap();

    // Presigned share creation & stateless list/revoke errors
    let share = provider
        .create_share(&NodeRef::Path("/newdir/hello.txt".into()), Some(600))
        .await
        .unwrap();
    assert!(share.is_presigned);
    assert_eq!(share.role, "reader");
    assert!(share.id.is_none());
    assert!(share.expires_at.is_some());
    assert!(share.url.contains("X-Amz-Signature="));
    assert!(share.url.contains("X-Amz-Expires=600"));

    let bad_ttl = provider
        .create_share(
            &NodeRef::Path("/newdir/hello.txt".into()),
            Some(MAX_S3_PRESIGN_TTL_SECS + 1),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_ttl, StorageError::InvalidInput(_)));

    assert!(matches!(
        provider
            .list_shares(&NodeRef::Path("/newdir/hello.txt".into()))
            .await,
        Err(StorageError::Unsupported(_))
    ));
    assert!(matches!(
        provider
            .revoke_share(&NodeRef::Path("/newdir/hello.txt".into()), None)
            .await,
        Err(StorageError::Unsupported(_))
    ));
}

#[test]
fn from_account_loads_secrets_from_store() {
    let mut cfg = StorageAccountConfig::for_provider(ProviderKind::S3);
    cfg.endpoint = Some("https://storage.yandexcloud.net".into());
    cfg.s3_bucket = Some("my-bucket".into());
    cfg.s3_region = Some("ru-central1".into());
    cfg.root_path = Some("/workspace".into());

    let store = MemoryCredentialStore::default()
        .with_secret("yc", SecretKind::S3AccessKeyId, "YCAJE_TEST")
        .with_secret("yc", SecretKind::S3SecretAccessKey, "YCM_SECRET");

    let provider = S3Provider::from_account("yc", &cfg, &store).unwrap();
    assert_eq!(provider.kind(), ProviderKind::S3);
}

#[tokio::test]
async fn stream_sha256_hashes_signed_get_and_enforces_limit() {
    let server = MockServer::start().await;
    let payload = b"s3 streaming sha256 test payload";
    let expected_hex = hex::encode(Sha256::digest(payload));

    Mock::given(method("GET"))
        .and(path("/bucket/logs/app.log"))
        .and(header_exists("authorization"))
        .and(header_exists("x-amz-date"))
        .and(header_exists("x-amz-content-sha256"))
        .respond_with(move |req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_HASH/") {
                return ResponseTemplate::new(403).set_body_string("missing SigV4 auth");
            }
            ResponseTemplate::new(200).set_body_bytes(payload.to_vec())
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/bucket/logs/missing.log"))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<Error><Code>NoSuchKey</Code><Message>Key not found</Message></Error>"#,
        ))
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "AKIA_HASH",
        "SECRET_HASH",
        3600,
    )
    .unwrap();

    let hashed = provider
        .stream_sha256(&NodeRef::Path("/logs/app.log".into()), 1024)
        .await
        .unwrap();
    assert_eq!(hashed.sha256, expected_hex);
    assert_eq!(hashed.bytes, payload.len() as u64);

    let too_large = provider
        .stream_sha256(&NodeRef::Path("/logs/app.log".into()), 10)
        .await
        .unwrap_err();
    assert!(matches!(
        too_large,
        StorageError::TooLarge { limit: 10, .. }
    ));

    let missing = provider
        .stream_sha256(&NodeRef::Path("/logs/missing.log".into()), 1024)
        .await
        .unwrap_err();
    assert!(matches!(missing, StorageError::NotFound(_)));

    assert!(matches!(
        provider.stream_sha256(&NodeRef::root_path(), 1024).await,
        Err(StorageError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn list_versions_filters_exact_key_and_parses_version_xml() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/bucket"))
        .and(query_param("versions", ""))
        .and(query_param("prefix", "docs/report.pdf"))
        .and(query_param("max-keys", "10"))
        .and(header_exists("authorization"))
        .and(header_exists("x-amz-date"))
        .respond_with(|req: &Request| {
            // Verify SigV4 canonical alphabetical query order: max-keys, prefix, versions
            let query = req.url.query().unwrap_or("");
            if query != "max-keys=10&prefix=docs%2Freport.pdf&versions=" {
                return ResponseTemplate::new(400)
                    .set_body_string(format!("unexpected query string: {query}"));
            }
            ResponseTemplate::new(200).set_body_string(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                    <Name>bucket</Name>
                    <Prefix>docs/report.pdf</Prefix>
                    <MaxKeys>10</MaxKeys>
                    <IsTruncated>false</IsTruncated>
                    <Version>
                        <Key>docs/report.pdf</Key>
                        <VersionId>ver-2</VersionId>
                        <IsLatest>true</IsLatest>
                        <LastModified>2026-03-01T12:00:00.000Z</LastModified>
                        <ETag>&quot;etag-v2&quot;</ETag>
                        <Size>2048</Size>
                        <Owner>
                            <ID>owner-1</ID>
                            <DisplayName>alice</DisplayName>
                        </Owner>
                    </Version>
                    <Version>
                        <Key>docs/report.pdf.bak</Key>
                        <VersionId>other-file-v1</VersionId>
                        <IsLatest>true</IsLatest>
                        <LastModified>2026-03-01T11:00:00.000Z</LastModified>
                        <ETag>"etag-other"</ETag>
                        <Size>512</Size>
                    </Version>
                    <DeleteMarker>
                        <Key>docs/report.pdf</Key>
                        <VersionId>dm-1</VersionId>
                        <IsLatest>false</IsLatest>
                        <LastModified>2026-02-15T00:00:00.000Z</LastModified>
                    </DeleteMarker>
                    <Version>
                        <Key>docs/report.pdf</Key>
                        <VersionId>ver-1</VersionId>
                        <IsLatest>false</IsLatest>
                        <LastModified>2026-02-01T08:30:00.000Z</LastModified>
                        <ETag>"etag-v1"</ETag>
                        <Size>1024</Size>
                    </Version>
                </ListVersionsResult>"#,
            )
        })
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "ak",
        "sk",
        3600,
    )
    .unwrap();

    let versions = provider
        .list_versions(&NodeRef::Path("/docs/report.pdf".into()), 10)
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);

    assert_eq!(versions[0].version_id, "ver-2");
    assert!(versions[0].is_latest);
    assert_eq!(
        versions[0].modified_at.as_deref(),
        Some("2026-03-01T12:00:00.000Z")
    );
    assert_eq!(versions[0].size, Some(2048));
    assert_eq!(versions[0].hashes.etag.as_deref(), Some("etag-v2"));

    assert_eq!(versions[1].version_id, "ver-1");
    assert!(!versions[1].is_latest);
    assert_eq!(
        versions[1].modified_at.as_deref(),
        Some("2026-02-01T08:30:00.000Z")
    );
    assert_eq!(versions[1].size, Some(1024));
    assert_eq!(versions[1].hashes.etag.as_deref(), Some("etag-v1"));

    assert!(matches!(
        provider.list_versions(&NodeRef::root_path(), 10).await,
        Err(StorageError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn read_version_sends_signed_version_id_query_param_and_enforces_limit() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/bucket/docs/report.pdf"))
        .and(query_param("versionId", "ver-1"))
        .and(header_exists("authorization"))
        .and(header_exists("x-amz-date"))
        .and(header_exists("x-amz-content-sha256"))
        .respond_with(|req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_VER/") {
                return ResponseTemplate::new(403).set_body_string("missing SigV4 auth");
            }
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/pdf")
                .set_body_bytes(b"old pdf bytes v1".to_vec())
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/bucket/docs/report.pdf"))
        .and(query_param("versionId", "missing-ver"))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<Error><Code>NoSuchVersion</Code><Message>The specified version does not exist.</Message></Error>"#,
        ))
        .mount(&server)
        .await;

    let provider = S3Provider::new_for_test(
        &server.uri(),
        "us-east-1",
        "bucket",
        None,
        S3AddressingStyle::PathStyle,
        "AKIA_VER",
        "SECRET_VER",
        3600,
    )
    .unwrap();

    // Verify SigV4 signing includes versionId in canonical_query
    let signed = provider
        .sign_request(
            "GET",
            Some("docs/report.pdf"),
            &[("versionId", "ver-1")],
            &[],
            b"",
        )
        .unwrap();
    assert_eq!(signed.canonical_query, "versionId=ver-1");
    assert!(
        signed
            .url
            .ends_with("/bucket/docs/report.pdf?versionId=ver-1")
    );

    let content = provider
        .read_version(&NodeRef::Path("/docs/report.pdf".into()), "ver-1", 1024)
        .await
        .unwrap();
    assert_eq!(content.bytes, b"old pdf bytes v1");
    assert_eq!(content.mime_type.as_deref(), Some("application/pdf"));

    let too_large = provider
        .read_version(&NodeRef::Path("/docs/report.pdf".into()), "ver-1", 4)
        .await
        .unwrap_err();
    assert!(matches!(too_large, StorageError::TooLarge { limit: 4, .. }));

    let missing = provider
        .read_version(
            &NodeRef::Path("/docs/report.pdf".into()),
            "missing-ver",
            1024,
        )
        .await
        .unwrap_err();
    assert!(matches!(missing, StorageError::NotFound(_)));

    assert!(matches!(
        provider
            .read_version(&NodeRef::Path("/docs/report.pdf".into()), "  ", 1024)
            .await,
        Err(StorageError::InvalidInput(_))
    ));
    assert!(matches!(
        provider
            .read_version(&NodeRef::root_path(), "ver-1", 1024)
            .await,
        Err(StorageError::InvalidInput(_))
    ));
}
