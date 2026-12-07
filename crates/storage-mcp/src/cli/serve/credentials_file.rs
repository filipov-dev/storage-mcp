//! Container secret file loader (`credentials_file` in HTTP mode).
//!
//! In container deployments (Docker, Kubernetes) there is no OS keychain, so connection settings
//! and storage secrets can be supplied via a single TOML secret file (for example
//! `/run/secrets/storage-credentials`). The file must be a regular file readable only by its owner
//! (`0600` or `0400`): permissions are checked on the already-opened handle (`fstat`) to avoid
//! TOCTOU races. Symlinks are allowed (Kubernetes mounts secrets as symlinks); the target file is
//! verified.
//!
//! Secret values are zeroized on drop via [`SecretString`] and are never included in error
//! messages or logs.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, anyhow, bail};
use serde::Deserialize;
use storage_api::{
    CredentialStore, MemoryCredentialStore, OAuthScopeMode, ProviderKind, S3AddressingStyle,
    SecretKind, SecretString, StorageAccountConfig, WebDavAuthMethod,
};

use crate::setup::DEFAULT_PROFILE;

/// Upper bound on credentials file size (account settings plus tokens/passwords are compact).
const MAX_CREDENTIALS_FILE_BYTES: usize = 16 * 1024;

struct SecretField(SecretString);

impl<'de> Deserialize<'de> for SecretField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(SecretString::new(raw)))
    }
}

fn deserialize_provider<'de, D>(deserializer: D) -> Result<ProviderKind, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim() {
        "yandex_disk" => Ok(ProviderKind::YandexDisk),
        "google_drive" => Ok(ProviderKind::GoogleDrive),
        "onedrive_personal" | "one_drive_personal" => Ok(ProviderKind::OneDrivePersonal),
        "mail_ru" => Ok(ProviderKind::MailRu),
        "webdav" | "web_dav" => Ok(ProviderKind::WebDav),
        "s3" => Ok(ProviderKind::S3),
        other => Err(serde::de::Error::unknown_variant(
            other,
            &[
                "yandex_disk",
                "google_drive",
                "onedrive_personal",
                "mail_ru",
                "webdav",
                "s3",
            ],
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFileDoc {
    #[serde(deserialize_with = "deserialize_provider")]
    provider: ProviderKind,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    root_path: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    webdav_auth: Option<WebDavAuthMethod>,
    #[serde(default)]
    oauth_client_id: Option<String>,
    #[serde(default)]
    oauth_scope: Option<OAuthScopeMode>,
    #[serde(default)]
    s3_bucket: Option<String>,
    #[serde(default)]
    s3_region: Option<String>,
    #[serde(default)]
    s3_addressing: Option<S3AddressingStyle>,
    #[serde(default)]
    s3_presign_ttl_secs: Option<u64>,
    #[serde(default)]
    google_include_shared_drives: Option<bool>,
    #[serde(default)]
    google_drive_id: Option<String>,
    #[serde(default)]
    onedrive_tenant: Option<String>,
    #[serde(default)]
    webdav_nextcloud_ocs: Option<bool>,
    #[serde(default)]
    password: Option<SecretField>,
    #[serde(default)]
    bearer_token: Option<SecretField>,
    #[serde(default)]
    s3_access_key: Option<SecretField>,
    #[serde(default)]
    s3_secret_key: Option<SecretField>,
    #[serde(default)]
    oauth_client_secret: Option<SecretField>,
    #[serde(default)]
    oauth_refresh_token: Option<SecretField>,
}

/// Read, verify permissions and parse a container credentials TOML file.
///
/// Populates an in-memory credential store under [`DEFAULT_PROFILE`] and validates the account
/// configuration.
pub fn load(path: &Path) -> anyhow::Result<(StorageAccountConfig, Arc<MemoryCredentialStore>)> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("cannot open credentials file {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot read credentials file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("credentials file {} is not a regular file", path.display());
    }
    check_permissions(path, &metadata)?;

    let limit = MAX_CREDENTIALS_FILE_BYTES as u64 + 1;
    let mut bytes = Vec::new();
    if let Err(err) = file.take(limit).read_to_end(&mut bytes) {
        bytes.fill(0);
        return Err(err)
            .with_context(|| format!("cannot read credentials file {}", path.display()));
    }
    if bytes.len() > MAX_CREDENTIALS_FILE_BYTES {
        bytes.fill(0);
        bail!(
            "credentials file {} is larger than {MAX_CREDENTIALS_FILE_BYTES} bytes",
            path.display()
        );
    }
    let text = match String::from_utf8(bytes) {
        Ok(s) => SecretString::new(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            raw.fill(0);
            bail!("credentials file {} is not valid UTF-8", path.display());
        }
    };

    // Use `err.message()` instead of `Display` so raw TOML lines (which may contain secrets)
    // never appear in error messages.
    let doc: CredentialsFileDoc = toml::from_str(text.expose()).map_err(|err| {
        anyhow!(
            "cannot parse credentials file {}: {}",
            path.display(),
            err.message()
        )
    })?;

    let account = StorageAccountConfig {
        provider: doc.provider,
        endpoint: doc.endpoint,
        root_path: doc.root_path,
        username: doc.username,
        webdav_auth: doc.webdav_auth,
        oauth_client_id: doc.oauth_client_id,
        oauth_scope: doc.oauth_scope,
        s3_bucket: doc.s3_bucket,
        s3_region: doc.s3_region,
        s3_addressing: doc.s3_addressing,
        s3_presign_ttl_secs: doc.s3_presign_ttl_secs,
        google_include_shared_drives: doc.google_include_shared_drives,
        google_drive_id: doc.google_drive_id,
        onedrive_tenant: doc.onedrive_tenant,
        webdav_nextcloud_ocs: doc.webdav_nextcloud_ocs,
    };
    account
        .validate()
        .map_err(|err| anyhow!("invalid credentials file {}: {err}", path.display()))?;

    let store = MemoryCredentialStore::default();
    let mut has_secret = false;
    for (kind, field) in [
        (SecretKind::Password, doc.password),
        (SecretKind::BearerToken, doc.bearer_token),
        (SecretKind::S3AccessKeyId, doc.s3_access_key),
        (SecretKind::S3SecretAccessKey, doc.s3_secret_key),
        (SecretKind::OAuthClientSecret, doc.oauth_client_secret),
        (SecretKind::OAuthRefreshToken, doc.oauth_refresh_token),
    ] {
        if store_secret(&store, kind, field)? {
            has_secret = true;
        }
    }

    if !has_secret {
        bail!(
            "credentials file {} defines no storage secret (set `password`, `bearer_token`, \
             `s3_access_key`/`s3_secret_key`, or `oauth_refresh_token`)",
            path.display()
        );
    }

    Ok((account, Arc::new(store)))
}

fn store_secret(
    store: &MemoryCredentialStore,
    kind: SecretKind,
    field: Option<SecretField>,
) -> anyhow::Result<bool> {
    let Some(field) = field else {
        return Ok(false);
    };
    let trimmed = field.0.expose().trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let secret = SecretString::new(trimmed);
    store.set(DEFAULT_PROFILE, kind, &secret).map_err(|err| {
        anyhow!(
            "cannot store `{}` credential in memory: {err}",
            kind.service_suffix()
        )
    })?;
    Ok(true)
}

#[cfg(unix)]
fn check_permissions(path: &Path, metadata: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "credentials file {} is accessible by other users (mode {mode:04o}): allow access \
             only for its owner (chmod 600, or mode 0400 for a Docker secret)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(path: &Path, _metadata: &std::fs::Metadata) -> anyhow::Result<()> {
    bail!(
        "`credentials_file` {} is supported only on Unix (Docker and Kubernetes secrets); \
         configure a profile in the system keychain with `storage-mcp ui` instead",
        path.display()
    )
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    fn write_file(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn loads_owner_only_0600_0400_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let webdav_toml = r#"
provider = "webdav"
endpoint = "https://dav.example.com/remote.php/dav/files/alice"
username = "alice"
webdav_auth = "basic"
password = "super-secret-password"
"#;
        for mode in [0o600, 0o400] {
            let path = write_file(
                dir.path(),
                &format!("webdav-{mode:o}.toml"),
                webdav_toml,
                mode,
            );
            let (account, store) = load(&path).unwrap();
            assert_eq!(account.provider, ProviderKind::WebDav);
            assert_eq!(account.username.as_deref(), Some("alice"));
            assert_eq!(
                store
                    .get(DEFAULT_PROFILE, SecretKind::Password)
                    .unwrap()
                    .unwrap()
                    .expose(),
                "super-secret-password"
            );
        }

        let target = dir.path().join("webdav-600.toml");
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(load(&link).is_ok());

        let s3_toml = r#"
provider = "s3"
endpoint = "https://storage.yandexcloud.net"
s3_bucket = "my-bucket"
s3_region = "ru-central1"
s3_addressing = "path_style"
s3_access_key = "AKIA-TEST-KEY"
s3_secret_key = "s3-super-secret"
"#;
        let s3_path = write_file(dir.path(), "s3.toml", s3_toml, 0o600);
        let (account, store) = load(&s3_path).unwrap();
        assert_eq!(account.provider, ProviderKind::S3);
        assert_eq!(account.s3_bucket.as_deref(), Some("my-bucket"));
        assert_eq!(
            store
                .get(DEFAULT_PROFILE, SecretKind::S3AccessKeyId)
                .unwrap()
                .unwrap()
                .expose(),
            "AKIA-TEST-KEY"
        );
        assert_eq!(
            store
                .get(DEFAULT_PROFILE, SecretKind::S3SecretAccessKey)
                .unwrap()
                .unwrap()
                .expose(),
            "s3-super-secret"
        );

        let oauth_toml = r#"
provider = "yandex_disk"
oauth_client_id = "client-123"
oauth_client_secret = "client-secret-xyz"
oauth_refresh_token = "refresh-token-abc"
"#;
        let oauth_path = write_file(dir.path(), "oauth.toml", oauth_toml, 0o400);
        let (account, store) = load(&oauth_path).unwrap();
        assert_eq!(account.provider, ProviderKind::YandexDisk);
        assert_eq!(
            store
                .get(DEFAULT_PROFILE, SecretKind::OAuthClientSecret)
                .unwrap()
                .unwrap()
                .expose(),
            "client-secret-xyz"
        );
        assert_eq!(
            store
                .get(DEFAULT_PROFILE, SecretKind::OAuthRefreshToken)
                .unwrap()
                .unwrap()
                .expose(),
            "refresh-token-abc"
        );
    }

    #[test]
    fn rejects_open_permissions_unknown_fields_dirs_and_invalid_docs() {
        let dir = tempfile::tempdir().unwrap();
        let valid = "provider = \"webdav\"\nendpoint = \"https://dav.example.com\"\nusername = \"alice\"\npassword = \"top-secret-val\"\n";

        let open = write_file(dir.path(), "open.toml", valid, 0o644);
        let err = load(&open).unwrap_err().to_string();
        assert!(err.contains("accessible by other users"), "{err}");
        assert!(!err.contains("top-secret-val"), "{err}");

        let unknown = write_file(
            dir.path(),
            "unknown.toml",
            "provider = \"webdav\"\nendpoint = \"https://dav.example.com\"\nusername = \"alice\"\npassword = \"secret-never-leak\"\nunknown_field = \"val\"\n",
            0o600,
        );
        let err = load(&unknown).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "{err}");
        assert!(!err.contains("secret-never-leak"), "{err}");

        let bad_syntax = write_file(
            dir.path(),
            "bad.toml",
            "password = \"secret-must-not-appear-in-error\"\nbroken = [1, 2\n",
            0o600,
        );
        let err = load(&bad_syntax).unwrap_err().to_string();
        assert!(!err.contains("secret-must-not-appear-in-error"), "{err}");

        let no_secret = write_file(
            dir.path(),
            "no-secret.toml",
            "provider = \"webdav\"\nendpoint = \"https://dav.example.com\"\nusername = \"alice\"\n",
            0o600,
        );
        let err = load(&no_secret).unwrap_err().to_string();
        assert!(err.contains("defines no storage secret"), "{err}");

        let insecure_url = write_file(
            dir.path(),
            "http.toml",
            "provider = \"webdav\"\nendpoint = \"http://dav.example.com\"\nusername = \"alice\"\npassword = \"p\"\n",
            0o600,
        );
        assert!(load(&insecure_url).is_err());

        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = load(&subdir).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");

        let huge = format!("{valid}# {}\n", "x".repeat(MAX_CREDENTIALS_FILE_BYTES + 64));
        let huge_path = write_file(dir.path(), "huge.toml", &huge, 0o600);
        let err = load(&huge_path).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
    }
}
