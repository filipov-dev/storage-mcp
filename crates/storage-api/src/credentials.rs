//! Secret credentials stored strictly in the OS keychain / secret store.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::error::StorageError;

/// Prefix for OS keychain service names (`storage-mcp.<kind>`).
pub const KEYCHAIN_SERVICE_PREFIX: &str = "storage-mcp";

/// Secret value wrapper that zeroes memory on drop and never leaks in `Debug`/`Display`.
#[derive(Clone)]
pub struct SecretString(String);

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([redacted])")
    }
}

/// Logical secret slot per profile in the system credential store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// Password or app password (Mail.ru Cloud WebDAV, Generic WebDAV Basic auth).
    Password,
    /// Bearer token for Generic WebDAV.
    BearerToken,
    /// S3 Access Key ID.
    S3AccessKeyId,
    /// S3 Secret Access Key.
    S3SecretAccessKey,
    /// OAuth 2.0 client secret (Google Drive, Yandex Disk).
    OAuthClientSecret,
    /// OAuth 2.0 refresh token (Yandex Disk, Google Drive, OneDrive Personal).
    OAuthRefreshToken,
}

impl SecretKind {
    pub const ALL: [Self; 6] = [
        Self::Password,
        Self::BearerToken,
        Self::S3AccessKeyId,
        Self::S3SecretAccessKey,
        Self::OAuthClientSecret,
        Self::OAuthRefreshToken,
    ];

    pub const fn service_suffix(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::BearerToken => "bearer-token",
            Self::S3AccessKeyId => "s3-access-key",
            Self::S3SecretAccessKey => "s3-secret-key",
            Self::OAuthClientSecret => "oauth-client-secret",
            Self::OAuthRefreshToken => "oauth-refresh-token",
        }
    }

    pub fn service_name(self) -> String {
        format!("{KEYCHAIN_SERVICE_PREFIX}.{}", self.service_suffix())
    }
}

/// Validate a profile name (ASCII alphanumeric, `-`, `_`, length 1..=64).
pub fn validate_profile_name(name: &str) -> Result<(), StorageError> {
    if name.is_empty() || name.len() > 64 {
        return Err(StorageError::InvalidInput(
            "profile name must be 1..=64 characters".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(StorageError::InvalidInput(format!(
            "invalid profile name `{name}`: allowed characters are A-Z, a-z, 0-9, `-`, `_`"
        )));
    }
    Ok(())
}

/// Abstract credential store (OS keychain in production, in-memory in tests).
pub trait CredentialStore: Send + Sync {
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<SecretString>, StorageError>;
    fn set(
        &self,
        profile: &str,
        kind: SecretKind,
        value: &SecretString,
    ) -> Result<(), StorageError>;
    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), StorageError>;

    /// Delete every secret kind associated with `profile`.
    fn delete_all(&self, profile: &str) -> Result<(), StorageError> {
        for kind in SecretKind::ALL {
            self.delete(profile, kind)?;
        }
        Ok(())
    }
}

/// Production credential store backed by OS Keychain / Secret Service / Credential Manager.
#[derive(Debug, Default)]
pub struct SystemCredentialStore;

impl SystemCredentialStore {
    fn entry(profile: &str, kind: SecretKind) -> Result<keyring::Entry, StorageError> {
        validate_profile_name(profile)?;
        keyring::Entry::new(&kind.service_name(), profile)
            .map_err(|err| StorageError::Credentials(format!("keychain entry error: {err}")))
    }
}

impl CredentialStore for SystemCredentialStore {
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<SecretString>, StorageError> {
        let entry = Self::entry(profile, kind)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(SecretString::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(StorageError::Credentials(format!(
                "failed to read `{}` for profile `{profile}`: {err}",
                kind.service_suffix()
            ))),
        }
    }

    fn set(
        &self,
        profile: &str,
        kind: SecretKind,
        value: &SecretString,
    ) -> Result<(), StorageError> {
        if value.is_empty() {
            return Err(StorageError::InvalidInput("secret value is empty".into()));
        }
        let entry = Self::entry(profile, kind)?;
        entry.set_password(value.expose()).map_err(|err| {
            StorageError::Credentials(format!(
                "failed to store `{}` for profile `{profile}`: {err}",
                kind.service_suffix()
            ))
        })
    }

    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), StorageError> {
        let entry = Self::entry(profile, kind)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(StorageError::Credentials(format!(
                "failed to delete `{}` for profile `{profile}`: {err}",
                kind.service_suffix()
            ))),
        }
    }
}

/// In-memory credential store for tests (never touches OS keychain).
#[derive(Debug, Default)]
pub struct MemoryCredentialStore {
    items: Mutex<HashMap<(String, SecretKind), SecretString>>,
}

impl MemoryCredentialStore {
    pub fn with_secret(self, profile: &str, kind: SecretKind, value: &str) -> Self {
        self.set(profile, kind, &SecretString::new(value))
            .expect("valid test secret");
        self
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<SecretString>, StorageError> {
        validate_profile_name(profile)?;
        let guard = self.items.lock().expect("lock poisoned");
        Ok(guard.get(&(profile.to_owned(), kind)).cloned())
    }

    fn set(
        &self,
        profile: &str,
        kind: SecretKind,
        value: &SecretString,
    ) -> Result<(), StorageError> {
        validate_profile_name(profile)?;
        if value.is_empty() {
            return Err(StorageError::InvalidInput("secret value is empty".into()));
        }
        let mut guard = self.items.lock().expect("lock poisoned");
        guard.insert((profile.to_owned(), kind), value.clone());
        Ok(())
    }

    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), StorageError> {
        validate_profile_name(profile)?;
        let mut guard = self.items.lock().expect("lock poisoned");
        guard.remove(&(profile.to_owned(), kind));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_does_not_leak_in_debug() {
        let s = SecretString::new("super-secret-value");
        assert!(!format!("{s:?}").contains("super-secret-value"));
    }

    #[test]
    fn memory_store_roundtrip_and_delete_all() {
        let store = MemoryCredentialStore::default();
        store
            .set("work", SecretKind::Password, &SecretString::new("p1"))
            .unwrap();
        store
            .set(
                "work",
                SecretKind::S3SecretAccessKey,
                &SecretString::new("k2"),
            )
            .unwrap();
        assert_eq!(
            store
                .get("work", SecretKind::Password)
                .unwrap()
                .unwrap()
                .expose(),
            "p1"
        );
        store.delete_all("work").unwrap();
        assert!(store.get("work", SecretKind::Password).unwrap().is_none());
        assert!(
            store
                .get("work", SecretKind::S3SecretAccessKey)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn validates_profile_names() {
        assert!(validate_profile_name("default").is_ok());
        assert!(validate_profile_name("my_work-01").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("has space").is_err());
    }
}
