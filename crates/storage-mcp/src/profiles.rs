//! Profiles stored in `~/.config/storage-mcp/profiles.toml` (non-secret settings only).
//!
//! Secrets (passwords, S3 keys, OAuth client secrets and refresh tokens) live strictly
//! in the OS keychain (`storage_api::credentials`). Approved connection settings and
//! tree access policies live in the OS keychain via `mcp_kit::approval::policy`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use storage_api::config::StorageAccountConfig;
use storage_api::credentials::{CredentialStore, validate_profile_name};

pub const CONFIG_DIR_ENV: &str = "STORAGE_MCP_CONFIG_DIR";
const APP_DIR: &str = "storage-mcp";
pub const PROFILES_FILE: &str = "profiles.toml";
const JOURNAL_DIR: &str = "journal";

pub const DEFAULT_JOURNAL_RETENTION_DAYS: u32 = 90;
pub const MAX_JOURNAL_RETENTION_DAYS: u32 = 3650;
pub const DEFAULT_MAX_READ_BYTES: u64 = 512 * 1024;
pub const DEFAULT_MAX_WRITE_BYTES: u64 = 512 * 1024;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProfile")]
pub struct Profile {
    #[serde(flatten)]
    pub account: StorageAccountConfig,
    pub journal_retention_days: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_read_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_write_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
}

#[derive(Deserialize)]
struct RawProfile {
    #[serde(flatten)]
    account: StorageAccountConfig,
    #[serde(default = "default_retention")]
    journal_retention_days: u32,
    #[serde(default)]
    max_read_bytes: Option<u64>,
    #[serde(default)]
    max_write_bytes: Option<u64>,
    #[serde(default)]
    max_response_bytes: Option<usize>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

fn default_retention() -> u32 {
    DEFAULT_JOURNAL_RETENTION_DAYS
}

impl TryFrom<RawProfile> for Profile {
    type Error = String;

    fn try_from(raw: RawProfile) -> Result<Self, Self::Error> {
        if let Some(name) = raw.unknown.keys().next() {
            return Err(format!(
                "unknown field `{}`; profiles.toml holds no passwords or keys, set them in \
                 `storage-mcp ui`",
                name.escape_debug()
            ));
        }
        Ok(Self {
            account: raw.account,
            journal_retention_days: raw.journal_retention_days,
            max_read_bytes: raw.max_read_bytes,
            max_write_bytes: raw.max_write_bytes,
            max_response_bytes: raw.max_response_bytes,
            log_level: raw.log_level,
        })
    }
}

impl Profile {
    pub fn new(account: StorageAccountConfig) -> Self {
        Self {
            account,
            journal_retention_days: DEFAULT_JOURNAL_RETENTION_DAYS,
            max_read_bytes: None,
            max_write_bytes: None,
            max_response_bytes: None,
            log_level: None,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.account.validate()?;
        if self.journal_retention_days == 0
            || self.journal_retention_days > MAX_JOURNAL_RETENTION_DAYS
        {
            bail!(
                "journal retention must be 1-{MAX_JOURNAL_RETENTION_DAYS} days, got {}",
                self.journal_retention_days
            );
        }
        if let Some(filter) = &self.log_level {
            crate::cli::serve::check_log_filter(filter)?;
        }
        Ok(())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ProfilesFile {
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Clone)]
pub struct ProfileRepo {
    config_dir: PathBuf,
    data_dir: PathBuf,
}

impl ProfileRepo {
    pub fn new(config_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            config_dir,
            data_dir,
        }
    }

    pub fn open_default() -> anyhow::Result<Self> {
        let config_dir =
            if let Some(env_dir) = std::env::var_os(CONFIG_DIR_ENV).filter(|v| !v.is_empty()) {
                PathBuf::from(env_dir)
            } else {
                dirs::config_dir()
                    .context("cannot determine OS config directory")?
                    .join(APP_DIR)
            };
        let data_dir = dirs::data_local_dir()
            .or_else(dirs::data_dir)
            .unwrap_or_else(|| config_dir.clone())
            .join(APP_DIR);
        Ok(Self::new(config_dir, data_dir))
    }

    pub fn profiles_path(&self) -> PathBuf {
        self.config_dir.join(PROFILES_FILE)
    }

    pub fn journal_path(&self, profile: &str) -> PathBuf {
        self.data_dir
            .join(JOURNAL_DIR)
            .join(format!("{profile}.jsonl"))
    }

    fn load_file(&self) -> anyhow::Result<ProfilesFile> {
        let path = self.profiles_path();
        match fs::read_to_string(&path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("failed to parse {}", path.display()))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ProfilesFile::default()),
            Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
        }
    }

    fn save_file(&self, file: &ProfilesFile) -> anyhow::Result<()> {
        fs::create_dir_all(&self.config_dir)
            .with_context(|| format!("failed to create {}", self.config_dir.display()))?;
        let text = toml::to_string_pretty(file).context("failed to serialize profiles.toml")?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.config_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        tmp.write_all(text.as_bytes())?;
        let path = self.profiles_path();
        tmp.persist(&path)
            .map_err(|err| err.error)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn list(&self) -> anyhow::Result<Vec<(String, Profile)>> {
        Ok(self.load_file()?.profiles.into_iter().collect())
    }

    pub fn get(&self, name: &str) -> anyhow::Result<Option<Profile>> {
        validate_profile_name(name)?;
        Ok(self.load_file()?.profiles.remove(name))
    }

    pub fn upsert(&self, name: &str, profile: Profile) -> anyhow::Result<()> {
        validate_profile_name(name)?;
        let mut file = self.load_file()?;
        file.profiles.insert(name.to_owned(), profile);
        self.save_file(&file)
    }

    /// Delete a profile cleanly: forgets OS approvals first, then removes credentials,
    /// journal file, and finally the entry in `profiles.toml`.
    pub fn delete(
        &self,
        name: &str,
        creds: &dyn CredentialStore,
        forget_approvals: impl FnOnce(&str) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        validate_profile_name(name)?;
        forget_approvals(name)?;
        creds.delete_all(name)?;
        let journal = self.journal_path(name);
        if journal.exists() {
            let _ = fs::remove_file(journal);
        }
        let mut file = self.load_file()?;
        file.profiles.remove(name);
        self.save_file(&file)
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }
}
