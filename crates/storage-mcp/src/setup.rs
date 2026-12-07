//! Profile assembly for `serve` and `call`: provider factory, live policy reader and audit journal.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use mcp_kit::approval::{self, ApprovalStore};
use storage_api::providers::google_drive::GoogleDriveProvider;
use storage_api::providers::mail_ru::MailRuProvider;
use storage_api::providers::onedrive::OneDriveProvider;
use storage_api::providers::s3::S3Provider;
use storage_api::providers::webdav::WebDavProvider;
use storage_api::providers::yandex_disk::YandexDiskProvider;
use storage_api::{
    CredentialStore, ProviderKind, StorageAccountConfig, StorageError, StorageProvider,
    SystemCredentialStore,
};
use storage_mcp_core::jq::JqRunner;
use storage_mcp_core::server::DEFAULT_MAX_HASH_BYTES;
use storage_mcp_core::{
    FileJournal, Journal, Policy, PolicySource, ProviderSource, ServerConfig, StorageServer,
};

use crate::approved::{self, BIN, LoadedValue};
use crate::profiles::{Profile, ProfileRepo};

pub const DEFAULT_PROFILE: &str = "default";
pub const PROFILE_ENV: &str = "STORAGE_MCP_PROFILE";

type PolicyLoader = Arc<dyn Fn(&str) -> LoadedValue<Policy> + Send + Sync>;
type ConnectionLoader =
    Arc<dyn Fn(&str) -> anyhow::Result<Option<StorageAccountConfig>> + Send + Sync>;

/// External dependencies of [`Setup::load`] (system stores in production, fakes in tests).
pub struct Sources {
    pub credentials: Arc<dyn CredentialStore>,
    pub policy: PolicyLoader,
    pub connection: ConnectionLoader,
    pub approvals: Option<Arc<dyn ApprovalStore>>,
    pub jq: JqRunner,
    pub override_provider: Option<Arc<dyn ProviderSource>>,
    pub override_journal: Option<Arc<dyn Journal>>,
}

impl Sources {
    pub fn system() -> Self {
        Self {
            credentials: Arc::new(SystemCredentialStore),
            policy: Arc::new(approved::load_policy),
            connection: Arc::new(approved::load_connection),
            approvals: approval::platform_store(BIN).map(Arc::from),
            jq: crate::cli::jq_worker::current_runner(),
            override_provider: None,
            override_journal: None,
        }
    }
}

/// Instantiate the concrete [`StorageProvider`] for one approved account configuration.
pub fn build_provider(
    profile: &str,
    account: &StorageAccountConfig,
    credentials: Arc<dyn CredentialStore>,
) -> Result<Arc<dyn StorageProvider>, StorageError> {
    match account.provider {
        ProviderKind::YandexDisk => Ok(Arc::new(YandexDiskProvider::from_account(
            profile,
            account,
            credentials,
        )?)),
        ProviderKind::GoogleDrive => Ok(Arc::new(GoogleDriveProvider::from_account(
            profile,
            account,
            credentials,
        )?)),
        ProviderKind::OneDrivePersonal => Ok(Arc::new(OneDriveProvider::from_account(
            profile,
            account,
            credentials,
        )?)),
        ProviderKind::MailRu => Ok(Arc::new(MailRuProvider::from_account(
            profile,
            account,
            credentials.as_ref(),
        )?)),
        ProviderKind::WebDav => Ok(Arc::new(WebDavProvider::from_account(
            profile,
            account,
            credentials.as_ref(),
        )?)),
        ProviderKind::S3 => Ok(Arc::new(S3Provider::from_account(
            profile,
            account,
            credentials.as_ref(),
        )?)),
    }
}

struct LivePolicySource {
    profile: String,
    loader: PolicyLoader,
}

impl PolicySource for LivePolicySource {
    fn load_policy(&self) -> Policy {
        let loaded = (self.loader)(&self.profile);
        if let Some(warning) = loaded.warning {
            tracing::warn!(profile = %self.profile, "{warning}");
        }
        loaded.value
    }
}

struct LazyProviderSource {
    profile: String,
    connection_loader: ConnectionLoader,
    credentials: Arc<dyn CredentialStore>,
}

#[async_trait]
impl ProviderSource for LazyProviderSource {
    async fn provider(&self) -> Result<Arc<dyn StorageProvider>, StorageError> {
        let account = (self.connection_loader)(&self.profile)
            .map_err(|err| StorageError::Credentials(err.to_string()))?
            .ok_or_else(|| {
                StorageError::Unauthorized(format!(
                    "profile `{}` has no approved storage connection; configure it in `{BIN} ui`",
                    self.profile
                ))
            })?;
        build_provider(&self.profile, &account, Arc::clone(&self.credentials))
    }
}

/// Assembled runtime context for `serve` and `call`.
pub struct Setup {
    server: StorageServer,
    pub warnings: Vec<String>,
}

impl Setup {
    pub fn load(profile: &str, repo: &ProfileRepo, sources: &Sources) -> anyhow::Result<Self> {
        storage_api::validate_profile_name(profile)?;
        let mut warnings = Vec::new();

        let saved_profile = match repo.get(profile) {
            Ok(p) => p,
            Err(err) => {
                warnings.push(format!(
                    "cannot read profile `{profile}` from profiles.toml: {err}"
                ));
                None
            }
        };

        let approved_conn = match (sources.connection)(profile) {
            Ok(conn) => conn,
            Err(err) => {
                warnings.push(err.to_string());
                None
            }
        };

        if let (Some(file_prof), Some(approved)) = (&saved_profile, &approved_conn)
            && &file_prof.account != approved
        {
            warnings.push(format!(
                "profiles.toml for `{profile}` differs from the approved connection in the \
                 system keychain; using the approved connection (save changes in `{BIN} ui`)"
            ));
        }

        let initial_policy = (sources.policy)(profile);
        if let Some(w) = initial_policy.warning {
            warnings.push(w);
        }

        let provider_label = approved_conn
            .as_ref()
            .or_else(|| saved_profile.as_ref().map(|p| &p.account))
            .map(|a| a.provider.slug().to_owned())
            .unwrap_or_else(|| "unconfigured".to_owned());

        let allowed_dirs = resolve_dirs(
            profile,
            saved_profile.as_ref(),
            sources.approvals.as_deref(),
            &mut warnings,
        );

        let config = ServerConfig {
            profile: profile.to_owned(),
            provider_label,
            max_response_bytes: saved_profile.as_ref().and_then(|p| p.max_response_bytes),
            max_read_bytes: saved_profile.as_ref().and_then(|p| p.max_read_bytes),
            max_write_bytes: saved_profile.as_ref().and_then(|p| p.max_write_bytes),
            allowed_dirs,
            allow_hash_on_meta: saved_profile.as_ref().is_some_and(|p| p.allow_hash_on_meta),
            max_hash_bytes: saved_profile
                .as_ref()
                .and_then(|p| p.max_hash_bytes)
                .unwrap_or(DEFAULT_MAX_HASH_BYTES),
            jq: sources.jq.clone(),
            ..ServerConfig::default()
        };

        let provider: Arc<dyn ProviderSource> = match &sources.override_provider {
            Some(p) => Arc::clone(p),
            None => Arc::new(LazyProviderSource {
                profile: profile.to_owned(),
                connection_loader: Arc::clone(&sources.connection),
                credentials: Arc::clone(&sources.credentials),
            }),
        };

        let policy_source: Arc<dyn PolicySource> = Arc::new(LivePolicySource {
            profile: profile.to_owned(),
            loader: Arc::clone(&sources.policy),
        });

        let journal: Arc<dyn Journal> = match &sources.override_journal {
            Some(j) => Arc::clone(j),
            None => Arc::new(FileJournal::new(repo.journal_path(profile))),
        };

        let server = StorageServer::new(config, provider, policy_source, journal);
        Ok(Self { server, warnings })
    }

    pub fn server(&self) -> StorageServer {
        self.server.clone()
    }
}

/// Resolve `allow_path` directories from the profile, intersected with OS owner approvals.
///
/// If no directories are configured or approved, local filesystem exchange (`download_to_local`,
/// `upload_from_local`) stays disabled.
pub fn resolve_dirs(
    profile: &str,
    saved: Option<&Profile>,
    approvals: Option<&dyn ApprovalStore>,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let configured = saved.map(Profile::access).unwrap_or_default();
    match approval::verify(approvals, profile, &configured) {
        Ok(verified) => {
            warnings.extend(verified.warning(BIN, profile));
            verified.effective.allow_path
        }
        Err(err) => {
            warnings.push(format!(
                "the allowed directories of profile `{profile}` are invalid ({err}); local file \
                 exchange is disabled. Fix them in `{BIN} ui`"
            ));
            Vec::new()
        }
    }
}
