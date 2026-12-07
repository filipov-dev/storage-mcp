//! `serve --http-config`: Streamable HTTP MCP server (`POST /mcp`, `GET /health`) for local
//! services and containers.
//!
//! All HTTP settings live in one TOML file: common fields are parsed by [`HttpConfig`] and
//! storage-specific fields by [`HttpService`].
//!
//! Two credential modes are supported (mutually exclusive):
//! - **Container mode** (`credentials_file` set): reads account settings and secrets from an
//!   owner-only TOML secret file (`0600` or `0400`) and tree rules from `policy_file` (or a
//!   fail-closed empty policy when omitted), using an in-memory audit journal.
//! - **Host profile mode** (`profile` set or omitted): loads approved connection settings and the
//!   live tree access policy from the OS keychain (reloaded on every tool call), enforces owner
//!   approvals on `allow_path`, and records audit entries to the profile's `FileJournal`.
//!
//! Every client bearer token (`[[tokens]]`) has an `access` ceiling (`read`, `write`, or
//! `destructive`) enforced monotonically on top of the active tree policy via
//! [`CappedPolicySource`].

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use mcp_kit::approval::{self, ApprovalStore};
use mcp_kit::http::{AccessTokens, HttpConfig, HttpSpec, MAX_TOKEN_LEN, MIN_TOKEN_LEN};
use mcp_kit::{AccessLevel as KitAccessLevel, ProfileAccess};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use storage_api::{
    CredentialStore, StorageAccountConfig, StorageError, StorageProvider, SystemCredentialStore,
    validate_profile_name,
};
use storage_mcp_core::jq::JqRunner;
use storage_mcp_core::policy::{AccessLevel, MAX_EXPORT_JSON_BYTES, PolicyMode};
use storage_mcp_core::{
    DEFAULT_MAX_HASH_BYTES, FileJournal, Journal, MemoryJournal, MemoryPolicySource, Policy,
    PolicySource, ProviderSource, ServerConfig, StorageServer,
};
use tokio_util::sync::CancellationToken;

use super::{check_log_filter, credentials_file, init_logging};
use crate::approved::{self, BIN, LoadedValue};
use crate::profiles::{Profile, ProfileRepo};
use crate::setup::{DEFAULT_PROFILE, build_provider};

/// Default listen address: loopback only.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8770";
/// MCP Streamable HTTP endpoint path.
pub const MCP_PATH: &str = "/mcp";
/// Unauthenticated readiness probe path.
pub const HEALTH_PATH: &str = "/health";
/// Hostnames always allowed in `Host` (with any port).
pub const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];
/// Default MCP request body limit: 1 MiB.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
const CHALLENGE: &str = "Bearer realm=\"storage-mcp\"";

const HTTP_SPEC: HttpSpec = HttpSpec {
    tokens: true,
    token_options: &[],
    files: true,
};

/// Storage-specific fields in the HTTP config TOML file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpService {
    /// Profile from `profiles.toml` + OS keychain (host mode).
    pub profile: Option<String>,
    /// Container secret TOML file (`0600` or `0400`) instead of `profile`.
    pub credentials_file: Option<PathBuf>,
    /// Exported tree access policy JSON file (container mode; omitted -> fail-closed empty policy).
    pub policy_file: Option<PathBuf>,
    /// Allow `compute_hash` to stream-hash files when the policy only grants `Meta`.
    pub allow_hash_on_meta: bool,
    /// Maximum bytes read by `read_file` / `download_to_local` / `read_version`.
    pub max_read_bytes: Option<u64>,
    /// Maximum bytes uploaded by `write_file` / `upload_from_local`.
    pub max_write_bytes: Option<u64>,
    /// Maximum serialized tool response size in bytes.
    pub max_response_bytes: Option<usize>,
    /// Maximum bytes streamed by `compute_hash`.
    pub max_hash_bytes: Option<u64>,
}

/// Parsed HTTP server config file.
pub type HttpFile = HttpConfig<HttpService>;

/// HTTP transport options.
#[derive(Debug, Clone)]
pub struct HttpOptions {
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub max_request_bytes: usize,
}

type PolicyLoader = Arc<dyn Fn(&str) -> LoadedValue<Policy> + Send + Sync>;
type ConnectionLoader =
    Arc<dyn Fn(&str) -> anyhow::Result<Option<StorageAccountConfig>> + Send + Sync>;

/// External dependencies of [`HttpSetup::load_with_sources`] (system stores in production, fakes in tests).
pub struct HttpSources {
    pub credentials: Arc<dyn CredentialStore>,
    pub policy: PolicyLoader,
    pub connection: ConnectionLoader,
    pub jq: JqRunner,
    pub override_provider: Option<Arc<dyn ProviderSource>>,
    pub override_journal: Option<Arc<dyn Journal>>,
}

impl HttpSources {
    pub fn system() -> Self {
        Self {
            credentials: Arc::new(SystemCredentialStore),
            policy: Arc::new(approved::load_policy),
            connection: Arc::new(approved::load_connection),
            jq: crate::cli::jq_worker::current_runner(),
            override_provider: None,
            override_journal: None,
        }
    }
}

/// Map an `mcp_kit` token access ceiling to a storage `(AccessLevel, allow_share)` pair.
///
/// `Read` tokens cap every node grant at `AccessLevel::Read` and disable `share` so read-only
/// tokens can never invoke `create_share` or `revoke_share`.
pub fn token_ceiling(access: KitAccessLevel) -> (AccessLevel, bool) {
    match access {
        KitAccessLevel::Read => (AccessLevel::Read, false),
        KitAccessLevel::Write => (AccessLevel::Write, true),
        KitAccessLevel::Destructive => (AccessLevel::Delete, true),
    }
}

/// Monotonically cap every grant in `policy` to at most `(max_level, allow_share)`.
///
/// Never widens access, never removes or weakens `deny_patterns`, and clears `share` whenever
/// `allow_share` is `false` or the capped level is [`AccessLevel::None`].
pub fn cap_policy(mut policy: Policy, max_level: AccessLevel, allow_share: bool) -> Policy {
    if let PolicyMode::AllDisk { level, share } = &mut policy.mode {
        *level = (*level).min(max_level);
        *share = *share && allow_share && *level > AccessLevel::None;
    }
    for rule in &mut policy.rules {
        rule.grant.level = rule.grant.level.min(max_level);
        rule.grant.share = rule.grant.share && allow_share && rule.grant.level > AccessLevel::None;
    }
    policy
}

struct CappedPolicySource {
    inner: Arc<dyn PolicySource>,
    max_level: AccessLevel,
    allow_share: bool,
}

impl PolicySource for CappedPolicySource {
    fn load_policy(&self) -> Policy {
        cap_policy(self.inner.load_policy(), self.max_level, self.allow_share)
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

struct StaticAccountProviderSource {
    account: StorageAccountConfig,
    credentials: Arc<dyn CredentialStore>,
}

#[async_trait]
impl ProviderSource for StaticAccountProviderSource {
    async fn provider(&self) -> Result<Arc<dyn StorageProvider>, StorageError> {
        build_provider(
            DEFAULT_PROFILE,
            &self.account,
            Arc::clone(&self.credentials),
        )
    }
}

struct LazyProfileProviderSource {
    profile: String,
    connection_loader: ConnectionLoader,
    credentials: Arc<dyn CredentialStore>,
}

#[async_trait]
impl ProviderSource for LazyProfileProviderSource {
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

/// Everything HTTP mode needs: listen address, transport rules, tokens, and server template.
pub struct HttpSetup {
    pub listen: SocketAddr,
    pub http: HttpOptions,
    pub tokens: AccessTokens,
    pub server_config: ServerConfig,
    pub max_access: KitAccessLevel,
    provider: Arc<dyn ProviderSource>,
    policy: Arc<dyn PolicySource>,
    journal: Arc<dyn Journal>,
    pub warning: Option<String>,
}

impl std::fmt::Debug for HttpSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSetup")
            .field("listen", &self.listen)
            .field("http", &self.http)
            .field("tokens", &self.tokens)
            .field("max_access", &self.max_access)
            .field("warning", &self.warning)
            .finish_non_exhaustive()
    }
}

impl HttpSetup {
    pub fn load(
        file: HttpFile,
        repo: Option<&ProfileRepo>,
        approvals: Option<&dyn ApprovalStore>,
    ) -> anyhow::Result<Self> {
        Self::load_with_sources(file, repo, approvals, &HttpSources::system())
    }

    pub fn load_with_sources(
        mut file: HttpFile,
        repo: Option<&ProfileRepo>,
        approvals: Option<&dyn ApprovalStore>,
        sources: &HttpSources,
    ) -> anyhow::Result<Self> {
        file.config.validate().map_err(|err| anyhow!(err))?;
        if !file.config.tools_file.is_empty() {
            bail!(
                "custom tools files (`tools_file`) are not supported by {BIN}; remove them from \
                 the HTTP config"
            );
        }
        if !file.config.toolsets.is_empty()
            || file
                .tokens
                .clients()
                .any(|client| client.toolsets.is_some())
        {
            bail!(
                "`toolsets` is not used by {BIN}; control access via tree policy rules and token \
                 `access`"
            );
        }
        if let Some(level) = file.config.limits.log_level.as_deref() {
            check_log_filter(level)?;
        }

        let max_response_bytes = file
            .config
            .limits
            .max_response_bytes
            .or(file.service.max_response_bytes);
        if max_response_bytes == Some(0) {
            bail!("`max_response_bytes` must be greater than 0");
        }
        if file.service.max_read_bytes == Some(0) {
            bail!("`max_read_bytes` must be greater than 0");
        }
        if file.service.max_write_bytes == Some(0) {
            bail!("`max_write_bytes` must be greater than 0");
        }
        if file.service.max_hash_bytes == Some(0) {
            bail!("`max_hash_bytes` must be greater than 0");
        }

        if file.service.profile.is_some() && file.service.credentials_file.is_some() {
            bail!("use either `profile` or `credentials_file` in the HTTP config, not both");
        }
        if file.service.credentials_file.is_none() && file.service.policy_file.is_some() {
            bail!(
                "`policy_file` can only be used with `credentials_file` (container mode); in \
                 profile mode the access policy is always loaded from the owner-approved system \
                 keychain"
            );
        }

        let mut warning = None;
        let resolved = if let Some(creds_path) = file.service.credentials_file.as_deref() {
            let (account, mem_creds) = credentials_file::load(creds_path)?;
            let container_policy = match file.service.policy_file.as_deref() {
                Some(policy_path) => load_policy_file(policy_path)?,
                None => Policy::default(),
            };
            let provider_label = account.provider.slug().to_owned();
            let provider: Arc<dyn ProviderSource> = match &sources.override_provider {
                Some(p) => Arc::clone(p),
                None => Arc::new(StaticAccountProviderSource {
                    account,
                    credentials: mem_creds,
                }),
            };
            let policy: Arc<dyn PolicySource> = Arc::new(MemoryPolicySource::new(container_policy));
            let journal: Arc<dyn Journal> = match &sources.override_journal {
                Some(j) => Arc::clone(j),
                None => Arc::new(MemoryJournal::new()),
            };
            ResolvedMode {
                profile_name: DEFAULT_PROFILE.to_owned(),
                provider_label,
                provider,
                policy,
                journal,
                allowed_dirs: file.config.access.allow_path.clone(),
                limits: ResolvedLimits {
                    max_read_bytes: file.service.max_read_bytes,
                    max_write_bytes: file.service.max_write_bytes,
                    max_response_bytes,
                    max_hash_bytes: file
                        .service
                        .max_hash_bytes
                        .unwrap_or(DEFAULT_MAX_HASH_BYTES),
                },
            }
        } else {
            let profile = file
                .service
                .profile
                .take()
                .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
            validate_profile_name(&profile)?;
            let Some(repo) = repo else {
                bail!(
                    "cannot read profiles: set `credentials_file` in the HTTP config for \
                     container deployments"
                );
            };
            let saved_profile = repo.get(&profile)?;

            // Enforce owner approvals for local `allow_path` directories without widening beyond
            // `profiles.toml` or OS approvals. Cloud read/write/delete rights are enforced by the
            // owner-approved live keychain policy (`storage-mcp.policy`) capped by each token's
            // `access` ceiling.
            let configured_paths = saved_profile
                .as_ref()
                .map(Profile::access)
                .unwrap_or_default();
            let requested_paths =
                ProfileAccess::new(KitAccessLevel::Read, file.config.access.allow_path.clone());
            let verified = approval::verify(approvals, &profile, &configured_paths)
                .map_err(|err| anyhow!(err))?;
            verified
                .configured
                .ensure_covers(&requested_paths)
                .map_err(|cause| {
                    anyhow!(
                        "the HTTP config asks for local directories beyond profile `{profile}`: \
                         {cause}. Change the profile with `{BIN} ui` or lower `allow_path` in the \
                         file"
                    )
                })?;
            let effective_paths = verified.effective.meet(&requested_paths);
            if effective_paths != requested_paths {
                warning = Some(format!(
                    "the HTTP config sets `{}` access, but only `{}` of it is approved for \
                     profile `{profile}` on this Mac; running with `{}`. Approve the access with \
                     `{BIN} ui` (Touch ID or your macOS password)",
                    requested_paths.summary(),
                    effective_paths.summary(),
                    effective_paths.summary(),
                ));
            }
            file.config.access.allow_path = effective_paths.allow_path.clone();

            let approved_conn = (sources.connection)(&profile).ok().flatten();
            let provider_label = approved_conn
                .as_ref()
                .or_else(|| saved_profile.as_ref().map(|p| &p.account))
                .map(|a| a.provider.slug().to_owned())
                .unwrap_or_else(|| "unconfigured".to_owned());

            let provider: Arc<dyn ProviderSource> = match &sources.override_provider {
                Some(p) => Arc::clone(p),
                None => Arc::new(LazyProfileProviderSource {
                    profile: profile.clone(),
                    connection_loader: Arc::clone(&sources.connection),
                    credentials: Arc::clone(&sources.credentials),
                }),
            };
            let policy: Arc<dyn PolicySource> = Arc::new(LivePolicySource {
                profile: profile.clone(),
                loader: Arc::clone(&sources.policy),
            });
            let journal: Arc<dyn Journal> = match &sources.override_journal {
                Some(j) => Arc::clone(j),
                None => Arc::new(FileJournal::new(repo.journal_path(&profile))),
            };
            ResolvedMode {
                profile_name: profile,
                provider_label,
                provider,
                policy,
                journal,
                allowed_dirs: effective_paths.allow_path,
                limits: ResolvedLimits {
                    max_read_bytes: file
                        .service
                        .max_read_bytes
                        .or_else(|| saved_profile.as_ref().and_then(|p| p.max_read_bytes)),
                    max_write_bytes: file
                        .service
                        .max_write_bytes
                        .or_else(|| saved_profile.as_ref().and_then(|p| p.max_write_bytes)),
                    max_response_bytes: max_response_bytes
                        .or_else(|| saved_profile.as_ref().and_then(|p| p.max_response_bytes)),
                    max_hash_bytes: file
                        .service
                        .max_hash_bytes
                        .or_else(|| saved_profile.as_ref().and_then(|p| p.max_hash_bytes))
                        .unwrap_or(DEFAULT_MAX_HASH_BYTES),
                },
            }
        };

        let server_config = ServerConfig {
            profile: resolved.profile_name,
            provider_label: resolved.provider_label,
            max_response_bytes: resolved.limits.max_response_bytes,
            max_read_bytes: resolved.limits.max_read_bytes,
            max_write_bytes: resolved.limits.max_write_bytes,
            allowed_dirs: resolved.allowed_dirs,
            allow_hash_on_meta: file.service.allow_hash_on_meta,
            max_hash_bytes: resolved.limits.max_hash_bytes,
            jq: sources.jq.clone(),
            ..ServerConfig::default()
        };

        let listen = match file.listen {
            Some(listen) => listen,
            None => DEFAULT_LISTEN
                .parse()
                .context("invalid default listen address")?,
        };

        Ok(Self {
            listen,
            http: HttpOptions {
                allowed_hosts: allowed_hosts(listen, &file.allowed_hosts),
                allowed_origins: file.allowed_origins,
                max_request_bytes: file.max_request_bytes.unwrap_or(DEFAULT_MAX_REQUEST_BYTES),
            },
            tokens: file.tokens,
            server_config,
            max_access: file.config.access.level,
            provider: resolved.provider,
            policy: resolved.policy,
            journal: resolved.journal,
            warning,
        })
    }

    /// Build per-token [`StorageServer`] instances sharing the provider and audit journal, each
    /// wrapped in a monotonic [`CappedPolicySource`] matching its token `access` ceiling.
    pub fn clients(self) -> Clients {
        let mut built: Vec<(KitAccessLevel, StorageServer)> = Vec::new();
        let mut servers = Vec::new();
        for client in self.tokens.clients() {
            let server = match built.iter().find(|(level, _)| *level == client.access) {
                Some((_, server)) => server.clone(),
                None => {
                    let (max_level, allow_share) = token_ceiling(client.access);
                    let capped_policy: Arc<dyn PolicySource> = Arc::new(CappedPolicySource {
                        inner: Arc::clone(&self.policy),
                        max_level,
                        allow_share,
                    });
                    let server = StorageServer::new(
                        self.server_config.clone(),
                        Arc::clone(&self.provider),
                        capped_policy,
                        Arc::clone(&self.journal),
                    );
                    built.push((client.access, server.clone()));
                    server
                }
            };
            servers.push(ClientServer {
                name: client.name.clone(),
                server,
            });
        }
        Clients {
            tokens: self.tokens,
            servers,
        }
    }
}

struct ResolvedMode {
    profile_name: String,
    provider_label: String,
    provider: Arc<dyn ProviderSource>,
    policy: Arc<dyn PolicySource>,
    journal: Arc<dyn Journal>,
    allowed_dirs: Vec<PathBuf>,
    limits: ResolvedLimits,
}

struct ResolvedLimits {
    max_read_bytes: Option<u64>,
    max_write_bytes: Option<u64>,
    max_response_bytes: Option<usize>,
    max_hash_bytes: u64,
}

fn load_policy_file(path: &Path) -> anyhow::Result<Policy> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("cannot open policy file {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot read policy file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("policy file {} is not a regular file", path.display());
    }
    let limit = MAX_EXPORT_JSON_BYTES as u64 + 1;
    let mut raw = Vec::new();
    file.take(limit)
        .read_to_end(&mut raw)
        .with_context(|| format!("cannot read policy file {}", path.display()))?;
    if raw.len() > MAX_EXPORT_JSON_BYTES {
        bail!(
            "policy file {} exceeds maximum allowed size of {MAX_EXPORT_JSON_BYTES} bytes",
            path.display()
        );
    }
    let text = String::from_utf8(raw)
        .map_err(|_| anyhow!("policy file {} is not valid UTF-8", path.display()))?;
    Policy::from_export_json(&text)
        .map_err(|err| anyhow!("invalid policy file {}: {err}", path.display()))
}

/// Authenticated clients and their per-token [`StorageServer`] instances (index matches [`AccessTokens`]).
pub struct Clients {
    tokens: AccessTokens,
    servers: Vec<ClientServer>,
}

struct ClientServer {
    name: String,
    server: StorageServer,
}

/// Allowed `Host` values: loopback names, concrete non-unspecified bind IP, and extra `allowed_hosts`.
pub fn allowed_hosts(listen: SocketAddr, extra: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = LOOPBACK_HOSTS.iter().map(|h| (*h).to_owned()).collect();
    let ip = listen.ip();
    if !ip.is_unspecified() && !ip.is_loopback() {
        hosts.push(ip.to_string());
    }
    for host in extra {
        let host = host.trim().to_owned();
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

struct App {
    clients: Clients,
    config: StreamableHttpServerConfig,
    sessions: Arc<LocalSessionManager>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
}

/// Build the Axum router serving `GET /health` (unauthenticated) and `/mcp` (Bearer token required).
pub fn router(clients: Clients, options: &HttpOptions, cancel: CancellationToken) -> Router {
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(options.allowed_hosts.clone())
        .with_allowed_origins(options.allowed_origins.clone())
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(options.max_request_bytes)
        .with_cancellation_token(cancel);
    let app = Arc::new(App {
        clients,
        config,
        sessions: Arc::new(LocalSessionManager::default()),
        allowed_hosts: options.allowed_hosts.clone(),
        allowed_origins: options.allowed_origins.clone(),
    });
    Router::new()
        .route(HEALTH_PATH, get(health))
        .route(MCP_PATH, any(mcp).with_state(app))
}

/// Entry point for `storage-mcp serve --http-config <FILE>`.
pub async fn run_from_file(path: &Path) -> anyhow::Result<()> {
    let file = HttpFile::load(path, &HTTP_SPEC)?;
    let start = || format!("cannot start with the HTTP config {}", path.display());
    init_logging(file.config.limits.log_level.as_deref()).with_context(start)?;
    let repo = ProfileRepo::open_default()
        .inspect_err(|err| tracing::debug!(error = %err, "profiles directory unavailable"))
        .ok();
    let approvals = approval::platform_store(BIN);
    let setup = HttpSetup::load(file, repo.as_ref(), approvals.as_deref()).with_context(start)?;
    if let Some(warning) = &setup.warning {
        eprintln!("{BIN}: {warning}");
    }
    tracing::info!(
        tokens = ?setup.tokens,
        max_access = %setup.max_access,
        local_files = !setup.server_config.allowed_dirs.is_empty(),
        "starting storage MCP server (HTTP)"
    );
    let listen = setup.listen;
    let http = setup.http.clone();
    let clients = setup.clients();
    run(clients, listen, http).await
}

/// Bind `listen` and serve Streamable HTTP MCP until SIGINT or SIGTERM.
pub async fn run(clients: Clients, listen: SocketAddr, options: HttpOptions) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    let addr = listener
        .local_addr()
        .context("cannot read the listen address")?;
    if !addr.ip().is_loopback() {
        eprintln!(
            "warning: listening on {addr}, not only on loopback. Access tokens travel in plain \
             HTTP: expose the server only through a TLS reverse proxy or a private network."
        );
    }
    tracing::info!(
        %addr,
        allowed_hosts = ?options.allowed_hosts,
        allowed_origins = ?options.allowed_origins,
        max_request_bytes = options.max_request_bytes,
        "listening for HTTP MCP requests"
    );
    eprintln!("{BIN}: MCP endpoint http://{addr}{MCP_PATH}");

    let cancel = CancellationToken::new();
    let app = router(clients, &options, cancel.clone());
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal received, stopping HTTP server");
            cancel.cancel();
        })
        .await
        .context("HTTP server failed")?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(%err, "failed to subscribe to SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::warn!(%err, "failed to subscribe to SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

async fn health() -> Response {
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "service": BIN,
            "version": env!("CARGO_PKG_VERSION"),
            "mcp_endpoint": MCP_PATH,
        }),
    )
}

async fn mcp(State(app): State<Arc<App>>, mut request: Request) -> Response {
    let client = match check_request(&app, request.headers()) {
        Ok(client) => client,
        Err(rejection) => {
            tracing::debug!(?rejection, "MCP HTTP request rejected before dispatch");
            return reject(rejection);
        }
    };
    // Strip the client bearer token before handing the request to rmcp.
    request.headers_mut().remove(AUTHORIZATION);
    tracing::debug!(client = %client.name, method = %request.method(), "dispatching MCP HTTP request");
    let server = client.server.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::clone(&app.sessions),
        app.config.clone(),
    );
    service.handle(request).await.map(Body::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rejection {
    HostMissing,
    HostNotAllowed,
    OriginNotAllowed,
    TokenMissing,
    TokenMalformed,
    TokenUnknown,
}

fn check_request<'a>(app: &'a App, headers: &HeaderMap) -> Result<&'a ClientServer, Rejection> {
    check_host(headers, &app.allowed_hosts)?;
    check_origin(headers, &app.allowed_origins)?;
    let token = bearer_token(headers)?;
    app.clients
        .tokens
        .find(token)
        .and_then(|index| app.clients.servers.get(index))
        .ok_or(Rejection::TokenUnknown)
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, Rejection> {
    let value = single_header(headers, &AUTHORIZATION)
        .map_err(|()| Rejection::TokenMalformed)?
        .ok_or(Rejection::TokenMissing)?;
    let (scheme, token) = value
        .trim()
        .split_once(' ')
        .ok_or(Rejection::TokenMalformed)?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.len() < MIN_TOKEN_LEN
        || token.len() > MAX_TOKEN_LEN
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Rejection::TokenMalformed);
    }
    Ok(token)
}

fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    value.to_str().map(Some).map_err(|_| ())
}

#[derive(Debug, PartialEq, Eq)]
struct Authority {
    host: String,
    port: Option<u16>,
}

fn normalize_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn parse_authority(value: &str) -> Option<Authority> {
    let trimmed = value.trim();
    if trimmed.contains('@') {
        return None;
    }
    let authority = axum::http::uri::Authority::try_from(trimmed).ok()?;
    Some(Authority {
        host: normalize_host(authority.host()),
        port: authority.port_u16(),
    })
}

fn check_host(headers: &HeaderMap, allowed: &[String]) -> Result<(), Rejection> {
    let host = single_header(headers, &HOST)
        .ok()
        .flatten()
        .and_then(parse_authority)
        .ok_or(Rejection::HostMissing)?;
    let allowed = allowed.iter().any(|entry| {
        let entry = parse_authority(entry).unwrap_or_else(|| Authority {
            host: normalize_host(entry.trim()),
            port: None,
        });
        entry.host == host.host && entry.port.is_none_or(|port| host.port == Some(port))
    });
    if allowed {
        Ok(())
    } else {
        Err(Rejection::HostNotAllowed)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn parse_origin(value: &str) -> Option<Origin> {
    let trimmed = value.trim();
    let (_, rest) = trimmed.split_once("://")?;
    if rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let uri = axum::http::Uri::try_from(trimmed).ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let authority = uri.authority()?;
    let port = authority.port_u16().or_else(|| default_port(&scheme));
    Some(Origin {
        host: normalize_host(authority.host()),
        scheme,
        port,
    })
}

fn check_origin(headers: &HeaderMap, allowed: &[String]) -> Result<(), Rejection> {
    let value = match single_header(headers, &ORIGIN) {
        Ok(None) => return Ok(()),
        Ok(Some(value)) => value.trim(),
        Err(()) => return Err(Rejection::OriginNotAllowed),
    };
    let matches = |entry: &String| {
        let entry = entry.trim();
        if entry.eq_ignore_ascii_case("null") || value.eq_ignore_ascii_case("null") {
            return entry.eq_ignore_ascii_case("null") && value.eq_ignore_ascii_case("null");
        }
        let Some(origin) = parse_origin(value) else {
            return false;
        };
        match entry.strip_suffix(":*") {
            Some(base) => parse_origin(base)
                .is_some_and(|base| base.scheme == origin.scheme && base.host == origin.host),
            None => parse_origin(entry) == Some(origin),
        }
    };
    if allowed.iter().any(matches) {
        Ok(())
    } else {
        Err(Rejection::OriginNotAllowed)
    }
}

fn reject(rejection: Rejection) -> Response {
    let (status, error, message) = match rejection {
        Rejection::HostMissing => (
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing or malformed Host header",
        ),
        Rejection::HostNotAllowed => (
            StatusCode::FORBIDDEN,
            "forbidden",
            "Host header is not allowed: add this name to `allowed_hosts` in the HTTP config file",
        ),
        Rejection::OriginNotAllowed => (
            StatusCode::FORBIDDEN,
            "forbidden",
            "Origin header is not allowed: add it to `allowed_origins` in the HTTP config file",
        ),
        Rejection::TokenMissing => (
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing access token: send `Authorization: Bearer <access token>`",
        ),
        Rejection::TokenMalformed => (
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "malformed Authorization header: expected `Authorization: Bearer <access token>`",
        ),
        Rejection::TokenUnknown => (
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "unknown access token: ask the server operator for a valid one",
        ),
    };
    let mut response = json_response(
        status,
        serde_json::json!({ "error": error, "message": message }),
    );
    if status == StatusCode::UNAUTHORIZED {
        let suffix = match rejection {
            Rejection::TokenMalformed => ", error=\"invalid_request\"",
            Rejection::TokenUnknown => ", error=\"invalid_token\"",
            _ => "",
        };
        if let Ok(value) = HeaderValue::from_str(&format!("{CHALLENGE}{suffix}")) {
            response.headers_mut().insert(WWW_AUTHENTICATE, value);
        }
    }
    response
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body.to_string(),
    )
        .into_response()
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use mcp_kit::approval::testing::MemoryStore as ApprovalMemoryStore;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use storage_api::mock::MockStorageProvider;
    use storage_api::{MemoryCredentialStore, ProviderKind, StorageAccountConfig};
    use storage_mcp_core::{NodeGrant, NodeRule, StaticProviderSource, widens};
    use tokio::net::TcpListener;

    use super::*;

    const TOK_READ: &str = "read-token-0123456789abcdef0123456789abcdef";
    const TOK_WRITE: &str = "write-token-0123456789abcdef0123456789abcde";
    const TOK_ADMIN: &str = "admin-token-0123456789abcdef0123456789abcde";

    fn sha256_hex(token: &str) -> String {
        let digest = Sha256::digest(token.as_bytes());
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn seeded_mock() -> Arc<MockStorageProvider> {
        let mock = Arc::new(MockStorageProvider::new(ProviderKind::YandexDisk));
        mock.add_folder("/Work");
        mock.add_file("/Work/readme.txt", b"hello from cloud", "text/plain");
        mock.add_folder("/Secret");
        mock.add_file("/Secret/private.txt", b"top secret", "text/plain");
        mock
    }

    fn test_sources(mock: Arc<MockStorageProvider>) -> HttpSources {
        HttpSources {
            credentials: Arc::new(MemoryCredentialStore::default()),
            policy: Arc::new(|_| LoadedValue {
                value: Policy::default(),
                warning: None,
            }),
            connection: Arc::new(|_| Ok(None)),
            jq: JqRunner::in_process(),
            override_provider: Some(Arc::new(StaticProviderSource::new(mock))),
            override_journal: Some(Arc::new(MemoryJournal::new())),
        }
    }

    async fn spawn_container_http(
        mock: Arc<MockStorageProvider>,
        policy: Option<Policy>,
        extra_config: &str,
    ) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let creds_path = dir.path().join("creds.toml");
        std::fs::write(
            &creds_path,
            "provider = \"yandex_disk\"\noauth_client_id = \"cid\"\noauth_refresh_token = \"rtok\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&creds_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let policy_line = match policy {
            Some(p) => {
                let policy_path = dir.path().join("policy.json");
                std::fs::write(&policy_path, p.to_export_json().unwrap()).unwrap();
                format!("policy_file = \"{}\"\n", policy_path.display())
            }
            None => String::new(),
        };

        let cfg_text = format!(
            "credentials_file = \"{}\"\n{policy_line}{extra_config}\n\
             [[tokens]]\nname = \"reader\"\nsha256 = \"{}\"\naccess = \"read\"\n\
             [[tokens]]\nname = \"writer\"\nsha256 = \"{}\"\naccess = \"write\"\n\
             [[tokens]]\nname = \"admin\"\nsha256 = \"{}\"\naccess = \"destructive\"\n",
            creds_path.display(),
            sha256_hex(TOK_READ),
            sha256_hex(TOK_WRITE),
            sha256_hex(TOK_ADMIN),
        );
        let cfg_path = dir.path().join("http.toml");
        std::fs::write(&cfg_path, cfg_text).unwrap();

        let file = HttpFile::load(&cfg_path, &HTTP_SPEC).unwrap();
        let setup = HttpSetup::load_with_sources(file, None, None, &test_sources(mock)).unwrap();
        let http = setup.http.clone();
        let clients = setup.clients();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let app = router(clients, &http, cancel.clone());
        let handle = tokio::spawn(async move {
            let _keep_dir = dir;
            axum::serve(listener, app).await.unwrap();
        });
        (addr, cancel, handle)
    }

    fn test_http_client() -> reqwest::Client {
        storage_api::tls::install_crypto_provider();
        reqwest::Client::new()
    }

    async fn mcp_call(
        client: &reqwest::Client,
        url: &str,
        token: Option<&str>,
        body: Value,
    ) -> reqwest::Response {
        let mut req = client
            .post(url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json");
        if let Some(tok) = token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        req.json(&body).send().await.unwrap()
    }

    #[test]
    fn cap_policy_is_monotonic_and_never_widens() {
        let mut tree = Policy::tree(vec![
            NodeRule::path("/Work", NodeGrant::new(AccessLevel::Delete, true)),
            NodeRule::path("/Work/ReadOnly", NodeGrant::new(AccessLevel::Read, false)),
            NodeRule::path("/Work/Hidden", NodeGrant::NONE),
            NodeRule::id(
                "folder-1",
                Some("/Shared".into()),
                NodeGrant::new(AccessLevel::Write, true),
            ),
        ]);
        tree.add_deny_pattern("*.env").unwrap();

        for kit in [
            KitAccessLevel::Read,
            KitAccessLevel::Write,
            KitAccessLevel::Destructive,
        ] {
            let (max_level, allow_share) = token_ceiling(kit);
            let capped = cap_policy(tree.clone(), max_level, allow_share);
            assert!(!widens(&tree, &capped), "cap_policy widened for {kit:?}");
            assert_eq!(capped.deny_patterns, tree.deny_patterns);
            assert_eq!(capped.effective_for_path("/Work/Hidden"), NodeGrant::NONE);
            assert_eq!(capped.effective_for_path("/Work/.env"), NodeGrant::NONE);
        }

        let read_capped = cap_policy(tree.clone(), AccessLevel::Read, false);
        assert_eq!(
            read_capped.effective_for_path("/Work"),
            NodeGrant::new(AccessLevel::Read, false)
        );
        assert_eq!(
            read_capped.effective_for_path("/Work/ReadOnly"),
            NodeGrant::new(AccessLevel::Read, false)
        );
        assert_eq!(
            read_capped.effective_for_ancestry(None, &["folder-1"]),
            NodeGrant::new(AccessLevel::Read, false)
        );

        let write_capped = cap_policy(tree.clone(), AccessLevel::Write, true);
        assert_eq!(
            write_capped.effective_for_path("/Work"),
            NodeGrant::new(AccessLevel::Write, true)
        );

        let all_disk = Policy::all_disk(AccessLevel::Delete, true);
        let all_read = cap_policy(all_disk.clone(), AccessLevel::Read, false);
        assert!(!widens(&all_disk, &all_read));
        assert_eq!(
            all_read.mode,
            PolicyMode::AllDisk {
                level: AccessLevel::Read,
                share: false
            }
        );
    }

    #[test]
    fn allowed_hosts_and_header_checks() {
        let hosts = allowed_hosts(
            "10.0.0.5:8770".parse().unwrap(),
            &["storage-mcp".into(), " localhost ".into(), String::new()],
        );
        assert!(hosts.contains(&"localhost".to_owned()));
        assert!(hosts.contains(&"127.0.0.1".to_owned()));
        assert!(hosts.contains(&"::1".to_owned()));
        assert!(hosts.contains(&"10.0.0.5".to_owned()));
        assert!(hosts.contains(&"storage-mcp".to_owned()));

        let mut headers = HeaderMap::new();
        assert_eq!(check_host(&headers, &hosts), Err(Rejection::HostMissing));
        headers.insert(HOST, HeaderValue::from_static("[::1]:8770"));
        assert_eq!(check_host(&headers, &hosts), Ok(()));
        headers.insert(HOST, HeaderValue::from_static("evil.example:8770"));
        assert_eq!(check_host(&headers, &hosts), Err(Rejection::HostNotAllowed));

        let mut headers = HeaderMap::new();
        let origins = vec!["http://allowed.example:*".to_owned()];
        assert_eq!(check_origin(&headers, &origins), Ok(()));
        headers.insert(
            ORIGIN,
            HeaderValue::from_static("http://allowed.example:5173"),
        );
        assert_eq!(check_origin(&headers, &origins), Ok(()));
        headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert_eq!(
            check_origin(&headers, &origins),
            Err(Rejection::OriginNotAllowed)
        );
        headers.insert(
            ORIGIN,
            HeaderValue::from_static("http://allowed.example/path"),
        );
        assert_eq!(
            check_origin(&headers, &origins),
            Err(Rejection::OriginNotAllowed)
        );

        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), Err(Rejection::TokenMissing));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(bearer_token(&headers), Err(Rejection::TokenMalformed));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer short"));
        assert_eq!(bearer_token(&headers), Err(Rejection::TokenMalformed));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {TOK_READ}")).unwrap(),
        );
        assert_eq!(bearer_token(&headers), Ok(TOK_READ));
    }

    #[tokio::test]
    async fn http_mode_auth_host_origin_and_per_token_ceiling() {
        let mock = seeded_mock();
        let policy = Policy::tree(vec![NodeRule::path(
            "/Work",
            NodeGrant::new(AccessLevel::Delete, true),
        )]);
        let (addr, cancel, handle) = spawn_container_http(
            mock,
            Some(policy),
            "access = \"destructive\"\nallowed_origins = [\"http://allowed.example:*\"]\n",
        )
        .await;
        let base = format!("http://{addr}");
        let mcp_url = format!("{base}/mcp");
        let client = test_http_client();

        // 1. /health works without authentication.
        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let hjson: Value = health.json().await.unwrap();
        assert_eq!(hjson["status"], "ok");
        assert_eq!(hjson["service"], "storage-mcp");

        // 2. Missing, malformed, and unknown bearer tokens -> 401 with WWW-Authenticate.
        let unauth = mcp_call(
            &client,
            &mcp_url,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth.headers().contains_key(WWW_AUTHENTICATE));

        let short_tok = mcp_call(
            &client,
            &mcp_url,
            Some("too-short"),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await;
        assert_eq!(short_tok.status(), StatusCode::UNAUTHORIZED);

        let bad_tok = mcp_call(
            &client,
            &mcp_url,
            Some("wrong-token-that-is-over-32-characters-long"),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await;
        assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

        // 3. Disallowed Host -> 403.
        let bad_host = client
            .post(&mcp_url)
            .header("Host", "evil.example:8770")
            .header("Authorization", format!("Bearer {TOK_READ}"))
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // 4. Disallowed Origin -> 403; allowed Origin -> 200.
        let bad_origin = client
            .post(&mcp_url)
            .header("Authorization", format!("Bearer {TOK_READ}"))
            .header("Origin", "https://evil.example")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        let good_origin = client
            .post(&mcp_url)
            .header("Authorization", format!("Bearer {TOK_READ}"))
            .header("Origin", "http://allowed.example:9000")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(good_origin.status(), StatusCode::OK);
        let init_json: Value = good_origin.json().await.unwrap();
        assert_eq!(init_json["result"]["serverInfo"]["name"], "storage-mcp");

        // 5. tools/list works.
        let tools_res = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await;
        assert_eq!(tools_res.status(), StatusCode::OK);
        let tools_json: Value = tools_res.json().await.unwrap();
        let tool_names: Vec<&str> = tools_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(tool_names.contains(&"list_entries"));
        assert!(tool_names.contains(&"read_file"));
        assert!(tool_names.contains(&"compute_hash"));
        assert!(tool_names.contains(&"list_trash"));

        // 6. Read token can list_entries and read_file under /Work, but NOT /Secret.
        let list_res = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_entries","arguments":{"path":"/Work"}}}),
        )
        .await;
        assert_eq!(list_res.status(), StatusCode::OK);
        let v: Value = list_res.json().await.unwrap();
        assert_ne!(v["result"]["isError"], json!(true), "{v}");
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("readme.txt")
        );

        let read_res = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/Work/readme.txt"}}}),
        )
        .await;
        assert_eq!(read_res.status(), StatusCode::OK);
        let v: Value = read_res.json().await.unwrap();
        assert_ne!(v["result"]["isError"], json!(true), "{v}");
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("hello from cloud")
        );

        // 7. Read token ceiling blocks write_file, delete_entry, and create_share even though
        //    the tree policy grants Delete + share on /Work.
        let read_write = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"write_file","arguments":{"parent_path":"/Work","name":"blocked.txt","content":"nope"}}}),
        )
        .await;
        let v: Value = read_write.json().await.unwrap();
        assert_eq!(v["result"]["isError"], json!(true), "{v}");

        let read_delete = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_entry","arguments":{"path":"/Work/readme.txt","confirm":true}}}),
        )
        .await;
        let v: Value = read_delete.json().await.unwrap();
        assert_eq!(v["result"]["isError"], json!(true), "{v}");

        let read_share = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_READ),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_share","arguments":{"path":"/Work/readme.txt"}}}),
        )
        .await;
        let v: Value = read_share.json().await.unwrap();
        assert_eq!(v["result"]["isError"], json!(true), "{v}");

        // 8. Write token can write_file under /Work, but CANNOT delete_entry.
        let writer_write = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_WRITE),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"write_file","arguments":{"parent_path":"/Work","name":"added.txt","content":"ok"}}}),
        )
        .await;
        let v: Value = writer_write.json().await.unwrap();
        assert_ne!(v["result"]["isError"], json!(true), "{v}");

        let writer_delete = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_WRITE),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"delete_entry","arguments":{"path":"/Work/added.txt","confirm":true}}}),
        )
        .await;
        let v: Value = writer_delete.json().await.unwrap();
        assert_eq!(v["result"]["isError"], json!(true), "{v}");

        // 9. Destructive token can delete_entry under /Work (with confirm: true).
        let admin_delete = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_ADMIN),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"delete_entry","arguments":{"path":"/Work/added.txt","confirm":true}}}),
        )
        .await;
        let v: Value = admin_delete.json().await.unwrap();
        assert_ne!(v["result"]["isError"], json!(true), "{v}");

        cancel.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn container_mode_without_policy_file_fails_closed() {
        let mock = seeded_mock();
        let (addr, cancel, handle) =
            spawn_container_http(mock, None, "access = \"destructive\"\n").await;
        let mcp_url = format!("http://{addr}/mcp");
        let client = test_http_client();

        // Even the destructive token sees nothing when policy_file is omitted.
        let res = mcp_call(
            &client,
            &mcp_url,
            Some(TOK_ADMIN),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_entries","arguments":{"path":"/Work"}}}),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let v: Value = res.json().await.unwrap();
        assert_eq!(v["result"]["isError"], json!(true), "{v}");

        cancel.cancel();
        handle.abort();
    }

    #[test]
    fn profile_mode_enforces_approvals_and_rejects_misconfigurations() {
        let dir = tempfile::tempdir().unwrap();
        let allowed_dir = tempfile::tempdir().unwrap();
        let unapproved_dir = tempfile::tempdir().unwrap();
        let repo = ProfileRepo::new(dir.path().join("cfg"), dir.path().join("data"));

        let mut account = StorageAccountConfig::for_provider(ProviderKind::WebDav);
        account.endpoint = Some("https://dav.example.com".into());
        account.username = Some("alice".into());
        let mut profile = Profile::new(account);
        profile.allow_path = vec![allowed_dir.path().canonicalize().unwrap()];
        repo.upsert("default", profile).unwrap();

        // 1. Both profile and credentials_file -> rejected.
        let both_cfg = dir.path().join("both.toml");
        std::fs::write(
            &both_cfg,
            format!(
                "profile = \"default\"\ncredentials_file = \"/tmp/c\"\n[[tokens]]\nname = \"a\"\nsha256 = \"{}\"\n",
                sha256_hex(TOK_READ)
            ),
        )
        .unwrap();
        let file = HttpFile::load(&both_cfg, &HTTP_SPEC).unwrap();
        let err = HttpSetup::load(file, Some(&repo), None).unwrap_err();
        assert!(err.to_string().contains("not both"), "{err}");

        // 2. policy_file in profile mode -> rejected (must use keychain policy).
        let pf_cfg = dir.path().join("pf.toml");
        std::fs::write(
            &pf_cfg,
            format!(
                "profile = \"default\"\npolicy_file = \"/tmp/p.json\"\n[[tokens]]\nname = \"a\"\nsha256 = \"{}\"\n",
                sha256_hex(TOK_READ)
            ),
        )
        .unwrap();
        let file = HttpFile::load(&pf_cfg, &HTTP_SPEC).unwrap();
        let err = HttpSetup::load(file, Some(&repo), None).unwrap_err();
        assert!(err.to_string().contains("container mode"), "{err}");

        // 3. allow_path not in profile -> rejected.
        let wide_cfg = dir.path().join("wide.toml");
        std::fs::write(
            &wide_cfg,
            format!(
                "profile = \"default\"\nallow_path = [\"{}\"]\n[[tokens]]\nname = \"a\"\nsha256 = \"{}\"\n",
                unapproved_dir.path().display(),
                sha256_hex(TOK_READ)
            ),
        )
        .unwrap();
        let file = HttpFile::load(&wide_cfg, &HTTP_SPEC).unwrap();
        let err = HttpSetup::load(file, Some(&repo), None).unwrap_err();
        assert!(err.to_string().contains("beyond profile"), "{err}");

        // 4. allow_path in profile, but NOT approved in ApprovalStore -> narrowed to empty + warning.
        let ok_cfg = dir.path().join("ok.toml");
        std::fs::write(
            &ok_cfg,
            format!(
                "profile = \"default\"\naccess = \"write\"\nallow_path = [\"{}\"]\n[[tokens]]\nname = \"w\"\nsha256 = \"{}\"\naccess = \"write\"\n",
                allowed_dir.path().display(),
                sha256_hex(TOK_WRITE)
            ),
        )
        .unwrap();
        let approvals = ApprovalMemoryStore::default();
        let file = HttpFile::load(&ok_cfg, &HTTP_SPEC).unwrap();
        let setup = HttpSetup::load(file, Some(&repo), Some(&approvals)).unwrap();
        assert!(setup.server_config.allowed_dirs.is_empty());
        assert!(setup.warning.is_some());
        // Cloud write token ceiling is preserved because cloud policy comes from keychain.
        assert_eq!(
            setup.tokens.clients().next().unwrap().access,
            KitAccessLevel::Write
        );

        // 5. allow_path approved in ApprovalStore -> kept without warning.
        approvals.items.borrow_mut().insert(
            "default".to_owned(),
            ProfileAccess::new(
                KitAccessLevel::Read,
                vec![allowed_dir.path().canonicalize().unwrap()],
            ),
        );
        let file = HttpFile::load(&ok_cfg, &HTTP_SPEC).unwrap();
        let setup = HttpSetup::load(file, Some(&repo), Some(&approvals)).unwrap();
        assert_eq!(setup.server_config.allowed_dirs.len(), 1);
        assert!(setup.warning.is_none());
    }
}
