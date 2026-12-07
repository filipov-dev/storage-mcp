//! Interactive terminal UI (`storage-mcp ui`) built with `ratatui` + `crossterm`.
//!
//! Screens:
//! - Profile list (`n` new, `Enter` open, `d` delete, `q` quit)
//! - Profile view with 4 tabs:
//!   - `1 Storage`: provider selection (all 6), connection settings, provider extensions,
//!     profile limits & approved local dirs, secret prompts, OAuth browser sign-in,
//!     connection check and Touch ID-approved save.
//!   - `2 Access`: interactive lazy-loaded cloud tree with granular node permissions
//!     (`none`/`list`/`meta`/`read`/`write`/`delete` + `share`), deny-mask patterns,
//!     incremental filtering, rules summary, JSON export/import, diff preview and
//!     Touch ID-approved policy save.
//!   - `3 Journal`: audit journal viewer with operation/outcome filters and full entry details.
//!   - `4 Clients`: MCP client registrations (Claude Code, Codex) with one-key repair (`f`).

pub mod tree;

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use mcp_kit::registrations::{self, ConfigPaths, Registration};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::prelude::{CrosstermBackend, Terminal};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use storage_api::config::{OAuthScopeMode, S3AddressingStyle, WebDavAuthMethod};
use storage_api::oauth::{DEFAULT_LOGIN_TIMEOUT, OAuthCodeLogin, OAuthLogin, OAuthProviderSpec};
use storage_api::{
    CredentialStore, EntryKind, ProviderKind, SecretKind, SecretString, StorageAccountConfig,
    StorageProvider, SystemCredentialStore,
};
use storage_mcp_core::policy::{self, MAX_EXPORT_JSON_BYTES, NodeKey, Policy};
use storage_mcp_core::{FileJournal, Journal, JournalEntry, JournalOutcome, PolicyMode};

use crate::approved::{self, Saved};
use crate::clients::{self, IDENTITY, claude::SystemRunner, codex, repair};
use crate::profiles::{MAX_JOURNAL_RETENTION_DAYS, Profile, ProfileRepo};
use crate::setup::build_provider;
use crate::tui::tree::TreeAccessState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Storage,
    Access,
    Journal,
    Clients,
}

impl Tab {
    const ALL: [Self; 4] = [Self::Storage, Self::Access, Self::Journal, Self::Clients];

    fn title(self) -> &'static str {
        match self {
            Self::Storage => "1 Storage",
            Self::Access => "2 Access (Tree)",
            Self::Journal => "3 Journal",
            Self::Clients => "4 Clients",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Storage => 0,
            Self::Access => 1,
            Self::Journal => 2,
            Self::Clients => 3,
        }
    }
}

#[derive(Debug, Clone)]
enum Modal {
    NewProfile {
        input: String,
    },
    ConfirmDeleteProfile {
        name: String,
    },
    EditField {
        field: StorageField,
        label: String,
        input: String,
        secret: Option<SecretKind>,
    },
    OAuthWaiting {
        url: String,
    },
    OAuthEnterCode {
        url: String,
        input: String,
    },
    ConfirmSavePolicy {
        diff: Vec<String>,
        pending_policy: Policy,
        widens: bool,
        title: String,
        scroll: u16,
    },
    DenyPatterns {
        patterns: Vec<String>,
        selected: usize,
        adding: Option<String>,
    },
    ExportPolicyPath {
        input: String,
    },
    ImportPolicyPath {
        input: String,
    },
    RulesSummary {
        selected: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageField {
    Provider,
    Endpoint,
    RootPath,
    Username,
    WebDavAuth,
    WebDavNextcloudOcs,
    OAuthClientId,
    OAuthScope,
    GoogleIncludeSharedDrives,
    GoogleDriveId,
    OneDriveTenant,
    S3Bucket,
    S3Region,
    S3Addressing,
    S3PresignTtl,
    SetPassword,
    SetBearerToken,
    SetS3AccessKey,
    SetS3SecretKey,
    SetOAuthClientSecret,
    SignInBrowser,
    AllowPaths,
    AllowHashOnMeta,
    MaxReadBytes,
    MaxWriteBytes,
    MaxResponseBytes,
    MaxHashBytes,
    JournalRetentionDays,
    LogLevel,
    RemoveCredentials,
    CheckConnection,
    SaveConnection,
}

#[derive(Debug, Clone)]
enum SummaryItem {
    Rule { key: NodeKey, label: String },
    DenyPattern { pattern: String },
}

fn build_summary_items(policy: &Policy) -> Vec<SummaryItem> {
    let mut items = Vec::with_capacity(policy.rules.len() + policy.deny_patterns.len());
    for rule in &policy.rules {
        let target = match &rule.key {
            NodeKey::Path(p) => p.clone(),
            NodeKey::Id(id) => match &rule.display_path {
                Some(dp) => format!("{dp} (id:{id})"),
                None => format!("id:{id}"),
            },
        };
        let share = if rule.grant.share { "+share" } else { "" };
        items.push(SummaryItem::Rule {
            key: rule.key.clone(),
            label: format!("rule  {target}  ->  {}{share}", rule.grant.level.label()),
        });
    }
    for pattern in &policy.deny_patterns {
        items.push(SummaryItem::DenyPattern {
            pattern: pattern.clone(),
        });
    }
    items
}

struct ProfileEditor {
    name: String,
    tab: Tab,
    profile: Profile,
    storage_selected: usize,
    tree: TreeAccessState,
    tree_filter_active: bool,
    cached_provider: Option<Arc<dyn StorageProvider>>,
    journal_entries: Vec<JournalEntry>,
    journal_selected: usize,
    journal_op_filter: Option<String>,
    journal_outcome_filter: Option<JournalOutcome>,
    registrations: Vec<Registration>,
    clients_selected: usize,
    message: Option<String>,
    is_error: bool,
}

impl ProfileEditor {
    fn open(name: String, repo: &ProfileRepo) -> Self {
        let file_profile = repo.get(&name).ok().flatten();
        let approved_conn = approved::load_connection(&name).ok().flatten();
        let account = approved_conn
            .or_else(|| file_profile.as_ref().map(|p| p.account.clone()))
            .unwrap_or_else(|| StorageAccountConfig::for_provider(ProviderKind::YandexDisk));
        let mut profile = file_profile.unwrap_or_else(|| Profile::new(account.clone()));
        profile.account = account;

        let loaded_policy = approved::load_policy(&name);
        let addressing = profile.account.provider.addressing_mode();
        let tree = TreeAccessState::new(addressing, loaded_policy.value);

        let journal = FileJournal::new(repo.journal_path(&name));
        let journal_entries = journal.read_recent(200).unwrap_or_default();

        let regs = discover_registrations();

        Self {
            name,
            tab: Tab::Storage,
            profile,
            storage_selected: 0,
            tree,
            tree_filter_active: false,
            cached_provider: None,
            journal_entries,
            journal_selected: 0,
            journal_op_filter: None,
            journal_outcome_filter: None,
            registrations: regs,
            clients_selected: 0,
            message: loaded_policy.warning,
            is_error: false,
        }
    }

    fn set_info(&mut self, msg: impl Into<String>) {
        self.message = Some(msg.into());
        self.is_error = false;
    }

    fn set_error(&mut self, msg: impl Into<String>) {
        self.message = Some(msg.into());
        self.is_error = true;
    }

    fn storage_fields(&self) -> Vec<StorageField> {
        let mut fields = vec![StorageField::Provider];
        match self.profile.account.provider {
            ProviderKind::YandexDisk => {
                fields.extend([
                    StorageField::Username,
                    StorageField::RootPath,
                    StorageField::OAuthClientId,
                    StorageField::OAuthScope,
                    StorageField::SetOAuthClientSecret,
                    StorageField::SignInBrowser,
                ]);
            }
            ProviderKind::GoogleDrive => {
                fields.extend([
                    StorageField::Username,
                    StorageField::RootPath,
                    StorageField::OAuthClientId,
                    StorageField::OAuthScope,
                    StorageField::GoogleIncludeSharedDrives,
                    StorageField::GoogleDriveId,
                    StorageField::SetOAuthClientSecret,
                    StorageField::SignInBrowser,
                ]);
            }
            ProviderKind::OneDrivePersonal => {
                fields.extend([
                    StorageField::Username,
                    StorageField::RootPath,
                    StorageField::OAuthClientId,
                    StorageField::OAuthScope,
                    StorageField::OneDriveTenant,
                    StorageField::SignInBrowser,
                ]);
            }
            ProviderKind::MailRu => {
                fields.extend([
                    StorageField::Username,
                    StorageField::RootPath,
                    StorageField::SetPassword,
                ]);
            }
            ProviderKind::WebDav => {
                fields.extend([
                    StorageField::Endpoint,
                    StorageField::RootPath,
                    StorageField::WebDavAuth,
                    StorageField::WebDavNextcloudOcs,
                ]);
                if self.profile.account.webdav_auth.unwrap_or_default() == WebDavAuthMethod::Basic {
                    fields.push(StorageField::Username);
                    fields.push(StorageField::SetPassword);
                } else {
                    fields.push(StorageField::SetBearerToken);
                }
            }
            ProviderKind::S3 => {
                fields.extend([
                    StorageField::Endpoint,
                    StorageField::S3Region,
                    StorageField::S3Bucket,
                    StorageField::RootPath,
                    StorageField::S3Addressing,
                    StorageField::S3PresignTtl,
                    StorageField::SetS3AccessKey,
                    StorageField::SetS3SecretKey,
                ]);
            }
        }
        fields.extend([
            StorageField::AllowPaths,
            StorageField::AllowHashOnMeta,
            StorageField::MaxReadBytes,
            StorageField::MaxWriteBytes,
            StorageField::MaxResponseBytes,
            StorageField::MaxHashBytes,
            StorageField::JournalRetentionDays,
            StorageField::LogLevel,
            StorageField::SaveConnection,
            StorageField::CheckConnection,
            StorageField::RemoveCredentials,
        ]);
        fields
    }

    fn field_label_and_value(
        &self,
        field: StorageField,
        creds: &dyn CredentialStore,
    ) -> (String, String) {
        let a = &self.profile.account;
        let has_secret = |kind| {
            creds
                .get(&self.name, kind)
                .ok()
                .flatten()
                .map(|_| "[stored in keychain]".to_owned())
                .unwrap_or_else(|| "[not set]".to_owned())
        };
        match field {
            StorageField::Provider => (
                "Provider (Enter to cycle)".into(),
                a.provider.display_name().into(),
            ),
            StorageField::Endpoint => (
                "Endpoint (https://...)".into(),
                a.endpoint.clone().unwrap_or_default(),
            ),
            StorageField::RootPath => (
                "Root path (optional)".into(),
                a.root_path.clone().unwrap_or_else(|| "/".into()),
            ),
            StorageField::Username => (
                "Username / account label".into(),
                a.username.clone().unwrap_or_default(),
            ),
            StorageField::WebDavAuth => (
                "WebDAV auth (Enter to toggle)".into(),
                match a.webdav_auth.unwrap_or_default() {
                    WebDavAuthMethod::Basic => "basic".into(),
                    WebDavAuthMethod::Bearer => "bearer".into(),
                },
            ),
            StorageField::WebDavNextcloudOcs => (
                "WebDAV Nextcloud OCS (Enter)".into(),
                if a.webdav_nextcloud_ocs.unwrap_or(false) {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            ),
            StorageField::OAuthClientId => (
                "OAuth Client ID".into(),
                a.oauth_client_id.clone().unwrap_or_default(),
            ),
            StorageField::OAuthScope => (
                "OAuth scope (Enter to toggle)".into(),
                match a.oauth_scope.unwrap_or_default() {
                    OAuthScopeMode::ReadOnly => "read_only".into(),
                    OAuthScopeMode::ReadWrite => "read_write".into(),
                },
            ),
            StorageField::GoogleIncludeSharedDrives => (
                "Google Shared Drives (Enter)".into(),
                if a.google_include_shared_drives.unwrap_or(false) {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            ),
            StorageField::GoogleDriveId => (
                "Google Shared Drive ID (opt)".into(),
                a.google_drive_id
                    .clone()
                    .unwrap_or_else(|| "(My Drive)".into()),
            ),
            StorageField::OneDriveTenant => (
                "OneDrive Entra tenant (opt)".into(),
                a.onedrive_tenant
                    .clone()
                    .unwrap_or_else(|| "default (consumers)".into()),
            ),
            StorageField::S3Bucket => ("S3 Bucket".into(), a.s3_bucket.clone().unwrap_or_default()),
            StorageField::S3Region => ("S3 Region".into(), a.s3_region.clone().unwrap_or_default()),
            StorageField::S3Addressing => (
                "S3 Addressing (Enter to toggle)".into(),
                match a.s3_addressing.unwrap_or_default() {
                    S3AddressingStyle::PathStyle => "path_style".into(),
                    S3AddressingStyle::VirtualHosted => "virtual_hosted".into(),
                },
            ),
            StorageField::S3PresignTtl => (
                "S3 presign TTL (secs)".into(),
                a.s3_presign_ttl_secs.unwrap_or(3600).to_string(),
            ),
            StorageField::SetPassword => (
                "[ Set password / app password ]".into(),
                has_secret(SecretKind::Password),
            ),
            StorageField::SetBearerToken => (
                "[ Set Bearer token ]".into(),
                has_secret(SecretKind::BearerToken),
            ),
            StorageField::SetS3AccessKey => (
                "[ Set S3 Access Key ID ]".into(),
                has_secret(SecretKind::S3AccessKeyId),
            ),
            StorageField::SetS3SecretKey => (
                "[ Set S3 Secret Access Key ]".into(),
                has_secret(SecretKind::S3SecretAccessKey),
            ),
            StorageField::SetOAuthClientSecret => (
                "[ Set OAuth Client Secret ]".into(),
                has_secret(SecretKind::OAuthClientSecret),
            ),
            StorageField::SignInBrowser => (
                "[ Sign in with browser (OAuth) ]".into(),
                has_secret(SecretKind::OAuthRefreshToken),
            ),
            StorageField::AllowPaths => (
                "Allowed local dirs (comma-sep)".into(),
                if self.profile.allow_path.is_empty() {
                    "(disabled)".into()
                } else {
                    self.profile
                        .allow_path
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            ),
            StorageField::AllowHashOnMeta => (
                "Allow hash on meta (Enter)".into(),
                if self.profile.allow_hash_on_meta {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            ),
            StorageField::MaxReadBytes => (
                "Max read bytes (empty=default)".into(),
                match self.profile.max_read_bytes {
                    Some(v) => format!("{v} ({})", format_bytes(v)),
                    None => "default (512 KiB)".into(),
                },
            ),
            StorageField::MaxWriteBytes => (
                "Max write bytes (empty=default)".into(),
                match self.profile.max_write_bytes {
                    Some(v) => format!("{v} ({})", format_bytes(v)),
                    None => "default (512 KiB)".into(),
                },
            ),
            StorageField::MaxResponseBytes => (
                "Max response bytes (opt)".into(),
                match self.profile.max_response_bytes {
                    Some(v) => format!("{v} ({})", format_bytes(v as u64)),
                    None => "default (1 MiB)".into(),
                },
            ),
            StorageField::MaxHashBytes => (
                "Max hash bytes (empty=default)".into(),
                match self.profile.max_hash_bytes {
                    Some(v) => format!("{v} ({})", format_bytes(v)),
                    None => "default (64 MiB)".into(),
                },
            ),
            StorageField::JournalRetentionDays => (
                "Journal retention days (1-3650)".into(),
                self.profile.journal_retention_days.to_string(),
            ),
            StorageField::LogLevel => (
                "Log level filter (opt)".into(),
                self.profile
                    .log_level
                    .clone()
                    .unwrap_or_else(|| "default (warn)".into()),
            ),
            StorageField::RemoveCredentials => {
                ("[ Remove stored credentials ]".into(), String::new())
            }
            StorageField::CheckConnection => ("[ Check connection ]".into(), String::new()),
            StorageField::SaveConnection => (
                "[ Save storage connection & settings (s) ]".into(),
                String::new(),
            ),
        }
    }

    fn field_edit_initial_value(&self, field: StorageField) -> String {
        let a = &self.profile.account;
        match field {
            StorageField::Endpoint => a.endpoint.clone().unwrap_or_default(),
            StorageField::RootPath => a.root_path.clone().unwrap_or_default(),
            StorageField::Username => a.username.clone().unwrap_or_default(),
            StorageField::OAuthClientId => a.oauth_client_id.clone().unwrap_or_default(),
            StorageField::GoogleDriveId => a.google_drive_id.clone().unwrap_or_default(),
            StorageField::OneDriveTenant => a.onedrive_tenant.clone().unwrap_or_default(),
            StorageField::S3Bucket => a.s3_bucket.clone().unwrap_or_default(),
            StorageField::S3Region => a.s3_region.clone().unwrap_or_default(),
            StorageField::S3PresignTtl => a.s3_presign_ttl_secs.unwrap_or(3600).to_string(),
            StorageField::AllowPaths => self
                .profile
                .allow_path
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            StorageField::MaxReadBytes => self
                .profile
                .max_read_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            StorageField::MaxWriteBytes => self
                .profile
                .max_write_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            StorageField::MaxResponseBytes => self
                .profile
                .max_response_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            StorageField::MaxHashBytes => self
                .profile
                .max_hash_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            StorageField::JournalRetentionDays => self.profile.journal_retention_days.to_string(),
            StorageField::LogLevel => self.profile.log_level.clone().unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn ensure_provider(
        &mut self,
        creds: Arc<dyn CredentialStore>,
    ) -> Result<Arc<dyn StorageProvider>, String> {
        if let Some(p) = &self.cached_provider {
            return Ok(Arc::clone(p));
        }
        let p = build_provider(&self.name, &self.profile.account, creds)
            .map_err(|err| err.to_string())?;
        self.cached_provider = Some(Arc::clone(&p));
        Ok(p)
    }

    fn save_connection(&mut self, repo: &ProfileRepo) {
        if let Err(err) = self.profile.validate() {
            self.set_error(format!("Invalid settings: {err}"));
            return;
        }
        let conn_saved = match approved::save_connection(&self.name, &self.profile.account) {
            Ok(saved) => saved,
            Err(err) => {
                self.set_error(format!("{err}"));
                return;
            }
        };

        let mut profile_to_save = self.profile.clone();
        let access_result = mcp_kit::approval::save_access(
            approved::BIN,
            &self.name,
            &self.profile.access(),
            |access| {
                profile_to_save.allow_path = access.allow_path.clone();
                repo.upsert(&self.name, profile_to_save.clone())
                    .map_err(|err| format!("Keychain updated, but profiles.toml failed: {err}"))
            },
        );

        match access_result {
            Ok(access_saved) => {
                self.profile.allow_path = access_saved.access.allow_path;
                self.cached_provider = None;
                let addressing = self.profile.account.provider.addressing_mode();
                if self.tree.addressing != addressing {
                    let pol = self.tree.policy.clone();
                    self.tree = TreeAccessState::new(addressing, pol);
                }
                let prompted = conn_saved == Saved::AfterPrompt || access_saved.prompted;
                let note = if prompted {
                    "Saved storage connection and settings (approved)."
                } else {
                    "Saved storage connection and settings."
                };
                self.set_info(note);
            }
            Err(err) => {
                self.set_error(format!("Allowed directories save/approval failed: {err}"));
            }
        }
    }

    fn filtered_journal(&self) -> Vec<&JournalEntry> {
        filter_journal_entries(
            &self.journal_entries,
            self.journal_op_filter.as_deref(),
            self.journal_outcome_filter,
        )
    }

    fn reload_journal(&mut self, repo: &ProfileRepo) {
        let journal = FileJournal::new(repo.journal_path(&self.name));
        self.journal_entries = journal.read_recent(200).unwrap_or_default();
        let max = self.filtered_journal().len().saturating_sub(1);
        self.journal_selected = self.journal_selected.min(max);
    }

    fn reload_clients(&mut self) {
        self.registrations = discover_registrations();
        self.clients_selected = 0;
    }
}

fn discover_registrations() -> Vec<Registration> {
    let mut paths = ConfigPaths::discover(std::env::current_dir().ok().as_deref());
    if let Ok(codex_home) = codex::default_codex_home() {
        paths.codex_config = Some(codex::config_path(&codex_home));
    }
    registrations::find(&paths, &IDENTITY).registrations
}

enum Screen {
    ProfileList {
        profiles: Vec<(String, Profile)>,
        selected: usize,
        message: Option<String>,
    },
    Profile(Box<ProfileEditor>),
}

struct App {
    repo: ProfileRepo,
    creds: Arc<dyn CredentialStore>,
    screen: Screen,
    modal: Option<Modal>,
    should_quit: bool,
}

impl App {
    fn new(
        repo: ProfileRepo,
        creds: Arc<dyn CredentialStore>,
        initial_profile: Option<String>,
    ) -> anyhow::Result<Self> {
        let screen = if let Some(name) = initial_profile {
            Screen::Profile(Box::new(ProfileEditor::open(name, &repo)))
        } else {
            let profiles = repo.list()?;
            Screen::ProfileList {
                profiles,
                selected: 0,
                message: None,
            }
        };
        Ok(Self {
            repo,
            creds,
            screen,
            modal: None,
            should_quit: false,
        })
    }
}

/// Entry point of `storage-mcp ui`.
pub async fn run(initial_profile: Option<String>) -> anyhow::Result<()> {
    let repo = ProfileRepo::open_default()?;
    let creds: Arc<dyn CredentialStore> = Arc::new(SystemCredentialStore);
    let mut app = App::new(repo, creds, initial_profile)?;

    enable_raw_mode().context("failed to enable terminal raw mode")?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).context("failed to enter alternate screen")?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("failed to initialize terminal")?;

    let result = event_loop(&mut terminal, &mut app).await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    result
}

async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> anyhow::Result<()> {
    while !app.should_quit {
        terminal.draw(|f| draw(f, app))?;

        if !event::poll(Duration::from_millis(120))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            app.should_quit = true;
            break;
        }

        if app.modal.is_some() {
            handle_modal_key(app, key.code, key.modifiers);
            continue;
        }

        match &mut app.screen {
            Screen::ProfileList {
                profiles,
                selected,
                message,
            } => match key.code {
                KeyCode::Char('q') | KeyCode::Esc => app.should_quit = true,
                KeyCode::Up | KeyCode::Char('k') => {
                    *selected = selected.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if *selected + 1 < profiles.len() {
                        *selected += 1;
                    }
                }
                KeyCode::Char('n') => {
                    app.modal = Some(Modal::NewProfile {
                        input: String::new(),
                    });
                }
                KeyCode::Char('d') => {
                    if let Some((name, _)) = profiles.get(*selected) {
                        app.modal = Some(Modal::ConfirmDeleteProfile { name: name.clone() });
                    }
                }
                KeyCode::Enter => {
                    if let Some((name, _)) = profiles.get(*selected) {
                        let editor = ProfileEditor::open(name.clone(), &app.repo);
                        app.screen = Screen::Profile(Box::new(editor));
                    } else {
                        *message = Some("Press `n` to create your first profile.".into());
                    }
                }
                _ => {}
            },
            Screen::Profile(_) => {
                handle_profile_key(terminal, app, key.code, key.modifiers).await?;
            }
        }
    }
    Ok(())
}

fn handle_modal_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    let Some(modal) = app.modal.take() else {
        return;
    };
    match modal {
        Modal::NewProfile { mut input } => match code {
            KeyCode::Esc => {}
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                input.clear();
                app.modal = Some(Modal::NewProfile { input });
            }
            KeyCode::Backspace => {
                input.pop();
                app.modal = Some(Modal::NewProfile { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                app.modal = Some(Modal::NewProfile { input });
            }
            KeyCode::Enter => {
                let name = input.trim().to_owned();
                if let Err(err) = storage_api::validate_profile_name(&name) {
                    if let Screen::ProfileList { message, .. } = &mut app.screen {
                        *message = Some(format!("{err}"));
                    }
                    return;
                }
                let editor = ProfileEditor::open(name, &app.repo);
                app.screen = Screen::Profile(Box::new(editor));
            }
            _ => {
                app.modal = Some(Modal::NewProfile { input });
            }
        },
        Modal::ConfirmDeleteProfile { name } => match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                let res = app.repo.delete(&name, app.creds.as_ref(), approved::forget);
                if let Screen::ProfileList {
                    profiles,
                    selected,
                    message,
                } = &mut app.screen
                {
                    match res {
                        Ok(()) => {
                            *profiles = app.repo.list().unwrap_or_default();
                            *selected = (*selected).min(profiles.len().saturating_sub(1));
                            *message = Some(format!("Deleted profile `{name}`."));
                        }
                        Err(err) => {
                            *message = Some(format!("Failed to delete `{name}`: {err}"));
                        }
                    }
                }
            }
            _ => {}
        },
        Modal::EditField {
            field,
            label,
            mut input,
            secret,
        } => match code {
            KeyCode::Esc => {}
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                input.clear();
                app.modal = Some(Modal::EditField {
                    field,
                    label,
                    input,
                    secret,
                });
            }
            KeyCode::Backspace => {
                input.pop();
                app.modal = Some(Modal::EditField {
                    field,
                    label,
                    input,
                    secret,
                });
            }
            KeyCode::Char(c) => {
                input.push(c);
                app.modal = Some(Modal::EditField {
                    field,
                    label,
                    input,
                    secret,
                });
            }
            KeyCode::Enter => {
                if let Screen::Profile(editor) = &mut app.screen {
                    if let Some(kind) = secret {
                        let trimmed = input.trim();
                        if trimmed.is_empty() {
                            editor.set_error("Secret value cannot be empty.");
                        } else {
                            match app
                                .creds
                                .set(&editor.name, kind, &SecretString::new(trimmed))
                            {
                                Ok(()) => {
                                    editor.cached_provider = None;
                                    editor.set_info("Secret saved in system keychain.");
                                }
                                Err(err) => editor.set_error(format!("{err}")),
                            }
                        }
                    } else if let Err(err) = apply_edited_field(&mut editor.profile, field, &input)
                    {
                        editor.set_error(err);
                    } else {
                        editor.cached_provider = None;
                        editor.set_info("Updated field (press `s` to save).");
                    }
                }
            }
            _ => {
                app.modal = Some(Modal::EditField {
                    field,
                    label,
                    input,
                    secret,
                });
            }
        },
        Modal::ConfirmSavePolicy {
            diff,
            pending_policy,
            widens,
            title,
            mut scroll,
        } => match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                if let Screen::Profile(editor) = &mut app.screen {
                    match approved::save_policy(&editor.name, &pending_policy) {
                        Ok(saved) => {
                            editor.tree.policy = pending_policy;
                            editor.tree.mark_saved();
                            let note = match saved {
                                Saved::AfterPrompt => "Saved tree access policy (approved).",
                                Saved::WithoutPrompt => "Saved tree access policy.",
                            };
                            editor.set_info(note);
                        }
                        Err(err) => editor.set_error(format!("{err}")),
                    }
                }
            }
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                if let Screen::Profile(editor) = &mut app.screen {
                    editor.set_info("Policy save cancelled.");
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                scroll = scroll.saturating_sub(1);
                app.modal = Some(Modal::ConfirmSavePolicy {
                    diff,
                    pending_policy,
                    widens,
                    title,
                    scroll,
                });
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if (scroll as usize) + 1 < diff.len() {
                    scroll = scroll.saturating_add(1);
                }
                app.modal = Some(Modal::ConfirmSavePolicy {
                    diff,
                    pending_policy,
                    widens,
                    title,
                    scroll,
                });
            }
            _ => {
                app.modal = Some(Modal::ConfirmSavePolicy {
                    diff,
                    pending_policy,
                    widens,
                    title,
                    scroll,
                });
            }
        },
        Modal::DenyPatterns {
            mut patterns,
            mut selected,
            adding,
        } => {
            if let Some(mut input) = adding {
                match code {
                    KeyCode::Esc => {
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: None,
                        });
                    }
                    KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                        input.clear();
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: Some(input),
                        });
                    }
                    KeyCode::Backspace => {
                        input.pop();
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: Some(input),
                        });
                    }
                    KeyCode::Char(c) => {
                        input.push(c);
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: Some(input),
                        });
                    }
                    KeyCode::Enter => {
                        if let Screen::Profile(editor) = &mut app.screen {
                            match editor.tree.add_deny_pattern(input.clone()) {
                                Ok(()) => {
                                    patterns = editor.tree.policy.deny_patterns.clone();
                                    selected = patterns.len().saturating_sub(1);
                                    editor.set_info("Added deny pattern (press `s` to save).");
                                    app.modal = Some(Modal::DenyPatterns {
                                        patterns,
                                        selected,
                                        adding: None,
                                    });
                                }
                                Err(err) => {
                                    editor.set_error(err);
                                    app.modal = Some(Modal::DenyPatterns {
                                        patterns,
                                        selected,
                                        adding: Some(input),
                                    });
                                }
                            }
                        }
                    }
                    _ => {
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: Some(input),
                        });
                    }
                }
            } else {
                match code {
                    KeyCode::Esc => {}
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = selected.saturating_sub(1);
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: None,
                        });
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if selected + 1 < patterns.len() {
                            selected += 1;
                        }
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: None,
                        });
                    }
                    KeyCode::Char('a') => {
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: Some(String::new()),
                        });
                    }
                    KeyCode::Char('d') | KeyCode::Delete | KeyCode::Backspace => {
                        if let Screen::Profile(editor) = &mut app.screen
                            && let Some(pat) = patterns.get(selected).cloned()
                            && editor.tree.remove_deny_pattern(&pat)
                        {
                            patterns = editor.tree.policy.deny_patterns.clone();
                            selected = selected.min(patterns.len().saturating_sub(1));
                            editor.set_info(format!(
                                "Removed deny pattern `{pat}` (press `s` to save)."
                            ));
                        }
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: None,
                        });
                    }
                    _ => {
                        app.modal = Some(Modal::DenyPatterns {
                            patterns,
                            selected,
                            adding: None,
                        });
                    }
                }
            }
        }
        Modal::ExportPolicyPath { mut input } => match code {
            KeyCode::Esc => {}
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                input.clear();
                app.modal = Some(Modal::ExportPolicyPath { input });
            }
            KeyCode::Backspace => {
                input.pop();
                app.modal = Some(Modal::ExportPolicyPath { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                app.modal = Some(Modal::ExportPolicyPath { input });
            }
            KeyCode::Enter => {
                if let Screen::Profile(editor) = &mut app.screen {
                    let path_str = input.trim();
                    if path_str.is_empty() {
                        editor.set_error("Export path cannot be empty.");
                        return;
                    }
                    match editor.tree.policy.to_export_json() {
                        Ok(json) => {
                            match write_private_file(Path::new(path_str), json.as_bytes()) {
                                Ok(()) => {
                                    editor
                                        .set_info(format!("Exported policy JSON to `{path_str}`."));
                                }
                                Err(err) => {
                                    editor
                                        .set_error(format!("Failed to write `{path_str}`: {err}"));
                                }
                            }
                        }
                        Err(err) => editor.set_error(format!("Failed to serialize policy: {err}")),
                    }
                }
            }
            _ => {
                app.modal = Some(Modal::ExportPolicyPath { input });
            }
        },
        Modal::ImportPolicyPath { mut input } => match code {
            KeyCode::Esc => {}
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                input.clear();
                app.modal = Some(Modal::ImportPolicyPath { input });
            }
            KeyCode::Backspace => {
                input.pop();
                app.modal = Some(Modal::ImportPolicyPath { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                app.modal = Some(Modal::ImportPolicyPath { input });
            }
            KeyCode::Enter => {
                if let Screen::Profile(editor) = &mut app.screen {
                    let path_str = input.trim();
                    if path_str.is_empty() {
                        editor.set_error("Import path cannot be empty.");
                        return;
                    }
                    match read_policy_export_file(Path::new(path_str)) {
                        Ok(imported) => {
                            let saved_diff =
                                policy::policy_diff(&editor.tree.saved_policy, &imported);
                            let pending_diff = editor.tree.diff_with(&imported);
                            if saved_diff.is_empty() && pending_diff.is_empty() {
                                editor.set_info(
                                    "Imported policy matches the currently saved policy.",
                                );
                            } else {
                                let diff = if saved_diff.is_empty() {
                                    pending_diff
                                } else {
                                    saved_diff
                                };
                                let widens = policy::widens(&editor.tree.saved_policy, &imported);
                                app.modal = Some(Modal::ConfirmSavePolicy {
                                    diff,
                                    pending_policy: imported,
                                    widens,
                                    title: format!("Confirm Policy Import ({path_str})"),
                                    scroll: 0,
                                });
                            }
                        }
                        Err(err) => editor.set_error(err),
                    }
                }
            }
            _ => {
                app.modal = Some(Modal::ImportPolicyPath { input });
            }
        },
        Modal::RulesSummary { mut selected } => {
            if let Screen::Profile(editor) = &mut app.screen {
                let items = build_summary_items(&editor.tree.policy);
                match code {
                    KeyCode::Esc | KeyCode::Char('R') => {
                        editor.tree.show_rules_only = false;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = selected.saturating_sub(1);
                        app.modal = Some(Modal::RulesSummary { selected });
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if selected + 1 < items.len() {
                            selected += 1;
                        }
                        app.modal = Some(Modal::RulesSummary { selected });
                    }
                    KeyCode::Enter => {
                        if let Some(item) = items.get(selected) {
                            match item {
                                SummaryItem::Rule { key, .. } => {
                                    editor.tree.show_rules_only = false;
                                    if editor.tree.select_key(key) {
                                        editor.set_info("Jumped to rule node in tree.");
                                    } else {
                                        editor.set_info(
                                            "Rule node is not loaded in tree yet; expand parent folders to inspect it.",
                                        );
                                    }
                                }
                                SummaryItem::DenyPattern { .. } => {
                                    editor.set_info(
                                        "Deny masks apply globally; press `d`/`x` to remove.",
                                    );
                                    app.modal = Some(Modal::RulesSummary { selected });
                                }
                            }
                        } else {
                            editor.tree.show_rules_only = false;
                        }
                    }
                    KeyCode::Char('x') | KeyCode::Char('d') | KeyCode::Delete => {
                        if let Some(item) = items.get(selected) {
                            match item {
                                SummaryItem::Rule { key, .. } => {
                                    editor.tree.policy.rules.retain(|r| &r.key != key);
                                    editor.set_info("Removed explicit rule (press `s` to save).");
                                }
                                SummaryItem::DenyPattern { pattern } => {
                                    editor.tree.remove_deny_pattern(pattern);
                                    editor.set_info(format!(
                                        "Removed deny pattern `{pattern}` (press `s` to save)."
                                    ));
                                }
                            }
                            let new_len = build_summary_items(&editor.tree.policy).len();
                            selected = selected.min(new_len.saturating_sub(1));
                        }
                        app.modal = Some(Modal::RulesSummary { selected });
                    }
                    _ => {
                        app.modal = Some(Modal::RulesSummary { selected });
                    }
                }
            }
        }
        Modal::OAuthWaiting { .. } | Modal::OAuthEnterCode { .. } => {}
    }
}

fn apply_edited_field(profile: &mut Profile, field: StorageField, raw: &str) -> Result<(), String> {
    let val = raw.trim().to_owned();
    let opt = if val.is_empty() {
        None
    } else {
        Some(val.clone())
    };
    match field {
        StorageField::Endpoint => profile.account.endpoint = opt,
        StorageField::RootPath => profile.account.root_path = opt,
        StorageField::Username => profile.account.username = opt,
        StorageField::OAuthClientId => profile.account.oauth_client_id = opt,
        StorageField::GoogleDriveId => profile.account.google_drive_id = opt,
        StorageField::OneDriveTenant => {
            if let Some(tenant) = opt.as_deref() {
                storage_api::oauth::validate_microsoft_tenant(tenant)
                    .map_err(|err| err.to_string())?;
            }
            profile.account.onedrive_tenant = opt;
        }
        StorageField::S3Bucket => profile.account.s3_bucket = opt,
        StorageField::S3Region => profile.account.s3_region = opt,
        StorageField::S3PresignTtl => {
            let parsed = val
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "TTL must be a positive integer (seconds).".to_owned())?;
            profile.account.s3_presign_ttl_secs = Some(parsed);
        }
        StorageField::AllowPaths => {
            profile.allow_path = parse_allow_paths(&val)?;
        }
        StorageField::MaxReadBytes => {
            profile.max_read_bytes = parse_optional_positive_u64(&val, "max_read_bytes")?;
        }
        StorageField::MaxWriteBytes => {
            profile.max_write_bytes = parse_optional_positive_u64(&val, "max_write_bytes")?;
        }
        StorageField::MaxResponseBytes => {
            profile.max_response_bytes = parse_optional_positive_usize(&val, "max_response_bytes")?;
        }
        StorageField::MaxHashBytes => {
            profile.max_hash_bytes = parse_optional_positive_u64(&val, "max_hash_bytes")?;
        }
        StorageField::JournalRetentionDays => {
            profile.journal_retention_days = parse_retention_days(&val)?;
        }
        StorageField::LogLevel => {
            if let Some(filter) = opt.as_deref() {
                crate::cli::serve::check_log_filter(filter).map_err(|err| err.to_string())?;
            }
            profile.log_level = opt;
        }
        _ => {}
    }
    Ok(())
}

fn parse_allow_paths(raw: &str) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    for segment in raw.split(',') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = PathBuf::from(trimmed);
        if !path.is_absolute() {
            return Err(format!(
                "allowed directory `{trimmed}` must be an absolute path"
            ));
        }
        if !dirs.contains(&path) {
            dirs.push(path);
        }
    }
    Ok(dirs)
}

fn parse_optional_positive_u64(raw: &str, name: &str) -> Result<Option<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<u64>()
        .map_err(|_| format!("{name} must be a positive integer (bytes)"))?;
    if parsed == 0 {
        return Err(format!("{name} must be greater than 0"));
    }
    Ok(Some(parsed))
}

fn parse_optional_positive_usize(raw: &str, name: &str) -> Result<Option<usize>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<usize>()
        .map_err(|_| format!("{name} must be a positive integer (bytes)"))?;
    if parsed == 0 {
        return Err(format!("{name} must be greater than 0"));
    }
    Ok(Some(parsed))
}

fn parse_retention_days(raw: &str) -> Result<u32, String> {
    let parsed = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("journal retention must be 1-{MAX_JOURNAL_RETENTION_DAYS} days"))?;
    if parsed == 0 || parsed > MAX_JOURNAL_RETENTION_DAYS {
        return Err(format!(
            "journal retention must be 1-{MAX_JOURNAL_RETENTION_DAYS} days"
        ));
    }
    Ok(parsed)
}

fn write_private_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut file = open_private_write(path)?;
    file.write_all(content)?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(unix)]
fn open_private_write(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_write(path: &Path) -> io::Result<fs::File> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
}

fn read_policy_export_file(path: &Path) -> Result<Policy, String> {
    let meta = fs::metadata(path)
        .map_err(|err| format!("failed to inspect `{}`: {err}", path.display()))?;
    if meta.len() > MAX_EXPORT_JSON_BYTES as u64 {
        return Err(format!(
            "policy file `{}` exceeds maximum allowed size of {MAX_EXPORT_JSON_BYTES} bytes",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    Policy::from_export_json(&raw)
}

fn filter_journal_entries<'a>(
    entries: &'a [JournalEntry],
    op_filter: Option<&str>,
    outcome_filter: Option<JournalOutcome>,
) -> Vec<&'a JournalEntry> {
    entries
        .iter()
        .filter(|entry| {
            let op_ok = op_filter.is_none_or(|op| entry.operation == op);
            let outcome_ok = outcome_filter.is_none_or(|out| entry.outcome == out);
            op_ok && outcome_ok
        })
        .collect()
}

fn distinct_journal_ops(entries: &[JournalEntry]) -> Vec<String> {
    let set: BTreeSet<&str> = entries.iter().map(|e| e.operation.as_str()).collect();
    set.into_iter().map(str::to_owned).collect()
}

fn cycle_journal_op_filter(current: Option<&str>, entries: &[JournalEntry]) -> Option<String> {
    let ops = distinct_journal_ops(entries);
    if ops.is_empty() {
        return None;
    }
    match current {
        None => ops.into_iter().next(),
        Some(cur) => match ops.iter().position(|op| op == cur) {
            Some(idx) if idx + 1 < ops.len() => Some(ops[idx + 1].clone()),
            _ => None,
        },
    }
}

fn cycle_journal_outcome_filter(current: Option<JournalOutcome>) -> Option<JournalOutcome> {
    match current {
        None => Some(JournalOutcome::Allowed),
        Some(JournalOutcome::Allowed) => Some(JournalOutcome::Denied),
        Some(JournalOutcome::Denied) => Some(JournalOutcome::Error),
        Some(JournalOutcome::Error) => None,
    }
}

fn outcome_label(outcome: JournalOutcome) -> &'static str {
    match outcome {
        JournalOutcome::Allowed => "allowed",
        JournalOutcome::Denied => "denied",
        JournalOutcome::Error => "error",
    }
}

async fn handle_profile_key(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> anyhow::Result<()> {
    // Intercept live tree filter input before global shortcuts (`q`, `1-4`, `Esc`).
    if let Screen::Profile(ed) = &mut app.screen
        && ed.tab == Tab::Access
        && ed.tree_filter_active
    {
        match code {
            KeyCode::Esc => {
                ed.tree_filter_active = false;
                ed.tree.clear_filter();
                ed.set_info("Cleared tree filter.");
            }
            KeyCode::Enter => {
                ed.tree_filter_active = false;
                if ed.tree.filter.is_empty() {
                    ed.set_info("Filter mode exited.");
                } else {
                    ed.set_info(format!(
                        "Filter `{}` active (press Esc to clear, / to edit).",
                        ed.tree.filter
                    ));
                }
            }
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                ed.tree.clear_filter();
            }
            KeyCode::Backspace => {
                let mut next = ed.tree.filter.clone();
                next.pop();
                ed.tree.set_filter(next);
            }
            KeyCode::Up => ed.tree.move_up(),
            KeyCode::Down => ed.tree.move_down(),
            KeyCode::Char(c) => {
                let mut next = ed.tree.filter.clone();
                next.push(c);
                ed.tree.set_filter(next);
            }
            _ => {}
        }
        return Ok(());
    }

    match code {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return Ok(());
        }
        KeyCode::Esc => {
            // Clear an active Access tree filter before returning to the profile list.
            if let Screen::Profile(ed) = &mut app.screen
                && ed.tab == Tab::Access
                && !ed.tree.filter.is_empty()
            {
                ed.tree.clear_filter();
                ed.set_info("Cleared tree filter.");
                return Ok(());
            }
            let profiles = app.repo.list().unwrap_or_default();
            app.screen = Screen::ProfileList {
                profiles,
                selected: 0,
                message: None,
            };
            return Ok(());
        }
        KeyCode::Char('1') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tab = Tab::Storage;
            }
            return Ok(());
        }
        KeyCode::Char('2') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tab = Tab::Access;
                if !ed.tree.root.loaded {
                    let creds = Arc::clone(&app.creds);
                    if let Ok(provider) = ed.ensure_provider(creds) {
                        ed.set_info("Loading root folder from storage...");
                        terminal.draw(|f| draw(f, app))?;
                        if let Screen::Profile(ed) = &mut app.screen {
                            match ed.tree.expand_selected(provider.as_ref(), false).await {
                                Ok(()) => ed.set_info("Loaded root folder."),
                                Err(err) => ed.set_error(err),
                            }
                        }
                    }
                }
            }
            return Ok(());
        }
        KeyCode::Char('3') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tab = Tab::Journal;
                ed.reload_journal(&app.repo);
            }
            return Ok(());
        }
        KeyCode::Char('4') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tab = Tab::Clients;
                ed.reload_clients();
            }
            return Ok(());
        }
        _ => {}
    }

    let current_tab = match &app.screen {
        Screen::Profile(ed) => ed.tab,
        _ => return Ok(()),
    };

    match current_tab {
        Tab::Storage => handle_storage_tab_key(terminal, app, code).await?,
        Tab::Access => handle_access_tab_key(terminal, app, code).await?,
        Tab::Journal => {
            if let Screen::Profile(ed) = &mut app.screen {
                match code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        ed.journal_selected = ed.journal_selected.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        let len = ed.filtered_journal().len();
                        if ed.journal_selected + 1 < len {
                            ed.journal_selected += 1;
                        }
                    }
                    KeyCode::Char('f') => {
                        ed.journal_op_filter = cycle_journal_op_filter(
                            ed.journal_op_filter.as_deref(),
                            &ed.journal_entries,
                        );
                        ed.journal_selected = 0;
                        let label = ed.journal_op_filter.as_deref().unwrap_or("all");
                        ed.set_info(format!("Journal operation filter: {label}."));
                    }
                    KeyCode::Char('o') => {
                        ed.journal_outcome_filter =
                            cycle_journal_outcome_filter(ed.journal_outcome_filter);
                        ed.journal_selected = 0;
                        let label = ed
                            .journal_outcome_filter
                            .map(outcome_label)
                            .unwrap_or("all");
                        ed.set_info(format!("Journal outcome filter: {label}."));
                    }
                    KeyCode::Char('c') => {
                        ed.journal_op_filter = None;
                        ed.journal_outcome_filter = None;
                        ed.journal_selected = 0;
                        ed.set_info("Cleared journal filters.");
                    }
                    KeyCode::Char('r') => {
                        ed.reload_journal(&app.repo);
                        ed.set_info("Journal reloaded.");
                    }
                    _ => {}
                }
            }
        }
        Tab::Clients => {
            if let Screen::Profile(ed) = &mut app.screen {
                match code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        ed.clients_selected = ed.clients_selected.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if ed.clients_selected + 1 < ed.registrations.len() {
                            ed.clients_selected += 1;
                        }
                    }
                    KeyCode::Char('r') => {
                        ed.reload_clients();
                        ed.set_info("Client registrations refreshed.");
                    }
                    KeyCode::Char('f') => {
                        if let Some(reg) = ed.registrations.get(ed.clients_selected).cloned() {
                            match (
                                mcp_kit::exe::registration_path(),
                                codex::default_codex_home(),
                            ) {
                                (Ok(exe), Ok(codex_home)) => {
                                    let cwd = std::env::current_dir().ok();
                                    let place = repair::Place {
                                        exe: &exe,
                                        cwd: cwd.as_deref(),
                                    };
                                    match repair::repair(
                                        &mut SystemRunner,
                                        &codex_home,
                                        &reg,
                                        place,
                                    ) {
                                        Ok(msg) => {
                                            ed.reload_clients();
                                            ed.set_info(msg);
                                        }
                                        Err(err) => ed.set_error(err),
                                    }
                                }
                                (Err(err), _) => ed.set_error(format!("{err}")),
                                (_, Err(err)) => ed.set_error(format!("{err}")),
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn handle_storage_tab_key(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    code: KeyCode,
) -> anyhow::Result<()> {
    let Screen::Profile(ed) = &mut app.screen else {
        return Ok(());
    };
    let fields = ed.storage_fields();
    match code {
        KeyCode::Up | KeyCode::Char('k') => {
            ed.storage_selected = ed.storage_selected.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if ed.storage_selected + 1 < fields.len() {
                ed.storage_selected += 1;
            }
        }
        KeyCode::Char('s') => {
            ed.save_connection(&app.repo);
        }
        KeyCode::Char('c') => {
            run_check_connection(terminal, app).await?;
        }
        KeyCode::Enter => {
            let Some(&field) = fields.get(ed.storage_selected) else {
                return Ok(());
            };
            match field {
                StorageField::Provider => {
                    let next = ed.profile.account.provider.next();
                    ed.profile.account = StorageAccountConfig::for_provider(next);
                    ed.storage_selected = 0;
                    ed.cached_provider = None;
                    ed.set_info(format!(
                        "Switched provider to {}. Press `s` to save.",
                        next.display_name()
                    ));
                }
                StorageField::WebDavAuth => {
                    let next = match ed.profile.account.webdav_auth.unwrap_or_default() {
                        WebDavAuthMethod::Basic => WebDavAuthMethod::Bearer,
                        WebDavAuthMethod::Bearer => WebDavAuthMethod::Basic,
                    };
                    ed.profile.account.webdav_auth = Some(next);
                    ed.cached_provider = None;
                }
                StorageField::WebDavNextcloudOcs => {
                    let next = !ed.profile.account.webdav_nextcloud_ocs.unwrap_or(false);
                    ed.profile.account.webdav_nextcloud_ocs = Some(next);
                    ed.cached_provider = None;
                    ed.set_info(format!(
                        "WebDAV Nextcloud OCS {} (press `s` to save).",
                        if next { "enabled" } else { "disabled" }
                    ));
                }
                StorageField::OAuthScope => {
                    let next = match ed.profile.account.oauth_scope.unwrap_or_default() {
                        OAuthScopeMode::ReadOnly => OAuthScopeMode::ReadWrite,
                        OAuthScopeMode::ReadWrite => OAuthScopeMode::ReadOnly,
                    };
                    ed.profile.account.oauth_scope = Some(next);
                    ed.cached_provider = None;
                }
                StorageField::GoogleIncludeSharedDrives => {
                    let next = !ed
                        .profile
                        .account
                        .google_include_shared_drives
                        .unwrap_or(false);
                    ed.profile.account.google_include_shared_drives = Some(next);
                    ed.cached_provider = None;
                    ed.set_info(format!(
                        "Google Shared Drives {} (press `s` to save).",
                        if next { "enabled" } else { "disabled" }
                    ));
                }
                StorageField::S3Addressing => {
                    let next = match ed.profile.account.s3_addressing.unwrap_or_default() {
                        S3AddressingStyle::PathStyle => S3AddressingStyle::VirtualHosted,
                        S3AddressingStyle::VirtualHosted => S3AddressingStyle::PathStyle,
                    };
                    ed.profile.account.s3_addressing = Some(next);
                    ed.cached_provider = None;
                }
                StorageField::AllowHashOnMeta => {
                    ed.profile.allow_hash_on_meta = !ed.profile.allow_hash_on_meta;
                    ed.set_info(format!(
                        "Allow hash on meta {} (press `s` to save).",
                        if ed.profile.allow_hash_on_meta {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ));
                }
                StorageField::SaveConnection => {
                    ed.save_connection(&app.repo);
                }
                StorageField::CheckConnection => {
                    run_check_connection(terminal, app).await?;
                }
                StorageField::RemoveCredentials => match app.creds.delete_all(&ed.name) {
                    Ok(()) => {
                        ed.cached_provider = None;
                        ed.set_info("Removed all stored credentials for this profile.");
                    }
                    Err(err) => ed.set_error(format!("{err}")),
                },
                StorageField::SignInBrowser => {
                    run_oauth_sign_in(terminal, app).await?;
                }
                StorageField::SetPassword => {
                    app.modal = Some(Modal::EditField {
                        field,
                        label: "Password / app password (hidden input)".into(),
                        input: String::new(),
                        secret: Some(SecretKind::Password),
                    });
                }
                StorageField::SetBearerToken => {
                    app.modal = Some(Modal::EditField {
                        field,
                        label: "Bearer token (hidden input)".into(),
                        input: String::new(),
                        secret: Some(SecretKind::BearerToken),
                    });
                }
                StorageField::SetS3AccessKey => {
                    app.modal = Some(Modal::EditField {
                        field,
                        label: "S3 Access Key ID (hidden input)".into(),
                        input: String::new(),
                        secret: Some(SecretKind::S3AccessKeyId),
                    });
                }
                StorageField::SetS3SecretKey => {
                    app.modal = Some(Modal::EditField {
                        field,
                        label: "S3 Secret Access Key (hidden input)".into(),
                        input: String::new(),
                        secret: Some(SecretKind::S3SecretAccessKey),
                    });
                }
                StorageField::SetOAuthClientSecret => {
                    app.modal = Some(Modal::EditField {
                        field,
                        label: "OAuth Client Secret (hidden input)".into(),
                        input: String::new(),
                        secret: Some(SecretKind::OAuthClientSecret),
                    });
                }
                other => {
                    let (label, _) = ed.field_label_and_value(other, app.creds.as_ref());
                    let cur = ed.field_edit_initial_value(other);
                    app.modal = Some(Modal::EditField {
                        field: other,
                        label,
                        input: cur,
                        secret: None,
                    });
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn run_check_connection(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> anyhow::Result<()> {
    let creds = Arc::clone(&app.creds);
    let provider = {
        let Screen::Profile(ed) = &mut app.screen else {
            return Ok(());
        };
        ed.set_info("Checking connection...");
        match ed.ensure_provider(creds) {
            Ok(p) => p,
            Err(err) => {
                ed.set_error(err);
                return Ok(());
            }
        }
    };
    terminal.draw(|f| draw(f, app))?;
    let res = provider.check_connection().await;
    if let Screen::Profile(ed) = &mut app.screen {
        match res {
            Ok(info) => {
                let acct = info.account_label.unwrap_or_else(|| "connected".into());
                let quota = match (info.used_bytes, info.total_bytes) {
                    (Some(u), Some(t)) => format!(" ({} / {})", format_bytes(u), format_bytes(t)),
                    (Some(u), None) => format!(" ({} used)", format_bytes(u)),
                    _ => String::new(),
                };
                ed.set_info(format!("OK: {acct}{quota}"));
            }
            Err(err) => ed.set_error(format!("Connection failed: {err}")),
        }
    }
    Ok(())
}

async fn run_oauth_sign_in(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> anyhow::Result<()> {
    let (profile_name, account) = {
        let Screen::Profile(ed) = &app.screen else {
            return Ok(());
        };
        (ed.name.clone(), ed.profile.account.clone())
    };
    let spec = match OAuthProviderSpec::for_account(&account) {
        Ok(s) => s,
        Err(err) => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_error(format!("{err}"));
            }
            return Ok(());
        }
    };
    let client_id = match account
        .oauth_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => id.to_owned(),
        None => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_error("Set OAuth Client ID before signing in.");
            }
            return Ok(());
        }
    };
    let client_secret = app
        .creds
        .get(&profile_name, SecretKind::OAuthClientSecret)
        .ok()
        .flatten();

    if spec.verification_code_uri.is_some() {
        let code_login = match OAuthCodeLogin::start(spec, client_id, client_secret) {
            Ok(l) => l,
            Err(err) => {
                if let Screen::Profile(ed) = &mut app.screen {
                    ed.set_error(format!("{err}"));
                }
                return Ok(());
            }
        };
        let auth_url = match code_login.authorization_url() {
            Ok(u) => u.to_string(),
            Err(err) => {
                if let Screen::Profile(ed) = &mut app.screen {
                    ed.set_error(format!("{err}"));
                }
                return Ok(());
            }
        };
        open_in_browser(&auth_url);
        let mut input = String::new();
        let entered = loop {
            app.modal = Some(Modal::OAuthEnterCode {
                url: auth_url.clone(),
                input: input.clone(),
            });
            terminal.draw(|f| draw(f, app))?;
            if !event::poll(Duration::from_millis(120))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Esc => break None,
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    input.clear();
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => {
                    input.push(c);
                }
                KeyCode::Enter => {
                    let trimmed = input.trim().to_owned();
                    if !trimmed.is_empty() {
                        break Some(trimmed);
                    }
                }
                _ => {}
            }
        };
        app.modal = None;
        let Some(code) = entered else {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_info("Browser sign-in cancelled.");
            }
            return Ok(());
        };
        if let Screen::Profile(ed) = &mut app.screen {
            ed.set_info("Exchanging verification code for tokens...");
        }
        terminal.draw(|f| draw(f, app))?;
        let res = code_login
            .exchange_and_store(&code, app.creds.as_ref(), &profile_name)
            .await;
        if let Screen::Profile(ed) = &mut app.screen {
            match res {
                Ok(_) => {
                    ed.cached_provider = None;
                    ed.set_info("OAuth sign-in succeeded; refresh token saved in keychain.");
                }
                Err(err) => ed.set_error(format!("OAuth sign-in failed: {err}")),
            }
        }
        return Ok(());
    }

    let login = match OAuthLogin::start(spec, client_id, client_secret).await {
        Ok(l) => l,
        Err(err) => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_error(format!("{err}"));
            }
            return Ok(());
        }
    };
    let auth_url = match login.authorization_url() {
        Ok(u) => u.to_string(),
        Err(err) => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_error(format!("{err}"));
            }
            return Ok(());
        }
    };

    open_in_browser(&auth_url);
    app.modal = Some(Modal::OAuthWaiting {
        url: auth_url.clone(),
    });
    terminal.draw(|f| draw(f, app))?;

    let creds = Arc::clone(&app.creds);
    let profile_for_task = profile_name.clone();
    let handle = tokio::spawn(async move {
        login
            .finish_and_store(creds.as_ref(), &profile_for_task, DEFAULT_LOGIN_TIMEOUT)
            .await
    });

    let outcome = loop {
        if handle.is_finished() {
            break Some(handle.await);
        }
        if event::poll(Duration::from_millis(120))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && key.code == KeyCode::Esc
        {
            handle.abort();
            break None;
        }
        terminal.draw(|f| draw(f, app))?;
    };

    app.modal = None;
    if let Screen::Profile(ed) = &mut app.screen {
        match outcome {
            None => ed.set_info("Browser sign-in cancelled."),
            Some(Ok(Ok(_))) => {
                ed.cached_provider = None;
                ed.set_info("OAuth sign-in succeeded; refresh token saved in keychain.");
            }
            Some(Ok(Err(err))) => ed.set_error(format!("OAuth sign-in failed: {err}")),
            Some(Err(err)) => ed.set_error(format!("OAuth task error: {err}")),
        }
    }
    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

async fn handle_access_tab_key(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    code: KeyCode,
) -> anyhow::Result<()> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.move_up();
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.move_down();
            }
        }
        KeyCode::Left => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.collapse_or_parent();
            }
        }
        KeyCode::Right | KeyCode::Enter => {
            let creds = Arc::clone(&app.creds);
            let provider = {
                let Screen::Profile(ed) = &mut app.screen else {
                    return Ok(());
                };
                match ed.ensure_provider(creds) {
                    Ok(p) => p,
                    Err(err) => {
                        ed.set_error(err);
                        return Ok(());
                    }
                }
            };
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_info("Loading folder...");
            }
            terminal.draw(|f| draw(f, app))?;
            if let Screen::Profile(ed) = &mut app.screen {
                match ed.tree.expand_selected(provider.as_ref(), false).await {
                    Ok(()) => ed.set_info("Folder expanded."),
                    Err(err) => ed.set_error(err),
                }
            }
        }
        KeyCode::Char('r') => {
            let creds = Arc::clone(&app.creds);
            let provider = {
                let Screen::Profile(ed) = &mut app.screen else {
                    return Ok(());
                };
                match ed.ensure_provider(creds) {
                    Ok(p) => p,
                    Err(err) => {
                        ed.set_error(err);
                        return Ok(());
                    }
                }
            };
            if let Screen::Profile(ed) = &mut app.screen {
                ed.set_info("Refreshing folder...");
            }
            terminal.draw(|f| draw(f, app))?;
            if let Screen::Profile(ed) = &mut app.screen {
                match ed.tree.expand_selected(provider.as_ref(), true).await {
                    Ok(()) => ed.set_info("Folder refreshed."),
                    Err(err) => ed.set_error(err),
                }
            }
        }
        KeyCode::Char('l') | KeyCode::Char(' ') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.cycle_level_selected();
                ed.set_info("Updated node access level (press `s` to save).");
            }
        }
        KeyCode::Char('p') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.toggle_share_selected();
                ed.set_info("Toggled share permission (press `s` to save).");
            }
        }
        KeyCode::Char('x') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.clear_override_selected();
                ed.set_info("Cleared explicit override on node (press `s` to save).");
            }
        }
        KeyCode::Char('m') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.toggle_mode();
                ed.set_info("Switched policy mode (press `s` to save).");
            }
        }
        KeyCode::Char('/') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree_filter_active = true;
                ed.set_info("Filter mode: type to filter loaded nodes, Enter keep, Esc clear.");
            }
        }
        KeyCode::Char('R') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.tree.show_rules_only = true;
                app.modal = Some(Modal::RulesSummary { selected: 0 });
            }
        }
        KeyCode::Char('D') => {
            if let Screen::Profile(ed) = &mut app.screen {
                app.modal = Some(Modal::DenyPatterns {
                    patterns: ed.tree.policy.deny_patterns.clone(),
                    selected: 0,
                    adding: None,
                });
            }
        }
        KeyCode::Char('e') => {
            if let Screen::Profile(ed) = &app.screen {
                app.modal = Some(Modal::ExportPolicyPath {
                    input: format!("storage-policy-{}.json", ed.name),
                });
            }
        }
        KeyCode::Char('i') => {
            if let Screen::Profile(ed) = &app.screen {
                app.modal = Some(Modal::ImportPolicyPath {
                    input: format!("storage-policy-{}.json", ed.name),
                });
            }
        }
        KeyCode::Char('s') => {
            if let Screen::Profile(ed) = &mut app.screen {
                let diff = ed.tree.diff_from_saved();
                if diff.is_empty() {
                    ed.set_info("No policy changes to save.");
                } else {
                    let pending_policy = ed.tree.policy.clone();
                    let widens = policy::widens(&ed.tree.saved_policy, &pending_policy);
                    app.modal = Some(Modal::ConfirmSavePolicy {
                        diff,
                        pending_policy,
                        widens,
                        title: "Confirm Policy Save".into(),
                        scroll: 0,
                    });
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn draw(f: &mut ratatui::Frame<'_>, app: &App) {
    let area = f.area();
    match &app.screen {
        Screen::ProfileList {
            profiles,
            selected,
            message,
        } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(5),
                    Constraint::Length(1),
                    Constraint::Length(3),
                ])
                .split(area);
            let title = Paragraph::new("storage-mcp — Profiles (1 profile = 1 storage account)")
                .block(Block::default().borders(Borders::ALL));
            f.render_widget(title, chunks[0]);

            let items: Vec<ListItem<'_>> = if profiles.is_empty() {
                vec![ListItem::new(
                    "  (no profiles yet — press `n` to create one, then configure Storage and Access tabs)",
                )]
            } else {
                profiles
                    .iter()
                    .map(|(name, p)| {
                        ListItem::new(format!("  {name:<16}  {}", p.account.summary_label()))
                    })
                    .collect()
            };
            let list = List::new(items)
                .block(Block::default().borders(Borders::ALL).title("Profiles"))
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
            let mut state = ListState::default();
            if !profiles.is_empty() {
                state.select(Some(*selected));
            }
            f.render_stateful_widget(list, chunks[1], &mut state);

            let hints =
                Paragraph::new(" ↑↓ select · Enter open · n new profile · d delete · q quit")
                    .style(Style::default().fg(Color::Gray));
            f.render_widget(hints, chunks[2]);

            let status = message
                .as_deref()
                .unwrap_or("Ready. Select a profile or press `n` to create one.");
            let footer = Paragraph::new(status)
                .style(Style::default().fg(Color::Cyan))
                .block(Block::default().borders(Borders::ALL).title("Status"));
            f.render_widget(footer, chunks[3]);
        }
        Screen::Profile(ed) => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(1),
                    Constraint::Length(3),
                ])
                .split(area);
            let titles: Vec<Line<'_>> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
            let tabs = Tabs::new(titles)
                .select(ed.tab.index())
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!("Profile: {}", ed.name)),
                )
                .highlight_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                );
            f.render_widget(tabs, chunks[0]);

            match ed.tab {
                Tab::Storage => draw_storage_tab(f, chunks[1], ed, app.creds.as_ref()),
                Tab::Access => draw_access_tab(f, chunks[1], ed),
                Tab::Journal => draw_journal_tab(f, chunks[1], ed),
                Tab::Clients => draw_clients_tab(f, chunks[1], ed),
            }

            let key_hints = match ed.tab {
                Tab::Storage => {
                    " ↑↓ row · Enter edit/run · s save · c check · 1-4 tabs · Esc profiles · q quit"
                }
                Tab::Access if ed.tree_filter_active => {
                    " [FILTER] type query · Backspace delete · Ctrl+U clear · Enter keep · Esc clear"
                }
                Tab::Access => {
                    " ↑↓ node · →/Enter expand · ← collapse · l/Space level · p share · x inherit · m mode · / filter · R rules · D masks · e/i export/import · r refresh · s save"
                }
                Tab::Journal => {
                    " ↑↓ select · f op filter · o outcome filter · c clear · r reload · 1-4 tabs · Esc profiles · q quit"
                }
                Tab::Clients => {
                    " ↑↓ select · f repair entry · r refresh · 1-4 tabs · Esc profiles · q quit"
                }
            };
            f.render_widget(
                Paragraph::new(key_hints).style(Style::default().fg(Color::Gray)),
                chunks[2],
            );

            let (status_title, status_text, status_style) = match &ed.message {
                Some(msg) if ed.is_error => (
                    "Error",
                    msg.as_str(),
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                ),
                Some(msg) => (
                    "Status",
                    msg.as_str(),
                    Style::default().fg(Color::LightGreen),
                ),
                None => (
                    "Status",
                    "Ready. Follow the Setup Guide above, or switch tabs with 1-4.",
                    Style::default().fg(Color::Cyan),
                ),
            };
            let footer = Paragraph::new(status_text)
                .style(status_style)
                .wrap(Wrap { trim: true })
                .block(Block::default().borders(Borders::ALL).title(status_title));
            f.render_widget(footer, chunks[3]);
        }
    }

    if let Some(modal) = &app.modal {
        let active_policy = match &app.screen {
            Screen::Profile(ed) => Some(&ed.tree.policy),
            Screen::ProfileList { .. } => None,
        };
        draw_modal(f, area, modal, active_policy);
    }
}

fn provider_setup_guide(account: &StorageAccountConfig) -> Vec<Line<'static>> {
    let header_style = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let url_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::UNDERLINED);
    let key_style = Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    let mut lines: Vec<Line<'static>> = match account.provider {
        ProviderKind::OneDrivePersonal => vec![
            Line::from(vec![Span::styled(
                "How to set up OneDrive Personal / Microsoft 365 (Microsoft Graph API):",
                header_style,
            )]),
            Line::from(vec![
                Span::raw("  1. Open "),
                Span::styled("https://entra.microsoft.com", url_style),
                Span::raw(" (or "),
                Span::styled("https://portal.azure.com", url_style),
                Span::raw(") -> App registrations -> New registration."),
            ]),
            Line::from(
                "  2. Supported account types: \"Personal Microsoft accounts only\" (or Multitenant + personal). Set `OneDrive Entra tenant` (default `consumers`) to a custom Entra tenant ID/domain for M365 work/school accounts.",
            ),
            Line::from(vec![
                Span::raw("  3. Redirect URI: platform "),
                Span::styled("Mobile and desktop applications", key_style),
                Span::raw(" -> "),
                Span::styled("http://localhost", url_style),
                Span::raw(" (do NOT use Web)."),
            ]),
            Line::from(vec![
                Span::raw("  4. API permissions -> Microsoft Graph (Delegated): "),
                Span::styled("Files.Read", key_style),
                Span::raw(" (or "),
                Span::styled("Files.ReadWrite", key_style),
                Span::raw(") + "),
                Span::styled("offline_access", key_style),
                Span::raw("."),
            ]),
            Line::from(
                "  5. Copy \"Application (client) ID\" from Overview -> paste into `OAuth Client ID` above (no client secret needed).",
            ),
        ],
        ProviderKind::YandexDisk => vec![
            Line::from(vec![Span::styled(
                "How to set up Yandex Disk (REST API):",
                header_style,
            )]),
            Line::from(vec![
                Span::raw("  1. Register an app at "),
                Span::styled("https://oauth.yandex.ru/client/new", url_style),
                Span::raw(" (platform: Web services)."),
            ]),
            Line::from(vec![
                Span::raw("  2. Keep the default Redirect URI "),
                Span::styled("https://oauth.yandex.ru/verification_code", url_style),
                Span::raw(
                    " (Yandex shows a confirmation code in the browser — paste it into TUI).",
                ),
            ]),
            Line::from(vec![
                Span::raw("  3. Permissions (Yandex Disk REST API): "),
                Span::styled("cloud_api:disk.info", key_style),
                Span::raw(", "),
                Span::styled("cloud_api:disk.read", key_style),
                Span::raw(" (+ "),
                Span::styled("cloud_api:disk.write", key_style),
                Span::raw(" for read_write)."),
            ]),
            Line::from(
                "  4. Paste ClientID into `OAuth Client ID` above (Client secret is optional with PKCE, or set it via `[ Set OAuth Client Secret ]`).",
            ),
            Line::from(
                "  Tip: To connect Yandex Disk via WebDAV with an app password instead, switch Provider to `WebDAV (custom server)` with https://webdav.yandex.ru.",
            ),
        ],
        ProviderKind::GoogleDrive => vec![
            Line::from(vec![Span::styled(
                "How to set up Google Drive (API v3):",
                header_style,
            )]),
            Line::from(vec![
                Span::raw("  1. Open "),
                Span::styled("https://console.cloud.google.com", url_style),
                Span::raw(" -> enable "),
                Span::styled("Google Drive API", key_style),
                Span::raw("."),
            ]),
            Line::from(vec![
                Span::raw("  2. OAuth consent screen: External, add scopes "),
                Span::styled("drive.readonly", key_style),
                Span::raw(" or "),
                Span::styled("drive", key_style),
                Span::raw(
                    "; click \"Publish app\" (In production) so refresh tokens do not expire after 7 days.",
                ),
            ]),
            Line::from(vec![
                Span::raw("  3. Credentials -> Create OAuth client ID -> type "),
                Span::styled("Desktop app", key_style),
                Span::raw(" (any loopback port is accepted automatically)."),
            ]),
            Line::from(
                "  4. Paste Client ID above, set `OAuth Client Secret`, then save and sign in. Enable `Google Shared Drives` (and optionally set `Google Shared Drive ID`) to browse Shared Drives.",
            ),
        ],
        ProviderKind::MailRu => vec![
            Line::from(vec![Span::styled(
                "How to set up Mail.ru Cloud (WebDAV):",
                header_style,
            )]),
            Line::from("  1. Mail.ru WebDAV requires an active paid Mail Space subscription."),
            Line::from(
                "  2. In Mail.ru Account Security -> \"Passwords for external apps\", create an app password.",
            ),
            Line::from(
                "  3. Enter your Mail.ru email in `Username`, press `s` to save, then `[ Set password / app password ]`.",
            ),
        ],
        ProviderKind::WebDav => vec![
            Line::from(vec![Span::styled(
                "How to set up a custom WebDAV server:",
                header_style,
            )]),
            Line::from(
                "  1. Enter the HTTPS WebDAV URL in `Endpoint` (e.g. https://webdav.yandex.ru or https://cloud.example.com/remote.php/dav/files/<user>).",
            ),
            Line::from(
                "  2. Choose `basic` (username + password/app password) or `bearer` (token), press `s` to save, then set the secret. Toggle `WebDAV Nextcloud OCS` for Nextcloud/ownCloud checksums and OCS public share links.",
            ),
        ],
        ProviderKind::S3 => vec![
            Line::from(vec![Span::styled(
                "How to set up S3-compatible storage (AWS S3, Yandex Object Storage, R2, MinIO, etc.):",
                header_style,
            )]),
            Line::from(
                "  1. Set HTTPS `Endpoint` (e.g. https://storage.yandexcloud.net), `S3 Region` (e.g. ru-central1, us-east-1, auto) and `S3 Bucket`.",
            ),
            Line::from(
                "  2. Leave `path_style` for MinIO/R2/custom endpoints or switch to `virtual_hosted` if required.",
            ),
            Line::from(
                "  3. Press `s` to save, then set `S3 Access Key ID` and `S3 Secret Access Key` (stored only in OS keychain).",
            ),
        ],
    };

    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled("Next steps: ", header_style),
        Span::raw("Enter edits the highlighted row -> "),
        Span::styled("s", key_style),
        Span::raw(" saves connection -> sign in / set secret -> "),
        Span::styled("c", key_style),
        Span::raw(" checks connection -> press "),
        Span::styled("2", key_style),
        Span::raw(" to grant folder access in Cloud Tree."),
    ]));
    lines
}

fn draw_storage_tab(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    ed: &ProfileEditor,
    creds: &dyn CredentialStore,
) {
    let fields = ed.storage_fields();
    let form_height = (fields.len() as u16 + 2).min(area.height.saturating_sub(7).max(7));
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(form_height), Constraint::Min(6)])
        .split(area);

    let items: Vec<ListItem<'_>> = fields
        .iter()
        .map(|&field| {
            let (label, val) = ed.field_label_and_value(field, creds);
            if val.is_empty() {
                ListItem::new(format!("  {label}"))
            } else {
                ListItem::new(format!("  {label:<32}  {val}"))
            }
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Storage Connection & Profile Settings (↑↓ select, Enter edit/run)"),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    state.select(Some(
        ed.storage_selected.min(fields.len().saturating_sub(1)),
    ));
    f.render_stateful_widget(list, split[0], &mut state);

    let guide = Paragraph::new(provider_setup_guide(&ed.profile.account))
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(format!(
            "Setup Guide — {}",
            ed.profile.account.provider.display_name()
        )));
    f.render_widget(guide, split[1]);
}

fn draw_access_tab(f: &mut ratatui::Frame<'_>, area: Rect, ed: &ProfileEditor) {
    let show_filter_bar = ed.tree_filter_active || !ed.tree.filter.is_empty();
    let (header_area, filter_area, tree_area) = if show_filter_bar {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4),
                Constraint::Length(3),
                Constraint::Min(4),
            ])
            .split(area);
        (split[0], Some(split[1]), split[2])
    } else {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(4), Constraint::Min(4)])
            .split(area);
        (split[0], None, split[1])
    };

    let deny_count = ed.tree.policy.deny_patterns.len();
    let deny_badge = if deny_count == 1 {
        "1 deny mask".to_owned()
    } else {
        format!("{deny_count} deny masks")
    };
    let dirty_tag = if ed.tree.is_dirty() {
        " [UNSAVED — press s]"
    } else {
        ""
    };
    let mode_line = match ed.tree.policy.mode {
        PolicyMode::Tree => format!(
            "Mode: TREE RULES ({} explicit rules, {deny_badge}){dirty_tag}\nLevels: none < list (names+sizes) < meta (+hashes) < read (+content) < write < delete | +share = public links",
            ed.tree.policy.rules.len(),
        ),
        PolicyMode::AllDisk { level, share } => format!(
            "Mode: ALL DISK (level: {}{}, {deny_badge}){dirty_tag}\nPress `l`/`Space` to change level, `p` to toggle share, `D` for deny masks, `m` to switch back to Tree mode.",
            level.label(),
            if share { " + share" } else { "" },
        ),
    };
    let header = Paragraph::new(mode_line).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Access Policy"),
    );
    f.render_widget(header, header_area);

    if let Some(f_area) = filter_area {
        let (title, text, style) = if ed.tree_filter_active {
            (
                "Filter (typing — Enter keep, Esc clear)",
                format!("/{}_", ed.tree.filter),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            (
                "Active Filter (/ edit, Esc clear)",
                format!("/{}", ed.tree.filter),
                Style::default().fg(Color::Cyan),
            )
        };
        let bar = Paragraph::new(text)
            .style(style)
            .block(Block::default().borders(Borders::ALL).title(title));
        f.render_widget(bar, f_area);
    }

    let rows = ed.tree.visible_rows();
    let items: Vec<ListItem<'_>> = if rows.is_empty() {
        vec![ListItem::new(
            "  (no loaded nodes match the current filter — press Esc to clear)",
        )]
    } else {
        rows.iter()
            .map(|row| {
                let indent = "  ".repeat(row.depth);
                let icon = match row.kind {
                    EntryKind::Folder => {
                        if row.expanded {
                            "▼ "
                        } else {
                            "▶ "
                        }
                    }
                    EntryKind::File => "  ",
                    EntryKind::VirtualDocument => "◈ ",
                };
                let size_str = row
                    .size
                    .map(|s| format!(" ({})", format_bytes(s)))
                    .unwrap_or_default();

                let badge_span = if row.denied_by_mask {
                    Span::styled(
                        "[DENIED:mask]",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )
                } else {
                    let level = row.effective_grant.level;
                    let share_tag = if row.effective_grant.share {
                        "+share"
                    } else {
                        ""
                    };
                    let origin = if row.explicit_grant.is_some() {
                        "*"
                    } else {
                        " "
                    };
                    let badge = format!("[{origin}{}{share_tag}]", level.label());
                    let badge_color = match level {
                        storage_mcp_core::AccessLevel::None => Color::DarkGray,
                        storage_mcp_core::AccessLevel::List => Color::Cyan,
                        storage_mcp_core::AccessLevel::Meta => Color::Blue,
                        storage_mcp_core::AccessLevel::Read => Color::Green,
                        storage_mcp_core::AccessLevel::Write => Color::Yellow,
                        storage_mcp_core::AccessLevel::Delete => Color::Red,
                    };
                    Span::styled(badge, Style::default().fg(badge_color))
                };

                ListItem::new(Line::from(vec![
                    Span::raw(format!("{indent}{icon}{}{size_str}  ", row.name)),
                    badge_span,
                ]))
            })
            .collect()
    };
    let list =
        List::new(items)
            .block(Block::default().borders(Borders::ALL).title(
                "Cloud Tree (* = explicit rule, space = inherited, [DENIED:mask] = blocked)",
            ))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    if !rows.is_empty() {
        state.select(Some(ed.tree.selected.min(rows.len().saturating_sub(1))));
    }
    f.render_stateful_widget(list, tree_area, &mut state);
}

fn draw_journal_tab(f: &mut ratatui::Frame<'_>, area: Rect, ed: &ProfileEditor) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(7)])
        .split(area);

    let filtered = ed.filtered_journal();
    let op_label = ed.journal_op_filter.as_deref().unwrap_or("all");
    let outcome_label_str = ed
        .journal_outcome_filter
        .map(outcome_label)
        .unwrap_or("all");
    let title = format!(
        "Audit Journal [op: {op_label} | outcome: {outcome_label_str}] ({}/{})",
        filtered.len(),
        ed.journal_entries.len()
    );

    let items: Vec<ListItem<'_>> = if filtered.is_empty() {
        let empty_msg = if ed.journal_entries.is_empty() {
            "  (no journal entries yet)"
        } else {
            "  (no journal entries match active filters — press `c` to clear)"
        };
        vec![ListItem::new(empty_msg)]
    } else {
        filtered
            .iter()
            .map(|e| {
                let extra = e
                    .bytes
                    .map(|b| format!(" ({})", format_bytes(b)))
                    .or_else(|| e.items.map(|n| format!(" ({n} items)")))
                    .unwrap_or_default();
                let outcome_color = match e.outcome {
                    JournalOutcome::Allowed => Color::Green,
                    JournalOutcome::Denied => Color::Yellow,
                    JournalOutcome::Error => Color::Red,
                };
                let ts: String = e.timestamp.chars().take(19).collect();
                ListItem::new(Line::from(vec![
                    Span::raw(format!("  {ts}  {:<12}  ", e.operation)),
                    Span::styled(
                        format!("{:<7}", outcome_label(e.outcome)),
                        Style::default().fg(outcome_color),
                    ),
                    Span::raw(format!("  {}{extra}", e.target)),
                ]))
            })
            .collect()
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    let selected_idx = if filtered.is_empty() {
        None
    } else {
        Some(ed.journal_selected.min(filtered.len().saturating_sub(1)))
    };
    state.select(selected_idx);
    f.render_stateful_widget(list, split[0], &mut state);

    let detail_lines: Vec<Line<'_>> = match selected_idx.and_then(|idx| filtered.get(idx)) {
        Some(e) => {
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("Time: ", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(e.timestamp.clone()),
                    Span::raw("   "),
                    Span::styled("Provider: ", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(e.provider.clone()),
                    Span::raw("   "),
                    Span::styled("Op: ", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(e.operation.clone()),
                    Span::raw("   "),
                    Span::styled("Outcome: ", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(outcome_label(e.outcome)),
                ]),
                Line::from({
                    let mut spans = vec![
                        Span::styled("Target: ", Style::default().add_modifier(Modifier::BOLD)),
                        Span::raw(e.target.clone()),
                    ];
                    if let Some(dest) = &e.destination {
                        spans.push(Span::styled(
                            "  ->  Dest: ",
                            Style::default().add_modifier(Modifier::BOLD),
                        ));
                        spans.push(Span::raw(dest.clone()));
                    }
                    spans
                }),
            ];

            let mut metrics = Vec::new();
            if let Some(b) = e.bytes {
                metrics.push(format!("{} ({b} B)", format_bytes(b)));
            }
            if let Some(n) = e.items {
                metrics.push(format!("{n} items"));
            }
            if !metrics.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled(
                        "Bytes / Items: ",
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(metrics.join(" · ")),
                ]));
            }
            let detail_text = e.detail.as_deref().unwrap_or("(none)");
            lines.push(Line::from(vec![
                Span::styled("Detail: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(detail_text.to_owned()),
            ]));
            lines
        }
        None => vec![Line::from(
            "  (select a journal entry to view full details)",
        )],
    };
    let details = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Entry Details"),
        );
    f.render_widget(details, split[1]);
}

fn draw_clients_tab(f: &mut ratatui::Frame<'_>, area: Rect, ed: &ProfileEditor) {
    let items: Vec<ListItem<'_>> = if ed.registrations.is_empty() {
        vec![ListItem::new(
            "  (not registered in Claude Code or Codex — run `storage-mcp connect claude-code` or `codex`)",
        )]
    } else {
        ed.registrations
            .iter()
            .map(|reg| {
                let findings = registrations::check(reg);
                let status = if findings.is_empty() {
                    "OK".to_owned()
                } else {
                    format!("NEEDS FIX ({} issue(s), press `f`)", findings.len())
                };
                ListItem::new(format!(
                    "  {:<12}  {:<18}  profile={:<12}  {status}",
                    reg.client.display_name(),
                    reg.name,
                    reg.serve.profile
                ))
            })
            .collect()
    };
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("MCP Client Registrations ({})", clients::EXE_STEM)),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    if !ed.registrations.is_empty() {
        state.select(Some(
            ed.clients_selected
                .min(ed.registrations.len().saturating_sub(1)),
        ));
    }
    f.render_stateful_widget(list, area, &mut state);
}

fn draw_modal(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    modal: &Modal,
    active_policy: Option<&Policy>,
) {
    let popup = match modal {
        Modal::OAuthEnterCode { .. } | Modal::OAuthWaiting { .. } => centered_rect(80, 48, area),
        Modal::ConfirmSavePolicy { .. }
        | Modal::DenyPatterns { .. }
        | Modal::RulesSummary { .. } => centered_rect(82, 68, area),
        _ => centered_rect(70, 30, area),
    };
    f.render_widget(Clear, popup);

    match modal {
        Modal::ConfirmSavePolicy {
            diff,
            widens,
            title,
            scroll,
            ..
        } => {
            let mut lines = Vec::new();
            if *widens {
                lines.push(Line::from(Span::styled(
                    "Owner approval (Touch ID / macOS password) WILL be requested (widens access).",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "Narrowing or equivalent change — no owner approval prompt expected.",
                    Style::default().fg(Color::Green),
                )));
            }
            lines.push(Line::raw(""));
            for entry in diff.iter().skip(*scroll as usize) {
                let style = if entry.starts_with("+ ") {
                    Style::default().fg(Color::Green)
                } else if entry.starts_with("- ") {
                    Style::default().fg(Color::Red)
                } else if entry.starts_with("~ ") {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Cyan)
                };
                lines.push(Line::from(Span::styled(format!("  {entry}"), style)));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "Press y / Enter to save · ↑↓ scroll · Esc / n to cancel",
                Style::default().fg(Color::Gray),
            )));
            let widget = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(title.as_str()));
            f.render_widget(widget, popup);
        }
        Modal::DenyPatterns {
            patterns,
            selected,
            adding,
        } => {
            let chunks = if adding.is_some() {
                Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Min(4),
                        Constraint::Length(3),
                        Constraint::Length(1),
                    ])
                    .split(popup)
            } else {
                Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(4), Constraint::Length(1)])
                    .split(popup)
            };

            let items: Vec<ListItem<'_>> = if patterns.is_empty() {
                vec![ListItem::new(
                    "  (no deny masks configured — press `a` to add, e.g. *.kdbx, .env, secrets/*)",
                )]
            } else {
                patterns
                    .iter()
                    .map(|p| {
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                "  [DENY] ",
                                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(p.clone()),
                        ]))
                    })
                    .collect()
            };
            let list = List::new(items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("Deny Masks (glob patterns overriding all grants)"),
                )
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
            let mut state = ListState::default();
            if !patterns.is_empty() {
                state.select(Some((*selected).min(patterns.len().saturating_sub(1))));
            }
            f.render_stateful_widget(list, chunks[0], &mut state);

            if let Some(input) = adding {
                let input_box =
                    Paragraph::new(format!("> {input}_"))
                        .style(Style::default().fg(Color::Yellow))
                        .block(Block::default().borders(Borders::ALL).title(
                            "Add deny pattern (e.g. *.kdbx, .env) — Enter add · Esc cancel",
                        ));
                f.render_widget(input_box, chunks[1]);
                let hint = Paragraph::new(" Enter: add · Ctrl+U: clear · Esc: cancel")
                    .style(Style::default().fg(Color::Gray));
                f.render_widget(hint, chunks[2]);
            } else {
                let hint = Paragraph::new(
                    " ↑↓ select · a add mask · d/Del remove · Esc close (press `s` in tree to save)",
                )
                .style(Style::default().fg(Color::Gray));
                f.render_widget(hint, chunks[1]);
            }
        }
        Modal::RulesSummary { selected } => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(4), Constraint::Length(1)])
                .split(popup);

            let summary_items = active_policy.map(build_summary_items).unwrap_or_default();
            let list_items: Vec<ListItem<'_>> = if summary_items.is_empty() {
                vec![ListItem::new(
                    "  (no explicit rules or deny masks configured yet)",
                )]
            } else {
                summary_items
                    .iter()
                    .map(|item| match item {
                        SummaryItem::Rule { label, .. } => ListItem::new(format!("  {label}")),
                        SummaryItem::DenyPattern { pattern } => ListItem::new(Line::from(vec![
                            Span::raw("  "),
                            Span::styled(
                                format!("mask  {pattern}  ->  DENIED"),
                                Style::default().fg(Color::Red),
                            ),
                        ])),
                    })
                    .collect()
            };
            let list = List::new(list_items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("Explicit Rules & Deny Masks Summary"),
                )
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
            let mut state = ListState::default();
            if !summary_items.is_empty() {
                state.select(Some((*selected).min(summary_items.len().saturating_sub(1))));
            }
            f.render_stateful_widget(list, chunks[0], &mut state);

            let hint = Paragraph::new(
                " ↑↓ select · Enter jump to node · d/x remove · Esc/R close (press `s` to save)",
            )
            .style(Style::default().fg(Color::Gray));
            f.render_widget(hint, chunks[1]);
        }
        _ => {
            let (title, body) = match modal {
                Modal::NewProfile { input } => (
                    "New profile name",
                    format!(
                        "Name (A-Z, a-z, 0-9, -, _):\n\n> {input}_\n\nEnter: create | Esc: cancel"
                    ),
                ),
                Modal::ConfirmDeleteProfile { name } => (
                    "Delete profile",
                    format!(
                        "Delete profile `{name}`, its approvals, credentials and journal?\n\nPress `y` to confirm, any other key to cancel."
                    ),
                ),
                Modal::EditField {
                    label,
                    input,
                    secret,
                    ..
                } => {
                    let shown = if secret.is_some() {
                        "*".repeat(input.chars().count())
                    } else {
                        input.clone()
                    };
                    (
                        label.as_str(),
                        format!("> {shown}_\n\nEnter: apply | Ctrl+U: clear | Esc: cancel"),
                    )
                }
                Modal::ExportPolicyPath { input } => (
                    "Export policy to JSON file",
                    format!(
                        "File path (written with 0600 permissions on Unix):\n\n> {input}_\n\nEnter: export | Ctrl+U: clear | Esc: cancel"
                    ),
                ),
                Modal::ImportPolicyPath { input } => (
                    "Import policy from JSON file",
                    format!(
                        "File path to import (opens diff preview before saving):\n\n> {input}_\n\nEnter: load & preview diff | Ctrl+U: clear | Esc: cancel"
                    ),
                ),
                Modal::OAuthWaiting { url } => (
                    "Waiting for browser sign-in",
                    format!(
                        "Opened browser for OAuth sign-in. If it did not open, copy this URL:\n\n{url}\n\nPress Esc to cancel."
                    ),
                ),
                Modal::OAuthEnterCode { url, input } => (
                    "Enter verification code from browser",
                    format!(
                        "Approve access in the browser, then paste the verification code shown on the page:\n\n> {input}_\n\nEnter: finish | Ctrl+U: clear | Esc: cancel\n\nIf the browser did not open, visit:\n{url}"
                    ),
                ),
                Modal::ConfirmSavePolicy { .. }
                | Modal::DenyPatterns { .. }
                | Modal::RulesSummary { .. } => unreachable!(),
            };
            let widget = Paragraph::new(body)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(title));
            f.render_widget(widget, popup);
        }
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GiB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MiB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KiB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_setup_guide_covers_all_providers() {
        for kind in ProviderKind::ALL {
            let cfg = StorageAccountConfig::for_provider(kind);
            let lines = provider_setup_guide(&cfg);
            let text: String = lines
                .iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !text.is_empty() && text.contains("Next steps:"),
                "missing guide for {kind:?}"
            );
            match kind {
                ProviderKind::OneDrivePersonal => {
                    assert!(text.contains("http://localhost"));
                    assert!(text.contains("entra.microsoft.com"));
                    assert!(text.contains("OneDrive Entra tenant"));
                }
                ProviderKind::YandexDisk => {
                    assert!(text.contains("https://oauth.yandex.ru/verification_code"));
                    assert!(text.contains("oauth.yandex.ru"));
                }
                ProviderKind::GoogleDrive => {
                    assert!(text.contains("console.cloud.google.com"));
                    assert!(text.contains("Desktop app"));
                    assert!(text.contains("Shared Drives"));
                }
                ProviderKind::MailRu => assert!(text.contains("Mail Space")),
                ProviderKind::WebDav => {
                    assert!(text.contains("webdav.yandex.ru"));
                    assert!(text.contains("Nextcloud OCS"));
                }
                ProviderKind::S3 => assert!(text.contains("S3 Access Key ID")),
            }
        }
    }

    #[test]
    fn journal_filtering_and_cycling_work_as_expected() {
        let entries = vec![
            JournalEntry::now(
                "work",
                "yandex_disk",
                "read",
                "/a.txt",
                JournalOutcome::Allowed,
            )
            .with_bytes(128),
            JournalEntry::now(
                "work",
                "yandex_disk",
                "delete",
                "/b.txt",
                JournalOutcome::Denied,
            )
            .with_detail("policy denied"),
            JournalEntry::now(
                "work",
                "yandex_disk",
                "list",
                "/Work",
                JournalOutcome::Allowed,
            )
            .with_items(5),
            JournalEntry::now(
                "work",
                "yandex_disk",
                "read",
                "/c.txt",
                JournalOutcome::Error,
            )
            .with_detail("network timeout"),
        ];

        assert_eq!(
            distinct_journal_ops(&entries),
            vec!["delete".to_owned(), "list".to_owned(), "read".to_owned()]
        );

        let all = filter_journal_entries(&entries, None, None);
        assert_eq!(all.len(), 4);

        let reads = filter_journal_entries(&entries, Some("read"), None);
        assert_eq!(reads.len(), 2);

        let denied = filter_journal_entries(&entries, None, Some(JournalOutcome::Denied));
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].operation, "delete");

        let read_err = filter_journal_entries(&entries, Some("read"), Some(JournalOutcome::Error));
        assert_eq!(read_err.len(), 1);
        assert_eq!(read_err[0].target, "/c.txt");

        // Cycle operation filter: None -> delete -> list -> read -> None
        let mut op = None;
        op = cycle_journal_op_filter(op.as_deref(), &entries);
        assert_eq!(op.as_deref(), Some("delete"));
        op = cycle_journal_op_filter(op.as_deref(), &entries);
        assert_eq!(op.as_deref(), Some("list"));
        op = cycle_journal_op_filter(op.as_deref(), &entries);
        assert_eq!(op.as_deref(), Some("read"));
        op = cycle_journal_op_filter(op.as_deref(), &entries);
        assert_eq!(op, None);

        // Cycle outcome filter: None -> Allowed -> Denied -> Error -> None
        let mut out = None;
        out = cycle_journal_outcome_filter(out);
        assert_eq!(out, Some(JournalOutcome::Allowed));
        out = cycle_journal_outcome_filter(out);
        assert_eq!(out, Some(JournalOutcome::Denied));
        out = cycle_journal_outcome_filter(out);
        assert_eq!(out, Some(JournalOutcome::Error));
        out = cycle_journal_outcome_filter(out);
        assert_eq!(out, None);
    }

    #[test]
    fn field_parsing_and_validation_helpers_handle_valid_and_invalid_inputs() {
        // Allow paths
        assert!(parse_allow_paths("").unwrap().is_empty());
        assert!(parse_allow_paths("   ,  ").unwrap().is_empty());
        let parsed = parse_allow_paths("/tmp/a, /tmp/b, /tmp/a").unwrap();
        assert_eq!(
            parsed,
            vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
        );
        assert!(parse_allow_paths("relative/path").is_err());

        // Optional positive sizes
        assert_eq!(
            parse_optional_positive_u64("", "max_read_bytes").unwrap(),
            None
        );
        assert_eq!(
            parse_optional_positive_u64("1048576", "max_read_bytes").unwrap(),
            Some(1_048_576)
        );
        assert!(parse_optional_positive_u64("0", "max_read_bytes").is_err());
        assert!(parse_optional_positive_u64("abc", "max_read_bytes").is_err());

        assert_eq!(
            parse_optional_positive_usize("", "max_response_bytes").unwrap(),
            None
        );
        assert_eq!(
            parse_optional_positive_usize("4096", "max_response_bytes").unwrap(),
            Some(4096)
        );
        assert!(parse_optional_positive_usize("0", "max_response_bytes").is_err());

        // Retention days
        assert_eq!(parse_retention_days("90").unwrap(), 90);
        assert_eq!(parse_retention_days("3650").unwrap(), 3650);
        assert!(parse_retention_days("0").is_err());
        assert!(parse_retention_days("3651").is_err());
        assert!(parse_retention_days("nope").is_err());

        // apply_edited_field validates log_level & OneDrive tenant
        let mut profile = Profile::new(StorageAccountConfig::for_provider(
            ProviderKind::OneDrivePersonal,
        ));
        apply_edited_field(&mut profile, StorageField::OneDriveTenant, "common").unwrap();
        assert_eq!(profile.account.onedrive_tenant.as_deref(), Some("common"));
        assert!(
            apply_edited_field(&mut profile, StorageField::OneDriveTenant, "bad/tenant").is_err()
        );
        apply_edited_field(&mut profile, StorageField::LogLevel, "info").unwrap();
        assert_eq!(profile.log_level.as_deref(), Some("info"));
        apply_edited_field(&mut profile, StorageField::LogLevel, "").unwrap();
        assert_eq!(profile.log_level, None);
        apply_edited_field(&mut profile, StorageField::MaxHashBytes, "8388608").unwrap();
        assert_eq!(profile.max_hash_bytes, Some(8_388_608));
    }

    #[test]
    fn policy_export_and_import_roundtrip_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");

        let mut pol = Policy::tree(vec![storage_mcp_core::NodeRule::path(
            "/Work",
            storage_mcp_core::NodeGrant::new(storage_mcp_core::AccessLevel::Read, false),
        )]);
        pol.add_deny_pattern("*.kdbx").unwrap();

        let json = pol.to_export_json().unwrap();
        write_private_file(&path, json.as_bytes()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = read_policy_export_file(&path).unwrap();
        assert_eq!(loaded, pol);
    }
}
