//! Interactive terminal UI (`storage-mcp ui`) built with `ratatui` + `crossterm`.
//!
//! Screens:
//! - Profile list (`n` new, `Enter` open, `d` delete, `q` quit)
//! - Profile view with 4 tabs:
//!   - `1 Storage`: provider selection (all 6), connection settings, secret prompts, OAuth browser
//!     sign-in, connection check and Touch ID-approved save.
//!   - `2 Access`: interactive lazy-loaded cloud tree with granular node permissions
//!     (`none`/`list`/`meta`/`read`/`write`/`delete` + `share`), inheritance, overrides and
//!     Touch ID-approved policy save.
//!   - `3 Journal`: audit journal viewer with scrolling and entry details.
//!   - `4 Clients`: MCP client registrations (Claude Code, Codex) with one-key repair (`f`).

pub mod tree;

use std::io;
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
use storage_api::oauth::{DEFAULT_LOGIN_TIMEOUT, OAuthLogin, OAuthProviderSpec};
use storage_api::{
    CredentialStore, EntryKind, ProviderKind, SecretKind, SecretString, StorageAccountConfig,
    StorageProvider, SystemCredentialStore,
};
use storage_mcp_core::{FileJournal, Journal, JournalEntry, PolicyMode};

use crate::approved::{self, Saved};
use crate::clients::{self, IDENTITY, claude::SystemRunner, codex, repair};
use crate::profiles::{Profile, ProfileRepo};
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageField {
    Provider,
    Endpoint,
    RootPath,
    Username,
    WebDavAuth,
    OAuthClientId,
    OAuthScope,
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
    RemoveCredentials,
    CheckConnection,
    SaveConnection,
}

struct ProfileEditor {
    name: String,
    tab: Tab,
    profile: Profile,
    storage_selected: usize,
    tree: TreeAccessState,
    cached_provider: Option<Arc<dyn StorageProvider>>,
    journal_entries: Vec<JournalEntry>,
    journal_selected: usize,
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
            cached_provider: None,
            journal_entries,
            journal_selected: 0,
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
            ProviderKind::YandexDisk | ProviderKind::GoogleDrive => {
                fields.extend([
                    StorageField::Username,
                    StorageField::RootPath,
                    StorageField::OAuthClientId,
                    StorageField::OAuthScope,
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
            StorageField::RemoveCredentials => {
                ("[ Remove stored credentials ]".into(), String::new())
            }
            StorageField::CheckConnection => ("[ Check connection ]".into(), String::new()),
            StorageField::SaveConnection => {
                ("[ Save storage connection (s) ]".into(), String::new())
            }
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
        match approved::save_connection(&self.name, &self.profile.account) {
            Ok(saved) => {
                if let Err(err) = repo.upsert(&self.name, self.profile.clone()) {
                    self.set_error(format!("Keychain updated, but profiles.toml failed: {err}"));
                    return;
                }
                self.cached_provider = None;
                let addressing = self.profile.account.provider.addressing_mode();
                if self.tree.addressing != addressing {
                    let pol = self.tree.policy.clone();
                    self.tree = TreeAccessState::new(addressing, pol);
                }
                let note = match saved {
                    Saved::AfterPrompt => "Saved storage connection (approved).",
                    Saved::WithoutPrompt => "Saved storage connection.",
                };
                self.set_info(note);
            }
            Err(err) => self.set_error(format!("{err}")),
        }
    }

    fn save_policy(&mut self) {
        match approved::save_policy(&self.name, &self.tree.policy) {
            Ok(saved) => {
                self.tree.mark_saved();
                let note = match saved {
                    Saved::AfterPrompt => "Saved tree access policy (approved).",
                    Saved::WithoutPrompt => "Saved tree access policy.",
                };
                self.set_info(note);
            }
            Err(err) => self.set_error(format!("{err}")),
        }
    }

    fn reload_journal(&mut self, repo: &ProfileRepo) {
        let journal = FileJournal::new(repo.journal_path(&self.name));
        self.journal_entries = journal.read_recent(200).unwrap_or_default();
        self.journal_selected = 0;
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
            handle_modal_key(app, key.code);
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
                handle_profile_key(terminal, app, key.code).await?;
            }
        }
    }
    Ok(())
}

fn handle_modal_key(app: &mut App, code: KeyCode) {
    let Some(modal) = app.modal.take() else {
        return;
    };
    match modal {
        Modal::NewProfile { mut input } => match code {
            KeyCode::Esc => {}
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
                    } else {
                        let val = input.trim().to_owned();
                        let opt = if val.is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                        let a = &mut editor.profile.account;
                        match field {
                            StorageField::Endpoint => a.endpoint = opt,
                            StorageField::RootPath => a.root_path = opt,
                            StorageField::Username => a.username = opt,
                            StorageField::OAuthClientId => a.oauth_client_id = opt,
                            StorageField::S3Bucket => a.s3_bucket = opt,
                            StorageField::S3Region => a.s3_region = opt,
                            StorageField::S3PresignTtl => match val.parse::<u64>() {
                                Ok(n) => a.s3_presign_ttl_secs = Some(n),
                                Err(_) => {
                                    editor.set_error("TTL must be a positive integer (seconds).");
                                    return;
                                }
                            },
                            _ => {}
                        }
                        editor.cached_provider = None;
                        editor.set_info("Updated field (press `s` to save connection).");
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
        Modal::OAuthWaiting { .. } => {}
    }
}

async fn handle_profile_key(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    code: KeyCode,
) -> anyhow::Result<()> {
    match code {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return Ok(());
        }
        KeyCode::Esc => {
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
                        if ed.journal_selected + 1 < ed.journal_entries.len() {
                            ed.journal_selected += 1;
                        }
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
                StorageField::OAuthScope => {
                    let next = match ed.profile.account.oauth_scope.unwrap_or_default() {
                        OAuthScopeMode::ReadOnly => OAuthScopeMode::ReadWrite,
                        OAuthScopeMode::ReadWrite => OAuthScopeMode::ReadOnly,
                    };
                    ed.profile.account.oauth_scope = Some(next);
                    ed.cached_provider = None;
                }
                StorageField::S3Addressing => {
                    let next = match ed.profile.account.s3_addressing.unwrap_or_default() {
                        S3AddressingStyle::PathStyle => S3AddressingStyle::VirtualHosted,
                        S3AddressingStyle::VirtualHosted => S3AddressingStyle::PathStyle,
                    };
                    ed.profile.account.s3_addressing = Some(next);
                    ed.cached_provider = None;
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
                    let (label, cur) = ed.field_label_and_value(other, app.creds.as_ref());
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
        KeyCode::Char('s') => {
            if let Screen::Profile(ed) = &mut app.screen {
                ed.save_policy();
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
                    Constraint::Length(3),
                ])
                .split(area);
            let title = Paragraph::new("storage-mcp — Profiles (1 profile = 1 storage account)")
                .block(Block::default().borders(Borders::ALL));
            f.render_widget(title, chunks[0]);

            let items: Vec<ListItem<'_>> = if profiles.is_empty() {
                vec![ListItem::new(
                    "  (no profiles yet — press `n` to create one)",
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

            let footer_text = message
                .as_deref()
                .unwrap_or("n: new profile | Enter: open | d: delete | q: quit");
            let footer = Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[2]);
        }
        Screen::Profile(ed) => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(6),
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

            let default_help = match ed.tab {
                Tab::Storage => {
                    "Enter: edit/run | s: save | c: check | 1-4: tabs | Esc: profiles | q: quit"
                }
                Tab::Access => {
                    "Enter/→: expand | ←: collapse | l/Space: level | p: share | x: inherit | m: mode | r: refresh | s: save"
                }
                Tab::Journal => "↑/↓: scroll | r: reload | 1-4: tabs | Esc: profiles | q: quit",
                Tab::Clients => {
                    "↑/↓: select | f: repair entry | r: refresh | 1-4: tabs | Esc: profiles | q: quit"
                }
            };
            let status_text = ed.message.as_deref().unwrap_or(default_help);
            let style = if ed.is_error {
                Style::default().fg(Color::Red)
            } else {
                Style::default()
            };
            let footer = Paragraph::new(status_text)
                .style(style)
                .block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[2]);
        }
    }

    if let Some(modal) = &app.modal {
        draw_modal(f, area, modal);
    }
}

fn draw_storage_tab(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    ed: &ProfileEditor,
    creds: &dyn CredentialStore,
) {
    let fields = ed.storage_fields();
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
                .title("Storage Connection"),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    state.select(Some(
        ed.storage_selected.min(fields.len().saturating_sub(1)),
    ));
    f.render_stateful_widget(list, area, &mut state);
}

fn draw_access_tab(f: &mut ratatui::Frame<'_>, area: Rect, ed: &ProfileEditor) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(area);

    let mode_line = match ed.tree.policy.mode {
        PolicyMode::Tree => format!(
            "Mode: TREE RULES ({} explicit rules){}",
            ed.tree.policy.rules.len(),
            if ed.tree.is_dirty() { " [UNSAVED]" } else { "" }
        ),
        PolicyMode::AllDisk { level, share } => format!(
            "Mode: ALL DISK (level: {}{}) {}",
            level.label(),
            if share { " + share" } else { "" },
            if ed.tree.is_dirty() { "[UNSAVED]" } else { "" }
        ),
    };
    let header = Paragraph::new(mode_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Access Policy"),
    );
    f.render_widget(header, split[0]);

    let rows = ed.tree.visible_rows();
    let items: Vec<ListItem<'_>> = rows
        .iter()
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
            let size_str = row
                .size
                .map(|s| format!(" ({})", format_bytes(s)))
                .unwrap_or_default();
            ListItem::new(Line::from(vec![
                Span::raw(format!("{indent}{icon}{}{size_str}  ", row.name)),
                Span::styled(badge, Style::default().fg(badge_color)),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Cloud Tree (* = explicit rule, space = inherited)"),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    if !rows.is_empty() {
        state.select(Some(ed.tree.selected.min(rows.len().saturating_sub(1))));
    }
    f.render_stateful_widget(list, split[1], &mut state);
}

fn draw_journal_tab(f: &mut ratatui::Frame<'_>, area: Rect, ed: &ProfileEditor) {
    let items: Vec<ListItem<'_>> = if ed.journal_entries.is_empty() {
        vec![ListItem::new("  (no journal entries yet)")]
    } else {
        ed.journal_entries
            .iter()
            .rev()
            .map(|e| {
                let extra = e
                    .bytes
                    .map(|b| format!(" ({})", format_bytes(b)))
                    .or_else(|| e.items.map(|n| format!(" ({n} items)")))
                    .unwrap_or_default();
                ListItem::new(format!(
                    "  {}  {:<12}  {:<7?}  {}{extra}",
                    e.timestamp.chars().take(19).collect::<String>(),
                    e.operation,
                    e.outcome,
                    e.target
                ))
            })
            .collect()
    };
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Audit Journal (newest first)"),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    if !ed.journal_entries.is_empty() {
        state.select(Some(
            ed.journal_selected
                .min(ed.journal_entries.len().saturating_sub(1)),
        ));
    }
    f.render_stateful_widget(list, area, &mut state);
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

fn draw_modal(f: &mut ratatui::Frame<'_>, area: Rect, modal: &Modal) {
    let popup = centered_rect(70, 30, area);
    f.render_widget(Clear, popup);
    let (title, body) = match modal {
        Modal::NewProfile { input } => (
            "New profile name",
            format!("Name (A-Z, a-z, 0-9, -, _):\n\n> {input}_\n\nEnter: create | Esc: cancel"),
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
                format!("> {shown}_\n\nEnter: apply | Esc: cancel"),
            )
        }
        Modal::OAuthWaiting { url } => (
            "Waiting for browser sign-in",
            format!(
                "Opened browser for OAuth sign-in. If it did not open, copy this URL:\n\n{url}\n\nPress Esc to cancel."
            ),
        ),
    };
    let widget = Paragraph::new(body)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(widget, popup);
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
