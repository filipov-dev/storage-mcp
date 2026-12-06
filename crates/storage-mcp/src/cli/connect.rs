//! `storage-mcp connect` — register a profile in Claude Code or Codex.

use std::path::PathBuf;

use anyhow::Context;
use clap::Args;
use mcp_kit::registrations::{self, ConfigPaths};

use crate::clients::claude::{self, CommandRunner, SystemRunner};
use crate::clients::{
    ClientKind, EXE_STEM, IDENTITY, Scope, ServerSpec, codex, default_server_name,
};
use crate::profiles::ProfileRepo;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV};
use crate::ui::{TerminalUi, Ui};

const CONNECT_HELP: &str = "\
The client config gets only the command `storage-mcp serve --profile <profile>`: no password, \
token, keys or settings. The server name is `storage` for the profile `default` and \
`storage-<profile>` for others unless --name is given.

connect does not create or change the profile. The storage connection, credentials and tree \
access rules change only in `storage-mcp ui`; until you grant access there, the server starts, \
but nothing in the storage is visible to the agent.";

#[derive(Debug, Clone, Args)]
#[command(after_help = CONNECT_HELP)]
pub struct ConnectArgs {
    /// MCP client to register the server in.
    #[arg(value_enum)]
    pub client: ClientKind,
    /// Profile (one storage account).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    /// MCP server name in the client config [default: storage, or storage-<profile>].
    #[arg(long)]
    pub name: Option<String>,
    /// Where to register the server in the client. Codex supports only `user`.
    #[arg(long, value_enum, default_value_t = Scope::User)]
    pub scope: Scope,
    /// Do not ask for confirmation before changing the client config.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

pub async fn run(args: ConnectArgs) -> anyhow::Result<()> {
    let exe =
        mcp_kit::exe::registration_path().context("cannot determine the path of storage-mcp")?;
    let codex_home = codex::default_codex_home()?;
    let mut paths = ConfigPaths::discover(std::env::current_dir().ok().as_deref());
    paths.codex_config = Some(codex::config_path(&codex_home));
    let mut env = ConnectEnv {
        repo: &ProfileRepo::open_default()?,
        runner: &mut SystemRunner,
        ui: &mut TerminalUi,
        exe,
        codex_home,
        paths,
    };
    connect(&mut env, &args)
}

pub struct ConnectEnv<'a> {
    pub repo: &'a ProfileRepo,
    pub runner: &'a mut dyn CommandRunner,
    pub ui: &'a mut dyn Ui,
    pub exe: PathBuf,
    pub codex_home: PathBuf,
    pub paths: ConfigPaths,
}

pub fn connect(env: &mut ConnectEnv<'_>, args: &ConnectArgs) -> anyhow::Result<()> {
    let client = args.client;
    let profile = args.profile.as_str();
    storage_api::validate_profile_name(profile)?;
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| default_server_name(profile));
    let spec = ServerSpec::new(&name, &env.exe, profile)?;
    let up_to_date = match client {
        ClientKind::ClaudeCode => claude::is_up_to_date(&env.paths, args.scope, &spec)?,
        ClientKind::Codex => {
            codex::ensure_scope(args.scope)?;
            false
        }
    };
    if client == ClientKind::ClaudeCode && !up_to_date {
        claude::ensure_available(env.runner)?;
    }

    if env.repo.get(profile)?.is_none() {
        env.ui.say(&format!(
            "Profile `{profile}` is not set up yet. Configure the storage and tree access rules \
             in `{EXE_STEM} ui`."
        ));
    }
    report_other_registrations(env.ui, &env.paths, client, profile, &name);

    if up_to_date {
        env.ui.say(&format!(
            "Claude Code ({} scope) already runs `{}` as MCP server `{}`; config unchanged.",
            args.scope.as_str(),
            spec.display(),
            spec.name
        ));
        return Ok(());
    }
    let registered = match client {
        ClientKind::ClaudeCode => {
            claude::register(env.runner, env.ui, args.scope, &spec, args.yes)?
        }
        ClientKind::Codex => codex::register(env.ui, &env.codex_home, &spec, args.yes)?,
    };
    if registered {
        env.ui.say(&format!(
            "Done: {} now runs `{}` as MCP server `{}`. Restart the client to pick it up.",
            client.display_name(),
            spec.display(),
            spec.name
        ));
    } else {
        env.ui.say(&format!(
            "{} config was not changed.",
            client.display_name()
        ));
    }
    Ok(())
}

fn report_other_registrations(
    ui: &mut dyn Ui,
    paths: &ConfigPaths,
    client: ClientKind,
    profile: &str,
    name: &str,
) {
    let found = registrations::find(paths, &IDENTITY);
    let others: Vec<String> = found
        .registrations
        .iter()
        .filter(|reg| {
            reg.client == client.registrations_client()
                && reg.serve.profile == profile
                && reg.name != name
        })
        .map(|reg| reg.name.clone())
        .collect();
    if !others.is_empty() {
        ui.say(&format!(
            "Note: profile `{profile}` is already registered in {} under other server name(s): {}.",
            client.display_name(),
            others.join(", ")
        ));
    }
}
