//! Repair MCP client registrations from the TUI Clients tab.

use std::path::Path;

use mcp_kit::registrations::{self, Client, Registration};
use mcp_kit::removed;

use super::claude::{self, CommandRunner};
use super::{EXE_STEM, Scope, ServerSpec, codex, shell_join};
use crate::setup::PROFILE_ENV;
use crate::ui::CaptureUi;

#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    pub exe: &'a Path,
    pub cwd: Option<&'a Path>,
}

pub fn plan(registration: &Registration, place: Place<'_>) -> Result<ServerSpec, String> {
    if !registration.is_stdio_serve() {
        return Err(format!(
            "not a stdio `serve` command: remove it and run `{EXE_STEM} connect`"
        ));
    }
    let profile = &registration.serve.profile;
    let by_hand = |why: String| {
        format!(
            "{why}: set the arguments to `{}`",
            shell_join(registration.repaired_args().iter().map(String::as_str))
        )
    };
    let spec = ServerSpec::new(&registration.name, place.exe, profile)
        .map_err(|err| by_hand(format!("{err:#}")))?;
    if registration.client == Client::Codex {
        return Ok(spec);
    }
    let env: Vec<&str> = registration
        .env_names
        .iter()
        .map(String::as_str)
        .filter(|name| *name != PROFILE_ENV)
        .collect();
    if !env.is_empty() {
        return Err(by_hand(format!(
            "has environment variables ({}) that `claude mcp add` would drop",
            env.join(", ")
        )));
    }
    match &registration.scope {
        registrations::Scope::User => Ok(spec),
        registrations::Scope::Project(dir) if Some(dir.as_path()) == place.cwd => Ok(spec),
        registrations::Scope::Project(dir) => Err(format!(
            "belongs to another project: in {}, run `{EXE_STEM} connect claude-code --scope project --name {} --profile {profile}`",
            dir.display(),
            registration.name
        )),
        registrations::Scope::Local(dir) => Err(format!(
            "has local scope: in {}, run `claude mcp remove --scope local {name}` and `claude mcp add --scope local {name} -- {}`",
            dir.display(),
            spec.display(),
            name = registration.name
        )),
    }
}

pub fn repair(
    runner: &mut dyn CommandRunner,
    codex_home: &Path,
    registration: &Registration,
    place: Place<'_>,
) -> Result<String, String> {
    let spec = plan(registration, place)?;
    let result = match registration.client {
        Client::Codex => codex::repair(codex_home, &spec),
        Client::ClaudeCode => {
            let scope = match registration.scope {
                registrations::Scope::Project(_) => Scope::Project,
                _ => Scope::User,
            };
            claude::ensure_available(runner)
                .and_then(|()| {
                    claude::register(runner, &mut CaptureUi::default(), scope, &spec, true)
                })
                .map(drop)
        }
    };
    result.map_err(|err| format!("{err:#}"))?;
    let mut message = format!(
        "{} now runs `{}` as `{}`. Restart the client to pick it up.",
        registration.client.display_name(),
        spec.display(),
        spec.name
    );
    let removed = &registration.serve.removed;
    if !removed.is_empty() {
        message.push_str(&format!(
            " Removed deprecated flags: {}.",
            removed::describe(removed)
        ));
    }
    Ok(message)
}
