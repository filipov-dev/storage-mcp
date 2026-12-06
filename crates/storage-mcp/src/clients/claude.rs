//! Claude Code registration via `claude mcp add/remove/get`.

use std::io;
use std::process::Command;

use anyhow::{Context, bail};
use mcp_kit::registrations::ConfigPaths;
use mcp_kit::replacement::{self, ClaudeScope, NewEntry, Replacement};

use super::{IDENTITY, Scope, ServerSpec, is_own_command, shell_join};
use crate::ui::Ui;

pub const CLAUDE_PROGRAM: &str = "claude";

#[derive(Debug, Clone, Default)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub trait CommandRunner {
    fn run(&mut self, program: &str, args: &[String]) -> io::Result<CommandOutput>;
}

#[derive(Debug, Default)]
pub struct SystemRunner;

fn windows_cmd_fallback(program: &str, windows: bool, err: &io::Error) -> Option<String> {
    (windows && err.kind() == io::ErrorKind::NotFound && !program.contains('.'))
        .then(|| format!("{program}.cmd"))
}

impl CommandRunner for SystemRunner {
    fn run(&mut self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
        let output = match Command::new(program).args(args).output() {
            Err(err) => match windows_cmd_fallback(program, cfg!(windows), &err) {
                Some(fallback) => Command::new(fallback).args(args).output()?,
                None => return Err(err),
            },
            Ok(output) => output,
        };
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

pub fn add_args(scope: Scope, spec: &ServerSpec) -> Vec<String> {
    let mut args = strings(&[
        "mcp",
        "add",
        "--scope",
        scope.as_str(),
        spec.name.as_str(),
        "--",
    ]);
    args.push(spec.command.clone());
    args.extend(spec.args.iter().cloned());
    args
}

pub fn remove_args(scope: Scope, name: &str) -> Vec<String> {
    strings(&["mcp", "remove", "--scope", scope.as_str(), name])
}

pub fn get_args(name: &str) -> Vec<String> {
    strings(&["mcp", "get", name])
}

fn display(args: &[String]) -> String {
    shell_join(std::iter::once(CLAUDE_PROGRAM).chain(args.iter().map(String::as_str)))
}

pub fn ensure_available(runner: &mut dyn CommandRunner) -> anyhow::Result<()> {
    match runner.run(CLAUDE_PROGRAM, &["--version".to_owned()]) {
        Ok(output) if output.success => Ok(()),
        Ok(output) => bail!(
            "`{CLAUDE_PROGRAM} --version` failed: {}",
            output.stderr.trim()
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => bail!(
            "Claude Code CLI `{CLAUDE_PROGRAM}` was not found in PATH; install Claude Code first"
        ),
        Err(err) => Err(err).context("failed to run Claude Code CLI"),
    }
}

fn already_exists(output: &CommandOutput) -> bool {
    let text = format!("{}\n{}", output.stdout, output.stderr).to_ascii_lowercase();
    text.contains("already exists")
}

fn existing_is_own(output: &CommandOutput) -> bool {
    output.success
        && output.stdout.lines().any(|line| {
            line.trim()
                .strip_prefix("Command:")
                .is_some_and(|command| is_own_command(command.trim()))
        })
}

fn run_checked(runner: &mut dyn CommandRunner, args: &[String]) -> anyhow::Result<CommandOutput> {
    runner
        .run(CLAUDE_PROGRAM, args)
        .with_context(|| format!("failed to run `{}`", display(args)))
}

pub fn is_up_to_date(paths: &ConfigPaths, scope: Scope, spec: &ServerSpec) -> anyhow::Result<bool> {
    let name = spec.name.as_str();
    let new = NewEntry {
        scope: match scope {
            Scope::User => ClaudeScope::User,
            Scope::Project => ClaudeScope::Project,
        },
        name,
        command: spec.command.as_ref(),
        args: &spec.args,
    };
    match replacement::check(paths, &IDENTITY, new) {
        Err(problem) => bail!(
            "cannot check whether Claude Code already has MCP server `{name}`: {problem}; \
             nothing was changed"
        ),
        Ok(Replacement::Allowed) => Ok(false),
        Ok(Replacement::UpToDate) => Ok(true),
        Ok(Replacement::LosesEnv(names)) => bail!(
            "Claude Code ({} scope) already has MCP server `{name}` with environment variables \
             ({}), and the new entry would lose them; nothing was changed. Edit the entry by hand",
            scope.as_str(),
            names.join(", ")
        ),
    }
}

pub fn register(
    runner: &mut dyn CommandRunner,
    ui: &mut dyn Ui,
    scope: Scope,
    spec: &ServerSpec,
    yes: bool,
) -> anyhow::Result<bool> {
    let add = add_args(scope, spec);
    if !yes {
        ui.say(&format!("Will run: {}", display(&add)));
        if !ui.confirm("Register in Claude Code?", true)? {
            return Ok(false);
        }
    }
    let output = run_checked(runner, &add)?;
    if output.success {
        return Ok(true);
    }
    if !already_exists(&output) {
        bail!("`{}` failed: {}", display(&add), output.stderr.trim());
    }
    let existing = run_checked(runner, &get_args(&spec.name))?;
    let own = existing_is_own(&existing);
    if !own || !yes {
        let prompt = if own {
            format!(
                "Claude Code already has `{}` running storage-mcp. Replace it?",
                spec.name
            )
        } else {
            format!(
                "Claude Code already has `{}` running ANOTHER server. Replace it?",
                spec.name
            )
        };
        if !ui.confirm(&prompt, own)? {
            return Ok(false);
        }
    }
    let rem = remove_args(scope, &spec.name);
    let rem_out = run_checked(runner, &rem)?;
    if !rem_out.success {
        bail!("`{}` failed: {}", display(&rem), rem_out.stderr.trim());
    }
    let add_out = run_checked(runner, &add)?;
    if !add_out.success {
        bail!("`{}` failed: {}", display(&add), add_out.stderr.trim());
    }
    Ok(true)
}
