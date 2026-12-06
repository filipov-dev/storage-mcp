//! MCP client registration (Claude Code and Codex) via `mcp_kit::registrations`.

pub mod claude;
pub mod codex;
pub mod repair;

use std::path::Path;

use anyhow::{Context, bail};
use clap::ValueEnum;
use mcp_kit::registrations::{self, ServerIdentity};

use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV};

pub const DEFAULT_SERVER_NAME: &str = "storage";
pub const EXE_STEM: &str = "storage-mcp";

pub const IDENTITY: ServerIdentity<'static> = ServerIdentity {
    exe_stem: EXE_STEM,
    default_profile: DEFAULT_PROFILE,
    profile_env: PROFILE_ENV,
};

const MAX_SERVER_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClientKind {
    /// Claude Code (`claude mcp add`).
    ClaudeCode,
    /// OpenAI Codex (`$CODEX_HOME/config.toml`).
    Codex,
}

impl ClientKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
        }
    }

    pub fn registrations_client(self) -> mcp_kit::registrations::Client {
        match self {
            Self::ClaudeCode => mcp_kit::registrations::Client::ClaudeCode,
            Self::Codex => mcp_kit::registrations::Client::Codex,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Scope {
    #[default]
    User,
    Project,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

pub fn default_server_name(profile: &str) -> String {
    if profile == DEFAULT_PROFILE {
        DEFAULT_SERVER_NAME.to_owned()
    } else {
        format!("{DEFAULT_SERVER_NAME}-{profile}")
    }
}

pub fn validate_server_name(name: &str) -> anyhow::Result<()> {
    let valid_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if name.is_empty() || name.len() > MAX_SERVER_NAME_LEN || !valid_chars || name.starts_with('-')
    {
        bail!(
            "invalid server name `{name}`: use 1-{MAX_SERVER_NAME_LEN} characters from A-Z, a-z, 0-9, `_`, `-`, not starting with `-`"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSpec {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
}

impl ServerSpec {
    pub fn new(name: &str, exe: &Path, profile: &str) -> anyhow::Result<Self> {
        validate_server_name(name)?;
        storage_api::validate_profile_name(profile)?;
        if !exe.is_absolute() {
            bail!(
                "path to `{EXE_STEM}` must be absolute, got `{}`",
                exe.display()
            );
        }
        let command = exe
            .to_str()
            .context("path to binary is not valid UTF-8")?
            .to_owned();
        let args = registrations::serve_args(profile);
        Ok(Self {
            name: name.to_owned(),
            command,
            args,
        })
    }

    pub fn display(&self) -> String {
        shell_join(
            std::iter::once(self.command.as_str()).chain(self.args.iter().map(String::as_str)),
        )
    }
}

pub fn is_own_command(command: &str) -> bool {
    let stem = Path::new(command)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    stem.eq_ignore_ascii_case(EXE_STEM)
}

pub fn shell_join<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    parts
        .into_iter()
        .map(|part| {
            if part.is_empty()
                || part
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '$' | '`'))
            {
                format!("'{}'", part.replace('\'', "'\\''"))
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
