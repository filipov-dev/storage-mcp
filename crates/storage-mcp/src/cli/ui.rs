//! `storage-mcp ui` — interactive terminal UI for profiles, storage setup, tree access rules
//! and audit journal.

use std::io::IsTerminal as _;

use anyhow::bail;
use clap::Args;

use crate::setup::PROFILE_ENV;

const UI_HELP: &str = "\
Interactive terminal UI for managing storage profiles, credentials (stored only in the OS \
keychain), tree access rules (none/list/meta/read/write/delete + share), audit journal and \
MCP client registrations. On macOS, widening access rules or changing the storage connection \
requires Touch ID or the macOS password.";

#[derive(Debug, Clone, Args)]
#[command(after_help = UI_HELP)]
pub struct UiArgs {
    /// Profile to open first [default: the profile list].
    #[arg(long, env = PROFILE_ENV)]
    pub profile: Option<String>,
}

pub async fn run(args: UiArgs) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!(
            "`storage-mcp ui` needs an interactive terminal: run it in a terminal window, not \
             from a script or an agent"
        );
    }
    if let Some(profile) = &args.profile {
        storage_api::validate_profile_name(profile)?;
    }
    crate::tui::run(args.profile).await
}
