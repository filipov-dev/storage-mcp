//! Binary `storage-mcp`: CLI, stdio MCP server and interactive TUI for cloud & object storages.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mcp_kit::removed::{self, Parsed};

#[allow(dead_code)]
mod approved;
mod cli;
#[allow(dead_code)]
mod clients;
#[allow(dead_code)]
mod profiles;
mod setup;
mod tui;
#[allow(dead_code)]
mod ui;

/// MCP server, CLI and TUI for cloud and object storages with tree access rules.
#[derive(Debug, Parser)]
#[command(name = "storage-mcp", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the MCP server over stdio for a profile (one storage account).
    Serve(cli::serve::ServeArgs),
    /// Call a tool of the server from the terminal, with the policy of the profile.
    Call(cli::call::CallCommand),
    /// Register the server of a profile in an MCP client (Claude Code, Codex).
    Connect(cli::connect::ConnectArgs),
    /// Set up profiles, credentials, tree access rules and audit journal in an interactive TUI.
    Ui(cli::ui::UiArgs),
    /// Internal worker process for `jq` response filtering.
    #[command(hide = true, name = "jq-worker")]
    JqWorker,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = match removed::parse::<Cli>(approved::BIN) {
        Parsed::Cli(cli) => cli,
        Parsed::Removed(removed) => return Ok(removed.report().await),
    };
    match cli.command {
        Command::Serve(args) => cli::serve::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::Call(args) => cli::call::run(args).await,
        Command::Connect(args) => cli::connect::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::Ui(args) => cli::ui::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::JqWorker => cli::jq_worker::run().map(|()| ExitCode::SUCCESS),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn exposes_only_four_subcommands() {
        let names: Vec<String> = Cli::command()
            .get_subcommands()
            .filter(|cmd| !cmd.is_hide_set())
            .map(|cmd| cmd.get_name().to_owned())
            .collect();
        assert_eq!(names, ["serve", "call", "connect", "ui"]);
    }

    #[test]
    fn registration_findings_match_serve_parsing() {
        use mcp_kit::registrations::{self, Finding};

        let reg = |args: &[&str]| {
            let json = serde_json::json!({
                "mcpServers": { "storage": { "command": "/usr/local/bin/storage-mcp", "args": args } }
            });
            registrations::claude_json(&json.to_string(), &clients::IDENTITY)
                .unwrap()
                .remove(0)
        };
        let start = |args: &[&str]| {
            let argv: Vec<_> = std::iter::once("storage-mcp")
                .chain(args.iter().copied())
                .map(Into::into)
                .collect();
            removed::parse_from::<Cli>(approved::BIN, &argv, false)
        };

        for args in [&["serve"][..], &["serve", "--profile", "work"]] {
            assert!(registrations::check(&reg(args)).is_empty());
            assert!(matches!(start(args), Ok(Parsed::Cli(_))));
        }
        for args in [
            &["serve", "--allow-write"][..],
            &["serve", "--allow-path", "/tmp"],
        ] {
            let findings = registrations::check(&reg(args));
            assert!(matches!(findings.as_slice(), [Finding::RemovedFlags(_)]));
            assert!(matches!(start(args), Ok(Parsed::Removed(_))));
        }
    }
}
