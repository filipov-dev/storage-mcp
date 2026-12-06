//! `storage-mcp call` — invoke MCP tools from the terminal with the profile's approved policy.

use std::process::ExitCode;

use anyhow::anyhow;
use clap::Args;
use mcp_kit::call::{self, CallArgs, Session, TerminalIo};

use crate::cli::serve::load_setup;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV, Setup};

const CALL_HELP: &str = "\
Without TOOL, lists the tools of the server. With TOOL and --schema, prints the input schema \
of the tool. Otherwise calls the tool and prints its result; exit code is 1 on tool error.

The same tree access policy and audit journal as `serve` apply. All settings change only in \
`storage-mcp ui`.";

#[derive(Debug, Clone, Args)]
#[command(after_help = CALL_HELP)]
pub struct CallCommand {
    /// Profile (one storage account).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    #[command(flatten)]
    pub call: CallArgs,
}

pub async fn run(args: CallCommand) -> anyhow::Result<ExitCode> {
    let setup = load_setup(&args.profile)?;
    let outcome = call_with(setup, &args.call, &mut TerminalIo::default()).await?;
    Ok(ExitCode::from(outcome.exit_code()))
}

pub async fn call_with(
    setup: Setup,
    args: &CallArgs,
    io: &mut dyn call::CallIo,
) -> anyhow::Result<call::CallOutcome> {
    let session = Session::start(setup.server())
        .await
        .map_err(|err| anyhow!(err))?;
    let outcome = call::run(&session, args, io).await;
    session.close().await;
    outcome.map_err(|err| anyhow!(err))
}
