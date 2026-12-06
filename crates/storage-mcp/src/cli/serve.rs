//! `storage-mcp serve` — stdio MCP server for one storage profile.

use anyhow::{Context, anyhow, bail};
use clap::Args;
use rmcp::ServiceExt;
use rmcp::transport::stdio;
use tracing::Level;
use tracing_subscriber::filter::{EnvFilter, FilterFn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{Layer as _, Registry};

use crate::approved::BIN;
use crate::profiles::ProfileRepo;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV, Setup, Sources};

pub const DEFAULT_LOG_LEVEL: &str = "warn";

/// Protocol / HTTP crates capped at `warn` so tokens, headers and file bodies are never logged.
const QUIET_TARGETS: [&str; 4] = ["rmcp", "reqwest", "hyper", "hyper_util"];

const SERVE_HELP: &str = "\
All settings are in the profile and change only in `storage-mcp ui`.

By default nothing in the storage is visible to the agent until you grant access to folders \
or files in `storage-mcp ui`. Policy changes take effect on the next tool call without \
restarting the server.

Logs go to stderr only (stdout carries the MCP protocol).";

#[derive(Debug, Clone, Args)]
#[command(after_help = SERVE_HELP)]
pub struct ServeArgs {
    /// Profile (one storage account).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let setup = load_setup(&args.profile)?;
    tracing::info!(profile = %args.profile, "starting the storage MCP server");
    let running = setup
        .server()
        .serve(stdio())
        .await
        .context("MCP initialization over stdio failed")?;
    running.waiting().await.context("MCP server task failed")?;
    Ok(())
}

pub fn load_setup(profile: &str) -> anyhow::Result<Setup> {
    let repo = ProfileRepo::open_default()?;
    let saved = repo.get(profile).ok().flatten();
    init_logging(saved.as_ref().and_then(|s| s.log_level.as_deref()))
        .with_context(|| format!("profile `{profile}` is invalid; fix it in `{BIN} ui`"))?;
    let setup = Setup::load(profile, &repo, &Sources::system())?;
    for warning in &setup.warnings {
        eprintln!("{BIN}: {warning}");
    }
    Ok(setup)
}

pub fn init_logging(level: Option<&str>) -> anyhow::Result<()> {
    let subscriber = subscriber(level, std::io::stderr)?;
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(())
}

pub fn check_log_filter(filter: &str) -> anyhow::Result<()> {
    parse_log_filter(filter).map(drop)
}

fn parse_log_filter(filter: &str) -> anyhow::Result<EnvFilter> {
    if filter.trim().is_empty() {
        bail!("`log_level` is empty");
    }
    EnvFilter::try_new(filter).map_err(|err| anyhow!("invalid `log_level` `{filter}`: {err}"))
}

fn subscriber<W>(
    level: Option<&str>,
    writer: W,
) -> anyhow::Result<impl tracing::Subscriber + Send + Sync + 'static>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let mut filter = match level {
        Some(level) => parse_log_filter(level)?,
        None => {
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_LEVEL))
        }
    };
    for target in QUIET_TARGETS {
        let directive = format!("{target}=warn")
            .parse()
            .map_err(|err| anyhow!("invalid log directive for {target}: {err}"))?;
        filter = filter.add_directive(directive);
    }
    let quiet = FilterFn::new(|meta| {
        *meta.level() <= Level::WARN || !QUIET_TARGETS.iter().any(|t| is_target(meta.target(), t))
    });
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(filter)
        .with_filter(quiet);
    Ok(Registry::default().with(layer))
}

fn is_target(target: &str, prefix: &str) -> bool {
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}
