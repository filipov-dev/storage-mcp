//! `storage-mcp serve` — stdio and Streamable HTTP MCP server for one storage profile.

use std::path::PathBuf;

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

mod credentials_file;
mod http_server;

pub const DEFAULT_LOG_LEVEL: &str = "warn";

/// Protocol / HTTP crates capped at `warn` so tokens, headers and file bodies are never logged.
const QUIET_TARGETS: [&str; 4] = ["rmcp", "reqwest", "hyper", "hyper_util"];

const SERVE_HELP: &str = "\
All settings are in the profile and change only in `storage-mcp ui`.

By default nothing in the storage is visible to the agent until you grant access to folders \
or files in `storage-mcp ui`. Policy changes take effect on the next tool call without \
restarting the server.

HTTP mode (`--http-config <FILE>`): serves stateless Streamable HTTP at POST /mcp and GET /health \
(default listen 127.0.0.1:8770) using Bearer SHA-256 client tokens (`[[tokens]]`) and credentials \
from `profile` or a container secret `credentials_file` (mode 0600/0400).

Logs go to stderr only (stdout carries the MCP protocol in stdio mode).";

#[derive(Debug, Clone, Args)]
#[command(after_help = SERVE_HELP)]
pub struct ServeArgs {
    /// Profile (one storage account) [default: default].
    #[arg(long, env = PROFILE_ENV)]
    pub profile: Option<String>,
    /// Serve MCP over Streamable HTTP instead of stdio using this TOML config file.
    #[arg(long, value_name = "FILE")]
    pub http_config: Option<PathBuf>,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    if let Some(path) = &args.http_config {
        if args.profile.is_some() {
            bail!(
                "--http-config cannot be used with --profile or {PROFILE_ENV}: name the \
                 profile in the HTTP config file (`profile = \"<name>\"`)"
            );
        }
        return http_server::run_from_file(path).await;
    }
    let profile = args.profile.as_deref().unwrap_or(DEFAULT_PROFILE);
    let setup = load_setup(profile)?;
    tracing::info!(profile, "starting the storage MCP server");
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

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        serve: ServeArgs,
    }

    #[test]
    fn serve_args_parses_stdio_and_http_modes() {
        let default = TestCli::try_parse_from(["serve"]).unwrap();
        assert_eq!(default.serve.profile, None);
        assert_eq!(default.serve.http_config, None);

        let prof = TestCli::try_parse_from(["serve", "--profile", "work"]).unwrap();
        assert_eq!(prof.serve.profile.as_deref(), Some("work"));
        assert_eq!(prof.serve.http_config, None);

        let http = TestCli::try_parse_from(["serve", "--http-config", "/etc/http.toml"]).unwrap();
        assert_eq!(http.serve.profile, None);
        assert_eq!(
            http.serve.http_config.as_deref(),
            Some(std::path::Path::new("/etc/http.toml"))
        );
    }

    #[tokio::test]
    async fn serve_rejects_profile_together_with_http_config() {
        let err = run(ServeArgs {
            profile: Some("work".to_owned()),
            http_config: Some(PathBuf::from("/etc/http.toml")),
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--http-config cannot be used with --profile"),
            "{err}"
        );
    }
}
