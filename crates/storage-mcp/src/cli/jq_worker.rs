//! Hidden subcommand `storage-mcp jq-worker`: evaluates a single `jq` filter for `serve` and `call`.
//!
//! Spawned as an isolated child process with an empty environment (`storage_mcp_core::jq`):
//! unbounded recursion or infinite loops terminate only the child process. Request is JSON on
//! stdin, response is JSON on stdout. Profiles, credentials and network are not accessed here.

use std::path::Path;

use anyhow::Context;
use storage_mcp_core::jq::JqRunner;

/// Subcommand name passed to `JqRunner::subprocess`.
pub const SUBCOMMAND: &str = "jq-worker";

pub fn run() -> anyhow::Result<()> {
    storage_mcp_core::jq::run_worker(std::io::stdin().lock(), std::io::stdout().lock())
        .context("jq worker failed")
}

/// Run `jq` filters in a child process of `executable`; falls back to in-process if unknown.
pub fn runner(executable: Option<&Path>) -> JqRunner {
    match executable {
        Some(path) => JqRunner::subprocess(path, [SUBCOMMAND]),
        None => {
            tracing::warn!(
                "cannot determine the path of storage-mcp: jq filters run in the server process"
            );
            JqRunner::in_process()
        }
    }
}

/// Default `jq` filter runner for the server: the current binary.
pub fn current_runner() -> JqRunner {
    runner(std::env::current_exe().ok().as_deref())
}
