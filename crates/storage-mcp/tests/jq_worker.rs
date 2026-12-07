//! End-to-end tests of the hidden `storage-mcp jq-worker` subprocess: normal filtering,
//! environment isolation, unbounded recursion / timeout resilience, and CLI help hiding.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use storage_mcp_core::jq::{JqFilter, JqRunner};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_storage-mcp")
}

#[tokio::test]
async fn jq_worker_evaluates_filters_blocks_env_and_survives_recursion() {
    let runner = JqRunner::subprocess(bin(), ["jq-worker"]).with_timeout(Duration::from_secs(3));

    // Normal filter succeeds over the compiled binary subprocess.
    let filter = JqFilter::parse("[.entries[] | .name]").unwrap();
    let out = runner
        .run(
            &filter,
            json!({
                "entries": [
                    {"name": "alpha.txt", "size": 10},
                    {"name": "beta.txt", "size": 20}
                ]
            }),
            4096,
        )
        .await
        .unwrap();
    assert_eq!(out.text, r#"["alpha.txt","beta.txt"]"#);
    assert!(!out.truncated);

    // `env` and `$ENV` are rejected before execution.
    assert!(JqFilter::parse("env").is_err());
    assert!(JqFilter::parse("$ENV").is_err());

    // Direct worker invocation also rejects `env` even if the parent passes a secret env var.
    let mut child = Command::new(bin())
        .arg("jq-worker")
        .env("STORAGE_MCP_TEST_SECRET", "must-never-leak")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let req = json!({"filter": "env", "input": null, "max_output_bytes": 1024});
        stdin.write_all(req.to_string().as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let resp: Value = serde_json::from_slice(&output.stdout).unwrap();
    let err = resp["error"].as_str().unwrap();
    assert!(err.contains("undefined filter `env/0`"), "{err}");
    assert!(!err.contains("must-never-leak"), "{err}");

    // Unbounded recursion or infinite loop returns a clean error without crashing the parent.
    let boom = JqFilter::parse("def f: [f]; f").unwrap();
    let err = runner.run(&boom, json!(null), 4096).await.unwrap_err();
    assert!(
        err.contains("crashed") || err.contains("did not finish"),
        "{err}"
    );

    // Explicit short timeout kills a long-running filter cleanly.
    let fast_runner =
        JqRunner::subprocess(bin(), ["jq-worker"]).with_timeout(Duration::from_millis(200));
    let slow = JqFilter::parse("last(range(1e15))").unwrap();
    let err = fast_runner.run(&slow, json!(null), 4096).await.unwrap_err();
    assert!(err.contains("did not finish"), "{err}");

    // Subsequent calls still succeed after worker failure/timeout.
    let ok = runner
        .run(&filter, json!({"entries": [{"name": "ok.txt"}]}), 4096)
        .await
        .unwrap();
    assert_eq!(ok.text, r#"["ok.txt"]"#);
}

#[test]
fn jq_worker_is_hidden_from_help() {
    let dir = tempfile::tempdir().unwrap();
    let help = Command::new(bin())
        .arg("--help")
        .env("STORAGE_MCP_CONFIG_DIR", dir.path())
        .output()
        .unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("storage-mcp"), "{stdout}");
    assert!(
        !stdout.contains("jq-worker"),
        "`jq-worker` must stay hidden from --help:\n{stdout}"
    );
}
