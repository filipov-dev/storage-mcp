//! End-to-end tests of the `storage-mcp` binary: `--version`, `serve` over stdio
//! (initialize + tools/list without credentials), and rejected deprecated flags.

use std::io::Write as _;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_storage-mcp")
}

#[test]
fn version_and_help_succeed_without_config() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(bin())
        .arg("--version")
        .env("STORAGE_MCP_CONFIG_DIR", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("storage-mcp "), "{stdout}");

    for sub in ["serve", "call", "connect", "ui"] {
        let out = Command::new(bin())
            .args([sub, "--help"])
            .env("STORAGE_MCP_CONFIG_DIR", dir.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{sub} --help failed");
    }
}

#[test]
fn serve_answers_initialize_and_tools_list_without_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(bin())
        .args(["serve", "--profile", "smoke"])
        .env("STORAGE_MCP_CONFIG_DIR", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"test","version":"0"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "serve failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"serverInfo\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"list_entries\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"get_metadata\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"read_file\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"create_share\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"compute_hash\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"search_entries\""), "{stdout}");
    assert!(
        stdout.contains("\"name\":\"download_to_local\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("\"name\":\"upload_from_local\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"name\":\"list_trash\""), "{stdout}");
    assert!(stdout.contains("\"name\":\"list_versions\""), "{stdout}");
    for line in stdout.lines() {
        assert!(line.starts_with('{'), "non-JSON line in stdout: {line}");
    }
}

#[test]
fn invalid_profile_name_fails_cleanly_without_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(bin())
        .args(["serve", "--profile", "../evil"])
        .env("STORAGE_MCP_CONFIG_DIR", dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("profile name"), "{stderr}");
}
