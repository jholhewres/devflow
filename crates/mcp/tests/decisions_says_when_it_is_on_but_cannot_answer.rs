//! Decisions on for a project (a key kept, its devflow.yaml using it) whose
//! last call failed: `devflow doctor`, `devflow status` and the `status`
//! tool say it is on but cannot answer, with the failure's reason, short
//! and with no secret, and `devflow jev test` to check it. They read the
//! decision log and call nobody. Once the last call answered, doctor says
//! ok as before.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::Mcp;
use serde_json::{json, Value};

/// A key shaped as OpenRouter's, made here so no file holds one.
fn fake_key() -> String {
    format!("sk-or-v1-{}", "0f".repeat(32))
}

/// A project whose devflow.yaml says `decisions.use`, with a key kept in
/// its own home's credentials.
fn project(used: bool) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().real().unwrap();
    let root = base.join("repo");
    let home = base.join("home");
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        format!("version: 2\nenabled: true\ndecisions:\n  use: {used}\n  mode: shadow\n"),
    )
    .unwrap();
    let config = home.join("config/devflow");
    std::fs::create_dir_all(&config).unwrap();
    let credentials = config.join("credentials");
    std::fs::write(
        &credentials,
        format!("openrouter_api_key = {}\n", fake_key()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    (dir, root, home)
}

/// The decision log's rows for `root`, oldest first: each the failure its
/// call came to, or `None` for one that answered.
fn logged(home: &Path, root: &Path, calls: &[Option<String>]) {
    let state = home.join("state/devflow");
    std::fs::create_dir_all(&state).unwrap();
    let lines: Vec<String> = calls
        .iter()
        .enumerate()
        .map(|(at, failure)| {
            json!({
                "id": format!("dec_{at:04}"),
                "at": 1_700_000_000 + at as i64,
                "project": root.display().to_string(),
                "gate": "devflow-finding",
                "mode": "shadow",
                "questions": "{}",
                "outcome": if failure.is_some() { "skipped" } else { "pass" },
                "cost_usd": 0.0,
                "latency_ms": 300,
                "state_digest": "00:0",
                "failure": failure,
            })
            .to_string()
        })
        .collect();
    std::fs::write(state.join("decisions.jsonl"), lines.join("\n") + "\n").unwrap();
}

fn devflow(root: &Path, home: &Path, args: &[&str]) -> String {
    let ran = Command::new(env!("CARGO_BIN_EXE_devflow"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// The `status` tool's answer, over the server's stdio.
fn status_tool(root: &Path, home: &Path) -> Value {
    let state = home.join("state");
    let mut mcp = Mcp::start_env(
        root,
        home,
        None,
        &[("XDG_STATE_HOME", state.to_str().unwrap())],
    );
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    mcp.call("status", json!({}))
}

fn line_with<'a>(said: &'a str, words: &str) -> Option<&'a str> {
    said.lines().find(|line| line.contains(words))
}

const REFUSED: &str = "Decisions refused it (401 Unauthorized): User not found.";

#[test]
fn doctor_and_status_say_decisions_is_on_but_cannot_answer_and_how_to_check_it() {
    let (_dir, root, home) = project(true);
    logged(&home, &root, &[None, Some(REFUSED.to_owned())]);

    let doctor = devflow(&root, &home, &["doctor"]);
    let line = line_with(&doctor, "cannot answer")
        .unwrap_or_else(|| panic!("doctor says nothing of it:\n{doctor}"));
    assert!(line.starts_with("--  Decisions is on here"), "{line}");
    assert!(line.contains("401 Unauthorized"), "{line}");
    assert!(line.contains("User not found"), "{line}");
    assert!(line.contains("`devflow jev test`"), "{line}");
    assert!(
        line_with(&doctor, "ok  Decisions:").is_none(),
        "not ok: {doctor}"
    );

    let status = devflow(&root, &home, &["status"]);
    let line = line_with(&status, "cannot answer")
        .unwrap_or_else(|| panic!("status says nothing of it:\n{status}"));
    assert!(line.contains("401 Unauthorized"), "{line}");
    assert!(line.contains("`devflow jev test`"), "{line}");

    let tool = status_tool(&root, &home);
    assert_eq!(tool["decisions"]["state"], "failing", "{tool}");
    let reason = tool["decisions"]["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("401 Unauthorized"), "{tool}");
}

#[test]
fn doctor_says_ok_as_before_once_the_last_call_answered() {
    let (_dir, root, home) = project(true);
    logged(&home, &root, &[Some(REFUSED.to_owned()), None]);

    let doctor = devflow(&root, &home, &["doctor"]);
    assert!(
        doctor.lines().any(|line| line
            == "ok  Decisions: typesafe/jev-1.13 at https://openrouter.ai/api/v1, key from \
                credentials (`devflow jev test` checks it)"),
        "{doctor}"
    );
    assert!(line_with(&doctor, "cannot answer").is_none(), "{doctor}");
    let status = devflow(&root, &home, &["status"]);
    assert!(line_with(&status, "cannot answer").is_none(), "{status}");
    assert_eq!(status_tool(&root, &home)["decisions"]["state"], "on");
}

#[test]
fn a_project_that_does_not_use_decisions_is_not_said_to_fail() {
    let (_dir, root, home) = project(false);
    logged(&home, &root, &[Some(REFUSED.to_owned())]);

    let doctor = devflow(&root, &home, &["doctor"]);
    assert!(line_with(&doctor, "cannot answer").is_none(), "{doctor}");
    assert!(line_with(&doctor, "ok  Decisions:").is_some(), "{doctor}");
    let status = devflow(&root, &home, &["status"]);
    assert!(line_with(&status, "cannot answer").is_none(), "{status}");
}

/// Abuse case: an error body that echoed the key and ran long, kept by an
/// older devflow as it came, reaches doctor and status only as a short
/// reason, the key taken out.
#[test]
fn an_error_body_holding_the_key_or_a_long_text_is_said_short_and_without_it() {
    let (_dir, root, home) = project(true);
    let key = fake_key();
    let body = format!(
        "Decisions refused it (401 Unauthorized): no user for {key}. {}",
        "lorem ipsum ".repeat(2000)
    );
    logged(&home, &root, &[Some(body)]);

    let doctor = devflow(&root, &home, &["doctor"]);
    let status = devflow(&root, &home, &["status"]);
    let tool = status_tool(&root, &home).to_string();
    for said in [&doctor, &status, &tool] {
        assert!(!said.contains(&key), "the key: {said}");
        assert!(!said.contains(&key[..20]), "part of the key: {said}");
        assert!(said.matches("lorem").count() < 40, "the long text: {said}");
    }
    for said in [&doctor, &status] {
        let line = line_with(said, "cannot answer").unwrap_or_else(|| panic!("{said}"));
        assert!(line.chars().count() <= 400, "{line}");
        assert!(line.contains("401 Unauthorized"), "{line}");
        assert!(line.contains("`devflow jev test`"), "{line}");
    }
}
