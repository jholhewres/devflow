//! With Decisions set up on this machine (a key kept), the `setup` tool's
//! preview offers Jev to consolidate the review's findings as an open
//! decision. It proposes `review.consolidate: none` by itself; a `set`
//! entry `review.consolidate: jev` is the yes, and the offer is settled.
//! Without a key nothing is offered.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::Mcp;
use serde_json::{json, Value};

fn git(repo: &Path, args: &[&str]) {
    let done = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(done.status.success(), "git {args:?}");
}

/// A project nothing set up yet, and a home that keeps a key when `key`.
fn new_project(key: bool) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().real().unwrap();
    let (root, home) = (base.join("repo"), base.join("home"));
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    let config = home.join("config/devflow");
    std::fs::create_dir_all(&config).unwrap();
    if key {
        let credentials = config.join("credentials");
        let fake = format!("sk-or-v1-{}", "0f".repeat(32));
        std::fs::write(&credentials, format!("openrouter_api_key = {fake}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    (dir, root, home)
}

fn setup(root: &Path, home: &Path, set: Value) -> Value {
    let state = home.join("state");
    let mut mcp = Mcp::start_env(
        root,
        home,
        None,
        &[("XDG_STATE_HOME", state.to_str().unwrap())],
    );
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    mcp.call("setup", json!({ "preset": "recommended", "set": set }))
}

fn offers_jev(preview: &Value) -> bool {
    preview["open"].as_array().is_some_and(|open| {
        open.iter().any(|one| {
            one.as_str()
                .is_some_and(|line| line.contains("`review.consolidate: jev`"))
        })
    })
}

#[test]
fn the_preview_offers_jev_to_consolidate_and_a_set_to_jev_settles_it() {
    let (_dir, root, home) = new_project(true);

    let preview = setup(&root, &home, json!({}));
    assert!(offers_jev(&preview), "{}", preview["open"]);
    assert_eq!(
        preview["applied"], false,
        "a preview writes nothing: {preview}"
    );
    let yaml = preview["yaml"].as_str().unwrap();
    assert!(yaml.contains("consolidate: none"), "not by itself: {yaml}");
    assert!(yaml.contains("use: true"), "{yaml}");

    let yes = setup(&root, &home, json!({ "review.consolidate": "jev" }));
    let yaml = yes["yaml"].as_str().unwrap();
    assert!(yaml.contains("consolidate: jev"), "{yaml}");
    assert!(!offers_jev(&yes), "settled by the set: {}", yes["open"]);
}

#[test]
fn without_a_key_jev_is_not_offered() {
    let (_dir, root, home) = new_project(false);
    let preview = setup(&root, &home, json!({}));
    assert!(!offers_jev(&preview), "{}", preview["open"]);
}
