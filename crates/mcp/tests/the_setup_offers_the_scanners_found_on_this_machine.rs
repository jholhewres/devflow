//! The `setup` tool offers each scanner found on this machine's PATH as an
//! open decision, with the check a yes would add: gitleaks writes its SARIF
//! into the report folder. Its preview proposes none by itself; a `set`
//! entry naming the check adds it, run by a script of its own, and it is
//! no longer open.

mod common;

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

/// A project nothing set up yet.
fn new_project() -> (tempfile::TempDir, tempfile::TempDir, PathBuf) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().canonicalize().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    (repo, home, root)
}

/// A folder holding a gitleaks that does nothing, put first on the PATH.
fn gitleaks_here() -> tempfile::TempDir {
    let bin = tempfile::tempdir().unwrap();
    let program = bin.path().join("gitleaks");
    std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    bin
}

fn named<'a>(list: &'a Value, name: &str) -> Option<&'a Value> {
    list.as_array()?.iter().find(|one| one["name"] == name)
}

#[cfg(unix)]
#[test]
fn the_preview_offers_gitleaks_and_a_set_naming_its_check_adds_it() {
    let (_repo, home, root) = new_project();
    let bin = gitleaks_here();
    let mut mcp = Mcp::start_with(&root, home.path(), Some(bin.path()));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));

    let preview = mcp.call("setup", json!({ "preset": "recommended" }));
    let gitleaks = preview["scanners"]
        .as_array()
        .and_then(|all| all.iter().find(|one| one["check"]["name"] == "gitleaks"))
        .unwrap_or_else(|| panic!("gitleaks is not offered: {preview}"))
        .clone();
    assert_eq!(gitleaks["check"]["report"], "sarif", "{gitleaks}");
    let run = gitleaks["check"]["run"].as_str().unwrap();
    assert!(
        run.contains("--report-format sarif --report-path \"$DEVFLOW_REPORT_DIR/gitleaks.sarif\""),
        "{run}"
    );
    let open = preview["open"].to_string();
    assert!(open.contains("add its check `gitleaks`"), "{open}");
    assert!(
        named(&preview["checks"], "gitleaks").is_none(),
        "offered, not proposed"
    );

    let set = json!({ "stages.execution.checks.gitleaks": gitleaks["check"] });
    let asked = mcp.call("setup", json!({ "preset": "recommended", "set": set }));
    let check = named(&asked["checks"], "gitleaks").unwrap_or_else(|| panic!("{asked}"));
    assert_eq!(
        check["run"], "sh .devflow/scripts/check-gitleaks.sh",
        "{check}"
    );
    assert_eq!(check["command"], run, "{check}");
    let open = asked["open"].to_string();
    assert!(!open.contains("`gitleaks`"), "settled by the set: {open}");

    let applied = mcp.call(
        "setup",
        json!({ "preset": "recommended", "set": set, "apply": true }),
    );
    assert_eq!(applied["applied"], true, "{applied}");
    let script = std::fs::read_to_string(root.join(".devflow/scripts/check-gitleaks.sh")).unwrap();
    assert!(script.contains(run), "{script}");
}

/// Once devflow.yaml holds a scanner's check, `status` holds it settled as
/// the setup's preview does: it is no longer an open decision.
#[cfg(unix)]
#[test]
fn the_status_leaves_out_of_open_a_scanner_whose_check_devflow_yaml_holds() {
    let (_repo, home, root) = new_project();
    let bin = gitleaks_here();
    let mut mcp = Mcp::start_with(&root, home.path(), Some(bin.path()));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let before = mcp.call("status", json!({}));
    assert!(
        before["open"]
            .to_string()
            .contains("add its check `gitleaks`"),
        "offered before: {before}"
    );

    let preview = mcp.call("setup", json!({ "preset": "recommended" }));
    let gitleaks = preview["scanners"]
        .as_array()
        .and_then(|all| all.iter().find(|one| one["check"]["name"] == "gitleaks"))
        .unwrap_or_else(|| panic!("gitleaks is not offered: {preview}"))
        .clone();
    let set = json!({ "stages.execution.checks.gitleaks": gitleaks["check"] });
    mcp.call("setup", json!({ "preset": "recommended", "set": set }));
    let applied = mcp.call(
        "setup",
        json!({ "preset": "recommended", "set": set, "apply": true }),
    );
    assert_eq!(applied["applied"], true, "{applied}");

    let after = mcp.call("status", json!({}));
    assert!(
        after["config"].to_string().contains("check-gitleaks.sh"),
        "devflow.yaml holds the check: {after}"
    );
    let open = after["open"].to_string();
    assert!(
        !open.contains("`gitleaks`"),
        "settled by devflow.yaml: {open}"
    );
}
