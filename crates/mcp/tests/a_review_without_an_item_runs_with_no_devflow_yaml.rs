//! A review without a work item runs on its own: a range or a worktree of
//! a repository with no devflow.yaml, no switch, no brief, no plan and no
//! gate is reviewed on the person's layer over the defaults, and its run is
//! kept in devflow's cache, never in the repository.

mod common;

use devflow_engine::paths::Real as _;
use std::path::Path;
use std::process::Command;

use common::Mcp;
use serde_json::{json, Value};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn a_range_and_a_worktree_are_reviewed_with_no_devflow_yaml_and_nothing_is_written_there() {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    std::fs::write(root.join("rename.rs"), "fn rename() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "rename"]);
    let head = git(&root, &["rev-parse", "HEAD"]);

    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } }),
    );
    assert_eq!(mcp.call("status", json!({}))["state"], "no file");
    let asked = [
        json!({ "base": "HEAD~1", "head": "HEAD", "criteria": ["rename changes the title"] }),
        json!({ "path": root.display().to_string(), "base": "HEAD~1" }),
    ];
    for subject in asked {
        let (result, questions) = mcp.call_asking("review", subject.clone(), &mut |question| {
            panic!("the person was asked: {question}")
        });
        assert!(questions.is_empty());
        assert_eq!(result["isError"], false, "{}", result["content"][0]["text"]);
        let reviewed: &Value = &result["structuredContent"];
        let label = reviewed["reviewed"]
            .as_str()
            .unwrap_or_else(|| panic!("{reviewed}"));
        // No reviewer is declared: the defaults hand each axis to the session.
        let pending: Vec<&str> = reviewed["pending"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            pending,
            ["devflow-spec", "devflow-standards", "devflow-security"],
            "{reviewed}"
        );
        // The packet holds the change itself, outside the repository.
        let packet = Path::new(reviewed["packet"].as_str().unwrap());
        assert!(!packet.starts_with(&root), "{}", packet.display());
        let read = std::fs::read_to_string(packet).unwrap();
        assert!(read.contains("rename.rs"), "{subject}: {read}");
        let reports: Vec<Value> = pending
            .iter()
            .map(|persona| {
                json!({
                    "version": 1, "card": label, "base": reviewed["base"], "head": head,
                    "reviewers": [{ "agent": "session", "persona": persona }],
                    "verdict": "approve", "findings": [],
                    "done_well": ["a small change"],
                    "verification": { "tests": "read the diff", "evidence": "one file" },
                })
            })
            .collect();
        let mut handed = subject.clone();
        handed["run"] = reviewed["run"].clone();
        handed["reports"] = json!(reports);
        let done = mcp.call("review", handed);
        assert!(
            done["pending"].as_array().is_none_or(Vec::is_empty),
            "{done}"
        );
        assert_eq!(done["verdict"], "approve", "{done}");
    }
    // The runs are in devflow's cache, and the repository is as it was.
    let kept = home.path().join("cache/devflow/projects");
    assert!(kept.is_dir(), "{}", kept.display());
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    assert!(!root.join(".devflow").exists(), "no devflow folder");
    assert!(!home.path().join("config/devflow/consent.json").exists());
    assert_eq!(mcp.call("status", json!({}))["state"], "no file");
}
