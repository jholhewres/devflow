//! A hole the sandbox confirmed at `block_on`, its control green, is given
//! to the defender with those of its cause; its patch is kept in the run and
//! named on each. Any other hole is not.

use devflow_engine::config::Severity;
use devflow_engine::defense::{due, read, sections, taken};
use serde_json::{json, Value};

/// A hole the sandbox confirmed with its control green, `extra` over it.
fn hole(id: &str, extra: Value) -> Value {
    let mut one = json!({
        "id": id, "title": "a forged cookie is accepted", "class": "authn",
        "file": "src/session.js", "line": 1, "severity": "high", "status": "confirmed",
        "root": "accept", "cause": "unverified-token", "record": "none",
        "verified": { "by": "sandbox", "result": "confirmed" },
        "ran": { "control": { "result": "refuted" } },
        "exploit": { "test": "forged", "code": "assert(!accept(forged))" },
    });
    for (key, value) in extra.as_object().unwrap() {
        one[key] = value.clone();
    }
    one
}

/// A repository with one file, its folder kept while the test runs.
fn repo() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("src")).expect("src");
    std::fs::write(root.join("src/session.js"), "accept(any);\n").expect("code");
    let done = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status();
    assert!(done.is_ok_and(|done| done.success()));
    (dir, root)
}

const PATCH: &str = "diff --git a/src/session.js b/src/session.js\n--- a/src/session.js\n+++ b/src/session.js\n@@ -1 +1 @@\n-accept(any);\n+accept(verified(any));\n";

#[test]
fn a_confirmed_hole_at_block_on_gets_a_defense_patch() {
    let mut holes = vec![
        hole("h1", json!({})),
        hole(
            "h2",
            json!({ "class": "logging", "severity": "medium", "root": "other" }),
        ),
        hole("h3", json!({ "status": "tried", "root": "third" })),
        hole(
            "h4",
            json!({ "ran": { "control": { "result": "missing" } }, "root": "fourth" }),
        ),
        hole(
            "h5",
            json!({ "verified": { "by": "session" }, "root": "fifth" }),
        ),
        hole("h6", json!({ "title": "and an expired one" })),
    ];
    let groups = due(&holes, &[Severity::Critical, Severity::High]);
    let ids: Vec<Vec<&str>> = groups
        .iter()
        .map(|group| group.iter().filter_map(|one| one["id"].as_str()).collect())
        .collect();
    assert_eq!(ids, [vec!["h1", "h6"]]);
    let asked = sections(&groups);
    assert!(asked.contains("### Group h1") && asked.contains("assert(!accept(forged))"));

    let (dir, root) = repo();
    let run = dir.path().join("run");
    std::fs::create_dir_all(&run).expect("run");
    let answer = json!({ "version": 1, "patches": [
        { "for": "h1", "patch": PATCH, "why": "the token is verified at its one entry" },
        { "for": "h2", "patch": PATCH },
    ] });
    let answer = read(&answer.to_string()).expect("read");
    assert_eq!(taken(&root, &run, &groups, &answer, &mut holes), Ok(1));
    for at in [0, 5] {
        assert_eq!(holes[at]["defense"]["patch"], "defense/h1.patch");
        assert_eq!(holes[at]["defense"]["files"], json!(["src/session.js"]));
    }
    assert!(holes[1]["defense"].is_null(), "not asked for");
    assert_eq!(
        std::fs::read_to_string(run.join("defense/h1.patch"))
            .ok()
            .as_deref(),
        Some(PATCH)
    );
}
