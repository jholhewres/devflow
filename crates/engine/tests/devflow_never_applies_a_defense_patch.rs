//! The defender's patch is asked of git, never applied: the checkout reads
//! as it did, and one that would not apply is refused with why.

use devflow_engine::config::Severity;
use devflow_engine::defense::{due, taken};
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
fn devflow_never_applies_a_defense_patch() {
    let (dir, root) = repo();
    let run = dir.path().join("run");
    std::fs::create_dir_all(&run).expect("run");
    let mut holes = vec![
        hole("h1", json!({})),
        hole("h2", json!({ "root": "b" })),
        hole("h3", json!({ "root": "c" })),
    ];
    let groups = due(&holes, &[Severity::Critical]);
    let stale = PATCH.replace("-accept(any);", "-accept(none);");
    let answer = json!({ "patches": [
        { "for": "h1", "patch": PATCH },
        { "for": "h2", "patch": stale },
        { "for": "h3", "patch": "", "why": "which key signs it is the person's to say" },
    ] });
    assert_eq!(taken(&root, &run, &groups, &answer, &mut holes), Ok(1));
    let code = std::fs::read_to_string(root.join("src/session.js")).expect("code");
    assert_eq!(code, "accept(any);\n");
    let why = |at: usize| holes[at]["defense"]["refused"].as_str().unwrap_or_default();
    assert!(why(1).contains("does not apply"), "{}", why(1));
    assert_eq!(why(2), "it gave no patch");
    assert!(!run.join("defense/h2.patch").exists());
}
