//! No attack runs on Windows: every way to ask for one refuses, asks the
//! person nothing and writes nothing, and what is due stays held.
#![cfg(windows)]

mod common;

use serde_json::{json, Value};

use common::item::{git, started, Started, ITEM};

const REFUSED: &str = "the attack does not run on Windows";
const YAML: &str = "version: 2\nenabled: true\nstages:\n  - uses: builtin/plan\n  - uses: builtin/execution\n    checks:\n      - { name: unit, run: sh check.sh, report: junit }\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: per-item\n  - uses: builtin/completion\nsecurity:\n  targets: ['http://localhost:3999']\n";

fn project() -> Started {
    let mut at = started(&[(".devflow/devflow.yaml", YAML)]);
    at.mcp.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } }),
    );
    std::fs::write(at.root.join("src.txt"), "renamed\n").unwrap();
    git(&at.root, &["add", "-A"]);
    git(&at.root, &["commit", "-q", "-m", "rename"]);
    at
}

#[test]
fn every_way_to_ask_for_an_attack_refuses_and_asks_nothing() {
    let mut at = project();
    let before = git(&at.root, &["status", "--porcelain", "--ignored"]);
    let shown = json!([{ "hypothesis": "h1", "result": "confirmed", "evidence": "red" }]);
    let mut nobody = |question: &Value| -> Value { panic!("asked: {question}") };
    for asked in [
        json!({ "item": ITEM }),
        json!({ "item": ITEM, "run": "20260101T000001Z", "prove": true }),
        json!({ "item": ITEM, "run": "20260101T000001Z", "verified": shown }),
        json!({ "base": "HEAD~1", "head": "HEAD" }),
        json!({ "surface": ["src.txt"] }),
    ] {
        let (said, questions) = at.mcp.call_asking("attack", asked.clone(), &mut nobody);
        assert_eq!(said["isError"], true, "{asked}: {said}");
        assert!(said.to_string().contains(REFUSED), "{asked}: {said}");
        assert!(questions.is_empty());
    }
    for args in [
        &["attack", ITEM][..],
        &["attack", ITEM, "--continue"],
        &["attack", "--range", "HEAD~1..HEAD"],
        &["attack", "--surface", "src.txt"],
        &["setup", "--attack"],
    ] {
        let (ok, said) = at.devflow(args);
        assert!(!ok, "{args:?} went well: {said}");
        assert!(said.contains(REFUSED), "{args:?}: {said}");
    }
    let after = git(&at.root, &["status", "--porcelain", "--ignored"]);
    assert_eq!(before, after, "nothing written");
}

#[test]
fn what_is_due_stays_held_and_everything_says_why() {
    let mut at = project();
    let criteria =
        json!([{ "criterion": "rename changes the title", "tests": ["rename.renames_the_title"] }]);
    at.mcp
        .call("evidence", json!({ "item": ITEM, "criteria": criteria }));
    let gate = at.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");
    let missing = gate["missing"].to_string();
    assert!(missing.contains(REFUSED), "{missing}");
    assert!(missing.contains("stages.attack.run"), "{missing}");
    let status = at.mcp.call("status", json!({}));
    assert_eq!(status["attack"]["runs_here"], false, "{status}");
    for args in [&["doctor"][..], &["doctor", "--attack"]] {
        let (_, said) = at.devflow(args);
        assert!(said.contains(REFUSED), "{args:?}: {said}");
        assert!(!said.contains("each exploit"), "{args:?}: {said}");
    }
}
