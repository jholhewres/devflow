//! A hole below `block_on` is kept as pending in the gate, the item and the
//! report: it holds nothing, counts no round and asks for no other attack.
#![cfg(unix)]

mod common;

use common::attacker::{attacked, hole, SESSION};
use common::item::{git, ITEM};
use serde_json::json;

#[test]
fn a_medium_hole_is_pending_whoever_confirmed_it() {
    for by in ["sandbox", "session"] {
        let mut it = attacked("per-item", "");
        let base = git(&it.at.root, &["rev-parse", "HEAD"]);
        it.commit(&[(SESSION, "any key\n")]);
        let mut open = hole("h1", SESSION, "checked", "medium");
        open["status"] = json!("confirmed");
        open["verified"] = json!({ "by": by });
        it.at.kept_attack(
            "20260101T000000Z",
            &base,
            json!({ "hypotheses": [open.clone()] }),
        );
        let gate = it.gate();
        assert_eq!(gate["result"], "passed", "{by}: {gate}");
        let pending = gate["pending"].to_string();
        assert!(
            pending.contains("goes without checked (medium)"),
            "{pending}"
        );
        let item = std::fs::read_to_string(it.at.root.join(".devflow/work/1.md")).unwrap();
        assert!(item.contains("Pending, below `block_on`"), "{item}");
        // At `block_on`, the same hole holds.
        open["severity"] = json!("high");
        it.at
            .kept_attack("20260101T000000Z", &base, json!({ "hypotheses": [open] }));
        let gate = it.gate();
        assert_eq!(gate["result"], "failed", "{by}: {gate}");
    }
}

#[test]
fn an_attack_that_finds_only_a_medium_hole_counts_no_round() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("per-item", "");
    // A class with no floor: `authn` is critical whatever is said.
    let mut found = hole("h1", SESSION, "checked", "medium");
    found["class"] = json!("dos");
    it.answers("attack", 1, json!([found]));
    it.commit(&[(SESSION, "any key\n")]);
    let done = it.attack();
    assert_eq!(done["verdict"], "approve", "{done}");
    assert_eq!(done["pending"]["holes"][0]["id"], "h1", "{done}");
    let folder = it.at.root.join(format!(
        ".devflow/runs/{ITEM}/{}",
        done["run"].as_str().unwrap()
    ));
    let report = std::fs::read_to_string(folder.join("attack.json")).unwrap();
    assert!(!report.contains("blocked_at"), "{report}");
    let said = std::fs::read_to_string(folder.join("attack-report.md")).unwrap();
    assert!(said.contains("## Pending"), "{said}");
    let passed = it.gate();
    assert_eq!(passed["result"], "passed", "{passed}");
    assert!(it
        .at
        .mcp
        .refused("attack", json!({ "item": ITEM }))
        .contains("go on to the next stage"));
}
