//! With `review.coverage: enforce`, a green item whose review said nothing
//! of a risky spot of its change is held at the gate, the spot named; once
//! the security reader answers it with its line, the gate passes. A range
//! or an item without a gate is never held for it.

mod common;

use common::item::{git, started, yaml, Started, ITEM};
use serde_json::{json, Value};

const FIND: &str =
    "def find(cursor, id):\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";

/// The item reviewed, the security reader's answer carrying `extra`.
fn reviewed(project: &mut Started, extra: impl Fn(&str) -> Value) {
    let first = project.mcp.call("review", json!({ "item": ITEM }));
    let folder = std::path::PathBuf::from(first["folder"].as_str().unwrap());
    let kept = std::fs::read_to_string(folder.join("coverage.json")).unwrap();
    let kept: Value = serde_json::from_str(&kept).unwrap();
    let cell = kept["cells"][0]["id"].as_str().unwrap().to_owned();
    let head = git(&project.root, &["rev-parse", "HEAD"]);
    let reports: Vec<Value> = first["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|persona| {
            let mut one = json!({
                "version": 1, "card": ITEM, "base": first["base"], "head": head,
                "reviewers": [{ "agent": "session", "persona": persona }],
                "verdict": "approve", "findings": [], "done_well": ["a small change"],
                "verification": { "tests": "read the report", "evidence": "the unit check is green" },
            });
            if persona == "devflow-security" {
                one["coverage"] = extra(&cell);
            }
            one
        })
        .collect();
    project.mcp.call(
        "review",
        json!({ "item": ITEM, "run": first["run"], "reports": reports }),
    );
}

#[cfg(unix)]
#[test]
fn an_open_mandatory_cell_holds_the_item_in_enforce() {
    let mut project = started(&[(".devflow/devflow.yaml", &yaml("  coverage: enforce\n"))]);
    project.changed(&[("find.py", FIND)]);
    project.evidence();
    reviewed(&mut project, |_| json!([]));
    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(held["result"], "failed", "{held}");
    assert_eq!(held["missing"].as_array().unwrap().len(), 1, "{held}");
    let said = held["missing"][0].as_str().unwrap();
    assert!(said.contains("`find.py@1` sqli"), "{said}");
    assert!(said.contains("devflow coverage waive 1 <id>"), "{said}");
    assert!(held["would_hold"].is_null(), "{held}");

    reviewed(&mut project, |cell| {
        json!([{ "cell": cell, "outcome": "no_issue_found",
            "evidence": "find.py:2 `cursor.execute(\"SELECT * FROM t WHERE id = \" + id)`" }])
    });
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
}
