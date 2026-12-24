//! The person lets an item be done without a risky spot of its change with
//! `devflow coverage waive`, on a terminal only, with a reason; the waiver
//! lapses when the spot's file changes.

mod common;

use common::item::{git, started, write, yaml, ITEM};
use serde_json::{json, Value};

const FIND: &str =
    "def find(cursor, id):\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";

#[cfg(unix)]
#[test]
fn a_waiver_lapses_when_its_file_changes() {
    let mut project = started(&[(".devflow/devflow.yaml", &yaml("  coverage: enforce\n"))]);
    project.changed(&[("find.py", FIND)]);
    project.evidence();
    project.reviewed(json!([]));
    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    let said = held["missing"][0].as_str().unwrap();
    let (_, listed) = said.split_once("looked at: ").unwrap();
    let cell = listed.split(' ').next().unwrap().to_owned();
    let reason = "the id comes from our own cron, never a request";

    let waive = ["coverage", "waive", ITEM, &cell, "--reason", reason];
    let (ok, said) = project.devflow(&waive);
    assert!(!ok && said.contains("on a terminal"), "{said}");
    let short = ["coverage", "waive", ITEM, &cell, "--reason", "trust me"];
    let (ok, said) = project.devflow(&short);
    assert!(!ok && said.contains("20 characters"), "{said}");
    let args = format!("coverage waive {ITEM} {cell} --reason '{reason}'");
    let Some(said) = project.on_a_terminal(&args, "n") else {
        return;
    };
    assert!(said.contains("Not waived"), "{said}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");

    let said = project.on_a_terminal(&args, "y").unwrap();
    assert!(said.contains("Waived until"), "{said}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    let kept = project.home.path().join("config/devflow/consent.json");
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(kept).unwrap()).unwrap();
    assert!(kept["given"].to_string().contains(reason), "{kept}");

    // Its file changes, the same line still there: asked again.
    write(
        &project.root,
        "find.py",
        &format!("{FIND}    return cursor\n"),
    );
    git(&project.root, &["add", "-A"]);
    git(&project.root, &["commit", "-q", "-m", "return the cursor"]);
    project.evidence();
    project.reviewed(json!([]));
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");
    assert!(
        gate["missing"][0].as_str().unwrap().contains(&cell),
        "{gate}"
    );
}
