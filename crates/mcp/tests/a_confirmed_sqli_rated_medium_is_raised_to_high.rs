//! A hole of a class that is never small, once an exploit shows it, is
//! raised to its class's floor: an SQL injection a reader rated medium,
//! whose PoC run confirmed it, holds the item as a high, and says why.

mod common;

use common::item::{finding_on, findings_of, started, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn a_confirmed_sqli_said_medium_holds_as_high() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let sqli = finding_on(
        "src.txt",
        1,
        json!({ "axis": "security", "persona": "devflow-security", "severity": "medium", "class": "sqli",
                "title": "The search is concatenated into SQL" }),
    );
    let reviewed = project.reviewed_by(&[json!([]), json!([]), json!([sqli])]);
    // Medium, unconfirmed: it holds nothing yet.
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    let run = reviewed["run"].as_str().unwrap().to_owned();
    let confirmed = project.mcp.call(
        "review",
        json!({ "item": ITEM, "run": run, "verified": [
            { "finding": 0, "result": "confirmed", "evidence": "red: the search returned every row", "test": "search_is_not_injectable" },
        ] }),
    );
    let kept = findings_of(&confirmed);
    let finding = &kept["findings"][0];
    assert_eq!(finding["severity"], "high", "{kept}");
    assert_eq!(
        finding["raised"],
        json!({ "from": "medium", "why": "raised to high: sqli floor" })
    );
    assert_eq!(kept["verdict"], "request_changes", "{kept}");
}
