//! A reader that says it is not sure of a finding (`confidence: low`) has
//! it shown, with why, and it never holds the item, whatever its severity.

mod common;

use common::item::{finding_on, findings_of, started, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn a_critical_the_reader_is_not_sure_of_holds_nothing() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let unsure = finding_on(
        "src.txt",
        1,
        json!({ "severity": "critical", "confidence": "low" }),
    );
    let reviewed = project.reviewed(json!([unsure]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    assert_eq!(findings_of(&reviewed)["findings"][0]["confidence"], "low");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");

    // Sure of it, the same finding holds.
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let sure = finding_on(
        "src.txt",
        1,
        json!({ "severity": "critical", "confidence": "high" }),
    );
    assert_eq!(
        project.reviewed(json!([sure]))["verdict"],
        "request_changes"
    );
}
