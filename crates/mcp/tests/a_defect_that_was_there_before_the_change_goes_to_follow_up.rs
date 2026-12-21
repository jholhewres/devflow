//! A defect in code the change did not touch, that the change does not
//! reach, was there before it: whatever the reader said, it is read as
//! `pre_existing`, followed up, and never holds the item. One the change
//! reaches, naming the changed line that does, is `exposed` and holds.

mod common;

use common::item::{finding_on, findings_of, started, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn a_defect_outside_the_diff_is_followed_up_not_held() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    // README.md is in no hunk of the change; the reader said introduced.
    let old = finding_on(
        "README.md",
        1,
        json!({ "change": "introduced", "title": "The heading is not a title" }),
    );
    let reviewed = project.reviewed(json!([old]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    let kept = findings_of(&reviewed);
    let finding = &kept["findings"][0];
    assert_eq!(finding["change"], "pre_existing", "{kept}");
    assert_eq!(finding["reattributed"]["from"], "introduced");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
}

#[cfg(unix)]
#[test]
fn a_defect_the_change_reaches_is_exposed_and_holds() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let reached = finding_on(
        "README.md",
        1,
        json!({ "change": "exposed", "description": "src.txt:1 now shows the heading to customers" }),
    );
    let reviewed = project.reviewed(json!([reached]));
    assert_eq!(reviewed["verdict"], "request_changes", "{reviewed}");
    assert_eq!(findings_of(&reviewed)["findings"][0]["change"], "exposed");
}
