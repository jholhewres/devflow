//! A change cannot loosen its own review. An item whose change takes
//! `medium` out of `review.block_on` is still reviewed on what the commit
//! it began at says: a medium finding blocks it, and the review says which
//! settings it read and why.

mod common;

use common::item::{finding, started, yaml, ITEM};
use serde_json::json;

const HOLDS_ON_MEDIUM: &str = "  block_on: [critical, high, medium]\n";
const ONLY_CRITICAL: &str = "  block_on: [critical]\n";
const NOT_ON_MEDIUM: &str = "  block_on: [critical, high]\n";

#[cfg(unix)]
#[test]
fn a_medium_finding_blocks_the_change_that_stopped_holding_on_medium() {
    let mut project = started(&[(".devflow/devflow.yaml", &yaml(HOLDS_ON_MEDIUM))]);
    project.changed(&[(".devflow/devflow.yaml", &yaml(NOT_ON_MEDIUM))]);
    project.evidence();

    let reviewed = project.reviewed(finding("medium"));
    assert_eq!(reviewed["verdict"], "request_changes", "{reviewed}");
    assert_eq!(reviewed["loosened"]["read_at"], "base", "{reviewed}");
    assert_eq!(
        reviewed["loosened"]["what"],
        json!(["review.block_on no longer holds on medium"]),
        "{reviewed}"
    );
    assert_eq!(reviewed["loosened"]["confirmed"], false);

    // The gate reads the same settings: the finding holds the item there.
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");
    assert!(
        gate.to_string().contains("The title is not trimmed"),
        "{gate}"
    );
}

#[cfg(unix)]
#[test]
fn the_same_finding_blocks_nothing_where_medium_never_held() {
    // The rule under test is the BASE's, not a wider one: where the
    // project only ever held on critical, a medium finding passes.
    let mut project = started(&[(".devflow/devflow.yaml", &yaml(ONLY_CRITICAL))]);
    project.changed(&[]);
    project.evidence();
    let reviewed = project.reviewed(finding("medium"));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    assert!(reviewed["loosened"].is_null(), "{reviewed}");
}
