//! Where the commit an item began at has no devflow.yaml, devflow is being
//! switched on by this very change: there is no earlier review to loosen,
//! so nothing is held and nobody is asked, however loose the first
//! settings are.

mod common;

use common::item::{started_with, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn the_change_that_brings_devflow_yaml_is_not_held_for_it() {
    let loose = yaml("  block_on: [critical]\n");
    let mut project = started_with(&[], &[(".devflow/devflow.yaml", &loose)]);
    // devflow.yaml, an overlay and a threat model all arrive with the item.
    project.changed(&[
        (".devflow/reviewers/devflow-spec.overlay.md", "Titles.\n"),
        (".devflow/threat-model.md", "## Not wanted\n- everything\n"),
    ]);
    project.evidence();
    let reviewed = project.reviewed(json!([]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    assert!(reviewed["loosened"].is_null(), "{reviewed}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    let (ok, said) = project.devflow(&["config", "confirm", ITEM]);
    assert!(ok && said.contains("nothing to confirm"), "{said}");
}
