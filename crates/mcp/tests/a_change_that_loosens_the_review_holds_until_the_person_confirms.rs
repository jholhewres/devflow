//! A change that loosens devflow's own review is held at the gate, with
//! everything else green, until the person confirms it on a terminal:
//! `devflow config confirm <item>`. No tool confirms for them, and neither
//! does the command where there is no terminal.

mod common;

use common::item::{started, yaml, ITEM};
use serde_json::{json, Value};

#[cfg(unix)]
#[test]
fn the_gate_holds_a_green_item_whose_change_loosens_the_review() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[(".devflow/devflow.yaml", &yaml("  block_on: [critical]\n"))]);
    project.evidence();
    let reviewed = project.reviewed(json!([]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");

    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(held["result"], "failed", "{held}");
    let said = held.to_string();
    assert!(
        said.contains(
            "the change loosens devflow's review (review.block_on no longer holds on high)"
        ),
        "{said}"
    );
    assert!(said.contains("devflow config confirm 1"), "{said}");
    assert!(project
        .mcp
        .refused("finish", json!({ "item": ITEM }))
        .contains("loosens devflow's review"));

    // With no terminal the command confirms nothing.
    let (ok, said) = project.devflow(&["config", "confirm", ITEM]);
    assert!(!ok && said.contains("on a terminal"), "{said}");
    assert!(
        said.contains("review.block_on no longer holds on high"),
        "{said}"
    );
    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(held["result"], "failed", "{held}");

    // The person's no leaves it held; their yes lets the gate pass.
    let Some(said) = project.confirm_on_a_terminal("n") else {
        return;
    };
    assert!(said.contains("Not confirmed"), "{said}");
    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(held["result"], "failed", "{held}");

    let said = project.confirm_on_a_terminal("y").unwrap();
    assert!(said.contains("Confirmed for these settings"), "{said}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    let finished = project
        .mcp
        .call("finish", json!({ "item": ITEM, "note": "Renamed." }));
    assert_eq!(finished["state"], "done", "{finished}");

    // Who said yes, and when, is kept outside the checkout.
    let kept: Value = serde_json::from_str(
        &std::fs::read_to_string(project.home.path().join("config/devflow/consent.json")).unwrap(),
    )
    .unwrap();
    let given = kept["given"].to_string();
    assert!(
        given.contains("1's change may loosen the review") && given.contains("by Test"),
        "{kept}"
    );
    assert!(!project.root.join(".devflow/consent.json").exists());
}

/// The settings an item is held to are of the commit kept outside when it
/// started: one said in the checkout, from before devflow, is not taken.
#[test]
fn a_start_moved_back_in_the_checkout_loosens_nothing() {
    let mut project = started(&[]);
    let own = project.root.join(".devflow/runs/1/start.json");
    let before = std::fs::read_to_string(&own).unwrap();
    std::fs::remove_file(&own).unwrap();
    std::fs::remove_file(project.copies().join("start.json")).unwrap();
    project.changed(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.mcp.call("start", json!({ "item": ITEM }));
    project.changed(&[(".devflow/devflow.yaml", &yaml("  block_on: [critical]\n"))]);
    let held = |project: &mut common::item::Started| {
        project.mcp.call("gate", json!({ "item": ITEM }))["missing"].to_string()
    };
    assert!(held(&mut project).contains("loosens devflow's review"));
    std::fs::write(&own, before).unwrap();
    let said = held(&mut project);
    assert!(said.contains("loosens devflow's review"), "{said}");
}
