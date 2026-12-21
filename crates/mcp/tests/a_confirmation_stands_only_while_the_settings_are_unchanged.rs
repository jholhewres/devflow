//! The person's yes is for the settings they were shown. A change that
//! loosens the review further after it is asked again; the first yes does
//! not carry over.

mod common;

use common::item::{git, started, write, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn loosening_again_after_the_yes_holds_the_gate_again() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high, medium]\n"),
    )]);
    project.changed(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.evidence();
    project.reviewed(json!([]));
    let Some(said) = project.confirm_on_a_terminal("y") else {
        return;
    };
    assert!(
        said.contains("review.block_on no longer holds on medium"),
        "{said}"
    );
    assert!(said.contains("Confirmed"), "{said}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    // Asked again with nothing changed, the yes still stands.
    let (ok, said) = project.devflow(&["config", "confirm", ITEM]);
    assert!(ok && said.contains("Already confirmed"), "{said}");

    // The settings move again, with no commit: the yes was not for these.
    write(
        &project.root,
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical]\n"),
    );
    let held = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(held["result"], "failed", "{held}");
    let said = held.to_string();
    assert!(
        said.contains(
            "review.block_on no longer holds on high; review.block_on no longer holds on medium"
        ),
        "{said}"
    );

    // Put back as confirmed, it stands again.
    git(
        &project.root,
        &["checkout", "-q", "--", ".devflow/devflow.yaml"],
    );
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert!(
        !gate.to_string().contains("loosens devflow's review"),
        "{gate}"
    );
}
