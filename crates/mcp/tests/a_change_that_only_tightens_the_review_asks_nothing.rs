//! Adding is never loosening. A change that makes the review hold on more,
//! adds to a reviewer's overlay or to what the threat model wants is read
//! as it stands, at once, and nobody is asked anything. Nor is a review
//! without an item ever held: it reads the person's own checkout, which
//! the range it reviews cannot change.

mod common;

use common::item::{finding, git, started, write, yaml, ITEM};
use serde_json::json;

const BASE: &str = "  block_on: [critical, high]\n";
const TIGHTER: &str = "  block_on: [critical, high, medium]\n";
const THREATS: &str = "## Wanted\n- account takeover\n";

#[cfg(unix)]
fn tightened() -> common::item::Started {
    let mut project = started(&[
        (".devflow/devflow.yaml", &yaml(BASE)),
        (".devflow/threat-model.md", THREATS),
        (
            ".devflow/reviewers/devflow-spec.overlay.md",
            "Titles are shown.\n",
        ),
    ]);
    project.changed(&[
        (".devflow/devflow.yaml", &yaml(TIGHTER)),
        (
            ".devflow/threat-model.md",
            "## Wanted\n- account takeover\n- tenant escape\n",
        ),
        (
            ".devflow/reviewers/devflow-spec.overlay.md",
            "Titles are shown.\nTitles are trimmed.\n",
        ),
    ]);
    project.evidence();
    project
}

#[cfg(unix)]
#[test]
fn a_tighter_block_on_holds_on_the_change_that_brings_it() {
    let mut project = tightened();
    let reviewed = project.reviewed(finding("medium"));
    assert_eq!(reviewed["verdict"], "request_changes", "{reviewed}");
    assert!(reviewed["loosened"].is_null(), "{reviewed}");
    // The overlay is read as the change has it.
    let run = reviewed["run"].as_str().unwrap();
    let persona = std::fs::read_to_string(project.root.join(format!(
        ".devflow/runs/{ITEM}/{run}/persona-devflow-spec.md"
    )))
    .unwrap();
    assert!(persona.contains("Titles are trimmed."), "{persona}");
}

#[cfg(unix)]
#[test]
fn a_clean_change_that_tightens_passes_the_gate_with_nothing_to_confirm() {
    let mut project = tightened();
    let reviewed = project.reviewed(json!([]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    let (ok, said) = project.devflow(&["config", "confirm", ITEM]);
    assert!(ok && said.contains("nothing to confirm"), "{said}");
}

#[cfg(unix)]
#[test]
fn a_review_without_an_item_is_never_held_for_what_its_range_loosens() {
    let mut project = started(&[(".devflow/devflow.yaml", &yaml(TIGHTER))]);
    let base = git(&project.root, &["rev-parse", "HEAD"]);
    write(&project.root, "src.txt", "renamed\n");
    write(
        &project.root,
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical]\n"),
    );
    git(&project.root, &["add", "-A"]);
    git(&project.root, &["commit", "-q", "-m", "rename"]);
    let head = git(&project.root, &["rev-parse", "HEAD"]);

    // No item: a range, read with the checkout's settings as they stand.
    let review = project
        .mcp
        .call("review", json!({ "base": base, "head": head }));
    assert!(review["loosened"].is_null(), "{review}");
    assert_eq!(
        review["pending"].as_array().map(Vec::len),
        Some(3),
        "{review}"
    );
}
