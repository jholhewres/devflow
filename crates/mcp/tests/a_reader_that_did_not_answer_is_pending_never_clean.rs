//! A review is never a pass on what was not read. A persona whose reader
//! has not answered is `pending`, and the review has no verdict while it
//! is; an answer that does not follow the findings schema is refused, the
//! persona still pending, never read as "no findings"; and the gate holds
//! the item until every persona answered.

mod common;

use common::item::{git, started, yaml, ITEM};
use serde_json::{json, Value};

fn report(review: &Value, head: &str, persona: &str) -> Value {
    json!({
        "version": 1, "card": ITEM, "base": review["base"], "head": head,
        "reviewers": [{ "agent": "session", "persona": persona }],
        "verdict": "approve", "findings": [],
        "done_well": ["small"], "verification": { "tests": "read", "evidence": "green" },
    })
}

#[cfg(unix)]
#[test]
fn a_persona_that_did_not_answer_or_answered_wrong_keeps_the_review_open() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let review = project.mcp.call("review", json!({ "item": ITEM }));
    let run = review["run"].as_str().unwrap().to_owned();
    let head = git(&project.root, &["rev-parse", "HEAD"]);

    // Two of three answered.
    let partial = project.mcp.call(
        "review",
        json!({ "item": ITEM, "run": run, "reports": [
            report(&review, &head, "devflow-spec"), report(&review, &head, "devflow-standards"),
        ] }),
    );
    assert_eq!(partial["pending"], json!(["devflow-security"]), "{partial}");
    assert!(partial["verdict"].is_null(), "{partial}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");

    // An answer that breaks the schema is refused: still pending.
    let mut broken = report(&review, &head, "devflow-security");
    broken["findings"] = json!([{ "file": "src.txt" }]);
    let refused = project.mcp.refused(
        "review",
        json!({ "item": ITEM, "run": run, "reports": [broken] }),
    );
    assert!(refused.contains("findings schema"), "{refused}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "failed", "{gate}");

    // The last one answered: now the review closes.
    let done = project.mcp.call(
        "review",
        json!({ "item": ITEM, "run": run, "reports": [report(&review, &head, "devflow-security")] }),
    );
    assert_eq!(done["verdict"], "approve", "{done}");
    let gate = project.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
}
