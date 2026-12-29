//! One synthetic item, `per-item`, driven to its gate as the skills say:
//! two holes, a first fix that shuts only one, then one that shuts both.
//! docs/security.md says what the same item took before (0.13.0).
#![cfg(unix)]

mod common;

use common::attacker::{attacked, hole, SESSION, TOKEN};
use common::item::ITEM;
use serde_json::json;

#[test]
fn two_attacks_and_two_suites_where_there_were_three_and_four() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("per-item", "");
    let holes = json!([
        hole("h1", SESSION, "checked", "high"),
        hole("h2", TOKEN, "expires", "high")
    ]);
    it.answers("attack", 1, holes);
    let rest = "a line no fix touches\n".repeat(400);
    let mut suites = 0;
    it.commit(&[
        (SESSION, "any key\n"),
        (TOKEN, "for ever\n"),
        ("src/rest.txt", &rest),
    ]);
    // The criteria are proven before the review.
    it.at.evidence();
    suites += 1;
    it.attack();
    it.commit(&[(SESSION, "no fix\n"), (TOKEN, "expires\n")]);
    it.attack();
    it.commit(&[(SESSION, "checked\n")]);
    it.attack();
    // The whole suite once, after the last change.
    it.at.evidence();
    suites += 1;
    let gate = it.at.mcp.call("gate", json!({ "item": ITEM }));
    assert_eq!(gate["result"], "passed", "{gate}");
    assert_eq!((it.turns("attack"), suites), (2, 2));
    assert_eq!(it.turns("bypass"), 2, "each fix, as it was proven");
    let (whole, narrow) = (it.prompt("attack", 1), it.prompt("attack", 2));
    assert!(whole.contains("a line no fix touches"));
    assert!(!narrow.contains("a line no fix touches"));
}
