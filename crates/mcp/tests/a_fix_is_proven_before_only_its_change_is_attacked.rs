//! After its first attack an item is attacked by its changes: the fixes are
//! proven first, all of them together, and the attacker then reads only
//! what no attack read. A fix that does not hold asks no attacker.
#![cfg(unix)]

mod common;

use common::attacker::{attacked, hole, SESSION, TOKEN};
use common::item::ITEM;
use serde_json::json;

#[test]
fn two_holes_fixed_together_take_one_more_attack_of_that_change_only() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("per-item", "");
    it.answers(
        "attack",
        1,
        json!([
            hole("h1", SESSION, "checked", "high"),
            hole("h2", TOKEN, "expires", "high")
        ]),
    );
    it.commit(&[
        (SESSION, "any key\n"),
        (TOKEN, "for ever\n"),
        ("src/label.txt", "a label nobody attacks twice\n"),
    ]);
    let first = it.attack();
    assert_eq!(first["counts"]["confirmed"], 2, "{first}");
    assert_eq!(it.gate()["result"], "failed");

    // One of the two fixed: nobody is asked to attack.
    it.commit(&[(SESSION, "checked\n")]);
    let half = it.attack();
    assert!(
        half["next"]
            .as_str()
            .unwrap()
            .contains("No attacker read the change"),
        "{half}"
    );
    assert_eq!(it.turns("attack"), 1);
    // The whole suite between rounds is said to be early, never refused.
    let early = it.at.evidence();
    assert!(
        early["early"].as_str().unwrap().contains("holes to prove"),
        "{early}"
    );
    assert_eq!(it.gate()["result"], "failed");

    it.commit(&[(TOKEN, "expires\n")]);
    let second = it.attack();
    assert_eq!(it.turns("attack"), 2, "{second}");
    assert_eq!(second["since"]["run"], first["run"], "{second}");
    assert_eq!(second["since"]["files"], json!([SESSION, TOKEN]));
    assert!(second["proven_first"]["proofs"].is_array(), "{second}");
    let prompt = it.prompt("attack", 2);
    assert!(
        prompt.contains("## Only what changed since run"),
        "{prompt}"
    );
    assert!(!prompt.contains("a label nobody attacks twice"), "{prompt}");
    assert!(it.at.evidence()["early"].is_null());
    let passed = it.gate();
    assert_eq!(passed["result"], "passed", "{passed}");

    // Nothing changed: nobody is asked, but by name.
    let refused = it.at.mcp.refused("attack", json!({ "item": ITEM }));
    assert!(refused.contains("Nothing changed since run"), "{refused}");
    assert_eq!(it.turns("attack"), 2);
    it.at
        .mcp
        .call("attack", json!({ "item": ITEM, "whole": true }));
    assert!(it
        .prompt("attack", 3)
        .contains("a label nobody attacks twice"));
}

/// With `sensitive`, a proven fix that would not have been attacked on its
/// own takes no attacker at all.
#[test]
fn a_small_fix_proven_shut_asks_sensitive_for_no_other_attack() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("sensitive", "");
    let label = "src/label.txt";
    it.answers("attack", 1, json!([hole("h1", label, "escaped", "high")]));
    it.commit(&[(SESSION, "a key\n"), (label, "raw\n")]);
    it.attack();
    it.commit(&[(label, "escaped\n")]);
    let proven = it.attack();
    assert!(
        proven["next"].as_str().unwrap().contains("are proven"),
        "{proven}"
    );
    assert_eq!(it.turns("attack"), 1);
    assert_eq!(it.turns("bypass"), 1, "its fix was attacked");
    let passed = it.gate();
    assert_eq!(passed["result"], "passed", "{passed}");
}

/// A way past the fix stops the call as an open hole does.
#[test]
fn a_way_past_the_fix_stops_before_the_attack() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("per-item", "");
    it.answers("attack", 1, json!([hole("h1", SESSION, "checked", "high")]));
    let mut past = hole("b1", SESSION, "lowercase", "high");
    past["bypass_of"] = json!("h1");
    it.answers("bypass", 1, json!([past]));
    it.commit(&[(SESSION, "any key\n")]);
    it.attack();
    it.commit(&[(SESSION, "checked\n")]);
    let stopped = it.attack();
    assert!(stopped["bypasses"].is_object(), "{stopped}");
    assert_eq!(it.turns("attack"), 1, "{stopped}");
    it.commit(&[(SESSION, "checked lowercase\n")]);
    it.attack();
    assert_eq!(it.turns("attack"), 2);
    let passed = it.gate();
    assert_eq!(passed["result"], "passed", "{passed}");
}

/// A hole proven shut and opened again after a clean attack holds the item:
/// proving its old run once more shows it red, and hides it from nobody.
#[test]
fn a_hole_opened_again_holds_though_its_old_run_is_proven_again() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("sensitive", "");
    let label = "src/label.txt";
    it.answers("attack", 1, json!([hole("h1", label, "escaped", "high")]));
    it.commit(&[(SESSION, "a key\n"), (label, "raw\n")]);
    let first = it.attack()["run"].clone();
    it.commit(&[(label, "escaped\n")]);
    it.attack();
    // Called again, what the fix changed is attacked too, then all of it
    // once more: clean, and the hole is proven at that very HEAD.
    it.attack();
    let whole = json!({ "item": ITEM, "whole": true });
    let last = it.at.mcp.call("attack", whole);
    assert_eq!(last["verdict"], "approve", "{last}");
    assert_eq!(it.turns("attack"), 3);
    assert_eq!(it.gate()["result"], "passed");

    it.commit(&[(label, "raw again\n")]);
    let held = it.gate();
    assert!(held["missing"].to_string().contains("no proof"), "{held}");
    let prove = json!({ "item": ITEM, "run": first, "prove": true });
    it.at.mcp.call("attack", prove);
    let held = it.gate();
    assert_eq!(held["result"], "failed", "{held}");
    assert!(held["missing"].to_string().contains("no proof"), "{held}");

    // Fixed once more, the attack proves it in a run that holds it, and asks
    // nobody.
    it.commit(&[(label, "escaped once more\n")]);
    let proven = it.attack();
    assert!(
        proven["next"].as_str().unwrap().contains("are proven"),
        "{proven}"
    );
    assert_eq!(it.turns("attack"), 3, "{proven}");
    let passed = it.gate();
    assert_eq!(passed["result"], "passed", "{passed}");
}
