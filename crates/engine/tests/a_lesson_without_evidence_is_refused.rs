//! A lesson stands on evidence and is held to its shape; an attack teaches
//! only what its sandbox confirmed.

use devflow_engine::lessons::{lesson, of_attack, Cue, Kind, MOST_ACTION};
use serde_json::json;

#[test]
fn a_lesson_without_evidence_is_refused() {
    let cue = Cue {
        class: "authz".to_owned(),
        cause: String::new(),
        files: "src/**".to_owned(),
    };
    let shown = ["attack/1/20261201T000000Z/h1".to_owned()];
    let of = |action: &str, evidence: &[String]| lesson(Kind::Hole, cue.clone(), action, evidence);
    assert!(of("Check the owner.", &[]).is_err());
    assert!(of("Check the owner.", &[" ".to_owned()]).is_err());
    assert!(of("", &shown).is_err());
    assert!(of(&"a".repeat(MOST_ACTION + 1), &shown).is_err());
    assert!(of("Check the owner.", &shown).is_ok());

    let hole = |id: &str, more: serde_json::Value| {
        let mut one = json!({ "id": id, "class": "authz", "file": "src/orders.rs",
            "root": "find_order", "status": "confirmed", "verified": { "by": "sandbox" } });
        for (key, value) in more.as_object().unwrap() {
            one[key] = value.clone();
        }
        one
    };
    let report = json!({ "hypotheses": [
        hole("h1", json!({})),
        hole("h2", json!({ "from": "attack" })),
        hole("b1", json!({ "bypass_of": "h1" })),
        hole("h3", json!({ "status": "tried" })),
        hole("h4", json!({ "verified": { "by": "session" } })),
        hole("h5", json!({ "file": "../out.rs" })),
    ] });
    let taught = of_attack("1", "20261201T000000Z", &report);
    let kinds: Vec<Kind> = taught.iter().map(|one| one.kind).collect();
    assert_eq!(kinds, [Kind::Hole, Kind::Missed, Kind::Bypass]);
    assert!(taught.iter().all(|one| one.evidence.len() == 1));
}
