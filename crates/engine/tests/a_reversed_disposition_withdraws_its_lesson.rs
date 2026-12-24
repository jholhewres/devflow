//! A person who takes a false positive back, or a run that no longer shows a
//! hole, withdraws the evidence; a lesson with none left is told no more.

use devflow_engine::lessons::{attack_taught, read, recalled, review_taught};
use serde_json::json;

/// A finding as findings.json keeps it, called false by the person or not.
fn finding(false_positive: bool) -> serde_json::Value {
    let mut one = json!({ "file": "src/auth.rs", "axis": "security", "title": "The cookie is not signed",
        "class": "authn", "persona": "devflow-security", "severity": "high" });
    if false_positive {
        one["false_positive"] = json!(true);
    }
    one
}

#[test]
fn a_reversed_disposition_withdraws_its_lesson() {
    let home = tempfile::tempdir().unwrap();
    let files = ["src/auth.rs".to_owned()];
    let standing = || recalled(&read(home.path()), &files).len();

    review_taught(home.path(), "1", &[finding(true)]).unwrap();
    review_taught(home.path(), "2", &[finding(true)]).unwrap();
    review_taught(home.path(), "1", &[finding(false)]).unwrap();
    assert_eq!(standing(), 1, "item 2 still shows it");
    review_taught(home.path(), "2", &[finding(false)]).unwrap();
    assert_eq!(standing(), 0);
    assert!(read(home.path())[0].retired);
    review_taught(home.path(), "2", &[finding(true)]).unwrap();
    assert_eq!(standing(), 1, "and it stands again");
    review_taught(home.path(), "2", &[finding(false)]).unwrap();

    let report = |status: &str| {
        json!({ "hypotheses": [{ "id": "h1", "class": "authn", "file": "src/auth.rs",
            "status": status, "verified": { "by": "sandbox" } }] })
    };
    attack_taught(home.path(), "3", "20261201T000000Z", &report("confirmed")).unwrap();
    assert_eq!(standing(), 1);
    attack_taught(home.path(), "3", "20261201T000000Z", &report("refuted")).unwrap();
    assert_eq!(standing(), 0);
}
