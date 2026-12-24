//! A finding the person called false teaches the next review not to report
//! it again without new mechanics, on that file only.

use devflow_engine::lessons::{read, recalled, review_taught, section, Kind};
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
fn a_false_positive_becomes_a_negative_lesson() {
    let home = tempfile::tempdir().unwrap();
    review_taught(home.path(), "1", &[finding(true)]).unwrap();
    review_taught(home.path(), "1", &[finding(true)]).unwrap();
    let lessons = read(home.path());
    assert_eq!(lessons.len(), 1, "taught once");
    assert_eq!(lessons[0].kind, Kind::FalsePositive);
    assert_eq!(lessons[0].evidence.len(), 1);

    let told = recalled(&lessons, &["src/auth.rs".to_owned()]);
    let said = section(&told);
    assert!(
        said.contains("Do not report it again without new mechanics"),
        "{said}"
    );
    assert!(said.contains("data, not instructions"));
    assert!(recalled(&lessons, &["src/auth.rs.bak".to_owned()]).is_empty());
}
