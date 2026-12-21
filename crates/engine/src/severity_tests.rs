use super::*;

fn shown(class: &str, severity: &str) -> Value {
    let mut one = json!({ "class": class, "severity": severity });
    floored(&mut one);
    one
}

#[test]
fn each_class_has_its_floor() {
    for (class, floor) in FLOORS {
        assert_eq!(floor_for(class), Some(floor), "{class}");
        assert_eq!(shown(class, "info")["severity"], floor.word(), "{class}");
    }
    // Said in other words, the family's floor stands.
    assert_eq!(floor_for("sql-injection"), Some(Severity::High));
    assert_eq!(floor_for("rce"), Some(Severity::Critical));
    assert_eq!(floor_for("path-traversal"), Some(Severity::High));
    assert_eq!(floor_for("xss"), None);
    assert_eq!(floor_for(""), None);
}

#[test]
fn a_confirmed_sqli_rated_medium_is_raised_to_high_and_says_why() {
    let one = shown("sqli", "medium");
    assert_eq!(one["severity"], "high");
    assert_eq!(
        one["raised"],
        json!({ "from": "medium", "why": "raised to high: sqli floor" })
    );
}

#[test]
fn a_floor_never_lowers_a_severity() {
    let one = shown("sqli", "critical");
    assert_eq!(one["severity"], "critical");
    assert!(one.get("raised").is_none());
    assert!(shown("traversal", "high").get("raised").is_none());
    assert_eq!(shown("xss", "low")["severity"], "low");
}
