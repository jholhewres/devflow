use super::*;

#[test]
fn a_value_is_json_when_it_reads_as_json() {
    assert_eq!(value_of("true"), Value::Bool(true));
    assert_eq!(value_of("[\"high\"]"), serde_json::json!(["high"]));
    assert_eq!(value_of("enforce"), Value::String("enforce".to_owned()));
}

#[test]
fn only_switching_on_and_enforce_are_the_persons_switches() {
    assert_eq!(ask_of("enabled", &Value::Bool(true)), Some(Ask::Enable));
    assert_eq!(ask_of("enabled", &Value::Bool(false)), None);
    assert_eq!(
        ask_of("decisions.mode", &value_of("enforce")),
        Some(Ask::Enforce)
    );
    assert_eq!(ask_of("decisions.mode", &value_of("shadow")), None);
}

#[test]
fn without_a_terminal_nothing_is_written() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("devflow.yaml"), "version: 2\n").expect("yaml");
    let consent = Consent::at(&dir.path().join(".consent"));
    // `cargo test` gives the tests no terminal on stdin.
    if std::io::stdin().is_terminal() {
        return;
    }
    let refused = setting(
        dir.path(),
        "enabled",
        &Value::Bool(true),
        &consent,
        Yes::Person,
    );
    assert!(refused.is_err());
    assert!(!consent.made(dir.path(), Ask::Enable));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("devflow.yaml")).expect("read"),
        "version: 2\n"
    );
}

#[test]
fn a_target_new_to_this_machine_is_named_before_the_yes() {
    let kept = vec!["http://localhost:8080/".to_owned()];
    let after = vec![
        "http://localhost:8080".to_owned(),
        "http://api:8000".to_owned(),
    ];
    assert_eq!(super::unconfirmed(&after, &kept), ["http://api:8000"]);
    assert!(super::unconfirmed(&kept, &after).is_empty());
    assert_eq!(super::unconfirmed(&kept, &[]), kept);
}

#[test]
fn what_only_the_person_decides_is_told_apart_from_a_field() {
    assert_eq!(
        super::kind_of("enabled", &Value::Bool(true)),
        super::Kind::Switch(Ask::Enable)
    );
    assert_eq!(
        super::kind_of("security.targets", &serde_json::json!([])),
        super::Kind::Targets
    );
    assert_eq!(
        super::kind_of("security", &serde_json::json!({})),
        super::Kind::Targets
    );
    assert_eq!(
        super::kind_of("review.attack", &value_of("sensitive")),
        super::Kind::Field
    );
}

#[test]
fn a_name_never_pinned_or_now_elsewhere_is_shown_and_pinned_again() {
    use std::net::IpAddr;
    let ip = |text: &str| -> Vec<IpAddr> { vec![text.parse().expect("ip")] };
    let after = [
        "http://localhost:8080".to_owned(),
        "http://api:8000".to_owned(),
        "http://db:5432".to_owned(),
        "http://127.0.0.1:9000".to_owned(),
    ];
    // All confirmed; `db` before its addresses were kept.
    let pins = Pins::from([
        ("http://localhost:8080".to_owned(), ip("127.0.0.1")),
        ("http://api:8000".to_owned(), ip("172.18.0.3")),
    ]);
    let found = Pins::from([
        ("http://localhost:8080".to_owned(), ip("127.0.0.1")),
        ("http://api:8000".to_owned(), ip("172.18.0.9")),
        ("http://db:5432".to_owned(), ip("172.18.0.5")),
    ]);
    let new = super::to_confirm(&after, &after, &pins, &found);
    assert_eq!(new, ["http://api:8000", "http://db:5432"]);
    assert_eq!(
        super::pins_after(&after, &new, &pins, &found),
        Pins::from([
            ("http://localhost:8080".to_owned(), ip("127.0.0.1")),
            ("http://api:8000".to_owned(), ip("172.18.0.9")),
            ("http://db:5432".to_owned(), ip("172.18.0.5")),
        ])
    );
    assert!(super::to_confirm(&after, &after, &found, &found).is_empty());
}
