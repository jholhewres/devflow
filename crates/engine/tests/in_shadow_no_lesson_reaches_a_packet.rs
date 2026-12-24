//! In `shadow`, the default, a run names the lessons it would have told and
//! tells none; `off` does not even read them; `inject` tells at most eight.

use devflow_engine::config::{parse, Config, Lessons};
use devflow_engine::lessons::{review_taught, told, MOST_TOLD};
use serde_json::json;

#[test]
fn in_shadow_no_lesson_reaches_a_packet() {
    let home = tempfile::tempdir().unwrap();
    let findings: Vec<serde_json::Value> = (0..12)
        .map(|at| {
            json!({ "file": "src/auth.rs", "axis": "security", "title": format!("said {at}"),
                "false_positive": true })
        })
        .collect();
    review_taught(home.path(), "1", &findings).unwrap();
    let files = ["src/auth.rs".to_owned()];
    let of = |mode: Lessons| told(Some(home.path()), mode, &files);

    assert_eq!(Config::default().learns(), Lessons::Shadow);
    let (said, record) = of(Lessons::Shadow).expect("recalled");
    assert_eq!(said, "");
    assert_eq!(record["mode"], "shadow");
    assert_eq!(record["recalled"].as_array().map(Vec::len), Some(MOST_TOLD));
    assert_eq!(of(Lessons::Off), None);
    let (said, _) = of(Lessons::Inject).expect("told");
    assert_eq!(said.matches("\n- ").count(), MOST_TOLD);

    for (word, mode) in [("off", Lessons::Off), ("inject", Lessons::Inject)] {
        let mut config = parse(&format!("version: 1\nlessons: {word}\n")).expect(word);
        assert_eq!(config.learns(), mode);
        config = parse(&devflow_engine::render::render(&config)).expect("rendered");
        assert_eq!(config.learns(), mode);
    }
    assert!(parse("version: 1\nlessons: loud\n").is_err());
}
