//! A cell closes on what devflow checked: an exploit that ran green beside
//! a control at HEAD, never an attacker's word, nor a green run alone. A
//! hole on its surface and class makes it vulnerable, and only there.

use devflow_engine::config::Verify;
use serde_json::{json, Value};

use devflow_engine::config::Severity;
use devflow_engine::coverage::{attacked, reviewed, seeded, Coverage, Seeds, State};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

fn query() -> Coverage {
    let files = ["src/db.py".to_owned()];
    seeded(&Seeds {
        diff: "--- a/src/db.py\n+++ b/src/db.py\n@@ -10,2 +10,3 @@\n def find(id):\n+    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n     return 1\n",
        files: &files,
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &BLOCK_ON,
    })
}

fn after(hypothesis: Value) -> State {
    let mut coverage = query();
    let report = json!({ "run": "r1", "attackers": [], "hypotheses": [hypothesis] });
    attacked(&mut coverage, &report);
    coverage.cells[0].state
}

#[test]
fn a_cell_is_clean_only_with_evidence_the_engine_checked() {
    let shut = json!({ "id": "h1", "class": "sqli", "file": "src/db.py", "line": 11,
        "status": "refuted", "refutation": "control", "control": "src/db.py:9",
        "ran": { "result": "refuted" } });
    assert_eq!(after(shut.clone()), State::Clean);

    // Read in the code, not run.
    let mut said = shut.clone();
    said["ran"] = Value::Null;
    assert_eq!(after(said), State::Open);
    // Green, and no control named.
    let mut alone = shut.clone();
    alone["refutation"] = json!("run");
    alone["control"] = json!("");
    assert_eq!(after(alone), State::Open);
    // Another class, another file, another hunk.
    for (key, other) in [
        ("class", json!("xss")),
        ("file", json!("src/other.py")),
        ("line", json!(90)),
    ] {
        let mut elsewhere = shut.clone();
        elsewhere[key] = other;
        assert_eq!(after(elsewhere), State::Open, "{key}");
    }

    let mut hole = shut;
    hole["status"] = json!("confirmed");
    assert_eq!(after(hole), State::Vulnerable);
}

#[test]
fn a_finding_closes_a_cell_only_when_it_blocks_with_its_quote_at_head() {
    let finding = json!({ "file": "src/db.py", "line": 11, "class": "sqli",
        "severity": "high", "quote": { "result": "found", "line": 11 } });
    let after = |one: &Value| {
        let mut coverage = query();
        reviewed(
            &mut coverage,
            std::slice::from_ref(one),
            (&BLOCK_ON, Verify::Off),
            false,
        );
        coverage.cells[0].state
    };
    assert_eq!(after(&finding), State::Vulnerable);
    let mut low = finding.clone();
    low["severity"] = json!("low");
    assert_eq!(after(&low), State::Open);
    let mut unquoted = finding;
    unquoted["quote"] = json!({ "result": "not_found" });
    assert_eq!(after(&unquoted), State::Open);
}

#[test]
fn an_attack_read_again_counts_its_round_once() {
    let mut coverage = query();
    let mut report = json!({ "run": "r1", "attackers": [], "hypotheses": [] });
    attacked(&mut coverage, &report);
    assert_eq!(coverage.cells[0].rounds, 1);
    report["coverage"] = devflow_engine::coverage::summary(&coverage);
    attacked(&mut coverage, &report);
    assert_eq!(coverage.cells[0].rounds, 1);
}

#[test]
fn a_reason_too_short_leaves_a_cell_open() {
    let mut coverage = query();
    let cell = &mut coverage.cells[0];
    assert!(!cell.not_applicable("not needed", "review"));
    assert_eq!(cell.state, State::Open);
    assert!(cell.not_applicable("the id is an integer the router parsed", "review"));
    assert_eq!(cell.state, State::NotApplicable);
}
