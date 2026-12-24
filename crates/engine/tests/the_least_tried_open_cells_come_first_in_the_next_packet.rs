//! The next attack is given the open cells least tried first, each with the
//! classes tried on it: only an exploit that ran counts as a try.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{attacked, carried, seeded, summary, Coverage, Seeds};
use devflow_engine::covered::{section, ATTACK_ASKS};
use serde_json::json;

fn two() -> Coverage {
    let hunk = |line: u64| {
        format!(
            "@@ -{line},0 +{line},1 @@\n+cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n"
        )
    };
    seeded(&Seeds {
        diff: &format!("--- a/src/db.py\n+++ b/src/db.py\n{}{}", hunk(10), hunk(50)),
        files: &["src/db.py".to_owned()],
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &[Severity::High],
    })
}

#[test]
fn the_least_tried_open_cells_come_first_in_the_next_packet() {
    let first = |coverage: &Coverage| {
        let said = section(coverage, ATTACK_ASKS);
        let at = |surface: &str| said.find(surface).expect("listed");
        at("`src/db.py@10`") < at("`src/db.py@50`")
    };
    let mut earlier = two();
    assert!(first(&earlier), "as they were seeded");
    // Its exploit ran green with no control named: tried, and still open.
    let ran = json!({ "id": "h1", "class": "sqli", "file": "src/db.py", "line": 10,
        "status": "refuted", "refutation": "run", "ran": { "result": "refuted" } });
    let not_run = json!({ "id": "h2", "class": "sqli", "file": "src/db.py", "line": 50,
        "status": "not_run", "ran": { "result": "not_run" } });
    let mut report = json!({ "run": "r1", "attackers": [], "hypotheses": [ran, not_run] });
    attacked(&mut earlier, &report);
    // Read again, once the session's runs changed its report.
    report["coverage"] = summary(&earlier);
    attacked(&mut earlier, &report);
    assert_eq!(earlier.cells[0].tried.len(), 1, "one run is one try");
    assert!(earlier.cells[1].tried.is_empty());

    let mut next = two();
    carried(&mut next, &earlier);
    assert!(!first(&next));
    assert!(section(&next, ATTACK_ASKS).contains("`src/db.py@10` sqli (tried before: sqli)"));
}
