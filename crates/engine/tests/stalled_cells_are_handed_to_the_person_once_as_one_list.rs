//! A risky spot two attacks left open is stalled: no later attack is given
//! it, and the gate hands every such spot to the person in one line.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{attacked, carried, holds, seeded, Coverage, Seeds, State};
use devflow_engine::covered::{section, ATTACK_ASKS};
use serde_json::json;

fn seeds() -> Coverage {
    let hunk = |line: u64| {
        format!(
            "@@ -{line},0 +{line},1 @@\n+cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n"
        )
    };
    let mut cells = seeded(&Seeds {
        diff: &format!("--- a/src/db.py\n+++ b/src/db.py\n{}{}", hunk(10), hunk(50)),
        files: &["src/db.py".to_owned()],
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &[Severity::High],
    });
    cells.attacked = true;
    cells
}

/// The cells after an attack that showed nothing of them.
fn after(earlier: Option<&Coverage>, run: &str) -> Coverage {
    let mut cells = seeds();
    if let Some(earlier) = earlier {
        carried(&mut cells, earlier);
    }
    attacked(
        &mut cells,
        &json!({ "run": run, "attackers": [{ "found": 1 }], "hypotheses": [] }),
    );
    cells
}

#[test]
fn stalled_cells_are_handed_to_the_person_once_as_one_list() {
    let first = after(None, "r1");
    assert!(first.cells.iter().all(|cell| cell.state == State::Open));
    let lines = holds(&first, "7");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("run the attack stage again"), "{lines:?}");

    let second = after(Some(&first), "r2");
    assert!(second.cells.iter().all(|cell| cell.state == State::Stalled));
    let lines = holds(&second, "7");
    assert_eq!(lines.len(), 1, "one list: {lines:?}");
    for cell in &second.cells {
        assert!(lines[0].contains(&cell.id), "{lines:?}");
    }
    assert!(lines[0].contains("hand the person this list once"));

    // The third attack is not given them, and they stay the person's.
    let mut third = seeds();
    carried(&mut third, &second);
    assert_eq!(section(&third, ATTACK_ASKS), "");
    let third = after(Some(&second), "r3");
    assert_eq!(third.cells, second.cells);

    // Shown shut since, one leaves the list.
    let mut shown = second;
    let shut = json!({ "id": "h1", "class": "sqli", "file": "src/db.py", "line": 10,
        "status": "refuted", "refutation": "control", "control": "src/db.py:9",
        "ran": { "result": "refuted" } });
    attacked(
        &mut shown,
        &json!({ "run": "r4", "attackers": [], "hypotheses": [shut] }),
    );
    assert_eq!(shown.cells[0].state, State::Clean);
    assert!(!holds(&shown, "7")[0].contains(&shown.cells[0].id));
}
