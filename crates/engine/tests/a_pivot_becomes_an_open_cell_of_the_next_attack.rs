//! Where an attacker says to look next is a cell of the next attack: open,
//! never one that must be closed, and only for a file at HEAD.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{led, open_mandatory, seeded, Coverage, Seeds, Source, State};
use devflow_engine::covered::{said_in, section, ATTACK_ASKS};
use serde_json::{json, Value};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];
const CODE: &str = "def find(cursor, id):\n    id = int(id)\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";

/// The one cell of a change that builds a query.
fn query() -> Coverage {
    seeded(&Seeds {
        diff: "--- a/src/db.py\n+++ b/src/db.py\n@@ -1,1 +1,3 @@\n def find(cursor, id):\n+    id = int(id)\n+    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n",
        files: &["src/db.py".to_owned()],
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &BLOCK_ON,
    })
}

fn text_at(file: &str) -> Result<Option<String>, String> {
    Ok((file == "src/db.py").then(|| CODE.to_owned()))
}

#[test]
fn a_pivot_becomes_an_open_cell_of_the_next_attack() {
    let mut earlier = query();
    let answer: Value = json!({ "debrief": { "pivots": [
        { "surface": "src/db.py#find", "class": "authz", "why": "no owner is checked" },
        { "surface": "src/gone.py", "class": "authz", "why": "not at HEAD" },
    ] } });
    earlier.said = vec![said_in(&answer, &earlier.cells, &text_at)];
    let mut next = query();
    led(&mut next, &earlier);
    let leads: Vec<_> = next
        .cells
        .iter()
        .filter(|cell| cell.source == Source::Pivot)
        .collect();
    assert_eq!(leads.len(), 1, "{next:#?}");
    assert_eq!(leads[0].surface, "src/db.py#find");
    assert_eq!(leads[0].files, ["src/db.py"]);
    assert_eq!(leads[0].state, State::Open);
    assert!(!leads[0].mandatory);
    assert_eq!(open_mandatory(&next).len(), 1, "the query's alone");
    assert!(section(&next, ATTACK_ASKS).contains("`src/db.py#find` authz (a lead"));

    // Left open, it is a lead of the attack after too, once.
    let mut after = query();
    led(&mut after, &next);
    led(&mut after, &next);
    assert_eq!(after.cells.len(), 2);
}
