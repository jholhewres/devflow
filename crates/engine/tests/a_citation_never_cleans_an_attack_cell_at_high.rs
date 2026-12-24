//! A reader's quote cleans a cell only a review owes. One an attack owes,
//! of a class that can reach `high`, is cleaned by a run alone.

use serde_json::json;

use devflow_engine::config::Severity;
use devflow_engine::coverage::{seeded, Coverage, Seeds, State};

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

#[test]
fn a_citation_never_cleans_an_attack_cell_at_high() {
    let quote = json!({ "result": "found", "line": 11 });
    let mut cell = query().cells.remove(0);
    assert!(!cell.cited("src/db.py", &quote, true));
    assert_eq!(cell.state, State::Open);

    // Outside the surface, or not at HEAD.
    assert!(!cell.cited(
        "src/db.py",
        &json!({ "result": "found", "line": 90 }),
        false
    ));
    assert!(!cell.cited("src/db.py", &json!({ "result": "not_found" }), false));
    assert_eq!(cell.state, State::Open);

    assert!(cell.cited("src/db.py", &quote, false));
    assert_eq!(cell.state, State::Clean);
    assert_eq!(cell.evidence.as_deref(), Some("src/db.py:11"));
}
