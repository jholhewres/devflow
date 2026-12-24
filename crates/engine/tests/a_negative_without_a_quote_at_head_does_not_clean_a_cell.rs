//! "No issue found" cleans a cell only with a line of its surface quoted as
//! it is at HEAD.

use devflow_engine::config::{Severity, Verify};
use devflow_engine::coverage::{reviewed, seeded, Coverage, Seeds, State};
use devflow_engine::covered::said_in;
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

/// The cell's state after a review whose reader answered `answer`, on a
/// project that attacks nothing.
fn after(answer: impl Fn(&str) -> Value) -> State {
    let mut coverage = query();
    let answer = answer(&coverage.cells[0].id);
    coverage.said = vec![said_in(&answer, &coverage.cells, &text_at)];
    reviewed(&mut coverage, &[], (&BLOCK_ON, Verify::Off), false);
    coverage.cells[0].state
}

fn negative(evidence: &str) -> State {
    after(
        |id| json!({ "coverage": [{ "cell": id, "outcome": "no_issue_found", "evidence": evidence }] }),
    )
}

#[test]
fn a_negative_without_a_quote_at_head_does_not_clean_a_cell() {
    assert_eq!(negative("src/db.py:2 `id = int(id)`"), State::Clean);
    assert_eq!(negative("the id is parsed as an integer"), State::Open);
    assert_eq!(negative("src/db.py:2"), State::Open);
    assert_eq!(negative("src/db.py:2 `id = uuid.UUID(id)`"), State::Open);
    assert_eq!(negative("src/other.py:2 `id = int(id)`"), State::Open);
}
