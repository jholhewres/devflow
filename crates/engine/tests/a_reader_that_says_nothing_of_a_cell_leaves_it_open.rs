//! A cell its reader did not speak of stays open, as does one it spoke of
//! by an id the packet did not list, which is dropped and said.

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

#[test]
fn a_reader_that_says_nothing_of_a_cell_leaves_it_open() {
    assert_eq!(after(|_| json!({ "findings": [] })), State::Open);
    let of_another = json!([{ "cell": "abcabcabcabc", "outcome": "no_issue_found",
        "evidence": "src/db.py:2 `id = int(id)`" }]);
    assert_eq!(after(|_| json!({ "coverage": of_another })), State::Open);
    let said = said_in(&json!({ "coverage": of_another }), &query().cells, &text_at);
    assert_eq!(said.dropped, ["it names a cell the packet did not list"]);
    // One that asks for more is no answer either.
    let unsure = |id: &str| {
        json!({ "coverage": [
            { "cell": id, "outcome": "no_issue_found", "evidence": "src/db.py:2 `id = int(id)`" },
            { "cell": id, "outcome": "needs_follow_up", "evidence": "" },
        ] })
    };
    assert_eq!(after(unsure), State::Open);
}
