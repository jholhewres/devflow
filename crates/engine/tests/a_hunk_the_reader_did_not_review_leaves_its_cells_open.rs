//! What a reader says it did not read it cannot clean: a hunk named in
//! `not_reviewed` leaves its cells open.

use devflow_engine::config::{Severity, Verify};
use devflow_engine::coverage::{reviewed, seeded, Coverage, Seeds, State};
use devflow_engine::covered::{not_reviewed, said_in};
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
fn a_hunk_the_reader_did_not_review_leaves_its_cells_open() {
    let clean = |unread: Value| {
        after(|id| {
            json!({ "not_reviewed": unread, "coverage": [{ "cell": id,
                "outcome": "no_issue_found", "evidence": "src/db.py:2 `id = int(id)`" }] })
        })
    };
    assert_eq!(clean(json!(["src/db.py: too long"])), State::Open);
    assert_eq!(clean(json!(["src/db.py:3-9 generated"])), State::Open);
    assert_eq!(
        clean(json!(["src/db.py:40-90", "src/other.py"])),
        State::Clean
    );

    let mut coverage = query();
    let answer = json!({ "not_reviewed": ["src/db.py:3-9 generated", "/etc/passwd", "nothing"] });
    coverage.said = vec![said_in(&answer, &coverage.cells, &text_at)];
    assert_eq!(not_reviewed(&coverage), ["src/db.py:3-9"]);
}
