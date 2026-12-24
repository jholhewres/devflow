//! A changed hunk with an added line that builds a query is a cell of its
//! own, at the hunk, asked for `sqli`.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{seeded, Seeds, Source, State};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

#[test]
fn a_hunk_that_builds_a_query_seeds_an_sqli_cell() {
    let diff = "--- a/src/db.py\n+++ b/src/db.py\n@@ -1,1 +1,1 @@\n-a = 1\n+a = 2\n@@ -10,2 +10,3 @@\n def find(id):\n+    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n     return 1\n";
    let files = ["src/db.py".to_owned()];
    let cells = seeded(&Seeds {
        diff,
        files: &files,
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &BLOCK_ON,
    })
    .cells;
    assert_eq!(cells.len(), 1, "{cells:#?}");
    let cell = &cells[0];
    assert_eq!(cell.surface, "src/db.py@10");
    assert_eq!(cell.lines, Some((10, 12)));
    assert_eq!(cell.class, "sqli");
    assert_eq!(cell.source, Source::Diff);
    assert_eq!(cell.state, State::Open);
    assert!(cell.mandatory);
    assert_eq!(cell.id.len(), 12);
}
