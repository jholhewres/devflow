//! A change that reaches no sink, of an item that crosses no boundary, has
//! no cell.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{seeded, Seeds};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

#[test]
fn a_hunk_with_no_sink_seeds_no_cell() {
    let diff = "--- a/src/sum.py\n+++ b/src/sum.py\n@@ -1,1 +1,2 @@\n a = 1\n+total = a + 2\n";
    let files = ["src/sum.py".to_owned()];
    let coverage = seeded(&Seeds {
        diff,
        files: &files,
        boundary: false,
        threat_model: Some(
            "# Threat model\n\n## Trust boundaries\n\n- src/other.py takes a request\n",
        ),
        actors: &["admin".to_owned()],
        block_on: &BLOCK_ON,
    });
    assert!(coverage.cells.is_empty(), "{coverage:#?}");
    assert_eq!(coverage.left_out, 0);
}
