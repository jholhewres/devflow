//! A change with more risky spots than the caps keeps the caps' worth and
//! says how many it left out.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{line, seeded, summary, Seeds, MOST_MANDATORY};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

#[test]
fn the_frontier_stops_at_its_cap_and_says_so() {
    let mut diff = String::from("--- a/src/db.py\n+++ b/src/db.py\n");
    for at in 0..MOST_MANDATORY + 5 {
        let start = at * 20 + 1;
        diff.push_str(&format!(
            "@@ -{start},0 +{start},1 @@\n+cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n"
        ));
    }
    let files = ["src/db.py".to_owned()];
    let coverage = seeded(&Seeds {
        diff: &diff,
        files: &files,
        boundary: false,
        threat_model: None,
        actors: &[],
        block_on: &BLOCK_ON,
    });
    assert_eq!(coverage.cells.len(), MOST_MANDATORY);
    assert_eq!(coverage.left_out, 5);
    assert_eq!(line(&coverage), "60 cells: 60 open, 5 more past the cap");
    assert_eq!(summary(&coverage)["open_mandatory"], 60);
}
