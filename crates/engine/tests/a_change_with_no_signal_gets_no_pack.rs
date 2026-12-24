//! A change none of whose paths or words calls for a note is told nothing.

use devflow_engine::knowledge::{told, Change};

#[test]
fn a_change_with_no_signal_gets_no_pack() {
    let files = vec!["src/colors.py".to_owned()];
    let diff = "+++ b/src/colors.py\n@@ -1,1 +1,1 @@\n-RED = 1\n+RED = 2  # one session\n";
    let change = Change {
        files: &files,
        diff,
        text_at: &|_| Some("RED = 2\n".to_owned()),
        context: Some("## Billing\nSignals: invoice\n- Is the amount ours?\n"),
        threat_model: Some("Anyone may read the colors."),
    };
    assert_eq!(told(&change), None);
}
