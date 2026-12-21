//! A reader that put its finding a few lines off, quoting code that is in
//! the file once, sees the finding moved to where its quote is, and the
//! review says it moved it.

mod common;

use common::item::{finding_on, findings_of, started, yaml};
use serde_json::json;

const CODE: &str = "fn rename(title: &str) -> String {\n    let kept = title.to_owned();\n    kept\n}\n\nfn trim(title: &str) -> &str {\n    title.trim()\n}\n";

#[cfg(unix)]
#[test]
fn the_finding_is_moved_to_its_quote_and_still_holds() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[("src/rename.rs", CODE)]);
    project.evidence();
    // Said on line 7, quoting line 2.
    let off = finding_on(
        "src/rename.rs",
        7,
        json!({ "evidence": "`let kept = title.to_owned();` keeps the spaces" }),
    );
    let reviewed = project.reviewed(json!([off]));
    assert_eq!(reviewed["verdict"], "request_changes", "{reviewed}");
    let kept = findings_of(&reviewed);
    let finding = &kept["findings"][0];
    assert_eq!(finding["line"], 2, "{kept}");
    assert_eq!(
        finding["quote"],
        json!({ "result": "moved", "line": 2, "from": 7 })
    );
    assert!(
        reviewed["findings"][0]
            .as_str()
            .unwrap()
            .contains("`src/rename.rs:2`"),
        "{reviewed}"
    );
}
