//! A reader's quote must be in the file. A finding whose evidence quotes
//! code HEAD does not have is shown, with why, and holds nothing; the same
//! finding quoting the code that is there holds the item.

mod common;

use common::item::{finding_on, findings_of, started, yaml};
use serde_json::json;

const CODE: &str = "fn rename(title: &str) -> String {\n    let kept = title.to_owned();\n    kept\n}\n\nfn trim(title: &str) -> &str {\n    title.trim()\n}\n";

#[cfg(unix)]
#[test]
fn a_quote_the_file_does_not_have_holds_nothing() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[("src/rename.rs", CODE)]);
    project.evidence();
    let invented = finding_on(
        "src/rename.rs",
        2,
        json!({ "evidence": "`let kept = title.to_uppercase();` keeps the spaces" }),
    );
    let reviewed = project.reviewed(json!([invented]));
    assert_eq!(reviewed["verdict"], "approve", "{reviewed}");
    let kept = findings_of(&reviewed);
    let finding = &kept["findings"][0];
    assert_eq!(finding["quote"]["result"], "not_found", "{kept}");
    assert!(
        finding["quote"]["reason"]
            .as_str()
            .unwrap()
            .contains("is not in the file at HEAD"),
        "{kept}"
    );
}

#[cfg(unix)]
#[test]
fn the_same_finding_quoting_what_is_there_holds_the_item() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[("src/rename.rs", CODE)]);
    project.evidence();
    let quoted = finding_on(
        "src/rename.rs",
        2,
        json!({ "evidence": "`let kept = title.to_owned();` keeps the spaces" }),
    );
    let reviewed = project.reviewed(json!([quoted]));
    assert_eq!(reviewed["verdict"], "request_changes", "{reviewed}");
    assert_eq!(
        findings_of(&reviewed)["findings"][0]["quote"]["result"],
        "found"
    );
}
