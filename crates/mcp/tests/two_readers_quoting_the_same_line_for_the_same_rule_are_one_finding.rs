//! Two readers that quote the same line of the same file for the same kind
//! of finding on one axis are one finding, whatever they titled it and
//! wherever they put it, before any consolidation judges.

mod common;

use common::item::{finding_on, findings_of, started, yaml};
use serde_json::json;

const CODE: &str = "fn rename(title: &str) -> String {\n    let kept = title.to_owned();\n    kept\n}\n\nfn trim(title: &str) -> &str {\n    title.trim()\n}\n";

#[cfg(unix)]
#[test]
fn one_quoted_line_is_one_finding_found_by_both() {
    let mut project = started(&[
        (".devflow/devflow.yaml", &yaml("  block_on: [critical, high]\n  reviewers:\n    - { agent: claude, persona: devflow-standards }\n    - { agent: codex, persona: devflow-standards }\n")),
    ]);
    project.changed(&[("src/rename.rs", CODE)]);
    project.evidence();
    let by = |line: u64, title: &str| {
        json!([finding_on(
            "src/rename.rs",
            line,
            json!({
                "axis": "standards", "persona": "devflow-standards", "kind": "rule",
                "severity": "medium", "title": title,
                "evidence": "`let kept = title.to_owned();` copies where a borrow does",
            }),
        )])
    };
    let reviewed = project.reviewed_by(&[by(2, "Needless clone"), by(3, "Allocates a String")]);
    let kept = findings_of(&reviewed);
    let list = kept["findings"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{kept}");
    assert_eq!(list[0]["agreement"], "2 of 2", "{kept}");

    // Another line is another finding.
    let mut project = started(&[
        (".devflow/devflow.yaml", &yaml("  block_on: [critical, high]\n  reviewers:\n    - { agent: claude, persona: devflow-standards }\n    - { agent: codex, persona: devflow-standards }\n")),
    ]);
    project.changed(&[("src/rename.rs", CODE)]);
    project.evidence();
    let other = json!([finding_on(
        "src/rename.rs",
        7,
        json!({
            "axis": "standards", "persona": "devflow-standards", "kind": "rule",
            "severity": "medium", "title": "Needless clone",
            "evidence": "`title.trim()` is fine but untested",
        }),
    )]);
    let reviewed = project.reviewed_by(&[by(2, "Needless clone"), other]);
    assert_eq!(
        findings_of(&reviewed)["findings"].as_array().unwrap().len(),
        2
    );
}
