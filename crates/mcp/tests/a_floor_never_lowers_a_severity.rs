//! A class's floor only ever raises. A confirmed SQL injection a reader
//! rated critical stays critical; one refuted by its run is not raised.

mod common;

use common::item::{finding_on, findings_of, started, yaml, ITEM};
use serde_json::json;

#[cfg(unix)]
#[test]
fn a_critical_sqli_stays_critical_and_a_refuted_one_is_not_raised() {
    let mut project = started(&[(
        ".devflow/devflow.yaml",
        &yaml("  block_on: [critical, high]\n"),
    )]);
    project.changed(&[]);
    project.evidence();
    let security = |severity: &str, title: &str| {
        finding_on(
            "src.txt",
            1,
            json!({ "axis": "security", "persona": "devflow-security", "severity": severity,
                    "class": "sql-injection", "title": title }),
        )
    };
    let both = json!([
        security("critical", "The search is concatenated into SQL"),
        security("low", "The sort column is never checked against a list"),
    ]);
    let reviewed = project.reviewed_by(&[json!([]), json!([]), both]);
    let run = reviewed["run"].as_str().unwrap().to_owned();
    let kept = findings_of(&project.mcp.call(
        "review",
        json!({ "item": ITEM, "run": run, "verified": [
            { "finding": 0, "result": "confirmed", "evidence": "red", "test": "search_is_not_injectable" },
            { "finding": 1, "result": "refuted", "evidence": "green: the column is checked" },
        ] }),
    ));
    let severities: Vec<&str> = kept["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["severity"].as_str().unwrap())
        .collect();
    assert_eq!(severities, ["critical", "low"], "{kept}");
    assert!(kept["findings"][0].get("raised").is_none(), "{kept}");
    assert!(kept["findings"][1].get("raised").is_none(), "{kept}");
}
