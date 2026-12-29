//! A range reviewed on its own, with no devflow.yaml, counts the risky
//! spots of its change: the line in its answer, the cells in its run. In
//! shadow an open one holds nothing.

mod common;

use devflow_engine::paths::Real as _;
use std::path::Path;
use std::process::Command;

use common::Mcp;
use serde_json::{json, Value};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A repository whose last commit builds a query.
fn committed(root: &Path) {
    git(root, &["init", "-q", "--initial-branch=main"]);
    git(root, &["config", "user.email", "test@example.invalid"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(root.join("find.py"), "def find(cursor, id):\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "first"]);
    let after = "def find(cursor, id):\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";
    std::fs::write(root.join("find.py"), after).unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "find"]);
}

/// The answer of a review of a change that builds a query, its security
/// reader finding `findings`, and the run's coverage.json.
fn reviewed(findings: &Value, verdict: &str) -> (Value, Value) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    committed(&root);
    let head = git(&root, &["rev-parse", "HEAD"]);

    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let mut asked = json!({ "base": "HEAD~1", "head": "HEAD" });
    let first = mcp.call("review", asked.clone());
    let reports: Vec<Value> = ["devflow-spec", "devflow-standards", "devflow-security"]
        .iter()
        .map(|persona| {
            let security = *persona == "devflow-security";
            json!({
                "version": 1, "card": first["reviewed"], "base": first["base"], "head": head,
                "reviewers": [{ "agent": "session", "persona": persona }],
                "verdict": if security { verdict } else { "approve" },
                "findings": if security { findings.clone() } else { json!([]) },
                "done_well": ["a small change"],
                "verification": { "tests": "read the diff", "evidence": "one file" },
            })
        })
        .collect();
    asked["run"] = first["run"].clone();
    asked["reports"] = json!(reports);
    let done = mcp.call("review", asked);
    let at = done["findings_file"]
        .as_str()
        .unwrap_or_else(|| panic!("{done}"));
    let cells = std::fs::read_to_string(Path::new(at).with_file_name("coverage.json"))
        .unwrap_or_else(|why| panic!("{why}: {done}"));
    (done, serde_json::from_str(&cells).unwrap())
}

#[test]
fn a_range_review_counts_an_open_cell_and_still_approves() {
    let (done, cells) = reviewed(&json!([]), "approve");
    assert_eq!(done["verdict"], "approve", "{done}");
    assert_eq!(done["coverage"], "1 cell: 1 open");
    assert_eq!(cells["cells"][0]["class"], "sqli");
    assert_eq!(cells["cells"][0]["state"], "open");
}

#[test]
fn a_range_reviews_blocking_finding_closes_its_cell_as_vulnerable() {
    let finding = json!([{
        "file": "find.py", "line": 2, "severity": "high", "axis": "security", "class": "sqli",
        "title": "the id is joined into the query", "description": "any row can be read",
        "evidence": "`cursor.execute(\"SELECT * FROM t WHERE id = \" + id)`",
        "poc": "find(cursor, \"1 OR 1=1\")", "agent": "session", "persona": "devflow-security",
    }]);
    let (done, cells) = reviewed(&finding, "request_changes");
    assert_eq!(done["verdict"], "request_changes", "{done}");
    assert_eq!(done["coverage"], "1 cell: 1 vulnerable");
    assert_eq!(cells["cells"][0]["evidence"], "find.py:2");
    assert_eq!(cells["cells"][0]["by"], "review");
}

#[test]
fn a_range_reviews_packet_lists_its_cells_and_asks_for_them() {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    committed(&root);
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let first = mcp.call("review", json!({ "base": "HEAD~1", "head": "HEAD" }));
    let packet = first["packet"]
        .as_str()
        .unwrap_or_else(|| panic!("{first}"));
    let packet = std::fs::read_to_string(packet).unwrap();
    let (_, section) = packet
        .split_once("\n## Coverage (data")
        .expect("the section");
    assert!(section.contains("`find.py@1` sqli"), "{section}");
    assert!(section.contains("\n## Output\n"), "{section}");
}
