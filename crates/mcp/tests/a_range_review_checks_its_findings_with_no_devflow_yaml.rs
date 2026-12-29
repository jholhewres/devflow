//! The checks devflow makes in each finding hold for a review with no work
//! item and no devflow.yaml as for an item's: a range reviewed on its own
//! moves a quote a few lines off to where it is, and a finding whose quote is
//! not in the file, one said `low` in confidence and one that was there
//! before the change hold nothing; the one left holds the verdict.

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

fn finding(line: u64, evidence: &str, extra: Value) -> Value {
    let mut one = json!({
        "file": "rename.rs", "line": line, "severity": "high", "axis": "spec",
        "title": format!("finding at {line}"), "description": "why it matters",
        "evidence": evidence, "poc": "rename to three spaces",
        "agent": "session", "persona": "devflow-spec",
    });
    for (key, value) in extra.as_object().unwrap() {
        one[key] = value.clone();
    }
    one
}

#[test]
fn a_range_review_checks_quotes_confidence_and_cause_with_no_devflow_yaml() {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    let before = "fn keep() {}\nfn old_title() {}\n";
    std::fs::write(root.join("rename.rs"), before).unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    let after =
        format!("{before}\n\n\n\n\nfn rename(title: &str) -> String {{ title.to_owned() }}\n");
    std::fs::write(root.join("rename.rs"), after).unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "rename"]);
    let head = git(&root, &["rev-parse", "HEAD"]);

    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let subject = json!({ "base": "HEAD~1", "head": "HEAD" });
    let reviewed = mcp.call("review", subject.clone());
    let label = reviewed["reviewed"]
        .as_str()
        .unwrap_or_else(|| panic!("{reviewed}"));
    let renamed = "`fn rename(title: &str) -> String { title.to_owned() }`";
    let findings = json!([
        // Said at line 4, the quote is at 8: moved there, and it holds.
        finding(4, renamed, json!({ "change": "introduced" })),
        finding(
            8,
            "`fn rename(title: String)`",
            json!({ "title": "not in the file" })
        ),
        finding(
            2,
            "`fn old_title() {}`",
            json!({ "confidence": "low", "title": "a guess" })
        ),
        finding(
            1,
            "`fn keep() {}`",
            json!({ "change": "pre_existing", "title": "old" })
        ),
    ]);
    let reports: Vec<Value> = ["devflow-spec", "devflow-standards", "devflow-security"]
        .iter()
        .enumerate()
        .map(|(at, persona)| {
            json!({
                "version": 1, "card": label, "base": reviewed["base"], "head": head,
                "reviewers": [{ "agent": "session", "persona": persona }],
                "verdict": if at == 0 { "request_changes" } else { "approve" },
                "findings": if at == 0 { findings.clone() } else { json!([]) },
                "done_well": ["a small change"],
                "verification": { "tests": "read the diff", "evidence": "one file" },
            })
        })
        .collect();
    let mut handed = subject;
    handed["run"] = reviewed["run"].clone();
    handed["reports"] = json!(reports);
    let done = mcp.call("review", handed);
    assert_eq!(done["verdict"], "request_changes", "{done}");
    let said = done["findings"].to_string();
    for (title, why) in [
        (
            "old",
            "it was there before the change: known debt, holds nothing",
        ),
        ("a guess", "(low confidence), so it holds nothing"),
        (
            "not in the file",
            "its quote is not in the file at HEAD, so it holds nothing",
        ),
    ] {
        assert!(
            said.contains(&format!("{title} (1 of 1) — ")) && said.contains(why),
            "{said}"
        );
    }
    assert!(
        said.contains("finding at 4 (1 of 1) (said line 4: moved to where its quote is)\""),
        "{said}"
    );

    let path = done["findings_file"]
        .as_str()
        .unwrap_or_else(|| panic!("{done}"));
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let by_title = |title: &str| -> Value {
        kept["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["title"] == title)
            .cloned()
            .unwrap_or_else(|| panic!("{title}: {kept:#}"))
    };
    let moved = by_title("finding at 4");
    assert_eq!(moved["line"], 8, "{moved:#}");
    assert_eq!(moved["quote"]["result"], "moved");
    assert_eq!(by_title("not in the file")["quote"]["result"], "not_found");
    assert_eq!(by_title("a guess")["confidence"], "low");
    assert_eq!(by_title("old")["change"], "pre_existing");
    // A change that reaches no sink has nothing to cover, and says nothing.
    assert!(done.get("coverage").is_none(), "{done}");
    assert!(!Path::new(path).with_file_name("coverage.json").exists());
    assert!(!root.join(".devflow").exists(), "no devflow folder");
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
}
