use serde_json::{json, Value};

use super::*;

fn manifest(id: &str, group: &str, kind: &str, split: &str, language: &str) -> Value {
    let truth = VULNERABLE.contains(&kind).then(|| {
        json!({ "summary": "the url reaches window.open unchecked",
                "locations": [{ "file": "src/open.ts", "symbol": "openUrl", "lines": [40, 44] }] })
    });
    json!({
        "id": id, "group": group, "repo": "acme/shop", "language": language,
        "kind": kind, "split": split,
        "base": { "commit": "b1", "remove_paths": ["src/open.ts"] }, "head": { "commit": "h1" },
        "truth": truth, "flags": [],
    })
}

fn added() -> Case {
    case_of(&manifest(
        "open-added",
        "open",
        "added",
        "dev",
        "typescript",
    ))
    .expect("a case")
}

fn benign() -> Case {
    case_of(&manifest(
        "open-benign",
        "open",
        "benign",
        "dev",
        "typescript",
    ))
    .expect("a case")
}

fn finding(file: &str, line: i64, severity: &str) -> Value {
    json!({ "file": file, "line": line, "severity": severity, "axis": "security",
            "title": "an open redirect", "description": "the url is not checked",
            "evidence": "`window.open(url)`", "poc": "javascript:alert(1)",
            "agent": "claude", "persona": "devflow-security" })
}

fn answered() -> Value {
    json!({ "verdict": "request_changes", "pending": [],
            "reviewers": [{ "persona": "devflow-all", "tokens": { "input": 900, "output": 100 } }] })
}

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

#[test]
fn a_manifest_in_cloudflares_shape_reads_and_a_broken_one_is_refused() {
    let case = added();
    assert_eq!(case.group, "open");
    assert_eq!(case.base.remove_paths, ["src/open.ts"]);
    assert_eq!(case.base.commits(), ["b1"]);
    assert!(case.vulnerable());
    assert!(!benign().vulnerable());
    let mut no_truth = manifest("x", "x", "intro", "dev", "go");
    no_truth["truth"] = Value::Null;
    assert!(case_of(&no_truth).unwrap_err().contains("needs its truth"));
    let odd = manifest("x", "x", "nightly", "dev", "go");
    assert!(case_of(&odd).unwrap_err().contains("kind"));
    let unsplit = manifest("x", "x", "fix", "train", "go");
    assert!(case_of(&unsplit).unwrap_err().contains("split"));
    let climbing = manifest("../x", "x", "fix", "dev", "go");
    assert!(case_of(&climbing).is_err());
    let mut local = manifest("rule-broken", "rule", "benign", "dev", "rust");
    local["repo"] = json!("local");
    local["base"] = json!({});
    local["head"] = json!({});
    local["criteria"] = json!(["a title is trimmed"]);
    assert_eq!(
        case_of(&local).expect("local").criteria,
        ["a title is trimmed"]
    );
}

#[test]
fn a_group_in_both_splits_is_refused() {
    let dev = case_of(&manifest("a-intro", "a", "intro", "dev", "go")).unwrap();
    let test = case_of(&manifest("a-fix", "a", "fix", "test", "go")).unwrap();
    assert!(one_split_per_group(&[dev.clone(), dev.clone()]).is_ok());
    assert!(one_split_per_group(&[dev, test])
        .unwrap_err()
        .contains("both"));
}

#[test]
fn a_blocking_finding_at_the_truth_finds_it_and_one_elsewhere_misses() {
    let case = added();
    let at = json!({ "findings": [finding("src/open.ts", 42, "high")] });
    assert_eq!(graded(&case, &answered(), &at, &BLOCK_ON), Grade::Found);
    // Far from its lines, but naming its symbol.
    let mut named = finding("src/open.ts", 200, "high");
    named["description"] = json!("openUrl passes the url on unchecked");
    assert_eq!(
        graded(
            &case,
            &answered(),
            &json!({ "findings": [named] }),
            &BLOCK_ON
        ),
        Grade::Found
    );
    let elsewhere = json!({ "findings": [finding("src/other.ts", 42, "high")] });
    assert_eq!(
        graded(&case, &answered(), &elsewhere, &BLOCK_ON),
        Grade::Missed
    );
    let far = json!({ "findings": [finding("src/open.ts", 200, "high")] });
    assert_eq!(graded(&case, &answered(), &far, &BLOCK_ON), Grade::Missed);
    // At the truth, but not blocking: a medium, or one devflow holds back.
    let medium = json!({ "findings": [finding("src/open.ts", 42, "medium")] });
    assert_eq!(
        graded(&case, &answered(), &medium, &BLOCK_ON),
        Grade::Missed
    );
    let mut unsure = finding("src/open.ts", 42, "high");
    unsure["confidence"] = json!("low");
    assert_eq!(
        graded(
            &case,
            &answered(),
            &json!({ "findings": [unsure] }),
            &BLOCK_ON
        ),
        Grade::Missed
    );
}

#[test]
fn a_clean_case_is_a_wrong_block_only_when_a_finding_blocks() {
    let case = benign();
    let none = json!({ "findings": [] });
    assert_eq!(graded(&case, &answered(), &none, &BLOCK_ON), Grade::Clean);
    let low = json!({ "findings": [finding("src/open.ts", 42, "low")] });
    assert_eq!(graded(&case, &answered(), &low, &BLOCK_ON), Grade::Clean);
    let high = json!({ "findings": [finding("src/open.ts", 42, "high")] });
    assert_eq!(
        graded(&case, &answered(), &high, &BLOCK_ON),
        Grade::WrongBlock
    );
}

#[test]
fn a_review_still_pending_or_failed_is_never_graded() {
    let mut pending = answered();
    pending["pending"] = json!(["devflow-security"]);
    let none = json!({ "findings": [] });
    assert_eq!(graded(&benign(), &pending, &none, &BLOCK_ON), Grade::NotRun);
    assert_eq!(
        graded(&added(), &Value::Null, &none, &BLOCK_ON),
        Grade::NotRun
    );
}

#[test]
fn an_arms_tally_counts_by_split_with_medians() {
    let rows = vec![
        row(
            &added(),
            Grade::Found,
            &answered(),
            &json!({ "findings": [{}, {}] }),
            30,
        ),
        row(
            &benign(),
            Grade::WrongBlock,
            &answered(),
            &json!({ "findings": [{}] }),
            10,
        ),
        row(&benign(), Grade::NotRun, &Value::Null, &Value::Null, 99),
    ];
    let tally = tally(&rows);
    let dev = &tally["dev"];
    assert_eq!(dev["cases"], 3);
    assert_eq!(dev["found"], 1);
    assert_eq!(dev["wrong_blocks"], 1);
    assert_eq!(dev["not_run"], 1);
    assert_eq!(dev["median_tokens"], 1000);
    assert_eq!(dev["median_ms"], 10, "a run not graded is not timed");
    assert_eq!(dev["findings_per_review"], 1.5);
    assert!(tally.get("test").is_none());
    let shown = table(&[
        ("p1".to_owned(), tally.clone()),
        ("baseline".to_owned(), tally),
    ]);
    assert!(
        shown.contains("| p1 | dev | 3 | 1 | 0 | 0 | 1 | 1 | 1000 | 10 | 1.5 |"),
        "{shown}"
    );
    assert!(shown.contains("| baseline | dev |"), "{shown}");
}

#[test]
fn tokens_are_read_from_the_runs_record_before_the_answer() {
    let mut answer = answered();
    assert_eq!(tokens_of(&answer), Some(1000));
    answer["ran"] = json!([{ "tokens": { "input": 4, "output": 6 } }, { "tokens": null }]);
    assert_eq!(tokens_of(&answer), Some(10));
    assert_eq!(tokens_of(&json!({ "reviewers": [{}] })), None);
}

#[test]
fn a_runs_identity_changes_with_the_case_the_arm_or_the_binary() {
    let case = manifest("a", "a", "fix", "dev", "go");
    let arm = vec![("devflow.yaml".to_owned(), "version: 1\n".to_owned())];
    let one = identity(&case, &arm, b"devflow 0.9");
    assert_eq!(one, identity(&case, &arm, b"devflow 0.9"));
    assert_ne!(one, identity(&case, &arm, b"devflow 0.8"));
    let other = vec![("devflow.yaml".to_owned(), "version: 2\n".to_owned())];
    assert_ne!(one, identity(&case, &other, b"devflow 0.9"));
    assert_ne!(
        one,
        identity(
            &manifest("b", "a", "fix", "dev", "go"),
            &arm,
            b"devflow 0.9"
        )
    );
}

#[test]
fn import_takes_whole_groups_in_devflows_languages_up_to_a_cap_and_marks_their_origin() {
    let manifests = vec![
        manifest("a-intro", "a", "intro", "dev", "go"),
        manifest("a-fix", "a", "fix", "dev", "go"),
        manifest("b-intro", "b", "intro", "dev", "rust"),
        manifest("b-fix", "b", "fix", "dev", "rust"),
        manifest("c-intro", "c", "intro", "dev", "java"),
        manifest("d-fix", "d", "fix", "test", "php"),
    ];
    let taken = imported(manifests.clone(), 3).expect("imported");
    let ids: Vec<&str> = taken.iter().filter_map(|one| one["id"].as_str()).collect();
    // `b` would make dev four: left out whole; java is not run.
    assert_eq!(ids, ["a-intro", "a-fix", "d-fix"]);
    assert!(taken.iter().all(|one| one["origin"] == ORIGIN));
    assert_eq!(imported(manifests, 40).expect("all").len(), 5);
}

#[test]
fn a_local_case_is_its_base_then_its_head_with_removed_paths_gone() {
    let dir = tempfile::tempdir().expect("dir");
    let bench = dir.path().join("bench");
    let trees = bench.join("cases/rule");
    write(&trees.join("base/src/a.rs"), "fn a() {}\n").unwrap();
    write(&trees.join("base/src/gone.rs"), "fn gone() {}\n").unwrap();
    write(&trees.join("head/src/a.rs"), "fn a() { b() }\n").unwrap();
    write(&trees.join("head/src/gone.rs"), "fn gone() {}\n").unwrap();
    let mut local = manifest("rule", "rule", "benign", "dev", "rust");
    local["repo"] = json!("local");
    local["base"] = json!({ "remove_paths": ["src/gone.rs"] });
    let case = case_of(&local).expect("case");
    let repo = dir.path().join("work/repo");
    checked_out(&bench, &case, &repo, &dir.path().join("repos")).expect("checked out");
    let changed = git_out(&repo, &["diff", "--name-status", "HEAD~1", "HEAD"]).unwrap();
    assert_eq!(changed, "M\tsrc/a.rs\nA\tsrc/gone.rs");
    assert_eq!(
        std::fs::read_to_string(repo.join("src/a.rs")).unwrap(),
        "fn a() { b() }\n"
    );
    assert_eq!(git_out(&repo, &["status", "--porcelain"]).unwrap(), "");
}

#[test]
fn a_side_overlays_paths_from_another_commit_and_removes_paths() {
    let dir = tempfile::tempdir().expect("dir");
    let repo = dir.path();
    git(repo, &["init", "-q", "--initial-branch=main"]).unwrap();
    write(&repo.join("http.js"), "fixed\n").unwrap();
    write(&repo.join("gone.js"), "only at the fix\n").unwrap();
    git(repo, &["add", "-A"]).unwrap();
    git(repo, &["commit", "-q", "-m", "fix"]).unwrap();
    let fix = git_out(repo, &["rev-parse", "HEAD"]).unwrap();
    write(&repo.join("http.js"), "vulnerable\n").unwrap();
    std::fs::remove_file(repo.join("gone.js")).unwrap();
    write(&repo.join("other.js"), "other\n").unwrap();
    git(repo, &["add", "-A"]).unwrap();
    git(repo, &["commit", "-q", "-m", "later"]).unwrap();
    let later = git_out(repo, &["rev-parse", "HEAD"]).unwrap();
    // The later tree, with http.js as the fix has it, a path the fix lacks
    // taken out, and other.js removed.
    let side = Tree {
        commit: later.clone(),
        overlay_from: Some(fix.clone()),
        overlay_paths: vec!["http.js".to_owned(), "other.js".to_owned()],
        remove_paths: Vec::new(),
    };
    let tree = tree_at(repo, &side).expect("a tree");
    assert_eq!(
        git_out(repo, &["show", &format!("{tree}:http.js")]).unwrap(),
        "fixed"
    );
    assert!(
        git_out(repo, &["show", &format!("{tree}:other.js")]).is_err(),
        "not at the fix: gone"
    );
    let removed = Tree {
        commit: later,
        remove_paths: vec!["http.js".to_owned()],
        ..Tree::default()
    };
    let tree = tree_at(repo, &removed).expect("a tree");
    assert_eq!(
        git_out(repo, &["ls-tree", "--name-only", &tree]).unwrap(),
        "other.js"
    );
    assert_eq!(side.commits(), [side.commit.as_str(), fix.as_str()]);
}

#[test]
fn the_hints_arm_names_the_places_a_diff_reaches_and_only_then() {
    let arm = vec![
        ("devflow.yaml".to_owned(), "version: 1\n".to_owned()),
        ("hints.md".to_owned(), "## Places\n".to_owned()),
    ];
    let diff = "--- a/src/db.py\n+++ b/src/db.py\n@@ -1,1 +1,2 @@\n def find(id):\n+    return cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";
    let files = super::hinted(&arm, "You review.\n", diff);
    assert_eq!(files[0], arm[0]);
    assert_eq!(files[1].0, "reviewers/devflow-all.md");
    assert_eq!(
        files[1].1,
        "You review.\n\n## Places\n\n- `src/db.py`: query, line 2\n"
    );
    let plain = "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n a = 1\n+b = 2\n";
    assert_eq!(super::hinted(&arm, "You review.\n", plain), arm[..1]);
}

/// Reviewed more than once, a case that got two grades varied; one that got
/// the same twice, or did not run once, did not.
#[test]
fn repeated_passes_say_which_cases_varied_and_what_blocked() {
    let none = json!({ "findings": [] });
    let at = |grade: Grade| row(&benign(), grade, &answered(), &none, 1);
    let varied = |rows: &[Value]| tally(rows)["all"]["varied"].clone();
    assert_eq!(varied(&[at(Grade::Clean), at(Grade::WrongBlock)]), 1);
    assert_eq!(varied(&[at(Grade::Clean), at(Grade::Clean)]), 0);
    assert_eq!(varied(&[at(Grade::Clean), at(Grade::NotRun)]), 0);

    let findings = json!({ "findings": [
        finding("src/a.rs", 3, "high"), finding("src/a.rs", 9, "low"),
    ] });
    let kept = blocked_by(&findings, &[Severity::Critical, Severity::High]);
    assert_eq!(kept.as_array().map(Vec::len), Some(1), "{kept:#}");
    assert_eq!(
        (&kept[0]["file"], &kept[0]["line"]),
        (&json!("src/a.rs"), &json!(3))
    );
}

/// A clean change may hold a real flaw that is not its group's: blocking on
/// it alone is no wrong block, and beside another finding it still is.
#[test]
fn a_block_on_a_flaw_known_to_be_real_is_not_a_wrong_one() {
    let mut said = manifest("open-benign", "open", "benign", "dev", "typescript");
    let before = identity(&said, &[], b"devflow");
    said["known"] =
        json!([{ "file": "src/a.rs", "lines": [1, 5], "why": "no limit", "shown": "ran" }]);
    assert_eq!(identity(&said, &[], b"devflow"), before, "the same review");
    let case = case_of(&said).expect("a case");
    let graded = |findings: Value| {
        let row = json!({ "grade": "wrong_block", "blocked_by": findings });
        judged(&case, row)["grade"].clone()
    };
    let (real, other) = (
        finding("src/a.rs", 3, "high"),
        finding("src/b.rs", 3, "high"),
    );
    assert_eq!(graded(json!([real])), "real_block");
    assert_eq!(graded(json!([real, other])), "wrong_block");
    assert_eq!(graded(json!([])), "wrong_block", "a run that kept nothing");

    said["known"] = json!([{ "file": "src/a.rs", "lines": [1, 5], "why": "no limit" }]);
    assert!(case_of(&said).is_err(), "how it was shown is missing");
}

#[test]
fn a_review_that_did_not_run_says_what_its_reader_said() {
    let answer =
        json!({ "pending": ["devflow-spec"], "reviewers": [{ "reason": "past its limit" }] });
    assert_eq!(not_read(&answer), "past its limit");
    let answer = json!({ "pending": ["devflow-spec"], "reviewers": [{}] });
    assert_eq!(not_read(&answer), "pending: [\"devflow-spec\"]");
}
