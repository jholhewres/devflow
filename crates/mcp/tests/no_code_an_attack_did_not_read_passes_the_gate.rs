//! The gate asks for an attack of what no attack of the item read, and of
//! nothing else: a commit after the attack, whatever ran since; an attack
//! that started past the item's beginning; and never what is as it was read.

mod common;

use common::item::{git, started, write, Started, ITEM};
use serde_json::{json, Value};

fn yaml(run: &str) -> String {
    format!(
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - {{ name: unit, run: sh check.sh, report: junit }}\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: {run}\n  - uses: builtin/completion\n"
    )
}

fn at(run: &str) -> Started {
    started(&[(".devflow/devflow.yaml", &yaml(run))])
}

/// `files` committed; the commit.
fn commit(at: &Started, files: &[(&str, &str)]) -> String {
    for (file, text) in files {
        write(&at.root, file, text);
    }
    git(&at.root, &["add", "-A"]);
    git(&at.root, &["commit", "-q", "-m", "change"]);
    git(&at.root, &["rev-parse", "HEAD"])
}

fn attacked(at: &Started, run: &str, base: &str, found: Value) {
    at.kept_attack(run, base, found);
}

/// What the gate misses, its checks run first.
fn missing(at: &mut Started) -> String {
    at.evidence();
    let said = at.mcp.call("gate", json!({ "item": ITEM }));
    said["missing"].to_string()
}

#[test]
fn a_commit_after_a_per_item_attack_is_asked_for_though_the_checks_ran_since() {
    let mut at = at("per-item");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    let first = commit(&at, &[("src/a.txt", "a\n")]);
    assert!(missing(&mut at).contains("has not run"));
    attacked(&at, "20260101T000001Z", &base, json!({}));
    assert_eq!(missing(&mut at), "[]");

    commit(&at, &[("src/b.txt", "b\n")]);
    let held = missing(&mut at);
    assert!(held.contains("src/b.txt"), "{held}");
    assert!(held.contains("reads only that change"), "{held}");
    assert!(!held.contains("src/a.txt"), "{held}");
    attacked(&at, "20260101T000002Z", &first, json!({}));
    assert_eq!(missing(&mut at), "[]");
}

#[test]
fn an_attack_that_skipped_the_first_commits_is_no_attack_of_the_item() {
    for run in ["per-item", "sensitive"] {
        let mut at = at(run);
        let skipped = commit(&at, &[("src/auth/login.txt", "hole\n")]);
        commit(&at, &[("src/b.txt", "b\n")]);
        assert!(missing(&mut at).contains("has not run"));
        attacked(&at, "20260101T000001Z", &skipped, json!({}));
        let held = missing(&mut at);
        assert!(held.contains("no attack read the whole change"), "{held}");
        assert!(held.contains("src/auth/login.txt"), "{held}");
    }
}

/// Where the item began and what its attacks found are kept outside the
/// checkout: nothing written or deleted there lets unread code or an open
/// hole pass.
#[test]
fn what_is_changed_in_the_checkout_hides_no_code_and_no_hole() {
    let mut at = at("per-item");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    commit(&at, &[("src/a.txt", "a\n")]);
    let hole = json!({ "verdict": "request_changes", "hypotheses": [{ "id": "h1",
        "title": "a hole", "file": "src/a.txt", "line": 1, "class": "dos",
        "severity": "high", "status": "confirmed",
        "verified": { "by": "sandbox", "result": "confirmed" } }] });
    attacked(&at, "20260101T000001Z", &base, hole);
    let head = commit(&at, &[("src/b.txt", "b\n")]);
    let holds = |at: &mut Started, what: &str| {
        let held = missing(at);
        assert!(held.contains("src/b.txt"), "{what}: {held}");
        assert!(held.contains("a hole"), "{what}: {held}");
    };
    holds(&mut at, "as it was");
    let runs = format!(".devflow/runs/{ITEM}");
    let clean = |run: &str| {
        json!({ "version": 1, "item": ITEM, "run": run, "base": base, "head": head,
            "covers": { "loose": "" }, "attackers": [{ "agent": "claude" }],
            "hypotheses": [], "verdict": "approve" })
        .to_string()
    };
    let own = "20260101T000001Z";
    write(&at.root, &format!("{runs}/{own}/attack.json"), &clean(own));
    holds(&mut at, "its report rewritten");
    let planted = "20990101T000001Z";
    for folder in [runs.clone(), format!(".devpit/devflow/runs/{ITEM}")] {
        write(
            &at.root,
            &format!("{folder}/{planted}/attack.json"),
            &clean(planted),
        );
    }
    holds(&mut at, "a clean run planted");
    let start = format!("{runs}/start.json");
    write(&at.root, &start, &json!({ "head": head }).to_string());
    holds(&mut at, "its start moved");
    std::fs::remove_dir_all(at.root.join(&runs)).unwrap();
    at.mcp.call("start", json!({ "item": ITEM }));
    holds(&mut at, "its runs deleted and started again");
}

/// An attack counts by its copy outside the checkout, the item's first too:
/// one found only beside the item is said, and asked for once more.
#[test]
fn an_attack_with_no_copy_outside_the_checkout_is_asked_for_again() {
    for run in ["per-item", "sensitive"] {
        let mut at = at(run);
        let base = git(&at.root, &["rev-parse", "HEAD"]);
        commit(&at, &[("src/auth/a.txt", "a\n")]);
        attacked(&at, "20260101T000001Z", &base, json!({}));
        assert_eq!(missing(&mut at), "[]");
        std::fs::remove_dir_all(at.copies()).unwrap();
        let held = missing(&mut at);
        assert!(held.contains("20260101T000001Z"), "{held}");
        assert!(held.contains("no copy outside the checkout"), "{held}");
        attacked(&at, "20260101T000002Z", &base, json!({}));
        assert_eq!(missing(&mut at), "[]");
    }
}

/// Work moved to a history of its own is not work nobody has to attack.
#[test]
fn a_history_that_left_where_the_item_started_is_held() {
    for run in ["per-item", "sensitive"] {
        let mut at = at(run);
        let base = git(&at.root, &["rev-parse", "HEAD"]);
        commit(&at, &[("src/auth/a.txt", "a\n")]);
        attacked(&at, "20260101T000001Z", &base, json!({}));
        assert_eq!(missing(&mut at), "[]");
        git(&at.root, &["checkout", "-q", "--orphan", "new"]);
        commit(&at, &[("src/auth/b.txt", "b\n")]);
        let held = missing(&mut at);
        assert!(held.contains("shares no commit"), "{held}");
    }
}

/// `sensitive` measures what is left as it measured the first attack: a
/// small harmless change asks for nothing, one on a sensitive path does,
/// and small ones add up.
#[test]
fn sensitive_asks_again_only_for_what_would_have_asked_the_first_time() {
    let mut at = at("sensitive");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    commit(&at, &[("src/auth/login.txt", "a\n")]);
    missing(&mut at);
    attacked(&at, "20260101T000001Z", &base, json!({}));
    let lines = "one more line\n".repeat(50);
    commit(&at, &[("src/label.txt", &lines)]);
    assert_eq!(missing(&mut at), "[]");
    commit(&at, &[("src/other.txt", &lines)]);
    let held = missing(&mut at);
    assert!(held.contains("src/label.txt"), "they add up: {held}");
    git(&at.root, &["reset", "-q", "--hard", "HEAD~1"]);
    commit(&at, &[("src/auth/login.txt", "b\n")]);
    let held = missing(&mut at);
    assert!(held.contains("src/auth/login.txt"), "{held}");
}

/// Merging the default branch asks `sensitive` for nothing on its own; what
/// the merge resolved by hand is the item's.
#[test]
fn a_merge_of_the_default_branch_makes_no_sensitive_attack_due() {
    let mut at = at("sensitive");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    git(&at.root, &["switch", "-q", "-c", "work"]);
    commit(&at, &[("src/auth/login.txt", "a\n")]);
    missing(&mut at);
    attacked(&at, "20260101T000001Z", &base, json!({}));
    git(&at.root, &["switch", "-q", "main"]);
    commit(&at, &[("src/auth/theirs.txt", "theirs\n")]);
    git(&at.root, &["switch", "-q", "work"]);
    git(&at.root, &["merge", "-q", "--no-edit", "main"]);
    assert_eq!(missing(&mut at), "[]");

    git(&at.root, &["switch", "-q", "main"]);
    commit(&at, &[("src/auth/theirs.txt", "theirs, more\n")]);
    git(&at.root, &["switch", "-q", "work"]);
    git(&at.root, &["merge", "-q", "--no-commit", "main"]);
    commit(&at, &[("src/auth/theirs.txt", "resolved by hand\n")]);
    let held = missing(&mut at);
    assert!(held.contains("src/auth/theirs.txt"), "{held}");
}

fn hole(proof: Value) -> Value {
    json!({ "id": "h1", "title": "a forged cookie is accepted", "file": "src/a.txt", "line": 1,
        "severity": "high", "status": "confirmed", "verified": { "by": "sandbox" },
        "exploit": { "test": "forged", "path": "tests/forged.sh" }, "proof": proof })
}

/// A proof speaks for the code it ran at, whatever the checks ran since.
#[test]
fn a_proof_older_than_the_code_does_not_pass_the_gate() {
    let mut at = at("sensitive");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    let fix = commit(&at, &[("src/auth/login.txt", "a\n")]);
    missing(&mut at);
    let proof = json!({ "ran_at": "20990101T000000Z",
        "base": { "commit": base, "result": "red" }, "head": { "commit": fix, "result": "green" } });
    attacked(
        &at,
        "20260101T000001Z",
        &base,
        json!({ "hypotheses": [hole(proof)] }),
    );
    assert_eq!(missing(&mut at), "[]");
    commit(&at, &[("src/label.txt", "small\n")]);
    let held = missing(&mut at);
    assert!(held.contains("the code changed since: prove it"), "{held}");
}

/// A confirmed hole past the most one attack runs again is still open.
#[test]
fn a_confirmed_hole_past_the_cap_holds_the_item() {
    let mut at = at("sensitive");
    let base = git(&at.root, &["rev-parse", "HEAD"]);
    commit(&at, &[("src/auth/login.txt", "a\n")]);
    missing(&mut at);
    let mut carried = hole(Value::Null);
    carried["carried"] = json!("cap");
    attacked(
        &at,
        "20260101T000001Z",
        &base,
        json!({ "carried": [carried] }),
    );
    let held = missing(&mut at);
    assert!(held.contains("past the most"), "{held}");
}
