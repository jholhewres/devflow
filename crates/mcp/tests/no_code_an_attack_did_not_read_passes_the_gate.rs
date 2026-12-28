//! The gate asks for an attack of what no attack of the item read, and of
//! nothing else: a commit after the attack, whatever ran since; an attack
//! that started past the item's beginning; and never what is as it was read.

mod common;

use common::item::{git, started, write, Started, ITEM};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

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

/// An attack of `base..HEAD` that found `found`, as devflow keeps it: in
/// the item's run and in its copy outside the checkout.
fn attacked(at: &Started, run: &str, base: &str, found: Value) {
    let mut report = json!({
        "version": 1, "item": ITEM, "run": run, "mode": "item", "base": base,
        "head": git(&at.root, &["rev-parse", "HEAD"]), "covers": { "loose": "" },
        "attackers": [{ "agent": "claude" }], "hypotheses": [],
    });
    for (key, value) in found.as_object().unwrap() {
        report[key] = value.clone();
    }
    let text = report.to_string();
    write(
        &at.root,
        &format!(".devflow/runs/{ITEM}/{run}/attack.json"),
        &text,
    );
    // The project's folder in the cache, made here when nothing made it yet.
    let hash = Sha256::digest(at.root.to_string_lossy().as_bytes());
    let hash: String = hash
        .iter()
        .take(6)
        .map(|one| format!("{one:02x}"))
        .collect();
    let name = at.root.file_name().unwrap().to_string_lossy();
    let project = at
        .home
        .path()
        .join(format!("cache/devflow/projects/{name}-{hash}"));
    write(
        &project,
        &format!("attacks/{ITEM}/{run}/attack.json"),
        &text,
    );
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
