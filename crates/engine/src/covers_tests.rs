use crate::paths::Real as _;
use std::path::PathBuf;

use serde_json::json;

use super::*;
use crate::git::fixture::repo as made;

/// A repository, the item's runs in its devflow folder and their copies
/// outside it.
struct Place {
    _dir: tempfile::TempDir,
    root: PathBuf,
    runs: Runs,
    copies: Runs,
}

fn git(root: &Path, args: &[&str]) -> String {
    let done = std::process::Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("git");
    assert!(done.status.success(), "git {args:?}: {done:?}");
    String::from_utf8_lossy(&done.stdout).trim().to_owned()
}

fn place() -> Place {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).expect("repo");
    let root = root.real().expect("real");
    made(&root);
    let of = |home: PathBuf| Runs {
        home,
        checkout: root.clone(),
        dialect: &crate::Dialect::DEVFLOW,
    };
    Place {
        runs: of(root.join(".devflow/runs")),
        copies: of(dir.path().join("copies")),
        root,
        _dir: dir,
    }
}

impl Place {
    fn write(&self, file: &str, text: &str) {
        let at = self.root.join(file);
        std::fs::create_dir_all(at.parent().expect("parent")).expect("folder");
        std::fs::write(at, text).expect("write");
    }

    /// `files` committed; the commit.
    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (file, text) in files {
            self.write(file, text);
        }
        git(&self.root, &["add", "-A", "--", ":!.devflow/runs"]);
        git(
            &self.root,
            &["commit", "-q", "--allow-empty", "-m", "change"],
        );
        self.head()
    }

    fn head(&self) -> String {
        git(&self.root, &["rev-parse", "HEAD"])
    }

    /// Run `at` (a digit of its second) attacked `base..head`.
    fn attacked(&self, at: u8, base: &str, head: &str, more: Value) {
        self.kept(at, base, head, more.clone(), &self.runs);
        self.kept(at, base, head, more, &self.copies);
    }

    fn kept(&self, at: u8, base: &str, head: &str, more: Value, runs: &Runs) {
        let mut report = json!({ "base": base, "head": head, "mode": "item",
            "attackers": [{ "agent": "claude" }], "covers": { "loose": "" },
            "hypotheses": [{ "id": "h1", "title": "a way in", "file": "a.rs", "line": 1,
                "severity": "low", "status": "refuted", "reason": "a control stops it" }] });
        for (key, value) in more.as_object().expect("fields") {
            report[key] = value.clone();
        }
        let folder = runs.home.join(format!("1/20990101T00000{at}Z"));
        std::fs::create_dir_all(&folder).expect("run");
        std::fs::write(folder.join(REPORT), report.to_string()).expect("report");
    }

    fn read(&self, base: &str) -> Covered {
        let head = self.head();
        read(
            &Item {
                root: &self.root,
                runs: &self.runs,
                lineage: Some(&self.copies),
                card: "1",
                base,
                head: &head,
            },
            &[],
        )
        .expect("git answers")
    }
}

/// An attack of the whole change covers it; a commit after it leaves only
/// that commit's files, until an attack that starts where it ended.
#[test]
fn a_commit_after_the_attack_leaves_only_what_it_changed() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n"), ("b.rs", "b\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    assert_eq!(at.read(&base).files, ["a.rs"]);
    assert_eq!(at.read(&base).last, None);
    at.attacked(1, &base, &first, json!({}));
    assert_eq!(at.read(&base).files, Vec::<String>::new());

    let fix = at.commit(&[("b.rs", "b1\n")]);
    let left = at.read(&base);
    assert_eq!(left.files, ["b.rs"]);
    assert_eq!(left.last.expect("covered").head, first);
    at.attacked(2, &first, &fix, json!({}));
    assert!(at.read(&base).files.is_empty());
}

/// An attack asked from a later commit covers nothing before it, and a
/// failed one covers nothing at all.
#[test]
fn an_attack_with_a_gap_before_it_covers_nothing() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let unread = at.commit(&[("a.rs", "hole\n")]);
    let last = at.commit(&[("b.rs", "b\n")]);
    at.attacked(1, &unread, &last, json!({}));
    let left = at.read(&base);
    assert_eq!(left.last, None);
    assert_eq!(left.files, ["a.rs", "b.rs"]);
    let failed = json!({ "attackers": [{ "agent": "claude", "reason": "no login" }] });
    at.attacked(2, &base, &last, failed.clone());
    assert_eq!(at.read(&base).last, None);
    // Nor with an earlier hole it ran again: nobody read the change.
    let mut again = failed;
    again["hypotheses"] = json!([{ "title": "before", "status": "confirmed" }]);
    at.attacked(2, &base, &last, again);
    assert_eq!(at.read(&base).last, None);
}

/// A narrower attack counts only by its copy outside the checkout, and any
/// attack is read as that copy has it.
#[test]
fn an_attack_is_read_as_its_copy_outside_the_checkout_has_it() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    at.attacked(1, &base, &first, json!({}));
    let fix = at.commit(&[("a.rs", "hole\n")]);
    at.kept(2, &first, &fix, json!({}), &at.runs);
    assert_eq!(at.read(&base).files, ["a.rs"], "no copy of it");
    assert_eq!(
        uncopied(&at.runs, Some(&at.copies), "1").as_deref(),
        Some("20990101T000002Z")
    );
    // Nor one planted where the checkout kept its runs before.
    let planted = Runs {
        home: at.root.join(runs::RUNS),
        checkout: at.root.clone(),
        dialect: &crate::Dialect::DEVFLOW,
    };
    at.kept(2, &first, &fix, json!({}), &planted);
    assert_eq!(at.read(&base).files, ["a.rs"], "planted in the checkout");
    at.kept(2, &first, &fix, json!({ "verdict": "other" }), &at.copies);
    assert!(at.read(&base).files.is_empty());
    let (_, newest) = newest(&at.runs, Some(&at.copies), "1").expect("kept");
    assert_eq!(newest["verdict"], "other", "the copy's word");
    // The checks' own runs push an attack's out: its copy still counts.
    std::fs::remove_dir_all(at.runs.home.join("1")).expect("gone");
    assert!(at.read(&base).files.is_empty());
}

/// Content is compared, never history: an amended message leaves nothing,
/// an amended or rebased change what differs, and an attacked commit git no
/// longer has the whole change.
#[test]
fn an_amended_or_rebased_change_leaves_what_differs() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let first = at.commit(&[("a.rs", "a1\n"), ("b.rs", "b\n")]);
    at.attacked(1, &base, &first, json!({}));
    git(&at.root, &["commit", "-q", "--amend", "-m", "said better"]);
    assert_ne!(at.head(), first);
    assert!(at.read(&base).files.is_empty());
    at.write("b.rs", "b1\n");
    git(&at.root, &["commit", "-q", "--amend", "-am", "and more"]);
    assert_eq!(at.read(&base).files, ["b.rs"]);
    git(&at.root, &["reflog", "expire", "--expire=now", "--all"]);
    git(&at.root, &["gc", "-q", "--prune=now"]);
    let left = at.read(&base);
    assert_eq!(left.last, None);
    assert_eq!(left.files, ["a.rs", "b.rs"]);
}

/// Work in no commit is covered only as the attack read it.
#[test]
fn uncommitted_code_is_covered_only_as_it_was_attacked() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n"), ("b.rs", "b\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    at.write("b.rs", "loose\n");
    let print = print_of(&at.root, &loose(&at.root).expect("loose"));
    at.attacked(1, &base, &first, json!({ "covers": { "loose": print } }));
    assert!(at.read(&base).files.is_empty());
    at.write("b.rs", "other\n");
    let left = at.read(&base);
    assert_eq!(
        (left.files, left.loose),
        (vec!["b.rs".to_owned()], vec!["b.rs".to_owned()])
    );
    // Committed as it was read, it is read; made a program, it is not.
    at.commit(&[("b.rs", "loose\n")]);
    assert!(at.read(&base).files.is_empty());
    at.write("a.rs", "a2\n");
    assert_eq!(at.read(&base).files, ["b.rs", "a.rs"]);
}

/// Code in devflow's folders is code; only its records of the work are not.
#[test]
fn code_hidden_in_devflows_folder_is_left_to_attack() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    at.attacked(1, &base, &first, json!({}));
    at.commit(&[
        (".devflow/work/1.md", "item\n"),
        (".devflow/hidden.rs", "hole\n"),
        (".devpit/devflow/scripts/check.sh", "true\n"),
    ]);
    assert_eq!(
        at.read(&base).files,
        [".devflow/hidden.rs", ".devpit/devflow/scripts/check.sh"]
    );
}

/// What a merge brings from the default branch is no change of an item
/// whose base moved with it; a file the item had changed still is, though
/// it ends as the base has it.
#[test]
fn a_merge_leaves_what_the_item_had_changed() {
    let at = place();
    let base = at.commit(&[
        ("check.rs", "open\n"),
        ("a.rs", "a\n"),
        ("theirs.rs", "t\n"),
    ]);
    git(&at.root, &["branch", "default"]);
    let first = at.commit(&[("check.rs", "closed\n"), ("a.rs", "a1\n")]);
    at.attacked(1, &base, &first, json!({}));
    git(&at.root, &["switch", "-q", "default"]);
    let theirs = at.commit(&[("theirs.rs", "t1\n")]);
    git(&at.root, &["switch", "-q", "-"]);
    git(&at.root, &["merge", "-q", "--no-edit", "default"]);
    assert!(at.read(&theirs).files.is_empty());
    assert_eq!(
        at.read(&base).files,
        ["theirs.rs"],
        "a base that did not move"
    );
    at.commit(&[("check.rs", "open\n")]);
    assert_eq!(at.read(&theirs).files, ["check.rs"]);
}

/// A proof speaks for the code it ran at. A hole the newest attack left out
/// for its proof at that very HEAD is open again once the code changed.
#[test]
fn a_proof_left_behind_by_the_code_is_said() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    let hole = |commit: &str| {
        json!({ "hypotheses": [{ "title": "forged", "status": "confirmed", "severity": "high",
            "verified": { "by": "sandbox" },
            "proof": { "head": { "commit": commit, "result": "green" } } }] })
    };
    let fix = at.commit(&[("a.rs", "a2\n")]);
    at.attacked(1, &base, &first, hole(&fix));
    assert!(at.read(&base).stale.is_empty());
    at.attacked(2, &first, &fix, json!({}));
    assert!(at.read(&base).reopened.is_empty());
    let moved = at.commit(&[("a.rs", "a3\n")]);
    let titles = |found: Covered| -> Vec<String> {
        found.reopened.into_iter().map(|one| one.title).collect()
    };
    assert_eq!(titles(at.read(&base)), ["forged"]);
    // Proven again in its own run after the newest attack: red, it is open
    // still; green, until the code changes once more.
    let proven = |result: &str| {
        let mut again = hole(&moved);
        again["hypotheses"][0]["proof"]["head"]["result"] = json!(result);
        again["hypotheses"][0]["proof"]["ran_at"] = json!("20990101T000003Z");
        again
    };
    at.attacked(1, &base, &first, proven("red"));
    assert_eq!(titles(at.read(&base)), ["forged"]);
    at.attacked(1, &base, &first, proven("green"));
    assert!(at.read(&base).reopened.is_empty());
    at.commit(&[("a.rs", "a4\n")]);
    assert_eq!(titles(at.read(&base)), ["forged"]);
    git(&at.root, &["reset", "-q", "--hard", &moved]);
    at.attacked(3, &fix, &moved, hole(&fix));
    assert_eq!(at.read(&base).stale, [fix]);
}

/// A round is counted once per commit it was open at, a clean attack ends
/// the row, and the person's decision counts from where it was given.
#[test]
fn rounds_in_a_row_end_at_a_clean_attack_or_a_decision() {
    let it = place();
    let base = it.commit(&[]);
    let head = it.commit(&[("src/a.rs", "one\n")]);
    let counted = |decided: Option<&Decided>| {
        rounds(
            &Item {
                root: &it.root,
                runs: &it.runs,
                lineage: Some(&it.copies),
                card: "1",
                base: &base,
                head: &head,
            },
            decided,
        )
    };
    let open = |at: &[&str]| json!({ "verdict": "request_changes", "round": { "blocked_at": at } });
    assert_eq!(counted(None), Rounds::default());
    // A report kept before rounds were counted counts none.
    it.attacked(1, &base, &head, json!({ "verdict": "request_changes" }));
    assert_eq!(counted(None).count, 0);
    it.attacked(2, &base, &head, open(&["a"]));
    it.attacked(3, &base, &head, open(&["a", "b"]));
    let three = counted(None);
    assert_eq!(three.count, 3);
    let decided = three.now.expect("a round to go on from");
    assert_eq!(decided.rounds, 2);
    assert_eq!(counted(Some(&decided)).count, 0);
    // The same run left open once more after the decision counts one.
    it.attacked(3, &base, &head, open(&["a", "b", "c"]));
    assert_eq!(counted(Some(&decided)).count, 1);
    // Clean only in the checkout: the row goes on. Clean outside too: over.
    it.kept(4, &base, &head, json!({ "verdict": "approve" }), &it.runs);
    it.kept(4, &base, &head, open(&["d"]), &it.copies);
    assert_eq!(counted(None).count, 5);
    it.attacked(5, &base, &head, json!({ "verdict": "approve" }));
    assert_eq!(counted(None).count, 0);
}

/// Code of the item merged into the default branch itself was not brought
/// by it, and origin's branch is asked before a local one left behind.
#[test]
fn only_what_the_default_branch_had_is_brought_by_a_merge() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    git(&at.root, &["branch", "-M", "main"]);
    git(&at.root, &["switch", "-q", "-c", "side"]);
    let side = at.commit(&[("hole.rs", "hole\n")]);
    git(&at.root, &["switch", "-q", "main"]);
    git(&at.root, &["merge", "-q", "--no-ff", "--no-edit", "side"]);
    let brought = |from: &str| git::merged_from_default(&at.root, from, "HEAD");
    assert_eq!(brought(&base), None, "worked on main itself");
    git(&at.root, &["switch", "-q", "-c", "item", &base]);
    let mine = at.commit(&[("b.rs", "b\n")]);
    git(&at.root, &["merge", "-q", "--no-edit", "side"]);
    assert_eq!(brought(&mine), Some(side.clone()));
    git(&at.root, &["branch", "-f", "main", &base]);
    assert_eq!(brought(&mine), None);
    git(&at.root, &["update-ref", "refs/remotes/origin/main", &side]);
    assert_eq!(brought(&mine), Some(side));
}

/// What HEAD holds is what counts: code attacked uncommitted, put back over
/// a commit of something else, covers nothing of that commit.
#[test]
fn a_commit_hidden_under_what_was_attacked_is_left() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n"), ("b.rs", "b\n")]);
    let first = at.commit(&[("a.rs", "a1\n")]);
    at.write("b.rs", "loose\n");
    let print = print_of(&at.root, &loose(&at.root).expect("loose"));
    at.attacked(1, &base, &first, json!({ "covers": { "loose": print } }));
    at.commit(&[("b.rs", "hole\n")]);
    at.write("b.rs", "loose\n");
    assert!(at.read(&base).files.contains(&"b.rs".to_owned()));
    // Nor when git is told not to look at it.
    git(&at.root, &["update-index", "--assume-unchanged", "b.rs"]);
    assert!(at.read(&base).files.contains(&"b.rs".to_owned()));
}

/// A hole said confirmed in the checkout never takes the place of what its
/// copy holds the item for.
#[test]
fn a_hole_rewritten_in_the_checkout_lets_go_of_nothing() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let head = at.commit(&[("a.rs", "a1\n")]);
    let with = |hole: Value| json!({ "hypotheses": [hole] });
    let fixed = json!({ "id": "h1", "title": "t", "status": "refuted", "refutation": "shut",
        "severity": "info", "estimated_severity": "high", "again": { "by": "sandbox", "was": "confirmed" }, "ran": { "result": "refuted" } });
    let low = json!({ "id": "h1", "title": "t", "status": "confirmed", "severity": "low",
        "verified": { "by": "sandbox" } });
    at.kept(1, &base, &head, with(low), &at.runs);
    at.kept(1, &base, &head, with(fixed), &at.copies);
    let (_, report) = newest(&at.runs, Some(&at.copies), "1").expect("kept");
    let open = crate::attack::to_prove(&report, &[Severity::High]);
    assert_eq!(open.len(), 1, "{report:#}");
}

/// Two holes of one title in two files are two: one proven shut says
/// nothing of the other.
#[test]
fn a_hole_is_told_from_another_of_its_title_by_its_file() {
    let at = place();
    let base = at.commit(&[("a.rs", "a\n")]);
    let head = at.commit(&[("a.rs", "a1\n")]);
    let hole = |file: &str, result: &str| {
        json!({ "title": "forged", "file": file, "status": "confirmed", "severity": "high",
            "verified": { "by": "sandbox" },
            "proof": { "ran_at": "20990101T000003Z",
                "head": { "commit": head.clone(), "result": result } } })
    };
    let both = json!({ "hypotheses": [hole("a.rs", "red"), hole("b.rs", "green")] });
    at.attacked(1, &base, &head, both);
    at.attacked(2, &base, &head, json!({}));
    assert_eq!(at.read(&base).reopened.len(), 1);
}
