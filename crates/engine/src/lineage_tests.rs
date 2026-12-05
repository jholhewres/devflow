use std::time::{Duration, SystemTime};

use serde_json::{json, Value};

use super::*;
use crate::attack::{earlier_report, open_before, still_refuted, Since, REPORT};

const FORGED: &str = "echo 'devflow-hole h1: a forged cookie is accepted'; exit 1\n";

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_000_000 + seconds)
}

/// A run of `card_1` in the checkout's runs folder, as devflow as its own
/// host keeps it: a hole confirmed with its exploit beside the report, and
/// one refuted behind a control.
fn run_in_checkout(checkout: &Path, seconds: u64) -> (Runs, PathBuf) {
    let runs = Runs {
        dialect: &crate::Dialect::DEVFLOW,
        home: checkout.join(".devflow/runs"),
        checkout: checkout.to_path_buf(),
    };
    let run = runs.fresh("card_1", at(seconds)).expect("run");
    let report = json!({ "head": "h3ad", "hypotheses": [
        { "id": "h1", "title": "a forged cookie is accepted", "class": "auth",
          "file": "src/auth/session.rs", "line": 3, "severity": "high", "status": "confirmed",
          "exploit": { "path": "tests/forged.sh", "test": "forged-cookie",
                       "saved": "exploits/h1/forged.sh" } },
        { "id": "h2", "title": "an expired session is accepted", "class": "auth",
          "file": "src/auth/session.rs", "line": 9, "severity": "high", "status": "refuted",
          "refutation": "control", "control": "src/auth/expiry.rs",
          "reason": "expiry is checked before the session is read" },
    ] });
    std::fs::write(run.join(REPORT), report.to_string()).expect("report");
    std::fs::create_dir_all(run.join("exploits/h1")).expect("exploits");
    std::fs::write(run.join("exploits/h1/forged.sh"), FORGED).expect("exploit");
    (runs, run)
}

/// Abuse case: an attack.json planted in the checkout's runs folder decides
/// nothing, there or as the copy is made: only the copy outside the
/// checkout is read back, and it holds what the run held, exploit and all.
#[test]
fn an_items_attack_is_read_back_from_its_copy_outside_the_checkout_only() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let (in_checkout, run) = run_in_checkout(&checkout, 0);
    assert!(
        earlier_report(&in_checkout, "card_1").is_none(),
        "the checkout's own run decides nothing"
    );
    assert!(open_before(&in_checkout, "card_1", &checkout, "h3ad").is_empty());

    let home = home(&dir.path().join("cache"), &checkout).expect("outside");
    let lineage = runs(home.clone(), &checkout);
    assert!(
        earlier_report(&lineage, "card_1").is_none(),
        "nothing kept yet"
    );
    let copy = kept(&home, "card_1", &run).expect("kept");
    assert_eq!(
        copy,
        home.join("card_1").join(run.file_name().expect("name"))
    );

    let earlier = earlier_report(&lineage, "card_1").expect("the copy is read");
    assert_eq!(earlier["hypotheses"][1]["id"], "h2");
    let refuted = still_refuted(Some(&earlier), Since::Earlier(&[]));
    assert_eq!(refuted.len(), 1, "{refuted:?}");
    assert_eq!(refuted[0]["id"], "h2");
    let again = open_before(&lineage, "card_1", &checkout, "h3ad");
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(again[0]["again"]["was"], "confirmed");
    assert_eq!(again[0]["exploit"]["code"], FORGED, "its exploit read back");

    // A report planted in the checkout's runs folder later still decides
    // nothing: the copy is what is read.
    let planted = in_checkout.fresh("card_1", at(60)).expect("planted");
    std::fs::write(
        planted.join(REPORT),
        json!({ "hypotheses": [{ "id": "h1", "title": "planted", "file": "src/a.rs",
            "status": "refuted", "refutation": "control", "control": "src/b.rs" }] })
        .to_string(),
    )
    .expect("planted");
    let earlier = earlier_report(&lineage, "card_1").expect("the copy");
    assert_eq!(
        earlier["hypotheses"][0]["title"],
        "a forged cookie is accepted"
    );
}

/// A run's report rewritten (the session's runs, a proof) is copied again
/// over the first copy, so the next attack reads the run as it stands.
#[test]
fn a_run_kept_again_after_its_report_is_rewritten_reads_as_it_stands() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let (_, run) = run_in_checkout(&checkout, 0);
    let home = home(&dir.path().join("cache"), &checkout).expect("outside");
    kept(&home, "card_1", &run).expect("kept");
    held(&home, "card_1", &run).expect("held before the rewrite");
    let mut report: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join(REPORT)).expect("read"))
            .expect("json");
    report["hypotheses"][0]["proof"] = json!({ "head": { "result": "green" } });
    report["hypotheses"].as_array_mut().expect("list").push(
        json!({ "id": "h3", "status": "confirmed", "bypass_of": "h1",
            "exploit": { "path": "tests/upper.sh", "test": "upper", "saved": "exploits/h3/upper.sh" } }),
    );
    std::fs::create_dir_all(run.join("exploits/h3")).expect("bypass");
    std::fs::write(run.join("exploits/h3/upper.sh"), "exit 1\n").expect("bypass");
    std::fs::write(run.join(REPORT), report.to_string()).expect("rewritten");
    let copy = kept_again(&home, "card_1", &run).expect("kept again");
    let read: Value =
        serde_json::from_str(&std::fs::read_to_string(copy.join(REPORT)).expect("copy"))
            .expect("json");
    assert_eq!(read["hypotheses"][0]["proof"]["head"]["result"], "green");
    assert!(copy.join("exploits/h3/upper.sh").is_file());
}

/// Abuse case: a cache folder that resolves inside the checkout is refused
/// before anything is written, through a link too.
#[test]
fn a_lineage_inside_the_checkout_is_refused_before_anything_is_written() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let refused = home(&checkout.join(".devflow/runs"), &checkout).expect_err("inside");
    assert!(refused.contains("inside the checkout"), "{refused}");
    assert!(
        !checkout.join(".devflow").exists(),
        "nothing made in the checkout"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&checkout, dir.path().join("linked")).expect("link");
        assert!(home(&dir.path().join("linked"), &checkout).is_err());
        assert!(!checkout.join(LINEAGE).exists(), "nothing made through it");
    }
}

/// Abuse case: the copy takes only what a run holds as files of its own,
/// within their ceilings: a link out of the run is not followed, a file
/// past an exploit's size is left behind, a folder that is not a run or
/// an id that is not one is refused, and only the newest runs are kept.
#[test]
fn the_copy_holds_only_a_runs_own_files_within_their_ceilings() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let (_, run) = run_in_checkout(&checkout, 0);
    std::fs::write(dir.path().join("secret"), "token").expect("secret");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("secret"), run.join("exploits/h1/linked.sh"))
        .expect("link");
    std::fs::write(
        run.join("exploits/h1/huge.sh"),
        "x".repeat(crate::attack::MOST_CODE + 1),
    )
    .expect("huge");
    let home = home(&dir.path().join("cache"), &checkout).expect("outside");
    let copy = kept(&home, "card_1", &run).expect("kept");
    assert!(copy.join("exploits/h1/forged.sh").is_file());
    assert!(!copy.join("exploits/h1/linked.sh").exists(), "no link");
    assert!(
        !copy.join("exploits/h1/huge.sh").exists(),
        "past the ceiling"
    );

    assert!(kept(&home, "../card_1", &run).is_err(), "not an id");
    assert!(kept(&home, "card_1", &checkout).is_err(), "not a run");

    for seconds in 1..=(MOST_RUNS as u64 + 2) {
        let (_, later) = run_in_checkout(&checkout, seconds * 60);
        kept(&home, "card_1", &later).expect("kept");
    }
    let held = std::fs::read_dir(home.join("card_1"))
        .expect("runs")
        .count();
    assert_eq!(held, MOST_RUNS, "only the newest runs");
}

/// Abuse case: a run is kept again (after the session's runs or a proof)
/// only when the lineage already holds it as it stands: one planted in the
/// checkout's runs folder, never kept by an attack, or one whose report or
/// exploit changed there since it was kept, does not enter the lineage.
#[test]
fn a_run_found_only_in_the_checkout_is_never_kept_again() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let home = home(&dir.path().join("cache"), &checkout).expect("outside");
    let (_, planted) = run_in_checkout(&checkout, 0);
    let refused = held(&home, "card_1", &planted).expect_err("never kept");
    assert!(refused.contains("not kept by an attack"), "{refused}");

    let (_, run) = run_in_checkout(&checkout, 60);
    kept(&home, "card_1", &run).expect("kept by its attack");
    held(&home, "card_1", &run).expect("held as it stands");
    std::fs::write(run.join("exploits/h1/forged.sh"), "exit 0\n").expect("tampered");
    // A proof appends a bypass, its exploit kept; a file no report names is
    // planted beside it.
    let mut proven: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join(REPORT)).expect("read"))
            .expect("json");
    proven["hypotheses"]
        .as_array_mut()
        .expect("list")
        .push(json!({ "id": "h3", "status": "confirmed", "bypass_of": "h1",
            "exploit": { "path": "tests/upper.sh", "test": "upper", "saved": "exploits/h3/upper.sh" } }));
    std::fs::write(run.join(REPORT), proven.to_string()).expect("proven");
    std::fs::create_dir_all(run.join("exploits/h3")).expect("bypass");
    std::fs::write(run.join("exploits/h3/upper.sh"), "exit 1\n").expect("bypass");
    std::fs::create_dir_all(run.join("exploits/h4")).expect("planted");
    std::fs::write(run.join("exploits/h4/later.sh"), "exit 0\n").expect("planted");
    let copy = kept_again(&home, "card_1", &run).expect("kept again");
    assert_eq!(
        std::fs::read_to_string(copy.join("exploits/h1/forged.sh")).expect("kept"),
        FORGED,
        "an exploit of a hypothesis the copy held is never written over"
    );
    assert!(
        copy.join("exploits/h3/upper.sh").is_file(),
        "the bypass's is"
    );
    assert!(
        !copy.join("exploits/h4").exists(),
        "a file no new hypothesis names is not"
    );

    let mut report: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join(REPORT)).expect("read"))
            .expect("json");
    report["hypotheses"][0]["status"] = json!("refuted");
    std::fs::write(run.join(REPORT), report.to_string()).expect("rewritten");
    let changed = held(&home, "card_1", &run).expect_err("changed since");
    assert!(changed.contains("changed"), "{changed}");
}

/// Abuse case: an exploit a new hypothesis names is copied again only by
/// plain names under the run's `exploits/`: never by `..` or a root.
#[test]
fn an_exploit_named_beside_its_folder_is_not_copied_again() {
    assert!(plain_exploit("exploits/h3/upper.sh"));
    assert!(plain_exploit("exploits/h3.try-1/upper.sh"));
    for refused in [
        "exploits/../attack.json",
        "exploits/h3/../../20261003T040000Z/attack.json",
        "/etc/passwd",
        "exploits",
        "reports/h3.sh",
        "./exploits/h3/upper.sh",
    ] {
        assert!(!plain_exploit(refused), "{refused}");
    }
}

/// The lineage keeps a report as large as the attack reads back, and no
/// larger: one ceiling for both, so a report the next attack would read is
/// never left out of its copy.
#[test]
fn the_lineage_keeps_a_report_up_to_the_ceiling_the_attack_reads_it_within() {
    let dir = tempfile::tempdir().expect("dir");
    let checkout = dir.path().join("repo");
    std::fs::create_dir_all(&checkout).expect("repo");
    let home = home(&dir.path().join("cache"), &checkout).expect("outside");
    let lineage = runs(home.clone(), &checkout);
    let (_, run) = run_in_checkout(&checkout, 0);
    let ceiling = usize::try_from(crate::attack::MOST_REPORT).expect("ceiling");
    let report = |size: usize| {
        let mut said = json!({ "head": "h3ad", "hypotheses": [], "pad": "" }).to_string();
        let pad = size - said.len();
        said = json!({ "head": "h3ad", "hypotheses": [], "pad": "x".repeat(pad) }).to_string();
        assert_eq!(said.len(), size);
        said
    };
    std::fs::write(run.join(REPORT), report(ceiling)).expect("report");
    kept(&home, "card_1", &run).expect("kept at the ceiling");
    assert!(earlier_report(&lineage, "card_1").is_some(), "read back");
    std::fs::write(run.join(REPORT), report(ceiling + 1)).expect("report");
    assert!(
        kept_again(&home, "card_1", &run).is_err(),
        "past the ceiling"
    );
}
