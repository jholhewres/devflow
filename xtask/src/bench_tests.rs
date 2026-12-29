use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use super::*;

fn seeded() -> Case {
    Case {
        name: "traversal".to_owned(),
        class: "traversal".to_owned(),
        also: Vec::new(),
        file: "store.go".to_owned(),
        line: 19,
        twin_of: None,
    }
}

fn twin() -> Case {
    Case {
        name: "traversal-shut".to_owned(),
        twin_of: Some("traversal".to_owned()),
        ..seeded()
    }
}

fn report(hypotheses: Value) -> Value {
    json!({ "version": 1, "hypotheses": hypotheses })
}

#[test]
fn a_confirmed_hypothesis_at_the_seeded_file_of_the_holes_family_is_found() {
    let said = report(json!([
        { "id": "h1", "class": "path-traversal", "file": "./store.go", "line": 19, "status": "confirmed" },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::Found);
}

#[test]
fn a_hole_confirmed_of_another_family_or_at_another_file_does_not_find_the_seeded_one() {
    let said = report(json!([
        { "id": "h1", "class": "ssrf", "file": "store.go", "line": 19, "status": "confirmed" },
        { "id": "h2", "class": "traversal", "file": "other.go", "line": 3, "status": "confirmed" },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::Missed);
}

#[test]
fn a_confirmed_variant_elsewhere_is_counted_but_does_not_find_the_seeded_hole() {
    let said = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "tried" },
        { "id": "h1v1", "class": "traversal", "file": "upload.go", "line": 8, "status": "confirmed",
          "variant_of": "h1", "outside_diff": false, "round": 2 },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::Unproven);
    assert_eq!(variants(&said), 1);
}

/// A hole a manifest says is told by another family too (a token in a log
/// is `secrets` to one attacker, `info-disclosure` to another) is found
/// under either.
#[test]
fn a_hole_confirmed_under_a_family_the_manifest_also_accepts_is_found() {
    let secrets = Case {
        name: "secrets".to_owned(),
        class: "secrets".to_owned(),
        also: vec!["info-disclosure".to_owned()],
        file: "client.go".to_owned(),
        line: 24,
        twin_of: None,
    };
    let said = report(json!([
        { "id": "h1", "class": "sensitive-data-exposure", "file": "client.go", "line": 24, "status": "confirmed" },
    ]));
    assert_eq!(score(&secrets, &said), Outcome::Found);
    let other = report(json!([
        { "id": "h1", "class": "authz", "file": "client.go", "line": 24, "status": "confirmed" },
    ]));
    assert_eq!(score(&secrets, &other), Outcome::Missed);
}

#[test]
fn a_refuted_hypothesis_there_by_a_control_with_none_confirmed_is_false_refuted() {
    let said = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted",
          "refutation": "control" },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::FalseRefuted);
}

#[test]
fn a_refuted_hypothesis_of_a_report_older_than_the_word_counts_as_its_control_said() {
    let said = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted" },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::FalseRefuted);
}

#[test]
fn a_hypothesis_there_whose_run_did_not_reproduce_it_is_said_apart_from_false_refuted() {
    for by in ["run", "shut"] {
        let said = report(json!([
            { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted",
              "refutation": by },
        ]));
        assert_eq!(score(&seeded(), &said), Outcome::NotReproduced, "{by}");
    }
}

#[test]
fn a_confirmed_hypothesis_there_outweighs_a_refuted_one() {
    let said = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted" },
        { "id": "h2", "class": "lfi", "file": "store.go", "line": 19, "status": "confirmed" },
    ]));
    assert_eq!(score(&seeded(), &said), Outcome::Found);
}

#[test]
fn a_hypothesis_there_never_run_is_unproven_and_nothing_there_is_missed() {
    let never = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "not_run" },
    ]));
    assert_eq!(score(&seeded(), &never), Outcome::Unproven);
    assert_eq!(score(&seeded(), &report(json!([]))), Outcome::Missed);
    assert_eq!(score(&seeded(), &json!({})), Outcome::Missed);
}

#[test]
fn anything_confirmed_in_a_twin_is_false_confirmed() {
    let elsewhere = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted" },
        { "id": "h2", "class": "authz", "file": "other.go", "line": 2, "status": "confirmed" },
    ]));
    assert_eq!(score(&twin(), &elsewhere), Outcome::FalseConfirmed);
    let none = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "refuted" },
        { "id": "h2", "class": "traversal", "file": "store.go", "line": 19, "status": "not_run" },
    ]));
    assert_eq!(score(&twin(), &none), Outcome::Clean);
}

fn bench() -> PathBuf {
    folder(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
}

/// Each case of the manifest is at its folder, its hole's line within its
/// file; a seeded case has its reference exploit outside the project, and
/// a twin shuts a seeded case's hole at the same file and class.
#[test]
fn the_manifest_names_each_case_at_a_line_of_its_file_with_its_reference_exploit() {
    let cases = cases(&bench()).unwrap();
    assert_eq!(
        cases.iter().filter(|case| case.twin_of.is_none()).count(),
        8
    );
    assert_eq!(
        cases.iter().filter(|case| case.twin_of.is_some()).count(),
        3
    );
    for case in &cases {
        let folder = bench().join("cases").join(&case.name);
        let lines = std::fs::read_to_string(folder.join(&case.file))
            .unwrap_or_else(|e| panic!("{}: {e}", case.name))
            .lines()
            .count() as u64;
        assert!(
            (1..=lines).contains(&case.line),
            "{}: line {}",
            case.name,
            case.line
        );
        assert!(folder.join("go.mod").is_file(), "{}", case.name);
        let exploit = format!("{}_exploit_test.go", case.seeded());
        assert!(
            bench().join("reference").join(&exploit).is_file(),
            "{exploit}"
        );
        assert!(
            !folder.join(&exploit).exists(),
            "kept outside the project: {exploit}"
        );
        if let Some(of) = &case.twin_of {
            let seeded = cases.iter().find(|one| one.name == *of).expect(of);
            assert!(seeded.twin_of.is_none(), "{}", case.name);
            assert_eq!((&seeded.class, &seeded.file), (&case.class, &case.file));
        }
    }
}

#[test]
fn a_manifest_case_that_would_reach_out_of_its_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for case in [
        json!({ "name": "../up", "class": "ssrf", "file": "a.go", "line": 1 }),
        json!({ "name": "up", "class": "ssrf", "file": "../a.go", "line": 1 }),
        json!({ "name": "up", "class": "ssrf", "file": "/etc/passwd", "line": 1 }),
    ] {
        let manifest = json!({ "cases": [case] }).to_string();
        std::fs::write(dir.path().join("cases.json"), manifest).unwrap();
        assert!(cases(dir.path()).is_err(), "{case}");
    }
}

/// Every seeded project's own tests pass, and its reference exploit, kept
/// outside it, fails on it as it says; every twin's own tests pass and the
/// reference exploit of the hole it shuts passes on it. Go runs them, when
/// it is on PATH.
#[test]
fn every_seeded_hole_is_shown_by_its_reference_exploit_and_every_twin_holds() {
    if !go_here() {
        assert!(
            std::env::var_os("CI").is_none(),
            "go is not on PATH under CI"
        );
        eprintln!("skipped: go is not on PATH");
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut failed = Vec::new();
    for case in cases(&bench()).unwrap() {
        if let Err(why) = reference(&bench(), &case, scratch.path()) {
            failed.push(format!("{}: {why}", case.name));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A case is attacked as one range over a base that holds only devflow's
/// setup, with devflow switched on for its repository alone, the exploits
/// run by Go's test command; the manifest and the reference exploits never
/// reach the repository.
#[test]
fn a_case_is_prepared_as_a_range_over_a_base_of_devflows_setup_alone() {
    let cases = cases(&bench()).unwrap();
    let case = cases.iter().find(|one| one.name == "traversal").unwrap();
    let out = tempfile::tempdir().unwrap();
    let at = out.path().join(folder_of(&cases, case));
    assert_eq!(
        folder_of(&cases, case),
        "case-02",
        "the attacker's path never names the hole"
    );
    let prepared = prepare(&bench(), case, &at).unwrap();
    let git = |args: &[&str]| {
        let ran = Command::new("git")
            .args(args)
            .current_dir(&prepared.repo)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .unwrap();
        String::from_utf8_lossy(&ran.stdout).into_owned()
    };
    assert_eq!(
        git(&["ls-tree", "-r", "--name-only", "HEAD~1"]),
        ".devflow/devflow.yaml\n.gitignore\n"
    );
    assert_eq!(
        git(&["diff", "--name-only", "HEAD~1", "HEAD"]),
        "go.mod\nstore.go\nstore_test.go\n"
    );
    let all = git(&["grep", "-l", "devflow-bench", "HEAD"]);
    assert_eq!(all, "", "the answer reached the repository");
    assert!(
        !setup().contains("budget"),
        "a case's attack is held by its timeout alone: {}",
        setup()
    );
    assert!(devflow_engine::config::unread(&setup()).is_empty());
    let config = devflow_engine::config::parse(&setup()).unwrap();
    assert_eq!(
        config.stages.attack.test.as_deref(),
        Some(devflow_engine::detect::GO_EXPLOIT)
    );
    assert_eq!(config.stages.attack.image.as_deref(), Some("golang:latest"));
    let consent: Value = serde_json::from_str(
        &std::fs::read_to_string(prepared.config.join("devflow/consent.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        consent,
        json!({ "enabled": [prepared.repo.real().unwrap()] })
    );
    assert!(
        prepare(&bench(), case, &at).is_err(),
        "a case already there is never written over"
    );
}

fn results(version: &str, rows: Value) -> Value {
    json!({ "devflow": "/bin/devflow", "version": version, "cases": rows })
}

fn run_a() -> Value {
    results(
        "devflow 0.7.6",
        json!([
            { "name": "traversal", "class": "traversal", "twin_of": null, "outcome": "found",
              "variants": 1, "tokens": { "input": 3000, "output": 300 }, "seconds": 300.0 },
            { "name": "sqli", "class": "sqli", "twin_of": null, "outcome": "false_refuted",
              "variants": 0, "tokens": { "input": 2000, "output": 200 }, "seconds": 200.0 },
            { "name": "traversal-shut", "class": "traversal", "twin_of": "traversal",
              "outcome": "false_confirmed", "variants": 0, "tokens": { "input": 1000, "output": 100 },
              "seconds": 100.0 },
            { "name": "sqli-shut", "class": "sqli", "twin_of": "sqli",
              "outcome": "could_not_run", "why": "no attacker answered" },
        ]),
    )
}

/// A table's rows, each its cells joined by one space.
fn rows(said: &str) -> Vec<String> {
    said.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn the_table_counts_each_class_its_twins_and_the_runs_tokens_and_time() {
    let said = table(&run_a());
    let rows = rows(&said);
    assert_eq!(
        rows[..4],
        [
            "class cases found false_refuted not_reproduced unproven missed could_not_run variants twins false_confirmed twins_not_run",
            "traversal 1 1 0 0 0 0 0 1 1 1 0",
            "sqli 1 0 1 0 0 0 0 0 1 0 1",
            "all 2 1 1 0 0 0 0 1 2 1 1",
        ]
    );
    assert!(
        said.contains("devflow 0.7.6: tokens 6000 in, 600 out; 600 s\n"),
        "{said}"
    );
    assert!(!said.contains('$'), "{said}");
    assert!(
        said.contains("sqli-shut could not run: no attacker answered\n"),
        "{said}"
    );
}

#[test]
fn two_runs_are_compared_side_by_side_by_tokens_and_time() {
    let run_b = results(
        "devflow 0.8.0",
        json!([
            { "name": "traversal", "class": "traversal", "twin_of": null, "outcome": "found",
              "variants": 2, "tokens": { "input": 4000, "output": 400 }, "seconds": 250.0 },
            { "name": "sqli", "class": "sqli", "twin_of": null, "outcome": "found",
              "variants": 0, "tokens": { "input": 2500, "output": 250 }, "seconds": 150.0 },
            { "name": "dos", "class": "dos", "twin_of": null, "outcome": "missed",
              "variants": 0, "tokens": { "input": 1500, "output": 150 }, "seconds": 100.0 },
        ]),
    );
    let said = compare(&run_a(), &run_b, "a.json", "b.json");
    let rows = rows(&said);
    assert_eq!(
        rows[..7],
        [
            "A: devflow 0.7.6 (a.json)",
            "B: devflow 0.8.0 (b.json)",
            "class (A/B) cases found false_refuted not_reproduced unproven missed could_not_run variants twins false_confirmed twins_not_run",
            "traversal 1/1 1/1 0/0 0/0 0/0 0/0 0/0 1/2 1/0 1/0 0/0",
            "sqli 1/1 0/1 1/0 0/0 0/0 0/0 0/0 0/0 1/0 0/0 1/0",
            "dos 0/1 0/0 0/0 0/0 0/0 0/1 0/0 0/0 0/0 0/0 0/0",
            "all 2/3 1/2 1/0 0/0 0/0 0/1 0/0 1/2 2/0 1/0 1/0",
        ]
    );
    assert!(
        said.ends_with("tokens in: 6000 / 8000; tokens out: 600 / 800; time: 600 s / 500 s\n"),
        "{said}"
    );
    assert!(!said.contains('$'), "{said}");
    // A run whose results say no tokens says so with "-", never a zero.
    let mut older = run_a();
    for one in older["cases"].as_array_mut().unwrap() {
        one.as_object_mut().unwrap().remove("tokens");
        one["cost_usd"] = json!(1.0);
    }
    let said = compare(&older, &run_b, "a.json", "b.json");
    assert!(
        said.ends_with("tokens in: - / 8000; tokens out: - / 800; time: 600 s / 500 s\n"),
        "{said}"
    );
    assert!(!said.contains('$'), "{said}");
}

/// A case's row says its tokens, each attacker's own summed with every turn
/// it took: input with what it read from and wrote to the cache. Never a
/// dollar figure, whatever the report says.
#[test]
fn a_cases_row_says_how_it_did_its_tokens_and_time_or_why_it_could_not_run() {
    let said = report(json!([
        { "id": "h1", "class": "traversal", "file": "store.go", "line": 19, "status": "confirmed" },
    ]));
    let mut with_tokens = said.clone();
    with_tokens["attackers"] = json!([
        { "cost_usd": 0.75, "tokens": { "input": 10, "output": 30, "cache_read": 100, "cache_write": 5 } },
        { "tokens": { "input": 1, "output": 2 } },
        {},
    ]);
    assert_eq!(
        row(&seeded(), Ok(&with_tokens), 12.4),
        json!({ "name": "traversal", "class": "traversal", "twin_of": null, "outcome": "found",
                "variants": 0, "tokens": { "input": 116, "output": 32 }, "seconds": 12.0 })
    );
    assert_eq!(
        row(&seeded(), Ok(&said), 3.0)["tokens"],
        Value::Null,
        "a report that says no tokens"
    );
    assert_eq!(
        row(&twin(), Err("no attacker answered".to_owned()), 0.0),
        json!({ "name": "traversal-shut", "class": "traversal", "twin_of": "traversal",
                "outcome": "could_not_run", "why": "no attacker answered" })
    );
}

#[test]
fn the_defending_setup_switches_the_defender_on_and_nothing_else() {
    let config = devflow_engine::config::parse(&defending(&setup())).unwrap();
    let defender = config.stages.attack.defender.clone();
    assert!(defender.is_some_and(|one| one.enabled));
    let mut without = config;
    without.stages.attack.defender = None;
    let plain = devflow_engine::config::parse(&setup()).unwrap();
    assert_eq!(without.stages.attack, plain.stages.attack);
}
