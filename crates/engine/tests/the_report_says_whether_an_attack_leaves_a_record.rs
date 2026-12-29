//! The report says whether an attack leaves a record: the attacker says of
//! each hypothesis whether the attempt leaves a record the project could
//! see, and where it is written when kept; attack.json keeps it, and the
//! reports list the holes and the refused attempts that leave none, in
//! devflow's words only.

mod common;

use devflow_engine::config::{self, Config};
use devflow_engine::paths::Real as _;
use devflow_engine::{attack, attack_report, Dialect};
use serde_json::{json, Value};

const FILE: &str = "src/auth/session.rs";
const AUDIT: &str = "src/audit.rs";
const DIFF: &str = "diff --git a/src/auth/session.rs b/src/auth/session.rs\n--- a/src/auth/session.rs\n+++ b/src/auth/session.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+let claims = decode_unverified(cookie);\n";
/// What the attacker says of each hypothesis, which no report may carry.
const SAID: &str = "posted token=abcdef1234567890abcdef to http://10.0.0.5/admin";

fn git(repo: &std::path::Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .status()
        .is_ok_and(|status| status.success());
    assert!(ok, "git {args:?}");
}

/// A Claude Code that answers with `answer`, in its envelope.
fn fake_claude(dir: &std::path::Path, answer: &Value) -> std::path::PathBuf {
    let envelope = json!({ "type": "result", "result": answer.to_string(), "total_cost_usd": 0.1 });
    std::fs::write(dir.join("answer.json"), envelope.to_string()).expect("answer");
    let script = dir.join("claude");
    common::written_apart(
        &script,
        &format!(
            "#!/bin/sh\ncat > /dev/null\ncat '{}/answer.json'\n",
            dir.display()
        ),
    );
    script
}

/// A hypothesis of the answer with an exploit, saying `record` and
/// `record_at` as its attacker wrote them.
fn tried(id: &str, class: &str, line: u64, record: Value, record_at: Value) -> Value {
    json!({ "id": id, "title": SAID, "class": class, "file": FILE, "line": line,
        "severity": "high", "status": "tried", "reason": SAID, "impact": SAID, "fix": SAID,
        "record": record, "record_at": record_at,
        "exploit": { "path": format!("tests/{id}.sh"), "test": format!("exploit-{id}"),
                     "code": format!("echo 'devflow-hole {id}: it is there'; exit 1"),
                     "fails_with": format!("devflow-hole {id}: it is there") } })
}

/// The answer: a hole that leaves no record, one recorded in the audit
/// file, an attempt a control refuses unrecorded, one recorded in a file
/// not at HEAD, one whose record is said in the attacker's own words, one
/// left untried, and one a green run alone refutes.
fn answer() -> Value {
    let refused = json!({ "id": "h3", "title": SAID, "class": "authz", "file": FILE, "line": 60,
        "severity": "medium", "status": "refuted", "reason": SAID, "control": FILE,
        "record": "none", "record_at": SAID });
    json!({ "version": 1, "hypotheses": [
        tried("h1", "sqli", 1, json!("none"), Value::Null),
        tried("h2", "authz", 40, json!("kept"), json!(format!("{AUDIT}:3"))),
        refused,
        tried("h4", "xss", 100, json!("kept"), json!("src/gone.rs:2")),
        tried("h5", "ssrf", 120, json!(SAID), json!(format!("{AUDIT}:3"))),
        tried("h6", "csrf", 140, json!("none"), Value::Null),
        tried("h7", "traversal", 160, json!("none"), Value::Null),
    ] })
}

/// The attack of a repository whose attacker answers [`answer`], with no
/// sandbox, and the session's runs of its exploits.
fn attacked(root: &std::path::Path) -> Value {
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src/auth")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(FILE), "fn a() {}\n").expect("code");
    std::fs::write(
        checkout.join(AUDIT),
        "fn a() {}\nfn b() {}\nfn audit() {}\n",
    )
    .expect("audit");
    git(&checkout, &["add", "-A"]);
    git(&checkout, &["commit", "-q", "-m", "first"]);
    let head = devflow_engine::git::head_of(&checkout).expect("head");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let claude = fake_claude(&bin, &answer());
    let reach =
        move |_: config::Agent| -> Result<String, String> { Ok(claude.display().to_string()) };
    let redact = |text: &str| text.to_owned();
    let runs = devflow_engine::runs::Runs {
        dialect: &Dialect::DEVFLOW,
        home: root.join("home"),
        checkout: checkout.clone(),
    };
    let config: Config = config::parse(
        "version: 1\nstages:\n  attack: { run: sensitive, test: 'sh \"$DEVFLOW_EXPLOIT\"', sandbox: off }\n",
    )
    .expect("config");
    let files = vec![FILE.to_owned()];
    let done = attack::attacked(&attack::Given {
        root: &checkout,
        runs: &runs,
        config: &config,
        card: devflow_engine::evidence::Card {
            id: "card_1",
            title: "Sessions",
            body: "",
        },
        git: devflow_engine::review::Git {
            base: &head,
            head: &head,
            files: &files,
            diff: DIFF,
        },
        brief: None,
        evidence: None,
        review: None,
        env: &[],
        at: std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_792_000_000),
        timeout: std::time::Duration::from_secs(60),
        reach: &reach,
        redact: &redact,
        personas: devflow_engine::review::Personas::default(),
        retro: false,
        scratch: None,
        flow: None,
        stack: None,
        ledger: None,
        lineage: None,
        narrow: None,
    })
    .expect("attacked");
    // A confirmed run quotes the words its exploit said it fails with.
    let ran = |id: &str, result: &str| {
        let said = done.report["hypotheses"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|one| one["id"] == id)
            .and_then(|one| one["exploit"]["fails_with"].as_str())
            .filter(|_| result == "confirmed")
            .map(|words| format!(": {words}"))
            .unwrap_or_default();
        json!({ "hypothesis": id, "result": result, "evidence": format!("{result} in the session's run{said}") })
    };
    attack::verified(
        std::path::Path::new(&done.folder),
        &config,
        &[
            ran("h1", "confirmed"),
            ran("h2", "confirmed"),
            ran("h4", "confirmed"),
            ran("h5", "confirmed"),
            ran("h7", "refuted"),
        ],
    )
    .expect("verified")
}

/// attack.json keeps `record` as kept, none or unknown, with the file and
/// line of where it is written when kept: one said kept with no place at
/// HEAD is not known.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn attack_json_keeps_whether_an_attempt_leaves_a_record_and_where() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let report = attacked(&root);
    let list = report["hypotheses"].as_array().expect("hypotheses");
    let records: Vec<(&str, Value, Value)> = list
        .iter()
        .map(|one| {
            (
                one["id"].as_str().unwrap_or_default(),
                one["record"].clone(),
                one["record_at"].clone(),
            )
        })
        .collect();
    assert_eq!(
        records,
        [
            ("h1", json!("none"), Value::Null),
            ("h2", json!("kept"), json!(format!("{AUDIT}:3"))),
            ("h3", json!("none"), Value::Null),
            ("h4", json!("unknown"), Value::Null),
            ("h5", json!("unknown"), Value::Null),
            ("h6", json!("none"), Value::Null),
            ("h7", json!("none"), Value::Null),
        ],
        "{report:#}"
    );
}

/// The markdown and JSON reports list the confirmed and the refuted
/// hypotheses that leave no record, or none devflow could place: a hole,
/// and an attempt a control refused; neither one untried nor one a green
/// run alone refuted. Only a record placed at HEAD keeps one off the list.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_reports_list_the_confirmed_and_refuted_hypotheses_that_leave_no_record() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let report = attacked(&root);
    let known = attack_report::Known::of(&report);
    let shown = attack_report::json_of(&report, &known);
    let records: Vec<(Value, Value)> = shown["hypotheses"]
        .as_array()
        .expect("hypotheses")
        .iter()
        .map(|one| (one["record"].clone(), one["record_at"].clone()))
        .collect();
    assert_eq!(
        records,
        [
            (json!("none"), Value::Null),
            (json!("kept"), json!(format!("{AUDIT}:3"))),
            (json!("none"), Value::Null),
            (json!("unknown"), Value::Null),
            (json!("unknown"), Value::Null),
            (json!("none"), Value::Null),
            (json!("none"), Value::Null),
        ],
        "{shown:#}"
    );
    assert_eq!(
        shown["no_record"],
        json!([
            { "id": "h1", "status": "confirmed", "class": "sqli", "file": FILE, "line": 1,
              "record": "none" },
            { "id": "h3", "status": "refuted", "class": "authz", "file": FILE, "line": 60,
              "record": "none" },
            { "id": "h4", "status": "confirmed", "class": "xss", "file": FILE, "line": 100,
              "record": "unknown" },
            { "id": "h5", "status": "confirmed", "class": "ssrf", "file": FILE, "line": 120,
              "record": "unknown" },
        ]),
        "{shown:#}"
    );
    let markdown = attack_report::markdown(&report, &known);
    let section = markdown
        .split("## Leaves no record\n")
        .nth(1)
        .expect("its own section")
        .split(['#', '|'])
        .next()
        .unwrap_or_default();
    assert!(
        section.contains(&format!(
            "- h1 sqli at `{FILE}:1`, confirmed.\n- h3 authz at `{FILE}:60`, refuted by a control.\n- h4 xss at `{FILE}:100`, confirmed, with no record devflow could place.\n- h5 ssrf at `{FILE}:120`, confirmed, with no record devflow could place.\n"
        )),
        "{markdown}"
    );
    for not_listed in ["h2", "h6", "h7"] {
        assert!(!section.contains(not_listed), "{not_listed}: {section}");
    }
    let sarif = attack_report::sarif(&report, &known);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    let record = |at: usize| results[at]["properties"]["record"].clone();
    assert_eq!(
        (record(0), record(1), record(3)),
        (json!("none"), json!("kept"), json!("unknown")),
        "{sarif:#}"
    );
    assert_eq!(results[1]["properties"]["recordAt"], format!("{AUDIT}:3"));
}

/// Abuse case: no word of the attacker reaches a report, the record and its
/// place included.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn no_word_of_the_attacker_about_a_record_reaches_a_report() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let report = attacked(&root);
    let known = attack_report::Known::of(&report);
    let shown = [
        attack_report::markdown(&report, &known),
        attack_report::json_of(&report, &known).to_string(),
        attack_report::sarif(&report, &known).to_string(),
    ];
    for said in &shown {
        for leak in ["abcdef1234567890", "10.0.0.5", "token=", "src/gone.rs"] {
            assert!(!said.contains(leak), "{leak}: {said}");
        }
    }
}
