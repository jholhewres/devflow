//! A hypothesis whose exploit ran green, its attacker naming no control
//! that stops it, is not reproduced: attack.json says a green run alone
//! refuted it, the reports list it apart with the severity it would have,
//! and the next attack is free to try it again. Only a refutation with its
//! control named for its run, or read in the code, is refuted before; a
//! control counts only when it names a file of the checkout at HEAD.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use devflow_engine::config::{self, Config};
use devflow_engine::{attack, attack_report, Dialect};
use serde_json::{json, Value};

const SESSION: &str = "src/auth/session.rs";
const GUARD: &str = "src/auth/guard.rs";
const DIFF: &str = "diff --git a/src/auth/session.rs b/src/auth/session.rs\n--- a/src/auth/session.rs\n+++ b/src/auth/session.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+let claims = decode_unverified(cookie);\n";
const YAML: &str = "version: 1\nstages:\n  attack: { run: sensitive, test: 'sh \"$DEVFLOW_EXPLOIT\"', sandbox: off }\n";

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// A Claude Code that answers `hypotheses`, keeping the prompt it read.
fn fake_claude(dir: &Path, hypotheses: &Value) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let answer = json!({ "version": 1, "hypotheses": hypotheses });
    let envelope = json!({ "type": "result", "result": answer.to_string(), "total_cost_usd": 0.1 });
    std::fs::write(dir.join("answer.json"), envelope.to_string()).expect("answer");
    let script = dir.join("claude");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > '{0}/prompt.txt'\ncat '{0}/answer.json'\n",
            dir.display()
        ),
    )
    .expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
    script
}

/// A checkout of one commit holding the session and its guard, and the
/// runs' home outside it.
struct Project {
    _dir: tempfile::TempDir,
    root: PathBuf,
    checkout: PathBuf,
    head: String,
}

fn project() -> Project {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().canonicalize().expect("root");
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src/auth")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(SESSION), "fn a() {}\n").expect("code");
    std::fs::write(checkout.join(GUARD), "fn once() {}\n").expect("guard");
    git(&checkout, &["add", "-A"]);
    git(&checkout, &["commit", "-q", "-m", "first"]);
    let head = git(&checkout, &["rev-parse", "HEAD"]);
    Project {
        _dir: dir,
        root,
        checkout,
        head,
    }
}

impl Project {
    /// An attack of the item at HEAD whose attacker answers `hypotheses`,
    /// made at `at`: what came of it, and the prompt the attacker read.
    fn attack(&self, hypotheses: &Value, at: u64) -> (attack::Done, String) {
        let bin = self.root.join(format!("bin-{at}"));
        std::fs::create_dir_all(&bin).expect("bin");
        let claude = fake_claude(&bin, hypotheses);
        let reach =
            move |_: config::Agent| -> Result<String, String> { Ok(claude.display().to_string()) };
        let redact = |text: &str| text.to_owned();
        let config: Config = config::parse(YAML).expect("config");
        let files = vec![SESSION.to_owned()];
        let scratch = self.root.join("trees");
        let runs = devflow_engine::runs::Runs {
            dialect: &Dialect::DEVFLOW,
            home: self.root.join("home"),
            checkout: self.checkout.clone(),
        };
        let done = attack::attacked(&attack::Given {
            root: &self.checkout,
            runs: &runs,
            config: &config,
            card: devflow_engine::evidence::Card {
                id: "card_1",
                title: "Sessions",
                body: "",
            },
            git: devflow_engine::review::Git {
                base: &self.head,
                head: &self.head,
                files: &files,
                diff: DIFF,
            },
            brief: None,
            evidence: None,
            review: None,
            env: &[],
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(at),
            timeout: Duration::from_secs(60),
            reach: &reach,
            redact: &redact,
            personas: devflow_engine::review::Personas::default(),
            retro: false,
            scratch: Some(&scratch),
            flow: None,
            stack: None,
            ledger: None,
            lineage: None,
        })
        .expect("attacked");
        let prompt = std::fs::read_to_string(bin.join("prompt.txt")).expect("prompt");
        (done, prompt)
    }
}

/// A hypothesis tried with an exploit, naming `control` beside it.
fn tried(id: &str, title: &str, control: &str) -> Value {
    json!({ "id": id, "title": title, "class": "authn", "file": SESSION, "line": 1,
        "severity": "high", "status": "tried", "reason": "the cookie is never checked",
        "control": control,
        "exploit": { "path": format!("tests/{id}.sh"), "test": id, "code": "exit 1",
                     "fails_with": "devflow-hole: a forged cookie is accepted" } })
}

/// The ids of a list of hypotheses, in order.
fn ids(list: &Value) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one["id"].as_str().map(str::to_owned))
        .collect()
}

/// The JSON objects one section of a prompt lists, one a line.
fn listed(prompt: &str, heading: &str) -> Vec<Value> {
    prompt
        .split(heading)
        .nth(1)
        .unwrap_or_default()
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("a listed hypothesis"))
        .collect()
}

/// Each exploit ran green in the session's run, its attacker naming no
/// control for that run (one said beside the exploit before it ran counts
/// for nothing): not reproduced. attack.json says a run alone refuted
/// them, the reports list them apart with their estimated severity, and the
/// next attack lists them to be tried another way, never as refuted before.
/// What the attacker refuted reading the code is refuted before, its
/// control kept only when it names a file at HEAD.
#[test]
fn a_green_run_with_no_control_named_is_listed_not_reproduced_and_tried_again() {
    let project = project();
    let answered = json!([
        tried("h1", "a forged cookie is accepted", ""),
        tried("h2", "a replayed cookie is taken again", &format!("{GUARD}:1")),
        { "id": "h3", "title": "an expired cookie is taken", "class": "authn",
          "file": SESSION, "line": 1, "severity": "low", "status": "refuted",
          "reason": "expiry is checked", "control": "the session guard" },
        { "id": "h4", "title": "a cookie of another user is taken", "class": "authz",
          "file": SESSION, "line": 1, "severity": "medium", "status": "refuted",
          "reason": "each cookie is bound to its user", "control": GUARD },
    ]);
    let (done, _) = project.attack(&answered, 1_792_000_000);
    let folder = Path::new(&done.folder);
    let config: Config = config::parse(YAML).expect("config");
    let green = |id: &str| json!({ "hypothesis": id, "result": "refuted", "evidence": "green in the session's run" });
    let report = attack::verified(folder, &config, &[green("h1"), green("h2")]).expect("verified");

    let by: Vec<(String, Value)> = report["hypotheses"]
        .as_array()
        .expect("hypotheses")
        .iter()
        .map(|one| {
            (
                one["id"].as_str().unwrap_or_default().to_owned(),
                one["refutation"].clone(),
            )
        })
        .collect();
    assert_eq!(
        by,
        [
            ("h1".to_owned(), json!("run")),
            ("h2".to_owned(), json!("run")),
            ("h3".to_owned(), json!("control")),
            ("h4".to_owned(), json!("control")),
        ],
        "{report:#}"
    );
    assert_eq!(
        report["hypotheses"][1]["control"], "",
        "said before its run"
    );
    assert_eq!(report["hypotheses"][2]["control"], "");
    assert_eq!(report["hypotheses"][2]["control_said"], "the session guard");
    assert_eq!(report["counts"]["refuted"], 4);
    assert_eq!(report["counts"]["not_reproduced"], 2);
    assert_eq!(report["metrics"]["not_reproduced"], 2);

    attack_report::written(folder, &report).expect("reports");
    let json_report: Value = serde_json::from_str(
        &std::fs::read_to_string(folder.join(attack_report::JSON)).expect("json report"),
    )
    .expect("json");
    let shown = &json_report["hypotheses"];
    assert_eq!(shown[0]["refutation"], "run", "{json_report:#}");
    assert_eq!(shown[0]["estimated_severity"], "high");
    assert_eq!(shown[3]["refutation"], "control");
    assert_eq!(json_report["counts"]["not_reproduced"], 2);
    assert!(
        !json_report.to_string().contains("the session guard"),
        "the attacker's words stay in attack.json"
    );
    let markdown = std::fs::read_to_string(folder.join(attack_report::MARKDOWN)).expect("markdown");
    let apart = markdown
        .split("## Not reproduced")
        .nth(1)
        .expect("listed apart")
        .split(['#', '|'])
        .next()
        .unwrap_or_default();
    assert!(
        apart.contains("h1")
            && apart.contains("h2")
            && !apart.contains("h3")
            && !apart.contains("h4"),
        "{markdown}"
    );
    assert!(apart.contains("est. high"), "{apart}");
    assert!(
        apart.contains("its exploit ran green; no control was named"),
        "{apart}"
    );

    let (_, prompt) = project.attack(&json!([]), 1_792_000_060);
    let refuted = listed(&prompt, "## Refuted before");
    assert_eq!(ids(&json!(refuted)), ["h3", "h4"], "{prompt}");
    let not_reproduced = listed(&prompt, "## Not reproduced before");
    assert_eq!(ids(&json!(not_reproduced)), ["h1", "h2"], "{prompt}");
    assert_eq!(not_reproduced[0]["run"], report["run"]);
    assert_eq!(not_reproduced[0]["severity"], "high", "its estimate");
}
