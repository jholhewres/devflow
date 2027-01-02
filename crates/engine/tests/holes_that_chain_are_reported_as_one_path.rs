//! Holes that chain are reported as one path: a hypothesis may name the
//! others of its answer it builds on, keeps them by the ids devflow gave
//! them, is listed in the reports with each step's id, file and class, and
//! is confirmed only by its own exploit's run.

mod common;

use devflow_engine::config::{self, Config};
use devflow_engine::paths::Real as _;
use devflow_engine::{attack, attack_report, Dialect};
use serde_json::{json, Value};

const FILE: &str = "src/auth/session.rs";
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

/// A hypothesis of the answer with an exploit, as its attacker said it.
fn tried(id: &str, class: &str, line: u64, severity: &str) -> Value {
    json!({ "id": id, "title": SAID, "class": class, "file": FILE, "line": line,
        "severity": severity, "status": "tried", "reason": SAID, "impact": SAID, "fix": SAID,
        "exploit": { "path": format!("tests/{id}.sh"), "test": format!("exploit-{id}"),
                     "code": format!("echo 'devflow-hole {id}: it is there'; exit 1"),
                     "fails_with": format!("devflow-hole {id}: it is there") } })
}

/// The answer: two low holes, the attacker's own numbering for the first,
/// a critical chain of them with an exploit doing the whole path, and a
/// chain naming an id the answer does not hold.
fn answer() -> Value {
    let mut path = tried("h3", "secrets", 80, "critical");
    path["chain"] = json!(["first", "h2"]);
    let mut nowhere = tried("h4", "authz", 120, "high");
    nowhere["chain"] = json!(["h2", "h7"]);
    json!({ "version": 1, "hypotheses": [
        tried("first", "sqli", 1, "low"),
        tried("h2", "authz", 40, "low"),
        path,
        nowhere,
    ] })
}

/// The attack of a repository whose attacker answers [`answer`], with no
/// sandbox: each exploit waits for the session's run.
fn attacked(root: &std::path::Path) -> (attack::Done, Config) {
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src/auth")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(FILE), "fn a() {}\n").expect("code");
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
    let config = config::parse(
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
    (done, config)
}

/// The markdown report's "Chains" section, up to the next one.
fn chains_section(markdown: &str) -> String {
    markdown
        .split("## Chains\n")
        .nth(1)
        .expect("its own section")
        .split(['#', '|'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_chain_of_two_holes_is_kept_by_their_ids_and_reported_with_each_steps_id_file_and_class() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let (done, _) = attacked(&root);
    let report = &done.report;
    let list = report["hypotheses"].as_array().expect("hypotheses");
    assert_eq!(list.len(), 4, "{report:#}");
    assert_eq!(list[2]["chain"], json!(["h1", "h2"]), "{report:#}");
    assert!(list[3].get("chain").is_none(), "{:#}", list[3]);
    assert_eq!(list[3]["chain_dropped"], attack::CHAIN_DROPPED[0]);

    let known = attack_report::Known::of(report);
    let shown = attack_report::json_of(report, &known);
    assert_eq!(
        shown["chains"],
        json!([{ "id": "h3", "severity": "critical", "status": "tried", "steps": [
            { "id": "h1", "class": "sqli", "file": FILE, "line": 1 },
            { "id": "h2", "class": "authz", "file": FILE, "line": 40 },
        ] }]),
        "{shown:#}"
    );
    assert_eq!(shown["hypotheses"][2]["chain"], json!(["h1", "h2"]));
    let markdown = attack_report::markdown(report, &known);
    let chains = chains_section(&markdown);
    assert!(
        chains.contains(&format!(
            "- h3, critical, tried: h1 sqli at `{FILE}:1`, then h2 authz at `{FILE}:40`.\n"
        )),
        "{markdown}"
    );
    assert!(
        chains.contains(&format!(
            "- h4 keeps no chain: {}.\n",
            attack::CHAIN_DROPPED[0]
        )),
        "{markdown}"
    );
    let json_text = shown.to_string();
    for leak in ["abcdef1234567890", "10.0.0.5", "token="] {
        assert!(
            !markdown.contains(leak) && !json_text.contains(leak),
            "{leak}"
        );
    }
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_chain_is_confirmed_only_by_its_own_exploits_run_never_by_its_steps() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let (done, config) = attacked(&root);
    let folder = std::path::Path::new(&done.folder);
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
    // Both steps confirmed: the chain is still only tried, and the low
    // steps hold nothing.
    let steps = attack::verified(
        folder,
        &config,
        &[ran("h1", "confirmed"), ran("h2", "confirmed")],
    )
    .expect("steps");
    assert_eq!(steps["hypotheses"][2]["status"], "tried", "{steps:#}");
    assert_eq!(steps["counts"]["confirmed"], 2);
    // It holds nothing either way, but nobody ran it: no approval yet.
    assert_eq!(steps["verdict"], "unproven");
    assert_eq!(steps["unrun"], json!(["h3", "h4"]));
    // Its own exploit red, its steps refuted since: the chain is confirmed
    // and holds the item at its own severity.
    let own = attack::verified(
        folder,
        &config,
        &[
            ran("h3", "confirmed"),
            ran("h1", "refuted"),
            ran("h2", "refuted"),
        ],
    )
    .expect("its own");
    assert_eq!(own["hypotheses"][2]["status"], "confirmed", "{own:#}");
    assert_eq!(own["hypotheses"][2]["severity"], "critical");
    assert_eq!(own["verdict"], "request_changes");
    let markdown = attack_report::markdown(&own, &attack_report::Known::of(&own));
    assert!(
        chains_section(&markdown).contains(&format!(
            "- h3, critical, confirmed: h1 sqli at `{FILE}:1`, then h2 authz at `{FILE}:40`.\n"
        )),
        "{markdown}"
    );
}
