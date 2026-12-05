//! A declared attacker may name a lens: where its turn starts reading, said
//! before what it is asked. One with none is asked as before. attack.json
//! names each attacker's lens beside what it found.

use devflow_engine::attack;
use devflow_engine::config::{self, Lens};
use serde_json::{json, Value};

const SESSION: &str = "src/auth/session.rs";
const DIFF: &str = "diff --git a/src/auth/session.rs b/src/auth/session.rs\n--- a/src/auth/session.rs\n+++ b/src/auth/session.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+let claims = decode_unverified(cookie);\n";

fn git(repo: &std::path::Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .status()
        .is_ok_and(|status| status.success());
    assert!(ok, "git {args:?}");
}

/// A Claude Code that keeps each call's prompt, numbered, and answers no
/// hypotheses.
#[cfg(unix)]
fn fake_claude(bin: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let said = json!({ "version": 1, "hypotheses": [] }).to_string();
    let envelope = json!({ "type": "result", "result": said, "total_cost_usd": 0.42 });
    std::fs::write(bin.join("answer.json"), envelope.to_string()).expect("answer");
    let script = bin.join("claude");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nn=$(($(cat '{0}/count' 2>/dev/null || echo 0) + 1))\necho \"$n\" > '{0}/count'\ncat > \"{0}/prompt-$n.txt\"\ncat '{0}/answer.json'\n",
            bin.display()
        ),
    )
    .expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
    script
}

/// The attack of a change with `attackers` declared, one after another: its
/// report and each attacker's prompt, in the order they were declared.
#[cfg(unix)]
fn attacked(attackers: &str) -> (Value, Vec<String>) {
    use std::time::{Duration, SystemTime};
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().canonicalize().expect("root");
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src/auth")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(SESSION), "fn a() {}\n").expect("code");
    git(&checkout, &["add", "-A"]);
    git(&checkout, &["commit", "-q", "-m", "first"]);
    let head = devflow_engine::git::head_of(&checkout).expect("head");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let claude = fake_claude(&bin);
    let reach =
        move |_: config::Agent| -> Result<String, String> { Ok(claude.display().to_string()) };
    let redact = |text: &str| text.to_owned();
    let runs = devflow_engine::runs::Runs {
        dialect: &devflow_engine::Dialect::DEVFLOW,
        home: root.join("home"),
        checkout: checkout.clone(),
    };
    let yaml = format!(
        "version: 1\nstages:\n  attack:\n    run: per-item\n    sandbox: 'off'\n    attackers:\n{attackers}"
    );
    let config = config::parse(&yaml).expect(&yaml);
    let files = vec![SESSION.to_owned()];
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
        at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_000_000),
        timeout: Duration::from_secs(60),
        reach: &reach,
        redact: &redact,
        personas: devflow_engine::review::Personas::default(),
        retro: false,
        scratch: None,
        flow: None,
        stack: None,
        ledger: None,
        lineage: None,
    })
    .expect("attacked");
    let calls = std::fs::read_to_string(bin.join("count"))
        .ok()
        .and_then(|count| count.trim().parse::<usize>().ok())
        .unwrap_or_default();
    let prompts = (1..=calls)
        .map(|at| std::fs::read_to_string(bin.join(format!("prompt-{at}.txt"))).expect("prompt"))
        .collect();
    (done.report, prompts)
}

/// What devflow tells an attacker of a lens: its paragraph in `LENSES`.
fn paragraph(lens: Lens) -> &'static str {
    attack::LENSES
        .iter()
        .find(|(one, _)| *one == lens)
        .map(|(_, said)| *said)
        .expect("every lens is said")
}

/// The attacker with `lens: access` reads that lens's words, under its
/// heading, right before what it is asked; the one with none reads no lens.
#[cfg(unix)]
#[test]
fn an_attacker_declared_with_a_lens_gets_its_words_and_one_with_none_gets_none() {
    let (_, prompts) = attacked(
        "      - { agent: claude, model: large, lens: access }\n      - { agent: claude, model: small }\n",
    );
    assert_eq!(prompts.len(), 2, "one turn each");
    let lens = format!("## Your lens: access\n{}", paragraph(Lens::Access));
    assert!(prompts[0].contains(&lens), "{}", prompts[0]);
    assert!(
        prompts[0].ends_with(&format!(
            "{}{}",
            attack::lens_said(Lens::Access),
            attack::ASK
        )),
        "the lens comes right before what it is asked"
    );
    assert!(!prompts[1].contains("## Your lens"), "{}", prompts[1]);
    assert!(prompts[1].ends_with(attack::ASK));
}

/// attack.json names each attacker's lens by its word, and none for one
/// declared with none.
#[cfg(unix)]
#[test]
fn attack_json_names_each_attackers_lens() {
    let (report, _) = attacked(
        "      - { agent: claude, model: large, lens: logic }\n      - { agent: claude, model: large }\n",
    );
    let attackers = report["attackers"].as_array().expect("attackers");
    assert_eq!(attackers.len(), 2, "{report}");
    assert_eq!(attackers[0]["lens"], "logic", "{report}");
    assert_eq!(attackers[0]["model"], "large", "{report}");
    assert!(attackers[1]["lens"].is_null(), "{report}");
}
