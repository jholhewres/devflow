//! An item's attack with the exploits a fake attacker answers, run in the
//! sandbox this machine has, for the tests of an exploit's control.
#![allow(dead_code)]

use devflow_engine::paths::Real as _;
use std::time::{Duration, SystemTime};

use devflow_engine::{attack, config, Dialect};
use serde_json::{json, Value};

pub const SENSITIVE: &str = "src/auth/session.rs";
const DIFF: &str = "diff --git a/src/auth/session.rs b/src/auth/session.rs\n--- a/src/auth/session.rs\n+++ b/src/auth/session.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+let claims = decode_unverified(cookie);\n";

fn git(repo: &std::path::Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .status()
        .is_ok_and(|status| status.success());
    assert!(ok, "git {args:?}");
}

/// devflow.yaml running each exploit with `sh` in this machine's sandbox,
/// `more` added to the attack's settings; `None` where there is none.
pub fn sandboxed(more: &str) -> Option<String> {
    let sandbox = devflow_engine::sandbox::for_test()?;
    let image = sandbox.image.unwrap_or_default();
    Some(format!(
        "version: 1\nstages:\n  attack: {{ run: sensitive, test: 'sh \"$DEVFLOW_EXPLOIT\"', image: '{image}'{more} }}\n"
    ))
}

/// A hypothesis whose exploit, a shell script, runs `code`; the control
/// `control` names, when it does, is the test the script is asked for by
/// `$DEVFLOW_EXPLOIT_TEST`.
pub fn tried(id: &str, code: &str, control: Option<&str>) -> Value {
    let mut one = json!({
        "id": id, "title": "a forged cookie is accepted", "class": "authn", "file": SENSITIVE,
        "line": 1, "severity": "medium", "status": "tried", "reason": "the signature is never checked",
        "exploit": { "path": format!("tests/{id}.sh"), "test": format!("{id}-forged"), "code": code,
                     "fails_with": format!("devflow-hole {id}: forged") },
    });
    if let Some(control) = control {
        one["exploit"]["control"] = json!({ "test": control });
    }
    one
}

/// The attack's report, the attacker answering `hypotheses`.
pub fn attacked(hypotheses: Value, yaml: &str) -> Value {
    answered(json!({ "version": 1, "hypotheses": hypotheses }), yaml)
}

/// [`attacked`], every reader answering `answer` whole.
pub fn answered(answer: Value, yaml: &str) -> Value {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src/auth")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(SENSITIVE), "fn a() {}\n").expect("code");
    git(&checkout, &["add", "-A"]);
    git(&checkout, &["commit", "-q", "-m", "first"]);
    let head = devflow_engine::git::head_of(&checkout).expect("head");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let envelope = json!({ "type": "result", "result": answer.to_string() });
    std::fs::write(bin.join("answer.json"), envelope.to_string()).expect("answer");
    let claude = bin.join("claude");
    crate::common::written_apart(
        &claude,
        &format!(
            "#!/bin/sh\ncat > /dev/null\ncat '{}/answer.json'\n",
            bin.display()
        ),
    );
    let reach =
        move |_: config::Agent| -> Result<String, String> { Ok(claude.display().to_string()) };
    let redact = |text: &str| text.to_owned();
    let runs = devflow_engine::runs::Runs {
        dialect: &Dialect::DEVFLOW,
        home: root.join("home"),
        checkout: checkout.clone(),
    };
    let config = config::parse(yaml).expect(yaml);
    let files = vec![SENSITIVE.to_owned()];
    let scratch = root.join("trees");
    attack::attacked(&attack::Given {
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
        scratch: Some(&scratch),
        flow: None,
        stack: None,
        ledger: None,
        lineage: None,
        narrow: None,
    })
    .expect("attacked")
    .report
}

/// The script of an exploit red as it said, whose control (by name)
/// `control_exit`s.
pub fn red_with_control(id: &str, control: &str, control_exit: u8) -> String {
    format!(
        "if [ \"$DEVFLOW_EXPLOIT_TEST\" = {control} ]; then [ {control_exit} = 0 ] && {{ echo 'ok {control}'; exit 0; }}; echo 'FAIL {control}: the rightful owner is refused'; exit 1; fi\necho 'FAIL {id}-forged: devflow-hole {id}: forged'; exit 1\n"
    )
}
