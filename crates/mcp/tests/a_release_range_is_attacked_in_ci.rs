//! `devflow attack --range A..B`: a release range attacked headless, as CI
//! runs it. SARIF and JUnit are written, a hypothesis no sandbox ran is
//! warned of, and an older devflow.yaml's budget holds nothing.

mod common;

use devflow_engine::paths::Real as _;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::json;

fn git(repo: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(args)
        .current_dir(repo)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

fn fake_claude(bin: &Path, answer: &serde_json::Value) {
    std::fs::create_dir_all(bin).unwrap();
    let envelope = json!({ "type": "result", "result": answer.to_string(), "total_cost_usd": 0.5 });
    std::fs::write(bin.join("answer.json"), envelope.to_string()).unwrap();
    let script = bin.join("claude");
    common::written_apart(
        &script,
        &format!(
            "#!/bin/sh\ncat > /dev/null\ntouch '{}/asked'\ncat '{}/answer.json'\n",
            bin.display(),
            bin.display()
        ),
    );
}

/// A project with two commits whose attack stage runs on releases, its
/// devflow.yaml as an older devflow wrote it with `month_usd`, and no
/// exploit command: no sandbox is ever started.
fn project(month_usd: f64) -> (tempfile::TempDir, tempfile::TempDir) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path();
    git(root, &["init", "-q", "--initial-branch=main"]);
    git(root, &["config", "user.email", "test@example.invalid"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        format!(
            "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - {{ name: unit, run: \"true\", report: none }}\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: release\n    budget: {{ month_usd: {month_usd} }}\n  - uses: builtin/completion\n"
        ),
    )
    .unwrap();
    std::fs::write(root.join(".gitignore"), ".devflow/runs/\n").unwrap();
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "first"]);
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/session.rs"), "fn check() {}\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "sessions"]);
    std::fs::create_dir_all(home.path().join("config/devflow")).unwrap();
    std::fs::write(
        home.path().join("config/devflow/consent.json"),
        json!({ "enabled": [root.real().unwrap().display().to_string()] }).to_string(),
    )
    .unwrap();
    (repo, home)
}

fn devflow(root: &Path, home: &Path, out: &Path, args: &[&str]) -> Output {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![home.join("bin")];
    paths.extend(std::env::split_paths(&path));
    Command::new(env!("CARGO_BIN_EXE_devflow"))
        .arg("--root")
        .arg(root)
        .args(args)
        .current_dir(out)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .env("GITHUB_ACTIONS", "true")
        .env_remove("OPENROUTER_API_KEY")
        .output()
        .unwrap()
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_release_range_is_attacked_headless_with_its_sarif_and_junit_written() {
    let (repo, home) = project(50.0);
    let root = repo.path().real().unwrap();
    fake_claude(
        &home.path().join("bin"),
        &json!({ "version": 1, "hypotheses": [
            { "id": "h1", "title": "a cookie signed with any key is accepted", "class": "authn",
              "file": "src/auth/session.rs", "line": 1, "severity": "high", "status": "tried",
              "reason": "the signature is never checked",
              "exploit": { "path": "tests/session.exploit.sh", "test": "forged-cookie", "code": "exit 1" } },
            { "id": "h2", "title": "the cookie is read over plain http", "class": "secrets",
              "file": "src/auth/session.rs", "line": 1, "severity": "low", "status": "refuted",
              "reason": "the server sets Secure" },
        ] }),
    );
    let out = tempfile::tempdir().unwrap();
    let ran = devflow(
        &root,
        home.path(),
        out.path(),
        &["attack", "--range", "HEAD~1..HEAD"],
    );
    let stderr = String::from_utf8_lossy(&ran.stderr);
    let stdout = String::from_utf8_lossy(&ran.stdout);
    // Its exploit had no sandbox to run in: said loudly, never a quiet pass.
    assert_eq!(ran.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("1 at block_on never run"), "{stderr}");
    assert!(
        stderr.contains("warning: devflow attack: h1 was not run, so it proves nothing either way"),
        "{stderr}"
    );
    // What to do fits why: no test command set, so no sandbox is named.
    assert!(
        stderr.contains(
            "stages.attack.test is not set. Set stages.attack.test, the command that runs one exploit."
        ),
        "{stderr}"
    );
    assert!(
        stdout.contains("::warning title=devflow attack::h1 was not run"),
        "{stdout}"
    );
    let sarif: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(out.path().join("devflow-attack.sarif")).unwrap(),
    )
    .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"], json!([]), "nothing confirmed");
    let junit = std::fs::read_to_string(out.path().join("devflow-attack.junit.xml")).unwrap();
    assert!(
        junit.contains("tests=\"2\" failures=\"0\" skipped=\"1\""),
        "{junit}"
    );
    assert!(
        junit.contains("name=\"h1 authn at src/auth/session.rs:1 (high)\"><skipped"),
        "{junit}"
    );
    assert!(
        !junit.contains("signature is never checked"),
        "the attack's words: {junit}"
    );
    // The job's log carries none of the attack's words either.
    for said in [&stdout, &stderr] {
        assert!(!said.contains("signed with any key"), "{said}");
        assert!(!said.contains("signature is never checked"), "{said}");
    }
    assert!(stdout.contains("\"verdict\""), "{stdout}");
    // A link planted where the SARIF goes carries no write elsewhere.
    let elsewhere = out.path().join("elsewhere.sarif");
    std::fs::write(&elsewhere, "kept").unwrap();
    common::linked(&elsewhere, out.path().join("linked.sarif")).unwrap();
    let linked = devflow(
        &root,
        home.path(),
        out.path(),
        &[
            "attack",
            "--range",
            "HEAD~1..HEAD",
            "--sarif",
            "linked.sarif",
        ],
    );
    assert_eq!(linked.status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept");
    // The paths the CI names are where they go.
    let named = devflow(
        &root,
        home.path(),
        out.path(),
        &[
            "attack",
            "--range",
            "HEAD~1...HEAD",
            "--sarif",
            "a.sarif",
            "--junit",
            "a.xml",
        ],
    );
    assert_eq!(
        named.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&named.stderr)
    );
    assert!(out.path().join("a.sarif").is_file() && out.path().join("a.xml").is_file());
    // Not a range, or a range with an item, attacks nothing.
    for args in [
        &["attack", "--range", "HEAD"][..],
        &["attack", "card_1", "--range", "HEAD~1..HEAD"][..],
    ] {
        let refused = devflow(&root, home.path(), out.path(), args);
        assert!(!refused.status.success(), "{args:?}");
    }
}

/// The ledger's older lines say the month spent past the older budget:
/// the range is attacked all the same, and what CI reads says no dollar
/// figure.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_release_range_is_attacked_whatever_an_older_budget_and_the_ledger_say() {
    let (repo, home) = project(1.0);
    let root = repo.path().real().unwrap();
    let bin = home.path().join("bin");
    let tried = json!({ "id": "h1", "title": "a way in", "file": "README.md", "line": 1,
        "severity": "low", "status": "refuted", "reason": "a control stops it" });
    fake_claude(&bin, &json!({ "version": 1, "hypotheses": [tried] }));
    let run = devflow_engine::runs::stamp(std::time::SystemTime::now());
    let runs = root.join(".devflow/runs");
    std::fs::create_dir_all(&runs).unwrap();
    std::fs::write(
        runs.join(devflow_engine::attack_metrics::LEDGER),
        format!(
            "{}\n",
            json!({ "item": "card_0", "run": run, "metrics": { "cost_usd": 60.0, "confirmed": 0 } })
        ),
    )
    .unwrap();
    let out = tempfile::tempdir().unwrap();
    let ran = devflow(
        &root,
        home.path(),
        out.path(),
        &["attack", "--range", "HEAD~1..HEAD"],
    );
    let stderr = String::from_utf8_lossy(&ran.stderr);
    let stdout = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{stderr}");
    assert!(bin.join("asked").exists(), "the attacker was asked");
    assert!(out.path().join("devflow-attack.sarif").is_file());
    for said in [&stdout, &stderr] {
        assert!(!said.contains("US$") && !said.contains("usd"), "{said}");
    }
}
