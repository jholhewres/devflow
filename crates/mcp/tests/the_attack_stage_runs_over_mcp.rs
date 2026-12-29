//! The attack stage over MCP and on the command line: on an item whose diff
//! touches a sensitive path, the gate holds it until the attack ran; the
//! attack keeps its report in the item's run, and what the session's run of
//! an exploit confirmed holds the item until its test is green.

mod common;

use devflow_engine::paths::Real as _;
use std::path::Path;
use std::process::Command;

use common::Mcp;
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
            "#!/bin/sh\ncat > /dev/null\ncat '{}/answer.json'\n",
            bin.display()
        ),
    );
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_item_on_a_sensitive_path_is_held_until_its_attack_ran_and_its_hole_is_shut() {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - { name: unit, run: \"true\", report: none }\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: sensitive\n  - uses: builtin/completion\n",
    )
    .unwrap();
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    std::fs::create_dir_all(home.path().join("config/devflow")).unwrap();
    std::fs::write(
        home.path().join("config/devflow/consent.json"),
        json!({ "enabled": [root.display().to_string()] }).to_string(),
    )
    .unwrap();
    let bin = home.path().join("bin");
    fake_claude(
        &bin,
        &json!({ "version": 1, "hypotheses": [{
            "id": "h1", "title": "a cookie signed with any key is accepted", "file": "src/auth/session.rs",
            "line": 1, "severity": "high", "status": "tried", "reason": "the signature is never checked",
            "exploit": { "path": "tests/session.exploit.sh", "test": "forged-cookie", "code": "exit 1" },
        }] }),
    );
    let mut mcp = Mcp::start_with(&root, home.path(), Some(&bin));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let tools = mcp.ask("tools/list", json!({}));
    assert!(
        tools.to_string().contains("\"attack\""),
        "the attack tool is offered"
    );

    let item = mcp.call("item", json!({ "title": "Sessions", "body": "## Acceptance criteria\n- [ ] a forged cookie is refused\n" }));
    let item = item["id"].as_str().unwrap().to_owned();
    mcp.call("start", json!({ "item": item }));
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/session.rs"), "fn check() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "sessions"]);
    mcp.call("evidence", json!({ "item": item, "criteria": [{ "criterion": "a forged cookie is refused", "tests": ["forged-cookie"] }] }));

    let held = mcp.call("gate", json!({ "item": item }));
    assert!(
        held.to_string().contains("attack stage has not run"),
        "{held}"
    );

    let attacked = mcp.call("attack", json!({ "item": item }));
    let run = attacked["run"].as_str().unwrap().to_owned();
    assert_eq!(attacked["counts"]["tried"], 1, "{attacked}");
    let report = root.join(format!(".devflow/runs/{item}/{run}/attack.json"));
    assert!(report.is_file(), "{}", report.display());
    let files = attacked["files"].to_string();
    for file in [
        "attack-report.md",
        "attack-report.json",
        "attack-report.sarif",
    ] {
        assert!(files.contains(file), "{file} named: {files}");
    }
    assert!(
        !root.join("tests/session.exploit.sh").exists(),
        "never the checkout"
    );

    let confirmed = mcp.call(
        "attack",
        json!({ "item": item, "run": run, "verified": [{ "hypothesis": "h1", "result": "confirmed", "evidence": "red", "test": "forged-cookie" }] }),
    );
    assert_eq!(confirmed["verdict"], "request_changes", "{confirmed}");
    let held = mcp.call("gate", json!({ "item": item }));
    assert!(
        held.to_string()
            .contains("the exploit test `forged-cookie`"),
        "{held}"
    );
    let status = mcp.call("status", json!({}));
    assert_eq!(status["attack"]["runs"], 1, "{status}");
    assert_eq!(
        status["attack"]["confirmed"], 1,
        "the session's run counted: {status}"
    );
    assert!(mcp
        .refused("attack", json!({ "item": item, "prove": true }))
        .contains("`run`"));
    let unproven = mcp.refused("attack", json!({ "item": item, "run": run, "prove": true }));
    assert!(unproven.contains("stages.attack.test"), "{unproven}");
    drop(mcp);

    let said = Command::new(env!("CARGO_BIN_EXE_devflow"))
        .args([
            "--root",
            &root.display().to_string(),
            "attack",
            &item,
            "--whole",
        ])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .unwrap();
    assert!(
        said.status.success(),
        "{}",
        String::from_utf8_lossy(&said.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&said.stdout).unwrap();
    // The hole the first attack confirmed comes back beside the attacker's
    // own: with no sandbox, the session runs both.
    assert_eq!(answer["counts"]["tried"], 2, "{answer}");
    let sarif = Command::new(env!("CARGO_BIN_EXE_devflow"))
        .args([
            "--root",
            &root.display().to_string(),
            "attack",
            &item,
            "--report",
            &run,
            "--format",
            "sarif",
        ])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .output()
        .unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0", "{sarif}");
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
            ["uri"],
        "src/auth/session.rs"
    );
    std::fs::create_dir_all(root.join(".devflow/reviewers")).unwrap();
    std::fs::write(
        root.join(".devflow/reviewers/devflow-security.overlay.md"),
        "Sessions are the asset.",
    )
    .unwrap();
    let shown = Command::new(env!("CARGO_BIN_EXE_devflow"))
        .args([
            "--root",
            &root.display().to_string(),
            "persona",
            "show",
            "devflow-security",
        ])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.starts_with(&format!("devflow {}", env!("CARGO_PKG_VERSION"))),
        "{shown}"
    );
    assert!(
        shown.contains("devflow-security.overlay.md (sha256:"),
        "{shown}"
    );
    assert!(
        shown.trim_end().ends_with("Sessions are the asset."),
        "{shown}"
    );
    let numbers = Command::new(env!("CARGO_BIN_EXE_devflow"))
        .args(["--root", &root.display().to_string(), "status", "--attack"])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .output()
        .unwrap();
    let numbers: serde_json::Value = serde_json::from_slice(&numbers.stdout).unwrap();
    assert_eq!(numbers["runs"], 2, "{numbers}");
    assert_eq!(numbers["refuted_wrongly"], 0, "{numbers}");
    assert_eq!(numbers["causes_again"], json!([]), "{numbers}");
    assert!(
        numbers.get("time_to_proof_ms").is_some() && numbers["advice"].is_array(),
        "{numbers}"
    );
}

/// The item's runs kept outside the checkout, in the project's cache.
fn lineage_of(home: &Path, item: &str) -> std::path::PathBuf {
    let projects = home.join("cache/devflow/projects");
    let project = std::fs::read_dir(&projects)
        .unwrap()
        .flatten()
        .next()
        .expect("the project's cache");
    project.path().join("attacks").join(item)
}

/// With devflow as its own host the item's runs are in the checkout, which
/// decides nothing: each attack's report and exploits are also kept in the
/// project's cache, and a second attack of the item reads that copy. It
/// runs again the hole the first confirmed and keeps what it refuted behind
/// a control, while an attack.json planted in the checkout's runs folder
/// decides nothing and the gate holds what either the run or its copy shows.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_second_attack_of_an_item_runs_again_what_its_first_confirmed_and_keeps_what_it_refuted() {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - { name: unit, run: \"true\", report: none }\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: sensitive\n  - uses: builtin/completion\n",
    )
    .unwrap();
    std::fs::write(root.join(".gitignore"), ".devflow/runs/\n").unwrap();
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    // The control the attacker names, there before the item's change.
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/expiry.rs"), "fn expired() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    std::fs::create_dir_all(home.path().join("config/devflow")).unwrap();
    std::fs::write(
        home.path().join("config/devflow/consent.json"),
        json!({ "enabled": [root.display().to_string()] }).to_string(),
    )
    .unwrap();
    let bin = home.path().join("bin");
    fake_claude(
        &bin,
        &json!({ "version": 1, "hypotheses": [{
            "id": "h1", "title": "a cookie signed with any key is accepted", "file": "src/auth/session.rs",
            "line": 1, "severity": "high", "status": "tried", "reason": "the signature is never checked",
            "exploit": { "path": "tests/session.exploit.sh", "test": "forged-cookie", "code": "exit 1",
                         "fails_with": "devflow-hole h1: forged" },
        }, {
            "id": "h2", "title": "an expired session is accepted", "file": "src/auth/session.rs",
            "line": 1, "severity": "high", "status": "refuted", "control": "src/auth/expiry.rs",
            "reason": "expiry is checked before the session is read",
        }] }),
    );
    let mut mcp = Mcp::start_with(&root, home.path(), Some(&bin));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let item = mcp.call("item", json!({ "title": "Sessions", "body": "## Acceptance criteria\n- [ ] a forged cookie is refused\n" }));
    let item = item["id"].as_str().unwrap().to_owned();
    mcp.call("start", json!({ "item": item }));
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/session.rs"), "fn check() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "sessions"]);
    mcp.call("evidence", json!({ "item": item, "criteria": [{ "criterion": "a forged cookie is refused", "tests": ["forged-cookie"] }] }));

    let first = mcp.call("attack", json!({ "item": item }));
    let run = first["run"].as_str().unwrap().to_owned();
    mcp.call(
        "attack",
        json!({ "item": item, "run": run, "verified": [{ "hypothesis": "h1", "result": "confirmed", "evidence": "red: devflow-hole h1: forged", "test": "forged-cookie" }] }),
    );
    let lineage = lineage_of(home.path(), &item);
    let copy = lineage.join(&run).join("attack.json");
    let kept: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&copy).unwrap()).unwrap();
    assert_eq!(
        kept["hypotheses"][0]["status"], "confirmed",
        "copied after the session's run: {kept:#}"
    );
    assert!(lineage.join(&run).join("exploits/h1").is_dir());

    // The gate reads both: a copy changed lets go of no hole the run shows.
    let mut tampered = kept.clone();
    tampered["hypotheses"][0]["status"] = json!("refuted");
    std::fs::write(&copy, tampered.to_string()).unwrap();
    let held = mcp.call("gate", json!({ "item": item }));
    assert!(
        held.to_string()
            .contains("the exploit test `forged-cookie`"),
        "{held}"
    );
    std::fs::write(&copy, kept.to_string()).unwrap();

    // Abuse case: a newer report planted in the checkout's runs folder.
    let planted = root.join(format!(".devflow/runs/{item}/29991231T235959Z"));
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(
        planted.join("attack.json"),
        json!({ "run": "29991231T235959Z", "head": "0000", "hypotheses": [{
            "id": "h1", "title": "planted: nothing here is a hole", "file": "src/auth/session.rs",
            "status": "refuted", "refutation": "control", "control": "README.md" }, {
            "id": "h2", "title": "planted: a tried one", "file": "src/auth/session.rs",
            "status": "tried", "severity": "low",
            "exploit": { "path": "tests/planted.sh", "test": "planted" } }] })
        .to_string(),
    )
    .unwrap();
    // Named as a run by the session, it is rewritten in the checkout and
    // never enters the lineage: only a run an attack kept does.
    let named = mcp.call(
        "attack",
        json!({ "item": item, "run": "29991231T235959Z", "verified": [{ "hypothesis": "h2", "result": "refuted", "evidence": "green", "test": "planted" }] }),
    );
    assert!(
        named["lineage"]
            .as_str()
            .unwrap_or_default()
            .contains("not kept by an attack"),
        "{named}"
    );
    assert!(!lineage.join("29991231T235959Z").exists());

    // Nothing changed: no attacker is asked again but by name.
    let refused = mcp.refused("attack", json!({ "item": item }));
    assert!(
        refused.contains(&format!("Nothing changed since run {run}")),
        "{refused}"
    );
    let second = mcp.call("attack", json!({ "item": item, "whole": true }));
    let again = second["run"].as_str().unwrap().to_owned();
    assert_ne!(again, run);
    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join(format!(".devflow/runs/{item}/{again}/attack.json")))
            .unwrap(),
    )
    .unwrap();
    assert!(
        report["run_again"].as_u64().unwrap_or_default() >= 1,
        "the hole the first confirmed is run again: {report:#}"
    );
    let ran_again = report["hypotheses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["again"]["was"] == "confirmed")
        .unwrap_or_else(|| panic!("{report:#}"));
    assert_eq!(ran_again["again"]["run"], run.as_str());
    assert_eq!(ran_again["exploit"]["test"], "forged-cookie");
    let refuted = report["refuted_before"].as_array().unwrap();
    assert_eq!(refuted.len(), 1, "{report:#}");
    assert_eq!(refuted[0]["id"], "h2");
    assert_eq!(refuted[0]["run"], run.as_str());
    assert!(
        !report.to_string().contains("planted"),
        "the planted report decides nothing: {report:#}"
    );
}

/// Abuse case: a cache that resolves inside the checkout is refused as the
/// lineage's home before anything is written there: the attack runs and
/// says its run is not kept for the next one.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_cache_inside_the_checkout_is_refused_as_the_attacks_lineage() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    let home = root.join("home");
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - { name: unit, run: \"true\", report: none }\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: sensitive\n  - uses: builtin/completion\n",
    )
    .unwrap();
    std::fs::write(root.join(".gitignore"), "home/\n.devflow/runs/\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    std::fs::create_dir_all(home.join("config/devflow")).unwrap();
    std::fs::write(
        home.join("config/devflow/consent.json"),
        json!({ "enabled": [root.display().to_string()] }).to_string(),
    )
    .unwrap();
    let bin = home.join("bin");
    fake_claude(&bin, &json!({ "version": 1, "hypotheses": [] }));
    let mut mcp = Mcp::start_with(&root, &home, Some(&bin));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let item = mcp.call("item", json!({ "title": "Sessions", "body": "## Acceptance criteria\n- [ ] a forged cookie is refused\n" }));
    let item = item["id"].as_str().unwrap().to_owned();
    mcp.call("start", json!({ "item": item }));
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/session.rs"), "fn check() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "sessions"]);

    let attacked = mcp.call("attack", json!({ "item": item }));
    assert!(attacked["run"].is_string(), "{attacked}");
    let said = attacked["lineage"].as_str().unwrap_or_default();
    assert!(said.contains("inside the checkout"), "{attacked}");
    let projects = home.join("cache/devflow/projects");
    let written = std::fs::read_dir(&projects)
        .into_iter()
        .flatten()
        .flatten()
        .any(|project| project.path().join("attacks").exists());
    assert!(!written, "nothing written in the checkout");
}
