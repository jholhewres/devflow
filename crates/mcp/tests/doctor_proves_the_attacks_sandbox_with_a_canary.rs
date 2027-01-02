//! `devflow doctor --attack` runs a canary of two tests, one red and one
//! green, through the project's own exploit test command in the attack's
//! sandbox, at HEAD, with no model called. It says the attack is ready and
//! ends with 0, or says the line that stopped it and the field to change
//! and ends with 1; with no sandbox it says the session would run the
//! exploits, and does not fail. The checkout is never written.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// `devflow` run in `root` with `args`, `bin` first on its `PATH`.
fn devflow(dir: &Path, root: &Path, bin: Option<&Path>, args: &[&str]) -> Output {
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(bin) = bin {
        let mut first = bin.as_os_str().to_owned();
        first.push(":");
        first.push(&path);
        path = first;
    }
    Command::new(env!("CARGO_BIN_EXE_devflow"))
        .args(args)
        .current_dir(root)
        .env("PATH", path)
        .env("HOME", dir.join("home"))
        .env("USERPROFILE", dir.join("home"))
        .env("XDG_CONFIG_HOME", dir.join("home/config"))
        .env("XDG_CACHE_HOME", dir.join("home/cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn git(root: &Path, args: &[&str]) -> String {
    let done = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// A committed Go project whose devflow.yaml, not committed, has the attack
/// stage on with `attack` under it.
fn project(attack: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real().unwrap().join("checkout");
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(root.join("go.mod"), "module example.test/app\n\ngo 1.21\n").unwrap();
    std::fs::write(root.join("app.go"), "package main\n\nfunc main() {}\n").unwrap();
    for args in [
        &["init", "-q", "--initial-branch=main"][..],
        &["config", "user.email", "test@example.invalid"],
        &["config", "user.name", "Test"],
        &["config", "commit.gpgsign", "false"],
        &["add", "go.mod", "app.go"],
        &["commit", "-q", "-m", "first"],
    ] {
        git(&root, args);
    }
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        format!("version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n{attack}"),
    )
    .unwrap();
    switch(dir.path(), &root, true);
    (dir, root)
}

/// The person's own switch for the project at `root`, on or off: kept on
/// this machine, where `devflow` is told its config is.
fn switch(dir: &Path, root: &Path, on: bool) {
    let folder = dir.join("home/config/devflow");
    std::fs::create_dir_all(&folder).unwrap();
    let enabled: Vec<String> = on.then(|| root.display().to_string()).into_iter().collect();
    std::fs::write(
        folder.join("consent.json"),
        format!("{{ \"enabled\": {enabled:?} }}"),
    )
    .unwrap();
}

/// A stand-in for docker, first on `PATH`, whose run is `script`.
fn docker(dir: &Path, script: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let docker = bin.join("docker");
    common::written_apart(&docker, &format!("#!/bin/sh\n{script}\n"));
    bin
}

/// The attack's stage as `devflow setup` writes it for a Go project.
const GO: &str = "    test: 'd=$(dirname -- \"$DEVFLOW_EXPLOIT\"); cd -- \"$d\" && go test -v -run \"$DEVFLOW_EXPLOIT_TEST\" .'\n";

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_working_command_and_sandbox_are_said_ready_and_a_broken_one_is_to_fix() {
    let docker_go = format!("{GO}    sandbox: docker\n    image: golang:1\n");
    // A stand-in that answers as `go test -v` does of the two canaries.
    let (dir, root) = project(&docker_go);
    let bin = docker(
        dir.path(),
        "case \"$DEVFLOW_EXPLOIT_TEST\" in\n\
         *Fails) echo '    devflow_canary_test.go:11: devflow canary: 1 + 1 is 2, not 3'; echo \"--- FAIL: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; echo FAIL; exit 1 ;;\n\
         *) echo \"--- PASS: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; echo 'ok  example.test/app 0.01s'; exit 0 ;;\n\
         esac",
    );
    let before = git(&root, &["status", "--porcelain", "--ignored"]);
    let ready = devflow(dir.path(), &root, Some(&bin), &["doctor", "--attack"]);
    let printed = said(&ready);
    assert_eq!(ready.status.code(), Some(0), "{printed}");
    for line in [
        "ok  the attack's exploits run in docker, image golang:1",
        "ok  the red canary came back red, naming its test",
        "ok  the green canary came back green, its test run",
        "ok  the attack is ready here",
    ] {
        assert!(printed.contains(line), "{line}: {printed}");
    }
    assert!(!printed.contains("FIX "), "{printed}");
    // Only the canary: the machine's other findings are the plain doctor's.
    assert!(!printed.contains("is on PATH"), "{printed}");
    assert_eq!(git(&root, &["status", "--porcelain", "--ignored"]), before);
    assert_eq!(git(&root, &["worktree", "list"]).lines().count(), 1);

    // The same project, its image holding no Go.
    let bin = docker(dir.path(), "echo 'sh: 1: go: not found' >&2\nexit 127");
    let broken = devflow(dir.path(), &root, Some(&bin), &["doctor", "--attack"]);
    let printed = said(&broken);
    assert_eq!(broken.status.code(), Some(1), "{printed}");
    for line in [
        "FIX the red canary did not come back red, naming its test",
        "The line that stopped it: `sh: 1: go: not found`",
        "Change stages.attack.image",
        "FIX the green canary did not come back green, its test run",
    ] {
        assert!(printed.contains(line), "{line}: {printed}");
    }
    assert!(!printed.contains("the attack is ready"), "{printed}");
    assert_eq!(git(&root, &["status", "--porcelain", "--ignored"]), before);
    assert_eq!(git(&root, &["worktree", "list"]).lines().count(), 1);
}

/// Abuse case: a devflow.yaml names a command and an image, and the person
/// never switched devflow on for the project. Nothing of the file runs.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_project_the_person_did_not_switch_on_gets_no_canary() {
    let (dir, root) = project(&format!("{GO}    sandbox: docker\n    image: golang:1\n"));
    switch(dir.path(), &root, false);
    let ran = dir.path().join("ran");
    let bin = docker(dir.path(), &format!("echo ran >> '{}'", ran.display()));
    let out = devflow(dir.path(), &root, Some(&bin), &["doctor", "--attack"]);
    let printed = said(&out);
    assert_eq!(out.status.code(), Some(1), "{printed}");
    assert!(
        printed.starts_with("FIX devflow is not on here") && printed.contains("`devflow setup`"),
        "{printed}"
    );
    assert_eq!(printed.lines().count(), 1, "{printed}");
    assert!(!ran.exists(), "the file's command and image never ran");
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn with_no_sandbox_the_session_would_run_the_exploits_and_nothing_fails() {
    let (dir, root) = project(&format!("{GO}    sandbox: off\n"));
    let out = devflow(dir.path(), &root, None, &["doctor", "--attack"]);
    let printed = said(&out);
    assert_eq!(out.status.code(), Some(0), "{printed}");
    assert!(
        printed.starts_with(
            "--  the attack has no sandbox here (stages.attack.sandbox is off): the session \
             would run each exploit itself"
        ),
        "{printed}"
    );
    assert_eq!(printed.lines().count(), 1, "{printed}");
    // The plain doctor runs no canary.
    let plain = devflow(dir.path(), &root, None, &["doctor"]);
    assert!(
        !said(&plain).contains("the canary"),
        "the plain doctor runs none: {}",
        said(&plain)
    );
}

/// Where a sandbox that holds Go is (bwrap with this machine's `go`, or
/// docker with the image `DEVFLOW_SANDBOX_IMAGE` names when it holds one),
/// the binary proves it for real: Go's own canary, red and green.
#[test]
fn a_real_sandbox_is_proved_with_gos_canary() {
    let Some(sandbox) = devflow_engine::sandbox::for_test() else {
        return;
    };
    let stage = match &sandbox.image {
        Some(image) => format!("{GO}    sandbox: docker\n    image: '{image}'\n"),
        None => format!("{GO}    sandbox: bwrap\n"),
    };
    let (dir, root) = project(&stage);
    let before = git(&root, &["status", "--porcelain", "--ignored"]);
    let out = devflow(dir.path(), &root, None, &["doctor", "--attack"]);
    let printed = said(&out);
    assert_eq!(out.status.code(), Some(0), "{printed}");
    assert!(
        printed.contains("ok  the attack is ready here"),
        "{printed}"
    );
    assert_eq!(git(&root, &["status", "--porcelain", "--ignored"]), before);

    // A command that names a package the project has not is Go's own error.
    let yaml = root.join(".devflow/devflow.yaml");
    let config = std::fs::read_to_string(&yaml).unwrap();
    std::fs::write(
        &yaml,
        config.replace("-run \"$DEVFLOW_EXPLOIT_TEST\" .", "./no_such_folder"),
    )
    .unwrap();
    let out = devflow(dir.path(), &root, None, &["doctor", "--attack"]);
    let printed = said(&out);
    assert_eq!(out.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains("FIX the red canary did not come back red, naming its test")
            && printed.contains("Change stages.attack.test"),
        "{printed}"
    );
}

/// A runner that takes no test from any place the canary was tried proves
/// nothing, and is no reason to change the command.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_runner_that_takes_the_canary_nowhere_is_to_fix_and_no_command_is_blamed() {
    let (dir, root) = project(
        "    test: 'npx vitest run \"$DEVFLOW_EXPLOIT\"'\n    sandbox: docker\n    image: node:22\n",
    );
    let bin = docker(
        dir.path(),
        "echo 'No test files found, exiting with code 1'; exit 1",
    );
    let out = devflow(dir.path(), &root, Some(&bin), &["doctor", "--attack"]);
    let printed = said(&out);
    assert_eq!(out.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains("no place was found for the canary"),
        "{printed}"
    );
    assert!(
        printed.contains("`devflow_canary_red.test.js`"),
        "{printed}"
    );
    for not in ["the attack is ready", "Change stages.attack", "config set"] {
        assert!(!printed.contains(not), "{not}: {printed}");
    }
}
