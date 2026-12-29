//! A devflow.yaml an older devflow wrote, with `stages.attack.budget`, still
//! reads and runs: devflow measures by time, tokens and outcome, never by
//! dollars, so the budget holds nothing. `devflow status` and `devflow
//! doctor` each say once that it is no longer read.

use devflow_engine::paths::Real as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn devflow(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_devflow"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/config"))
        .env("XDG_CACHE_HOME", root.join("home/cache"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn status_and_doctor_each_say_once_that_the_budget_is_no_longer_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real().unwrap();
    std::fs::create_dir_all(root.join(".devflow")).unwrap();
    std::fs::write(
        root.join(".devflow/devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n    budget: { run_usd: 0.01, month_usd: 5 }\n",
    )
    .unwrap();
    for args in [&["status"][..], &["doctor"][..]] {
        let ran = devflow(&root, args);
        let said = String::from_utf8_lossy(&ran.stdout);
        assert_eq!(
            said.matches("stages.attack.budget").count(),
            1,
            "{args:?}: {said}"
        );
        let line = said
            .lines()
            .find(|line| line.contains("stages.attack.budget"))
            .unwrap();
        assert!(line.contains("no longer read"), "{args:?}: {line}");
        assert!(!line.contains("invalid"), "{args:?}: {line}");
        assert!(!said.contains("US$"), "{args:?}: {said}");
    }
    let status = String::from_utf8_lossy(&devflow(&root, &["status"]).stdout).into_owned();
    assert!(
        status.contains("State: ") && !status.contains("State: invalid"),
        "{status}"
    );
}
