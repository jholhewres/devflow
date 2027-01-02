use devflow_engine::paths::Real as _;
use std::fs;
use std::path::PathBuf;

use super::*;
use crate::ready::tests::written_apart;

fn machine(home: &Path) -> Machine {
    Machine {
        home: home.to_path_buf(),
        config: home.join(".config"),
        claude: home.to_path_buf(),
        codex: home.join(".codex"),
        project: None,
        mac: false,
        app_data: None,
        has: Box::new(|_| false),
        ask: Box::new(|_| None),
    }
}

#[test]
fn a_project_without_devflow_is_told_how_to_set_it_up() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    assert!(said
        .iter()
        .any(|one| !one.ok && one.what.contains("no agent CLI or IDE found")));
    assert!(said
        .iter()
        .any(|one| one.optional && one.what.contains("`devflow setup`")));
}

#[test]
fn doctor_says_which_devflow_it_is_first() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    assert!(said[0].ok);
    assert_eq!(
        said[0].what,
        format!("devflow {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn a_set_up_project_says_whether_it_is_on_and_its_runs_are_ignored() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let folder: PathBuf = root.path().join(".devflow");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("devflow.yaml"), "version: 2\nenabled: true\n").unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    assert!(said
        .iter()
        .any(|one| !one.ok && one.what.contains("devflow is not on here")));
    assert!(said
        .iter()
        .any(|one| !one.ok && one.what.contains("does not ignore runs/")));
    consent.remember(root.path(), Ask::Enable, true).unwrap();
    std::fs::write(folder.join(".gitignore"), "runs/\n").unwrap();
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    assert!(said
        .iter()
        .any(|one| one.ok && one.what == "devflow is on here"));
    assert!(said
        .iter()
        .any(|one| one.ok && one.what.contains("kept out of git")));
}

/// devpit's `enabled: true` is its own switch: devflow's, kept on this
/// machine, is said apart, with the question and the one command that
/// switch it on.
#[test]
fn the_files_switch_and_devflows_own_are_told_apart() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let folder: PathBuf = root.path().join(".devpit/devflow");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("devflow.yaml"), "version: 2\nenabled: true\n").unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    let off = said
        .iter()
        .find(|one| !one.ok && one.what.contains("devflow is not on here"))
        .expect("said off");
    for part in [
        "enabled: true",
        "on this machine",
        "asks you",
        "`devflow setup` in a terminal",
        "`devflow setup --attack`",
    ] {
        assert!(off.what.contains(part), "{part}: {}", off.what);
    }
    // The one command that does it all is named before the others.
    assert!(
        off.what.find("`devflow setup` in a terminal") < off.what.find("`devflow setup --attack`"),
        "{}",
        off.what
    );
    std::fs::write(folder.join("devflow.yaml"), "version: 2\nenabled: false\n").unwrap();
    consent.remember(root.path(), Ask::Enable, true).unwrap();
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    assert!(said
        .iter()
        .any(|one| !one.ok && one.what.contains("says `enabled: false`")));
}

/// A plugin folder named `name`, with skills only, or with devflow's server
/// too.
fn plugin(dir: &Path, name: &str, serves: bool) {
    fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
    fs::create_dir_all(dir.join("skills/plan")).unwrap();
    fs::write(dir.join("skills/plan/SKILL.md"), "---\nname: plan\n---\n").unwrap();
    let mut manifest = serde_json::json!({ "name": name, "version": "0.0.1" });
    if serves {
        manifest["mcpServers"] =
            serde_json::json!({ "devflow": { "command": "devflow", "args": ["mcp"] } });
    }
    fs::write(dir.join(".claude-plugin/plugin.json"), manifest.to_string()).unwrap();
}

fn session(words: &[&str]) -> Vec<Vec<String>> {
    vec![
        vec!["/bin/sh".to_owned(), "-c".to_owned()],
        words.iter().map(|word| (*word).to_owned()).collect(),
    ]
}

/// Claude installed, with the devflow plugin; its user config holding
/// `devflow`, or nothing.
fn with_claude(home: &Path, devflow: Option<serde_json::Value>) -> Machine {
    let servers = devflow.map_or_else(
        || serde_json::json!({}),
        |devflow| serde_json::json!({ "devflow": devflow }),
    );
    fs::write(
        home.join(".claude.json"),
        serde_json::json!({ "mcpServers": servers }).to_string(),
    )
    .unwrap();
    Machine {
        has: Box::new(|program| program == "claude"),
        ask: Box::new(|_| Some("devflow  devflow@devflow  enabled".to_owned())),
        ..machine(home)
    }
}

#[test]
fn a_session_that_loads_another_plugin_named_devflow_is_told_how_to_have_devflow_anyway() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let theirs = home.path().join("their-plugin");
    plugin(&theirs, "devflow", false);
    let consent = Consent::at(&home.path().join("devflow"));
    let flag = format!("--plugin-dir={}", theirs.display());
    let words = session(&[
        "claude",
        "--permission-mode",
        "default",
        &flag,
        "--name",
        "x",
    ]);

    let said = findings(
        root.path(),
        &with_claude(home.path(), None),
        &consent,
        "/bin/devflow",
        &words,
    );
    let hidden = said
        .iter()
        .find(|one| one.what.contains(&theirs.display().to_string()))
        .expect("the plugin that hides devflow's is named");
    assert!(!hidden.ok, "{}", hidden.what);
    assert!(hidden.what.contains(CLAUDE_FIX), "{}", hidden.what);
    let claude = said
        .iter()
        .find(|one| one.what.starts_with("claude:"))
        .unwrap();
    assert!(!claude.ok && !claude.optional, "{}", claude.what);
    assert!(
        claude.what.contains("--plugin-dir") && claude.what.contains(CLAUDE_FIX),
        "{}",
        claude.what
    );

    // With the server in the user config, the session has it.
    let same =
        serde_json::json!({ "type": "stdio", "command": "devflow", "args": ["mcp"], "env": {} });
    let said = findings(
        root.path(),
        &with_claude(home.path(), Some(same)),
        &consent,
        "/bin/devflow",
        &words,
    );
    assert!(said
        .iter()
        .filter(|one| one.what.starts_with("claude:")
            || one.what.starts_with("this Claude Code session"))
        .all(|one| one.ok));
}

#[test]
fn a_devflow_server_that_runs_something_else_is_said_to_show_each_tool_twice() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let other = serde_json::json!({ "command": "/opt/bin/devflow", "args": ["mcp"] });
    let said = findings(
        root.path(),
        &with_claude(home.path(), Some(other)),
        &consent,
        "/bin/devflow",
        &[],
    );
    let claude = said
        .iter()
        .find(|one| one.what.starts_with("claude:"))
        .unwrap();
    assert!(!claude.ok, "{}", claude.what);
    assert!(
        claude.what.contains("/opt/bin/devflow mcp") && claude.what.contains("twice"),
        "{}",
        claude.what
    );
}

#[test]
fn only_a_plugin_named_devflow_without_its_server_hides_devflow() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = dir.path().join("theirs");
    let checkout = dir.path().join("checkout");
    let other = dir.path().join("other");
    let in_file = dir.path().join("in-file");
    plugin(&theirs, "devflow", false);
    plugin(&checkout, "devflow", true);
    plugin(&other, "devpit", false);
    plugin(&in_file, "devflow", false);
    fs::write(
        in_file.join(".mcp.json"),
        r#"{ "devflow": { "command": "devflow", "args": ["mcp"] } }"#,
    )
    .unwrap();
    let at = |dir: &Path| dir.display().to_string();

    assert_eq!(
        shadowing(&session(&["claude", "--plugin-dir", &at(&theirs)])),
        Some(theirs.clone())
    );
    assert_eq!(
        shadowing(&session(&[
            "claude",
            &format!("--plugin-dir={}", at(&theirs))
        ])),
        Some(theirs)
    );
    for hides_nothing in [&checkout, &other, &in_file] {
        assert_eq!(
            shadowing(&session(&["claude", "--plugin-dir", &at(hides_nothing)])),
            None
        );
    }
    assert_eq!(
        shadowing(&session(&["claude", "--plugin-dir", "/no/such/folder"])),
        None
    );
    assert_eq!(shadowing(&session(&["claude", "--plugin-dir"])), None);
    assert_eq!(shadowing(&[]), None);
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_attack_with_no_sandbox_here_is_said_to_run_its_exploits_in_the_session() {
    let attack = devflow_engine::config::Attack::default();
    let said = sandbox(Path::new("."), &attack, std::ffi::OsStr::new(""));
    assert!(!said.ok && said.optional, "{}", said.what);
    assert!(said.what.contains("no sandbox here"), "{}", said.what);
    assert!(
        said.what.contains("the session runs each exploit"),
        "{}",
        said.what
    );
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_php_project_left_on_php_8_is_told_its_image_has_no_mbstring() {
    let bin = tempfile::tempdir().unwrap();
    let docker = bin.path().join("docker");
    written_apart(&docker, "#!/bin/sh\nexit 0\n");
    let attack = devflow_engine::config::Attack {
        sandbox: Some(devflow_engine::config::SandboxChoice::Docker),
        image: Some("php:8".to_owned()),
        test: Some("vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"".to_owned()),
        ..Default::default()
    };
    let said = sandbox(Path::new("."), &attack, bin.path().as_os_str());
    assert!(!said.ok && said.optional, "{}", said.what);
    assert!(
        said.what
            .contains("devflow config set stages.attack.image composer:2"),
        "{}",
        said.what
    );
    let fine = devflow_engine::config::Attack {
        image: Some("composer:2".to_owned()),
        ..attack
    };
    assert!(sandbox(Path::new("."), &fine, bin.path().as_os_str()).ok);
}

#[test]
fn the_persons_yeses_and_what_is_not_asked_again_are_listed() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    assert!(consented(root.path(), &consent).is_empty());
    let parts = [
        "test".to_owned(),
        "sandbox".to_owned(),
        "run_usd".to_owned(),
        "targets:sha256:00".to_owned(),
    ];
    consent
        .keep_answer(
            &Project::at(root.path()).root,
            &crate::consent::Answered {
                switched_on: true,
                targets: None,
                yeses: &["enabled", "stages.attack"],
                parts: &parts,
                how: crate::consent::How::Elicitation,
                asked_for: "attack",
                at: std::time::SystemTime::UNIX_EPOCH
                    + std::time::Duration::from_secs(1_795_000_000),
            },
        )
        .unwrap();
    let said = consented(root.path(), &consent);
    assert!(said.iter().all(|one| one.ok));
    assert!(
        said[0]
            .what
            .contains("enabled to the client's question at 2026"),
        "{}",
        said[0].what
    );
    assert!(said[0].what.contains("(for attack)"), "{}", said[0].what);
    assert!(
        said[1]
            .what
            .contains("does not ask again for: targets, test "),
        "{}",
        said[1].what
    );
    assert!(
        !said[1].what.contains("run_usd") && !said[1].what.contains("sandbox"),
        "{}",
        said[1].what
    );
    assert!(
        said[1].what.contains("devflow setup --attack"),
        "{}",
        said[1].what
    );
}

#[test]
fn an_update_lock_left_behind_is_pointed_out() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("update.lock");
    assert!(update_lock(&lock).is_none());
    fs::write(&lock, std::process::id().to_string()).unwrap();
    assert!(update_lock(&lock).unwrap().ok, "held by a live update");
    let mut ended = std::process::Command::new("true").spawn().unwrap();
    let gone = ended.id();
    ended.wait().unwrap();
    fs::write(&lock, gone.to_string()).unwrap();
    let said = update_lock(&lock).unwrap();
    assert!(
        said.optional && said.what.contains("takes it over"),
        "{}",
        said.what
    );
}

/// The newest attack whose exploits failed on their environment, several of
/// them, is pointed out with the command detected from the project's own
/// Makefile, its Go build tags in it; one alone is not.
#[test]
fn an_attack_whose_exploits_failed_on_their_environment_is_pointed_out() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join(".devflow");
    fs::create_dir_all(folder.join("runs")).unwrap();
    fs::write(
        folder.join("devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n    test: go test ./...\n",
    )
    .unwrap();
    fs::write(root.path().join("go.mod"), "module x\n").unwrap();
    fs::write(
        root.path().join("Makefile"),
        "test:\n\tgo test -tags sqlite_fts5 ./...\n",
    )
    .unwrap();
    let ledger = folder
        .join("runs")
        .join(devflow_engine::attack_metrics::LEDGER);
    let line = |run: &str, errors: u64| {
        serde_json::json!({ "item": "card_1", "run": run,
            "metrics": { "env_error": errors, "env_repeated": errors } })
        .to_string()
    };
    fs::write(&ledger, format!("{}\n", line("20261123T000000Z", 1))).unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = |root: &Path| findings(root, &machine(home.path()), &consent, "/bin/devflow", &[]);
    assert!(!said(root.path())
        .iter()
        .any(|one| one.what.contains("env_error")));
    fs::write(
        &ledger,
        format!(
            "{}\n{}\n",
            line("20261123T000000Z", 1),
            line("20261123T010000Z", 3)
        ),
    )
    .unwrap();
    let found = said(root.path());
    let warned = found
        .iter()
        .find(|one| one.what.contains("env_error"))
        .expect("pointed out");
    assert!(warned.optional, "{}", warned.what);
    assert!(
        warned
            .what
            .contains("(run 20261123T010000Z of card_1): 3 exploits"),
        "{}",
        warned.what
    );
    assert!(
        warned
            .what
            .contains("devflow config set stages.attack.test 'd=$(dirname"),
        "{}",
        warned.what
    );
    assert!(
        warned.what.contains("&& go test -tags sqlite_fts5 -v -run"),
        "{}",
        warned.what
    );
    assert!(
        warned.what.contains("(as Makefile:2 runs them)"),
        "{}",
        warned.what
    );
    // The command set is already the one detected: the session runs them.
    let detected = devflow_engine::detect::exploit_test_at(
        root.path(),
        &devflow_engine::detect::detected(root.path(), crate::flow::setup::machine(root.path())),
    )
    .expect("go")
    .command;
    fs::write(
        folder.join("devflow.yaml"),
        format!(
            "version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n    test: {}\n",
            serde_json::to_string(&detected).unwrap()
        ),
    )
    .unwrap();
    let found = said(root.path());
    let warned = found
        .iter()
        .find(|one| one.what.contains("env_error"))
        .expect("pointed out");
    assert!(
        warned.what.contains("run each exploit in the session"),
        "{}",
        warned.what
    );
}

/// One exploit that could not run and holds the item is pointed out too,
/// saying it holds; below `block_on` they are a warning.
#[test]
fn an_attack_that_could_not_run_and_holds_the_item_is_pointed_out() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join(".devflow");
    fs::create_dir_all(folder.join("runs")).unwrap();
    fs::write(
        folder.join("devflow.yaml"),
        "version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n    test: go test ./...\n",
    )
    .unwrap();
    fs::write(
        folder
            .join("runs")
            .join(devflow_engine::attack_metrics::LEDGER),
        format!(
            "{}\n",
            serde_json::json!({ "item": "card_1", "run": "20261123T000000Z",
                "metrics": { "env_error": 1, "env_repeated": 1, "env_held": 1 } })
        ),
    )
    .unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = findings(
        root.path(),
        &machine(home.path()),
        &consent,
        "/bin/devflow",
        &[],
    );
    let warned = said
        .iter()
        .find(|one| one.what.contains("env_error"))
        .expect("pointed out");
    assert!(
        warned
            .what
            .contains("1 that could not run hold the item at the gate"),
        "{}",
        warned.what
    );
}

fn git(repo: &Path, args: &[&str]) -> String {
    let done = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// A committed Go project whose devflow.yaml, not committed, has the attack
/// stage on with `attack` under it.
fn attacked(attack: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real().unwrap().join("checkout");
    fs::create_dir_all(root.join(".devflow")).unwrap();
    fs::write(root.join("go.mod"), "module example.test/app\n\ngo 1.22\n").unwrap();
    fs::write(root.join(".gitignore"), ".devflow/runs/\n").unwrap();
    for args in [
        &["init", "-q", "--initial-branch=main"][..],
        &["config", "user.email", "test@example.invalid"],
        &["config", "user.name", "Test"],
        &["config", "commit.gpgsign", "false"],
        &["add", "go.mod", ".gitignore"],
        &["commit", "-q", "-m", "first"],
    ] {
        git(&root, args);
    }
    fs::write(
        root.join(".devflow/devflow.yaml"),
        format!("version: 2\nenabled: true\nstages:\n  attack:\n    run: release\n{attack}"),
    )
    .unwrap();
    (dir, root)
}

/// The person's yeses kept under `dir`, devflow switched on for `root`.
fn switched_on(dir: &Path, root: &Path) -> Consent {
    let consent = Consent::at(&dir.join("consent"));
    consent.remember(root, Ask::Enable, true).unwrap();
    consent
}

/// A stand-in for docker in a folder for `PATH`, whose run is `script`.
fn docker(dir: &Path, script: &str) -> std::ffi::OsString {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let docker = bin.join("docker");
    written_apart(&docker, &format!("#!/bin/sh\n{script}\n"));
    bin.into_os_string()
}

/// A stand-in that answers as `go test -v` does of the two canaries.
const AS_GO: &str = "case \"$DEVFLOW_EXPLOIT_TEST\" in\n\
    *Fails) echo '    devflow_canary_test.go:11: devflow canary: 1 + 1 is 2, not 3'; echo \"--- FAIL: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; echo FAIL; exit 1 ;;\n\
    *) echo \"--- PASS: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; echo \"ok  example.test/app 0.01s\"; exit 0 ;;\n\
    esac";

/// The attack's stage as `devflow setup` writes it for a Go project where
/// docker is the sandbox.
const GO_IN_DOCKER: &str = "    test: go test -v -run \"$DEVFLOW_EXPLOIT_TEST\" \"./$(dirname \"$DEVFLOW_EXPLOIT\")\"\n    sandbox: docker\n    image: golang:1\n";

fn limits() -> devflow_engine::sandbox::Limits {
    devflow_engine::sandbox::Limits {
        time: std::time::Duration::from_secs(60),
        ..Default::default()
    }
}

/// With a working command and sandbox, `devflow doctor --attack` says the
/// attack is ready: the sandbox and the command it used, the red canary
/// red naming its test, the green one green. Nothing is to fix, and the
/// checkout is as it was.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn doctor_attack_says_the_attack_is_ready_when_both_canaries_come_back_as_they_should() {
    let (dir, root) = attacked(GO_IN_DOCKER);
    let path = docker(dir.path(), AS_GO);
    let status = |root: &Path| git(root, &["status", "--porcelain", "--ignored"]);
    let before = status(&root);
    let said = proved(
        &root,
        &switched_on(dir.path(), &root),
        &path,
        &dir.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    let all: Vec<&str> = said.iter().map(|one| one.what.as_str()).collect();
    assert!(said.iter().all(|one| one.ok), "{all:?}");
    assert!(!failed(&said));
    for part in [
        "the attack's exploits run in docker, image golang:1",
        "go test -v -run \"$DEVFLOW_EXPLOIT_TEST\"",
        "the red canary came back red, naming its test",
        "the green canary came back green, its test run",
        "the attack is ready here",
    ] {
        assert!(all.iter().any(|one| one.contains(part)), "{part}: {all:?}");
    }
    assert!(
        all.last().unwrap().contains("the attack is ready here"),
        "{all:?}"
    );
    assert_eq!(status(&root), before);
    assert_eq!(
        git(&root, &["worktree", "list"]).lines().count(),
        1,
        "the canary's worktree is gone"
    );
}

/// With a command whose build or environment fails, it is to fix: each
/// canary's line says the line that stopped it and the field to change,
/// and nothing says the attack is ready.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn doctor_attack_says_the_line_that_stopped_a_canary_and_the_field_to_change() {
    // The stand-in's run, the line it stopped on, the field and its command.
    let cases = [
        (
            "echo '# example.test/app [example.test/app.test]'\necho './store.go:9:2: undefined: OpenSearch'\nprintf 'FAIL\\texample.test/app [build failed]\\n'\nexit 1",
            "FAIL example.test/app [build failed]",
            "stages.attack.test",
            "devflow config set stages.attack.test '<command>'",
        ),
        (
            "echo \"Unable to find image 'golang:1' locally\" >&2\necho 'docker: Error response from daemon: pull access denied for golang' >&2\nexit 125",
            "docker: Error response from daemon: pull access denied for golang",
            "stages.attack.image",
            "devflow config set stages.attack.image <image>",
        ),
        (
            "echo 'sh: 1: go: not found' >&2\nexit 127",
            "sh: 1: go: not found",
            "stages.attack.image",
            "devflow config set stages.attack.image <image>",
        ),
    ];
    for (script, line, field, command) in cases {
        let (dir, root) = attacked(GO_IN_DOCKER);
        let path = docker(dir.path(), script);
        let said = proved(
            &root,
            &switched_on(dir.path(), &root),
            &path,
            &dir.path().join("scratch"),
            limits(),
            &mut |_| {},
        );
        let all: Vec<&str> = said.iter().map(|one| one.what.as_str()).collect();
        assert!(failed(&said), "{all:?}");
        for canary in ["the red canary", "the green canary"] {
            let fix = said
                .iter()
                .find(|one| !one.ok && !one.optional && one.what.starts_with(canary))
                .unwrap_or_else(|| panic!("{canary}: {all:?}"));
            for part in [&format!("`{line}`"), field, command] {
                assert!(fix.what.contains(part), "{part}: {}", fix.what);
            }
        }
        assert!(!all.iter().any(|one| one.contains("is ready")), "{all:?}");
    }
    // A command that passes whatever its test does proves no hole.
    let (dir, root) = attacked(GO_IN_DOCKER);
    let path = docker(
        dir.path(),
        "echo \"--- PASS: $DEVFLOW_EXPLOIT_TEST (0.00s)\"\necho 'ok  example.test/app 0.01s'",
    );
    let said = proved(
        &root,
        &switched_on(dir.path(), &root),
        &path,
        &dir.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    assert!(failed(&said));
    let red = said
        .iter()
        .find(|one| one.what.starts_with("the red canary"))
        .unwrap();
    assert!(
        !red.ok && red.what.contains("the command passes when its test fails"),
        "{}",
        red.what
    );
    assert!(said
        .iter()
        .any(|one| one.ok && one.what.starts_with("the green canary came back green")));
}

/// With no sandbox here, it says so and that the session would run the
/// exploits: nothing is to fix, and nothing ran.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn doctor_attack_with_no_sandbox_says_the_session_would_run_the_exploits() {
    let empty = std::ffi::OsString::new();
    let test = "    test: go test -run \"$DEVFLOW_EXPLOIT_TEST\" ./...\n";
    for (attack, why) in [
        (
            format!("{test}    sandbox: off\n"),
            "stages.attack.sandbox is off",
        ),
        (test.to_owned(), "no sandbox here"),
        (
            format!("{test}    sandbox: docker\n    image: golang:1\n"),
            "docker is not installed",
        ),
    ] {
        let (dir, root) = attacked(&attack);
        let said = proved(
            &root,
            &switched_on(dir.path(), &root),
            &empty,
            &dir.path().join("scratch"),
            limits(),
            &mut |_| {},
        );
        assert_eq!(said.len(), 1, "{attack}");
        let one = &said[0];
        assert!(!one.ok && one.optional, "{}", one.what);
        assert!(!failed(&said));
        for part in [
            "the attack has no sandbox here",
            why,
            "the session would run each exploit itself",
        ] {
            assert!(one.what.contains(part), "{part}: {}", one.what);
        }
        assert!(!dir.path().join("scratch").exists(), "nothing ran");
    }
}

/// Where there is no canary to run, it says why and how to have one, and
/// nothing is to fix: no devflow.yaml, the attack stage off, no exploit
/// test command, a command of a runner the canary has no test for.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn doctor_attack_says_why_no_canary_ran_and_does_not_fail() {
    let none = tempfile::tempdir().unwrap();
    let said = proved(
        none.path(),
        &switched_on(none.path(), none.path()),
        std::ffi::OsStr::new(""),
        &none.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    assert!(
        said.len() == 1 && said[0].optional && said[0].what.contains("`devflow setup`"),
        "no devflow.yaml"
    );
    let (dir, root) = attacked("    sandbox: docker\n    image: golang:1\n");
    let path = docker(dir.path(), AS_GO);
    let only = |root: &Path| {
        let said = proved(
            root,
            &switched_on(dir.path(), root),
            &path,
            &dir.path().join("scratch"),
            limits(),
            &mut |_| {},
        );
        assert_eq!(said.len(), 1);
        assert!(!failed(&said));
        assert!(said[0].optional, "{}", said[0].what);
        said[0].what.clone()
    };
    let unset = only(&root);
    for part in ["stages.attack.test is not set", "`devflow setup`"] {
        assert!(unset.contains(part), "{part}: {unset}");
    }
    let yaml = root.join(".devflow/devflow.yaml");
    let config = fs::read_to_string(&yaml).unwrap();
    fs::write(
        &yaml,
        format!("{config}    test: make exploit EXPLOIT=\"$DEVFLOW_EXPLOIT\"\n"),
    )
    .unwrap();
    let unknown = only(&root);
    for part in [
        "the canary has no test for the runner",
        "make exploit",
        "jest, vitest, bun, cargo, go, pytest, phpunit, pest",
    ] {
        assert!(unknown.contains(part), "{part}: {unknown}");
    }
    fs::write(&yaml, config.replace("run: release", "run: off")).unwrap();
    let off = only(&root);
    for part in ["the attack stage is off", "`devflow setup --attack`"] {
        assert!(off.contains(part), "{part}: {off}");
    }
    assert!(!dir.path().join("scratch").exists(), "nothing ran");
}

/// The plain doctor names `devflow doctor --attack`: with no exploit test
/// command, after the setup that sets one; with one and a sandbox, as what
/// proves both.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_doctor_points_at_the_canary_that_proves_the_attacks_sandbox() {
    let home = tempfile::tempdir().unwrap();
    let consent = Consent::at(&home.path().join("devflow"));
    let said = |root: &Path| findings(root, &machine(home.path()), &consent, "/bin/devflow", &[]);
    let (_dir, root) = attacked("    sandbox: off\n");
    let all = said(&root);
    let unset = all
        .iter()
        .find(|one| one.what.contains("stages.attack.test is not set"))
        .expect("said unset");
    assert!(!unset.ok && unset.optional, "{}", unset.what);
    for part in [
        "the session runs each exploit itself",
        "`devflow setup`",
        "`devflow doctor --attack`",
    ] {
        assert!(unset.what.contains(part), "{part}: {}", unset.what);
    }
    let (_dir, root) = attacked("    sandbox: off\n    test: go test ./...\n");
    assert!(!said(&root)
        .iter()
        .any(|one| one.what.contains("stages.attack.test is not set")));
    let (_dir, root) = attacked("    sandbox: off\n");
    let yaml = root.join(".devflow/devflow.yaml");
    let config = fs::read_to_string(&yaml).unwrap();
    fs::write(&yaml, config.replace("run: release", "run: off")).unwrap();
    assert!(
        !said(&root)
            .iter()
            .any(|one| one.what.contains("stages.attack.test")),
        "the attack stage is off"
    );

    let bin = tempfile::tempdir().unwrap();
    let path = docker(bin.path(), "exit 0");
    let set = devflow_engine::config::Attack {
        sandbox: Some(devflow_engine::config::SandboxChoice::Docker),
        image: Some("golang:1".to_owned()),
        test: Some("go test ./...".to_owned()),
        ..Default::default()
    };
    let found = sandbox(Path::new("."), &set, &path);
    assert!(
        found.ok && found.what.contains("`devflow doctor --attack` proves"),
        "{}",
        found.what
    );
    // With no command there is nothing to prove yet.
    let unset = devflow_engine::config::Attack { test: None, ..set };
    let found = sandbox(Path::new("."), &unset, &path);
    assert!(
        found.ok && !found.what.contains("doctor --attack"),
        "{}",
        found.what
    );
}

/// Abuse case: a devflow.yaml the person did not switch on here names a
/// command and an image all the same. Nothing of it runs: the doctor says
/// devflow is not on, and how the person switches it on.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn doctor_attack_runs_nothing_of_a_project_the_person_did_not_switch_on() {
    let (dir, root) = attacked(GO_IN_DOCKER);
    let ran = dir.path().join("ran");
    let path = docker(dir.path(), &format!("echo ran >> '{}'", ran.display()));
    let consent = Consent::at(&dir.path().join("consent"));
    let said = proved(
        &root,
        &consent,
        &path,
        &dir.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    assert_eq!(said.len(), 1);
    assert!(failed(&said), "{}", said[0].what);
    for part in ["devflow is not on here", "`devflow setup` in a terminal"] {
        assert!(said[0].what.contains(part), "{part}: {}", said[0].what);
    }
    assert!(!ran.exists(), "the file's command and image never ran");
    assert!(!dir.path().join("scratch").exists());
    // The file's own switch is not the person's either.
    consent.remember(&root, Ask::Enable, true).unwrap();
    let yaml = root.join(".devflow/devflow.yaml");
    let config = fs::read_to_string(&yaml).unwrap();
    fs::write(&yaml, config.replace("enabled: true", "enabled: false")).unwrap();
    let said = proved(
        &root,
        &consent,
        &path,
        &dir.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    assert!(failed(&said) && said[0].what.contains("says `enabled: false`"));
    assert!(!ran.exists());
}

/// Abuse case: a `docker:` line the code under test prints itself, with
/// escape sequences, cannot rewrite what doctor prints: every finding of
/// the canary is plain text, and none says the attack is ready.
#[test]
#[cfg_attr(windows, ignore = "the attack and its sandbox do not run on Windows")]
fn a_docker_line_the_test_prints_cannot_rewrite_what_doctor_says() {
    let (dir, root) = attacked(GO_IN_DOCKER);
    let path = docker(
        dir.path(),
        "printf 'docker: x\\033[1A\\033[2K\\033[32m ok\\033[0m the attack is ready here\\n' >&2\nexit 125",
    );
    let said = proved(
        &root,
        &switched_on(dir.path(), &root),
        &path,
        &dir.path().join("scratch"),
        limits(),
        &mut |_| {},
    );
    assert!(failed(&said));
    for one in &said {
        assert!(!one.what.chars().any(char::is_control), "{:?}", one.what);
    }
}

/// Codex's sandbox that cannot open is said, with its own words in plain
/// text; one that opens, or a Codex that knows no such command, is not.
#[test]
fn codexs_sandbox_that_cannot_open_is_said_before_a_turn_is_spent() {
    let dir = tempfile::tempdir().unwrap();
    let asked = |name: &str, does: &str| {
        let codex = dir.path().join(name);
        written_apart(&codex, &format!("#!/bin/sh\n{does}\n"));
        codex_sandbox(&codex)
    };
    let said = asked(
        "shut",
        "[ \"$*\" = 'sandbox -- true' ] || exit 0\nprintf 'bwrap: no\\033[1A namespace\\n' >&2; exit 1",
    )
    .expect("said");
    assert!(said.optional && !said.ok);
    assert!(
        said.what.contains("(bwrap: no[1A namespace)"),
        "{}",
        said.what
    );
    assert!(asked("open", "exit 0").is_none());
    assert!(asked("older", "echo 'unexpected argument' >&2; exit 2").is_none());
}
