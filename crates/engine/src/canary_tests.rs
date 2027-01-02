use crate::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::agents::tests::written_apart;
use crate::sandbox::{Kind, Limits, Outcome, Ran, Sandbox};

fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, body) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        std::fs::write(path, body).expect("write");
    }
    dir
}

/// The command devflow's setup writes for each runner it knows is one the
/// canary has a test for; a command of anything else has none.
#[test]
fn each_runner_is_told_from_the_exploit_test_command() {
    let cases: [(&[(&str, &str)], Runner); 8] = [
        (
            &[(
                "package.json",
                "{ \"scripts\": { \"test\": \"bun test\" } }",
            )],
            Runner::Bun,
        ),
        (
            &[(
                "package.json",
                "{ \"devDependencies\": { \"jest\": \"29\" } }",
            )],
            Runner::Jest,
        ),
        (
            &[(
                "package.json",
                "{ \"devDependencies\": { \"vitest\": \"2\" } }",
            )],
            Runner::Vitest,
        ),
        (
            &[("Cargo.toml", "[package]\nname = \"x\"\n")],
            Runner::Cargo,
        ),
        (&[("go.mod", "module example.com/x\n")], Runner::Go),
        (
            &[
                ("pyproject.toml", "[tool.pytest.ini_options]\n"),
                ("uv.lock", ""),
            ],
            Runner::Pytest,
        ),
        (
            &[(
                "composer.json",
                "{ \"require-dev\": { \"phpunit/phpunit\": \"10\" } }",
            )],
            Runner::Phpunit,
        ),
        (
            &[(
                "composer.json",
                "{ \"require-dev\": { \"pestphp/pest\": \"3\" } }",
            )],
            Runner::Pest,
        ),
    ];
    for (files, runner) in cases {
        let dir = project(files);
        let detected = crate::detect::detected(dir.path(), crate::detect::Machine::default());
        let found = crate::detect::exploit_test_at(dir.path(), &detected)
            .unwrap_or_else(|| panic!("an exploit command for {runner:?}"));
        assert_eq!(
            Runner::of(&found.command),
            Some(runner),
            "{}",
            found.command
        );
    }
    // Go's build tags, set by hand or found in a Makefile, are still Go's.
    assert_eq!(
        Runner::of("go test -tags sqlite_fts5 -run \"$DEVFLOW_EXPLOIT_TEST\" ./..."),
        Some(Runner::Go)
    );
    // `cargo test` holds the letters of `go test`, and is not Go.
    assert_eq!(
        Runner::of("cargo test -- \"$DEVFLOW_EXPLOIT_TEST\""),
        Some(Runner::Cargo)
    );
    for unknown in [
        "sh \"$DEVFLOW_EXPLOIT\"",
        "make exploit",
        "bundle exec rspec \"$DEVFLOW_EXPLOIT\"",
        "./gradlew test --tests \"$DEVFLOW_EXPLOIT_TEST\"",
        "",
    ] {
        assert_eq!(Runner::of(unknown), None, "{unknown}");
    }
}

/// What each runner prints of a canary that failed on its assertion, with
/// `{path}` where it names the file and `{name}` where it names the test:
/// its message, and the line of its code a runner shows beside it.
fn printed_red(runner: Runner) -> &'static str {
    match runner {
        Runner::Bun => "bun test v1.4.5 (0123456789)\n\n{path}:\n2 | test(\"{name}\", () => {\n5 |     throw new Error(\"devflow canary: 1 + 1 is 2, not 3\");\nerror: devflow canary: 1 + 1 is 2, not 3\n(fail) {name} [0.25ms]\n\n 0 pass\n 1 fail\nRan 1 test across 1 file. [5.00ms]\n",
        Runner::Jest => "FAIL ./{path}\n  ✕ {name} (2 ms)\n\n  ● {name}\n\n    devflow canary: 1 + 1 is 2, not 3\n\n    > 5 |     throw new Error(\"devflow canary: 1 + 1 is 2, not 3\");\n",
        Runner::Vitest => " FAIL  {path} > {name}\nError: devflow canary: 1 + 1 is 2, not 3\n",
        Runner::Cargo => "     Running tests/devflow_canary.rs (target/debug/deps/devflow_canary-0f)\n\nrunning 1 test\ntest {name} ... FAILED\n\nfailures:\n\n---- {name} stdout ----\nassertion `left == right` failed: devflow canary: 1 + 1 is 2, not 3\n\nfailures:\n    {name}\n",
        Runner::Go => "=== RUN   {name}\n    devflow_canary_test.go:11: devflow canary: 1 + 1 is 2, not 3\n--- FAIL: {name} (0.00s)\nFAIL\n",
        Runner::Pytest => ">       assert two == 3, \"devflow canary: 1 + 1 is 2, not 3\"\nE       AssertionError: devflow canary: 1 + 1 is 2, not 3\nFAILED {path}::{name} - AssertionError: devflow canary: 1 + 1 is 2, not 3\n",
        Runner::Phpunit => "There was 1 failure:\n\n1) DevflowCanaryRedTest::{name}\ndevflow canary: 1 + 1 is 2, not 3\nFailed asserting that 2 is identical to 3.\n",
        Runner::Pest => "   FAILED  Tests\\DevflowCanaryRedTest > {name}\n  devflow canary: 1 + 1 is 2, not 3\n  Failed asserting that 2 is identical to 3.\n",
    }
}

/// Each runner's canary is a red test and a green one, each declared under
/// the name its runner prints, so a red run is read as naming its test; the
/// file's own path never names it.
#[test]
fn each_runners_canary_names_its_two_tests_as_the_runner_prints_them() {
    let declared = |runner: Runner, name: &str| match runner {
        Runner::Jest | Runner::Vitest | Runner::Bun => format!("test(\"{name}\", "),
        Runner::Cargo => format!("#[test]\nfn {name}() {{"),
        Runner::Go => format!("func {name}(t *testing.T) {{"),
        Runner::Pytest => format!("def {name}():"),
        Runner::Phpunit => format!("public function {name}(): void"),
        Runner::Pest => format!("test('{name}', function () {{"),
    };
    // Written as is inside each template's string: nothing a language reads.
    for says in [FAILS_WITH, GREEN_SAYS] {
        assert!(
            !says.contains(['"', '\'', '`', '$', '%', '{', '}', '\\']),
            "{says}"
        );
    }
    for runner in Runner::ALL {
        let (red, green) = pair(runner, &Place::usual());
        for (one, other) in [(&red, &green), (&green, &red)] {
            assert!(
                crate::attack::exploit_path(&one.path).is_ok(),
                "{runner:?}: {}",
                one.path
            );
            assert!(
                one.code.contains(&declared(runner, &one.name)),
                "{runner:?} declares {}: {}",
                one.name,
                one.code
            );
            assert_ne!(one.name, other.name, "{runner:?}");
            // Naming the file is not naming the test.
            assert!(
                !crate::attack::reached(&format!("FAIL {}\n", one.path), &one.name),
                "{runner:?}: {} names {}",
                one.path,
                one.name
            );
        }
        let said = printed_red(runner)
            .replace("{path}", &red.path)
            .replace("{name}", &red.name);
        assert!(
            crate::attack::reached(&said, &red.name),
            "{runner:?}: {said}"
        );
        // Its words are its assertion's message, written once
        // (`FAILS_WITH`) in every runner's template, and read as an
        // exploit's are: the line of its code a runner shows is no proof.
        assert!(red.code.contains(FAILS_WITH), "{runner:?}: {}", red.code);
        assert!(
            green.code.contains(GREEN_SAYS),
            "{runner:?}: {}",
            green.code
        );
        assert!(
            crate::attack::as_said(&said, FAILS_WITH, &red.code),
            "{runner:?}: {said}"
        );
        assert!(
            !crate::attack::reached(&said, &green.name),
            "{runner:?}: the green canary is not named by the red one's run"
        );
        // A runner that runs a whole file gets a file for each; one that
        // runs a test by its name gets both in one.
        let by_name = matches!(runner, Runner::Cargo | Runner::Go);
        assert_eq!(red.path == green.path, by_name, "{runner:?}");
        if by_name {
            assert_eq!(red.code, green.code, "{runner:?}");
        } else {
            assert!(!red.code.contains(&green.name), "{runner:?}");
        }
    }
}

/// The canary goes where the runner finds a test of the project: in a
/// package of a Rust workspace, in a folder of its own of the Go module,
/// beside a JavaScript project's own tests and named as they are.
#[test]
fn each_runners_canary_has_a_usual_place() {
    let paths = |runner: Runner, place: &Place| {
        let (red, green) = pair(runner, place);
        (red.path, green.path)
    };
    let usual = |runner: Runner| paths(runner, &Place::usual());
    assert_eq!(
        usual(Runner::Jest),
        (
            "devflow_canary_red.test.js".to_owned(),
            "devflow_canary_green.test.js".to_owned()
        )
    );
    assert_eq!(usual(Runner::Vitest), usual(Runner::Jest));
    assert_eq!(usual(Runner::Cargo).0, "tests/devflow_canary.rs");
    assert_eq!(usual(Runner::Go).0, "devflow_canary/devflow_canary_test.go");
    assert_eq!(
        usual(Runner::Pytest),
        (
            "tests/test_devflow_canary_red.py".to_owned(),
            "tests/test_devflow_canary_green.py".to_owned()
        )
    );
    assert_eq!(
        usual(Runner::Phpunit),
        (
            "tests/DevflowCanaryRedTest.php".to_owned(),
            "tests/DevflowCanaryGreenTest.php".to_owned()
        )
    );
    assert_eq!(usual(Runner::Pest), usual(Runner::Phpunit));
    let beside = Place {
        folder: "packages/api/src".to_owned(),
        suffix: ".spec.ts".to_owned(),
    };
    assert_eq!(
        paths(Runner::Vitest, &beside).0,
        "packages/api/src/devflow_canary_red.spec.ts"
    );
    let member = Place {
        folder: "crates/engine".to_owned(),
        suffix: String::new(),
    };
    assert_eq!(
        paths(Runner::Cargo, &member).0,
        "crates/engine/tests/devflow_canary.rs"
    );
    assert_eq!(
        paths(Runner::Go, &member).0,
        "crates/engine/devflow_canary/devflow_canary_test.go"
    );
}

/// A run as the sandbox judges what it printed.
fn ran_of(outcome: Outcome, exit: Option<i32>, said: &str, test: &str) -> Ran {
    ran_saying(outcome, exit, said, test, None)
}

/// [`ran_of`], held to the words `fails` says with the code that says them.
fn ran_saying(
    outcome: Outcome,
    exit: Option<i32>,
    said: &str,
    test: &str,
    fails: Option<(&str, &str)>,
) -> Ran {
    let green = matches!(outcome, Outcome::Green);
    let (tail, reached, none_ran, env_error, as_said) =
        crate::sandbox::judged(said, test, green, fails);
    Ran {
        outcome,
        exit,
        tail,
        reached,
        none_ran,
        env_error,
        as_said,
        duration_ms: 1,
        printed: crate::sandbox::Printed::of(said),
    }
}

/// The attack is ready only when the red canary came back red naming its
/// test and the green one green with a test run, as an exploit's run is
/// read. Anything else says why, the line that stopped it and the field of
/// `stages.attack` to change.
#[test]
fn a_canary_is_read_as_an_exploits_run_is() {
    let (red, green) = pair(Runner::Go, &Place::usual());
    let failed = format!("=== RUN   {0}\n    devflow_canary_test.go:11: devflow canary: 1 + 1 is 2, not 3\n--- FAIL: {0} (0.00s)\nFAIL\n", red.name);
    let passed = format!(
        "=== RUN   {0}\n--- PASS: {0} (0.00s)\nPASS\nok  \texample.test/devflow_canary\t0.002s\n",
        green.name
    );
    let fine = judged(
        Wanted::Red,
        Kind::Docker,
        &ran_of(Outcome::Red, Some(1), &failed, &red.name),
    );
    assert_eq!(
        (fine.ok, fine.why.as_str(), fine.line, fine.field),
        (true, "red, naming its test", None, None)
    );
    let fine = judged(
        Wanted::Green,
        Kind::Docker,
        &ran_of(Outcome::Green, Some(0), &passed, &green.name),
    );
    assert_eq!(
        (fine.ok, fine.why.as_str(), fine.line, fine.field),
        (true, "green, its test run", None, None)
    );

    // Each way a canary does not come back as it should: the canary, the
    // sandbox, how the run ended, what it printed; then part of why, the
    // line that stopped it and the field to change.
    type Case<'a> = (
        Wanted,
        Kind,
        Outcome,
        Option<i32>,
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a str,
    );
    let cases: [Case; 9] = [
        // A command that swallows its test's failure proves no hole.
        (
            Wanted::Red,
            Kind::Bwrap,
            Outcome::Green,
            Some(0),
            &passed.replace(&green.name, &red.name),
            "green: the command passes when its test fails",
            Some("ok   example.test/devflow_canary 0.002s"),
            "stages.attack.test",
        ),
        // One that runs more than the test it was given fails on the rest.
        (
            Wanted::Green,
            Kind::Bwrap,
            Outcome::Red,
            Some(1),
            &format!("--- FAIL: {} (0.00s)\nFAIL\n", green.name),
            "red: the command fails when its test passes",
            Some("FAIL"),
            "stages.attack.test",
        ),
        (
            Wanted::Red,
            Kind::Docker,
            Outcome::Red,
            Some(1),
            "# example.test/store [example.test/store.test]\n./store_test.go:9:2: undefined: OpenSearch\nFAIL\texample.test/store [build failed]\n",
            "its environment or build failed, not its assertion",
            Some("FAIL example.test/store [build failed]"),
            "stages.attack.test",
        ),
        (
            Wanted::Green,
            Kind::Docker,
            Outcome::Green,
            Some(0),
            "ok  \texample.test/devflow_canary\t0.002s [no tests to run]\n",
            "green, but the output says no test ran",
            Some("ok   example.test/devflow_canary 0.002s [no tests to run]"),
            "stages.attack.test",
        ),
        // Docker's own exit codes: the image is not there, or holds no
        // such program.
        (
            Wanted::Red,
            Kind::Docker,
            Outcome::Failed(format!(
                "{}: docker: Error response from daemon: manifest for golang:9 not found",
                crate::sandbox::COULD_NOT_START
            )),
            Some(125),
            "Unable to find image 'golang:9' locally\ndocker: Error response from daemon: manifest for golang:9 not found\n\nRun 'docker run --help' for more information\n",
            "could not start its container",
            Some("docker: Error response from daemon: manifest for golang:9 not found"),
            "stages.attack.image",
        ),
        (
            Wanted::Red,
            Kind::Docker,
            Outcome::Red,
            Some(127),
            "sh: 1: go: not found\n",
            "it failed before its assertion",
            Some("sh: 1: go: not found"),
            "stages.attack.image",
        ),
        // Under bwrap the programs are this machine's: the command names
        // one that is not here.
        (
            Wanted::Red,
            Kind::Bwrap,
            Outcome::Red,
            Some(127),
            "sh: 1: go: not found\n",
            "it failed before its assertion",
            Some("sh: 1: go: not found"),
            "stages.attack.test",
        ),
        (
            Wanted::Green,
            Kind::Docker,
            Outcome::TimedOut,
            None,
            "=== RUN   TestDevflowCanaryPasses\n",
            "it ran past its time",
            Some("=== RUN   TestDevflowCanaryPasses"),
            "stages.attack.test",
        ),
        (
            Wanted::Red,
            Kind::Docker,
            Outcome::Failed("/usr/bin/docker: No such file or directory (os error 2)".to_owned()),
            None,
            "",
            "/usr/bin/docker: No such file or directory",
            None,
            "stages.attack.sandbox",
        ),
    ];
    for (wanted, kind, outcome, exit, said, why, line, field) in cases {
        let name = match wanted {
            Wanted::Red => &red.name,
            Wanted::Green => &green.name,
        };
        let verdict = judged(wanted, kind, &ran_of(outcome, exit, said, name));
        assert!(!verdict.ok, "{said}");
        assert!(verdict.why.contains(why), "{}: {said}", verdict.why);
        assert_eq!(verdict.line.as_deref(), line, "{said}");
        assert_eq!(verdict.field, Some(field), "{said}");
    }
    // What a run printed is kept short, and moves no terminal's cursor.
    let long = format!("error: \u{1b}[2J{}\n", "x".repeat(2_000));
    let cut = judged(
        Wanted::Red,
        Kind::Bwrap,
        &ran_of(Outcome::Red, Some(1), &long, &red.name),
    );
    let line = cut.line.expect("a line");
    assert_eq!(line.chars().count(), MOST_LINE);
    assert!(line.starts_with("error:  [2Jxxx"), "{line}");
}

fn git(repo: &Path, args: &[&str]) -> String {
    let done = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git");
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// A repository of `files`, committed, and its HEAD.
fn repo(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("real").join("checkout");
    for (name, body) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        std::fs::write(path, body).expect("write");
    }
    crate::git::fixture::repo(&root);
    crate::git::fixture::commit(&root, "first");
    let head = git(&root, &["rev-parse", "HEAD"]).trim().to_owned();
    (dir, root, head)
}

/// A stand-in for docker at `at`: it wants the canary in the worktree it is
/// given (`-w`), writes that worktree's path to `at`.log, and answers as a
/// runner would, red for the canary that fails and green for the other.
fn stand_in(at: &Path) -> Sandbox {
    stand_in_saying(
        at,
        "    devflow_canary_test.go:11: devflow canary: 1 + 1 is 2, not 3",
    )
}

/// [`stand_in`], printing `failed` above the red canary's FAIL line.
fn stand_in_saying(at: &Path, failed: &str) -> Sandbox {
    let script = format!(
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -w ] && tree=$2; shift; done\n\
         [ -f \"$tree/$DEVFLOW_EXPLOIT\" ] || {{ echo \"no canary at $tree/$DEVFLOW_EXPLOIT\"; exit 2; }}\n\
         echo \"$tree\" >> '{}.log'\n\
         case \"$DEVFLOW_EXPLOIT_TEST\" in\n\
         *[Ff]ails) echo '{failed}'; echo \"--- FAIL: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; exit 1 ;;\n\
         *) echo \"--- PASS: $DEVFLOW_EXPLOIT_TEST (0.00s)\"; exit 0 ;;\nesac\n",
        at.display()
    );
    written_apart(at, &script);
    Sandbox {
        kind: Kind::Docker,
        program: at.to_path_buf(),
        image: Some("golang:1".to_owned()),
        prlimit: None,
        network: None,
        env: Vec::new(),
        server: None,
        note: None,
    }
}

/// Every file and folder under `root`, `.git` left out.
fn listed(root: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("read").flatten() {
            if entry.file_name() == ".git" {
                continue;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                folders.push(entry.path());
            }
            all.push(entry.path());
        }
    }
    all.sort();
    all
}

fn short() -> Limits {
    Limits {
        time: Duration::from_secs(60),
        ..Limits::default()
    }
}

/// Abuse case: the canary is written in a throwaway worktree of HEAD and
/// run there. The checkout has no new or changed file afterwards, and the
/// worktree is gone.
#[test]
fn the_canary_lives_only_in_a_throwaway_worktree() {
    let (dir, root, head) = repo(&[
        ("go.mod", "module example.test/app\n\ngo 1.22\n"),
        ("app.go", "package app\n"),
        (".gitignore", "ignored/\n"),
    ]);
    // What the person has not committed stays as it is.
    std::fs::write(root.join("app.go"), "package app\n\n// mine\n").expect("edit");
    std::fs::create_dir_all(root.join("ignored")).expect("ignored");
    std::fs::write(root.join("ignored/kept"), "kept\n").expect("kept");
    let status = |root: &Path| git(root, &["status", "--porcelain", "--ignored"]);
    let before = (status(&root), listed(&root));
    let sandbox = stand_in(&dir.path().join("docker"));
    let scratch = dir.path().join("scratch");
    let canary = run(
        &root,
        &head,
        crate::detect::GO_EXPLOIT,
        &sandbox,
        &scratch,
        short(),
    )
    .expect("ran");
    assert!(canary.ready(), "{canary:?}");
    assert_eq!(canary.red.why, "red, naming its test");
    assert_eq!(canary.green.why, "green, its test run");
    assert_eq!((status(&root), listed(&root)), before);
    assert_eq!(
        std::fs::read_to_string(root.join("app.go")).expect("app"),
        "package app\n\n// mine\n"
    );
    // Both ran in one worktree under the scratch folder, gone now.
    let log = std::fs::read_to_string(dir.path().join("docker.log")).expect("log");
    let trees: Vec<&str> = log.lines().collect();
    assert_eq!(trees.len(), 2, "{log}");
    assert_eq!(trees[0], trees[1]);
    assert!(Path::new(trees[0]).starts_with(&scratch), "{log}");
    assert!(!Path::new(trees[0]).exists(), "{log}");
    assert_eq!(
        crate::git::worktrees(&root).expect("worktrees").len(),
        1,
        "git keeps no record of it"
    );
    assert!(
        listed(&scratch).iter().all(|at| at.is_dir()),
        "nothing left"
    );
}

/// The red canary is held to the words its assertion prints, as an
/// exploit is to its `fails_with`: a command whose runner never shows the
/// assertion's message (a reporter that prints only names) would leave
/// every exploit "not as said", and the canary says so before an attack.
#[test]
fn a_red_canary_that_fails_without_its_words_is_not_ready() {
    let (dir, root, head) = repo(&[
        ("go.mod", "module example.test/app\n\ngo 1.22\n"),
        ("app.go", "package app\n"),
    ]);
    let sandbox = stand_in_saying(&dir.path().join("docker"), "exit status 1");
    let canary = run(
        &root,
        &head,
        crate::detect::GO_EXPLOIT,
        &sandbox,
        &dir.path().join("scratch"),
        short(),
    )
    .expect("ran");
    assert!(!canary.red.ok, "{canary:?}");
    assert!(
        canary.red.why.starts_with(crate::attack::NOT_AS_SAID),
        "{canary:?}"
    );
    assert_eq!(canary.red.field, Some("stages.attack.test"), "{canary:?}");
    assert!(canary.green.ok, "{canary:?}");
}

/// Abuse case: a commit that holds a link where the canary goes, leading
/// out of the worktree, gets no canary: it is refused and nothing is
/// written where the link leads.
#[test]
fn a_canary_path_that_leads_out_of_the_worktree_is_refused() {
    let cases = [
        ("uv run python -m pytest \"$DEVFLOW_EXPLOIT\"", "tests"),
        ("vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"", "tests"),
        (crate::detect::GO_EXPLOIT, "devflow_canary"),
        (
            "cargo test --offline --test \"$(basename \"$DEVFLOW_EXPLOIT\" .rs)\" -- \"$DEVFLOW_EXPLOIT_TEST\"",
            "tests",
        ),
    ];
    for (command, link) in cases {
        let (dir, root, _) = repo(&[
            ("go.mod", "module example.test/app\n"),
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
        ]);
        let outside = dir.path().real().expect("real").join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        crate::agents::tests::linked(&outside, root.join(link)).expect("link");
        crate::git::fixture::commit(&root, "a link out");
        let head = git(&root, &["rev-parse", "HEAD"]).trim().to_owned();
        let sandbox = stand_in(&dir.path().join("docker"));
        let refused = run(
            &root,
            &head,
            command,
            &sandbox,
            &dir.path().join("scratch"),
            short(),
        )
        .expect_err("refused");
        assert!(
            matches!(&refused, NoCanary::Unwritten(why) if why.contains("leads out of the worktree")),
            "{command}: {refused:?}"
        );
        assert_eq!(listed(&outside), Vec::<PathBuf>::new(), "{command}");
        assert!(
            !dir.path().join("docker.log").exists(),
            "{command}: nothing ran"
        );
        assert_eq!(crate::git::worktrees(&root).expect("worktrees").len(), 1);
    }
}

/// The canary goes where the runner finds a test of the project: in the
/// first package of a Rust workspace, in the Go module, beside a
/// JavaScript project's own tests and named as they are. What the project
/// installs or builds is not searched, and no link is followed.
#[test]
fn the_canary_goes_beside_the_projects_own_tests() {
    let place = |files: &[(&str, &str)], runner: Runner| {
        let dir = project(files);
        places_in(dir.path(), runner).remove(0)
    };
    let at = |folder: &str, suffix: &str| Place {
        folder: folder.to_owned(),
        suffix: suffix.to_owned(),
    };
    let workspace = [
        ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
        ("crates/mcp/Cargo.toml", "[package]\nname = \"mcp\"\n"),
        ("crates/engine/Cargo.toml", "[package]\nname = \"engine\"\n"),
        ("target/package/x/Cargo.toml", "[package]\nname = \"x\"\n"),
    ];
    assert_eq!(
        place(&workspace, Runner::Cargo),
        at("crates/engine", ".test.js")
    );
    assert_eq!(
        place(
            &[("Cargo.toml", "[package]\nname = \"x\"\n\n[workspace]\n")],
            Runner::Cargo
        ),
        Place::usual()
    );
    assert_eq!(
        place(
            &[
                ("README.md", ""),
                ("services/api/go.mod", "module example.test/api\n"),
                ("vendor/dep/go.mod", "module example.test/dep\n"),
            ],
            Runner::Go
        ),
        at("services/api", ".test.js")
    );
    let web = [
        ("package.json", "{}"),
        ("node_modules/dep/index.test.js", ""),
        (".cache/x.test.js", ""),
        ("packages/web/src/deep/more.test.tsx", ""),
        ("packages/web/src/app.spec.ts", ""),
        ("packages/web/src/app.ts", ""),
        ("packages/web/src/latest.json", ""),
    ];
    for runner in [Runner::Jest, Runner::Vitest, Runner::Bun] {
        assert_eq!(place(&web, runner), at("packages/web/src", ".spec.ts"));
    }
    // A name that only looks like a test's is not one.
    assert_eq!(
        place(
            &[("docs/how.test.md", ""), ("a.test.json", "")],
            Runner::Jest
        ),
        Place::usual()
    );
    // Python's and PHP's go in `tests`, wherever the project's own are.
    assert_eq!(
        place(&[("src/test_app.py", "")], Runner::Pytest),
        Place::usual()
    );
    // A folder that is a link is not the project's own.
    let linked = project(&[("package.json", "{}")]);
    let outside = project(&[("app.test.js", "")]);
    crate::agents::tests::linked(outside.path(), linked.path().join("src")).expect("link");
    assert_eq!(places_in(linked.path(), Runner::Jest), vec![Place::usual()]);
}

/// A JavaScript project's places are tried in turn, one of each kind of
/// test before a second of any; a browser test's is none, and the root is
/// last.
#[test]
fn a_javascript_canary_has_more_than_one_place() {
    let dir = project(&[
        ("e2e/a/buy.spec.ts", "import { open } from './open';\n"),
        ("e2e/b/pay.spec.ts", "import { open } from '../a/open';\n"),
        (
            "browser/home.spec.ts",
            "import { test } from '@playwright/test';\n",
        ),
        (
            "src/shop/deep/cart.test.ts",
            "import { test } from 'vitest';\n",
        ),
    ]);
    let places: Vec<String> = places_in(dir.path(), Runner::Vitest)
        .iter()
        .map(|place| pair(Runner::Vitest, place).0.path)
        .collect();
    assert_eq!(
        places,
        [
            "e2e/a/devflow_canary_red.spec.ts",
            "src/shop/deep/devflow_canary_red.test.ts",
            "e2e/b/devflow_canary_red.spec.ts",
            "devflow_canary_red.test.js",
        ]
    );
}

/// The canary tried in each place with what the runner prints there.
fn tried(
    runner: Runner,
    places: &[&str],
    says: &dyn Fn(&str) -> (Outcome, String),
) -> Result<Canary, NoCanary> {
    let tree = tempfile::tempdir().expect("dir");
    let places: Vec<Place> = places
        .iter()
        .map(|folder| Place {
            folder: (*folder).to_owned(),
            suffix: ".spec.ts".to_owned(),
        })
        .collect();
    let done = tried_in(tree.path(), runner, &places, Kind::Docker, &|_, test| {
        assert!(tree.path().join(&test.path).is_file(), "{}", test.path);
        let (outcome, said) = says(&test.path);
        ran_of(outcome, Some(1), &said, &test.name)
    });
    // A place that was left holds no canary of devflow's.
    for place in &places {
        if done.is_err() {
            let red = pair(runner, place).0.path;
            assert!(!tree.path().join(&red).exists(), "{red}");
        }
    }
    done
}

const NO_FILES: &str =
    "No test files found, exiting with code 1\n\nfilter: e2e/x\ninclude: src/**/*.spec.ts\n";

/// A place the project's runner takes no test from is left for the next.
#[test]
fn a_canary_its_runner_does_not_take_goes_to_the_next_place() {
    let red = printed_red(Runner::Vitest).replace("{name}", "devflow canary fails");
    let canary = tried(Runner::Vitest, &["e2e", "src"], &|path| match (
        path.starts_with("e2e/"),
        path.contains("_red"),
    ) {
        (true, _) => (Outcome::Red, NO_FILES.to_owned()),
        (false, true) => (Outcome::Red, red.clone()),
        (false, false) => (Outcome::Green, " Tests  1 passed (1)\n".to_owned()),
    })
    .expect("a place");
    assert!(canary.ready(), "{canary:?}");
}

/// A command that runs no test anywhere proves nothing, whether it ends red
/// or green; what stops a run that did take the test is said as it was.
#[test]
fn a_command_that_runs_no_test_anywhere_is_never_ready() {
    for outcome in [Outcome::Red, Outcome::Green] {
        let none = tried(Runner::Vitest, &["e2e", "src"], &|_| {
            (outcome.clone(), NO_FILES.to_owned())
        });
        let Err(NoCanary::NoPlace(places)) = none else {
            panic!("{none:?}");
        };
        assert_eq!(
            places,
            [
                "e2e/devflow_canary_red.spec.ts",
                "src/devflow_canary_red.spec.ts"
            ]
        );
    }
    let broken = tried(Runner::Vitest, &["src", "lib"], &|path| {
        assert!(path.starts_with("src/"), "no other place is tried: {path}");
        (
            Outcome::Red,
            "sh: 1: vitest: command not found\n".to_owned(),
        )
    })
    .expect("a run");
    assert!(!broken.ready());
    assert_eq!(broken.red.field, Some("stages.attack.test"));
    // Go's canary has one place: its command is what ran nothing.
    let go = tried(Runner::Go, &[""], &|_| {
        (
            Outcome::Green,
            "testing: warning: no tests to run\n".to_owned(),
        )
    })
    .expect("a run");
    assert_eq!(go.red.field, Some("stages.attack.test"));
}

/// Whether `program` runs here with `args`, said when it does not.
fn here(program: &str, args: &[&str]) -> bool {
    let runs = Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|out| out.status.success());
    if !runs {
        eprintln!("not run here: no {program}");
    }
    runs
}

/// `runner`'s canary run by `command` as it stands in `project`, with no
/// sandbox: how each of the two came back.
fn directly(runner: Runner, command: &str, project: &Path, env: &[(&str, &Path)]) -> Canary {
    let (red, green) = pair(runner, &places_in(project, runner)[0]);
    for test in [&red, &green] {
        let at = project.join(&test.path);
        std::fs::create_dir_all(at.parent().expect("parent")).expect("folder");
        std::fs::write(at, &test.code).expect("canary");
    }
    let ran = |wanted: Wanted, test: &Test| {
        let out = Command::new("sh")
            .args(["-c", command])
            .current_dir(project)
            .env(crate::sandbox::EXPLOIT, &test.path)
            .env(crate::sandbox::EXPLOIT_TEST, &test.name)
            .envs(env.iter().copied())
            .output()
            .expect("sh");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let outcome = if out.status.success() {
            Outcome::Green
        } else {
            Outcome::Red
        };
        let fails = (wanted == Wanted::Red).then_some((FAILS_WITH, test.code.as_str()));
        let verdict = judged(
            wanted,
            Kind::Bwrap,
            &ran_saying(outcome, out.status.code(), &said, &test.name, fails),
        );
        assert!(verdict.ok, "{runner:?} {wanted:?}: {verdict:?}\n{said}");
        verdict
    };
    Canary {
        red: ran(Wanted::Red, &red),
        green: ran(Wanted::Green, &green),
    }
}

/// Go's canary, run by the command devflow writes for a Go project: red
/// naming its test, and green with its test run.
#[test]
fn the_go_canary_fails_and_passes_as_go_test_says() {
    if !here("go", &["version"]) {
        return;
    }
    let dir = project(&[
        ("go.mod", "module example.test/app\n\ngo 1.21\n"),
        ("app.go", "package main\n\nfunc main() {}\n"),
    ]);
    let (cache, path) = (dir.path().join(".cache"), dir.path().join(".gopath"));
    let canary = directly(
        Runner::Go,
        crate::detect::GO_EXPLOIT,
        dir.path(),
        &[("GOCACHE", &cache), ("GOPATH", &path)],
    );
    assert!(canary.ready());
}

/// Rust's canary, in the first package of a workspace whose root holds
/// none, run by the command devflow writes for a Rust project.
#[test]
fn the_cargo_canary_fails_and_passes_as_cargo_test_says() {
    if !here("cargo", &["--version"]) {
        return;
    }
    let dir = project(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("crates/app/src/lib.rs", "pub fn one() -> u8 {\n    1\n}\n"),
    ]);
    let target = dir.path().join("target");
    let canary = directly(
        Runner::Cargo,
        "cargo test --offline --test \"$(basename \"$DEVFLOW_EXPLOIT\" .rs)\" -- \"$DEVFLOW_EXPLOIT_TEST\"",
        dir.path(),
        &[("CARGO_TARGET_DIR", &target)],
    );
    assert!(canary.ready());
}

/// Python's canary, each of its two files run whole by pytest.
#[test]
fn the_pytest_canary_fails_and_passes_as_pytest_says() {
    if !here("python3", &["-m", "pytest", "--version"]) {
        return;
    }
    let dir = project(&[("app.py", "ONE = 1\n")]);
    let cache = dir.path().join(".cache");
    let canary = directly(
        Runner::Pytest,
        "python3 -m pytest -p no:cacheprovider \"$DEVFLOW_EXPLOIT\"",
        dir.path(),
        &[("PYTHONPYCACHEPREFIX", &cache)],
    );
    assert!(canary.ready());
}

/// Where a sandbox that holds Go is (bwrap with this machine's `go`, or
/// docker with the image `DEVFLOW_SANDBOX_IMAGE` names when it holds one),
/// the canary of a Go project comes back ready from the real sandbox, and
/// one whose command does not build says the line that stopped it; the
/// checkout is as it was.
#[test]
fn the_canary_proves_a_real_sandbox() {
    let Some(sandbox) = crate::sandbox::for_test() else {
        return;
    };
    let (dir, root, head) = repo(&[
        ("go.mod", "module example.test/app\n\ngo 1.21\n"),
        ("app.go", "package main\n\nfunc main() {}\n"),
    ]);
    let before = (
        git(&root, &["status", "--porcelain", "--ignored"]),
        listed(&root),
    );
    let scratch = dir.path().join("scratch");
    let limits = Limits {
        time: Duration::from_secs(180),
        ..Limits::default()
    };
    let canary = run(
        &root,
        &head,
        crate::detect::GO_EXPLOIT,
        &sandbox,
        &scratch,
        limits,
    )
    .expect("ran");
    assert!(canary.ready(), "{canary:?}");
    // A command that names a package the project has not: Go's own error.
    let broken = run(
        &root,
        &head,
        "go test -run \"$DEVFLOW_EXPLOIT_TEST\" ./no_such_folder",
        &sandbox,
        &scratch,
        limits,
    )
    .expect("ran");
    assert!(!broken.ready(), "{broken:?}");
    assert!(!broken.red.ok && broken.red.line.is_some(), "{broken:?}");
    assert_eq!(broken.red.field, Some("stages.attack.test"), "{broken:?}");
    assert_eq!(
        (
            git(&root, &["status", "--porcelain", "--ignored"]),
            listed(&root)
        ),
        before
    );
    assert_eq!(crate::git::worktrees(&root).expect("worktrees").len(), 1);
}
