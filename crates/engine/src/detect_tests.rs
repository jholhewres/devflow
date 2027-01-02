use super::*;
use crate::paths::Real as _;

fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, body) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        std::fs::write(path, body).expect("write");
    }
    dir
}

fn cli(name: Agent, installed: bool, signed_in: Option<bool>) -> Cli {
    Cli {
        name,
        installed,
        signed_in,
    }
}

#[test]
fn a_makefile_target_is_found_with_its_line_and_settles_the_choice() {
    let dir = project(&[
        (
            "Makefile",
            "build:\n\tcargo build\n\ntest: build\n\tcargo test\nlint:\n\tcargo clippy\n",
        ),
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
    ]);
    let found = detected(dir.path(), Machine::default());
    assert_eq!(found.test[0].command, "make test");
    assert_eq!(found.test[0].source, "Makefile:4");
    assert_eq!(found.test[1].command, "cargo test");
    assert_eq!(found.lint[0].source, "Makefile:6");
    assert!(open(&found).is_empty(), "{:?}", open(&found));
}

/// `go test -json` is read test by test, so a Go check is more than its exit code.
#[test]
fn a_go_module_tests_with_go_test_json_into_the_report_folder() {
    let dir = project(&[("go.mod", "module example.com/cards\n")]);
    let found = detected(dir.path(), Machine::default());
    assert_eq!(found.test[0].report, Report::Go);
    assert!(
        found.test[0]
            .command
            .starts_with("go test -json ./... > \"$DEVFLOW_REPORT_DIR/"),
        "{}",
        found.test[0].command
    );
    assert_eq!(found.lint[0].command, "go vet ./...");
}

#[test]
fn two_test_commands_without_a_makefile_are_left_to_the_person() {
    let dir = project(&[
        (
            "package.json",
            "{\n  \"scripts\": {\n    \"test\": \"node t.js\"\n  }\n}\n",
        ),
        (
            "composer.json",
            "{\n  \"require-dev\": {\n    \"phpunit/phpunit\": \"^11\"\n  }\n}\n",
        ),
    ]);
    let found = detected(dir.path(), Machine::default());
    let said = open(&found);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("npm test (package.json:3)"), "{said:?}");
    assert!(said[0].contains("composer.json:3"), "{said:?}");
}

#[test]
fn an_e2e_tool_nothing_runs_is_an_open_decision() {
    let dir = project(&[
        ("playwright.config.ts", "export default {}\n"),
        ("Makefile", "test:\n\tpytest\n"),
    ]);
    let found = detected(dir.path(), Machine::default());
    assert_eq!(found.e2e_tools[0].name, "playwright");
    assert!(open(&found)
        .iter()
        .any(|one| one.contains("playwright.config.ts") && one.contains("no command")));
}

#[test]
fn nothing_found_says_so() {
    let dir = project(&[]);
    let found = detected(dir.path(), Machine::default());
    assert_eq!(open(&found), ["no test command was found"]);
}

#[test]
fn a_cli_signed_out_and_a_project_opted_out_are_asked_about() {
    let dir = project(&[("Makefile", "test:\n\ttrue\n")]);
    let found = detected(
        dir.path(),
        Machine {
            clis: vec![
                cli(Agent::Claude, true, Some(true)),
                cli(Agent::Codex, true, Some(false)),
                cli(Agent::Gemini, true, None),
                cli(Agent::Cursor, false, None),
            ],
            decisions_key: true,
            decisions_opted_out: true,
            ..Machine::default()
        },
    );
    let said = open(&found);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said[0].starts_with("codex is installed but not signed in"));
    assert!(said[1].contains("opted out"));
}

#[test]
fn a_manifest_outside_the_project_is_not_read() {
    let outside = project(&[("Makefile", "test:\n\ttrue\n")]);
    let dir = project(&[]);
    crate::agents::tests::linked(outside.path().join("Makefile"), dir.path().join("Makefile"))
        .expect("link");
    let found = detected(dir.path(), Machine::default());
    assert!(found.test.is_empty(), "{:?}", found.test);
}

#[test]
fn the_repositorys_own_flow_comes_back_as_hints() {
    let dir = project(&[
        ("AGENTS.md", "# Agents\n"),
        ("CONTRIBUTING.md", "# Contributing\n"),
        (".github/pull_request_template.md", "## What\n"),
        (".github/ISSUE_TEMPLATE/bug.md", "## Bug\n"),
        (".claude/skills/ticket/SKILL.md", "---\nname: ticket\n---\n"),
    ]);
    let machine = Machine {
        branches: vec![
            "main".into(),
            "develop".into(),
            "feature/LED-1-x".into(),
            "spike".into(),
        ],
        subjects: vec![
            "LED-123 Fix the login".into(),
            "Merge LED-99 and OPS-7".into(),
            "Bump to v1.2-3".into(),
            "LED-1: tidy".into(),
        ],
        installed_skills: vec!["deploy".into()],
        ..Machine::default()
    };
    let hints = detected(dir.path(), machine).hints;
    assert_eq!(hints.guides, ["AGENTS.md", "CONTRIBUTING.md"]);
    assert_eq!(hints.pr_templates, [".github/pull_request_template.md"]);
    assert_eq!(hints.issue_templates, [".github/ISSUE_TEMPLATE/bug.md"]);
    assert_eq!(hints.branches, ["develop", "feature/LED-1-x"]);
    assert_eq!(hints.ticket_keys, ["LED", "OPS"]);
    assert_eq!(hints.skills, ["deploy", "ticket"]);
    // Without develop beside them, feature branches are not git-flow.
    let plain = Machine {
        branches: vec!["main".into(), "feature/x".into()],
        ..Machine::default()
    };
    assert!(detected(dir.path(), plain).hints.branches.is_empty());
}

/// A file counts under the spelling its folder lists, so a case-insensitive
/// disk does not report one template under two names.
#[test]
fn a_file_counts_only_under_its_own_spelling() {
    let dir = project(&[
        (".github/pull_request_template.md", "## What\n"),
        ("AGENTS.md", "# A\n"),
    ]);
    assert!(spelled_as(dir.path(), ".github/pull_request_template.md"));
    assert!(!spelled_as(dir.path(), ".github/PULL_REQUEST_TEMPLATE.md"));
    assert!(spelled_as(dir.path(), "AGENTS.md"));
    assert!(!spelled_as(dir.path(), "agents.md"));
}

/// `go test ./...` at the root stops at a module's edge.
#[test]
fn a_go_module_in_a_subfolder_becomes_a_check_of_its_own() {
    let dir = project(&[
        ("Makefile", "test:\n\ttrue\n"),
        ("services/api/go.mod", "module example.com/api\n"),
        ("node_modules/x/go.mod", "module example.com/x\n"),
        ("a/b/c/go.mod", "module example.com/c\n"),
    ]);
    let found = detected(dir.path(), Machine::default());
    let folders: Vec<&str> = found.nested.iter().map(|one| one.folder.as_str()).collect();
    assert_eq!(folders, ["services/api"]);
    let checks = crate::preset::checks(&found);
    let api = checks
        .iter()
        .find(|one| one.name == "unit-services-api")
        .expect("unit-services-api");
    assert!(
        api.run.starts_with("go -C services/api test -json ./..."),
        "{}",
        api.run
    );
    assert_eq!(api.source.as_deref(), Some("services/api/go.mod:1"));
}

#[test]
fn typescript_with_a_tsconfig_and_no_typecheck_script_is_checked_by_tsc() {
    let package = "{\n  \"devDependencies\": {\n    \"typescript\": \"^5\"\n  }\n}\n";
    let dir = project(&[("package.json", package), ("tsconfig.json", "{}")]);
    let found = detected(dir.path(), Machine::default());
    let checks = crate::preset::checks(&found);
    let typecheck = checks
        .iter()
        .find(|one| one.name == "typecheck")
        .expect("typecheck");
    assert_eq!(typecheck.run, "npx tsc --noEmit");
    assert_eq!(typecheck.source.as_deref(), Some("package.json:3"));

    let scripted = "{\n  \"scripts\": { \"typecheck\": \"vue-tsc\" },\n  \"devDependencies\": { \"typescript\": \"^5\" }\n}\n";
    let dir = project(&[("package.json", scripted), ("tsconfig.json", "{}")]);
    assert!(detected(dir.path(), Machine::default())
        .typecheck
        .is_empty());
}

/// The command that runs one exploit test, from the runner the project
/// tests with: given the exploit's path as `$DEVFLOW_EXPLOIT` and its test's
/// name as `$DEVFLOW_EXPLOIT_TEST`, with the image a docker sandbox runs it in.
/// A project's files, the exploit command expected, and its image.
type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a str);

#[test]
fn the_exploit_test_command_comes_from_the_projects_own_runner() {
    let cases: [Case; 7] = [
        (
            &[(
                "package.json",
                "{ \"devDependencies\": { \"jest\": \"29\" } }",
            )],
            "npx jest \"$DEVFLOW_EXPLOIT\"",
            "node:22",
        ),
        (
            &[
                (
                    "package.json",
                    "{ \"devDependencies\": { \"vitest\": \"2\" } }",
                ),
                ("pnpm-lock.yaml", ""),
            ],
            "pnpm exec vitest run \"$DEVFLOW_EXPLOIT\"",
            "node:22",
        ),
        (
            &[("Cargo.toml", "[package]\nname = \"x\"\n")],
            "cargo test --offline --test \"$(basename \"$DEVFLOW_EXPLOIT\" .rs)\" -- \"$DEVFLOW_EXPLOIT_TEST\"",
            "rust:1",
        ),
        (
            &[("go.mod", "module example.com/x\n")],
            GO_EXPLOIT,
            "golang:1",
        ),
        (
            &[
                ("pyproject.toml", "[tool.pytest.ini_options]\n"),
                ("uv.lock", ""),
            ],
            "uv run python -m pytest \"$DEVFLOW_EXPLOIT\"",
            "python:3",
        ),
        (
            &[(
                "composer.json",
                "{ \"require-dev\": { \"phpunit/phpunit\": \"10\" } }",
            )],
            "vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"",
            "composer:2",
        ),
        // A Makefile's `make test` is the project's, but runs every test:
        // the runner behind it is the one that runs one exploit.
        (
            &[
                ("Makefile", "test:\n\tcargo test\n"),
                ("Cargo.toml", "[package]\nname = \"x\"\n"),
            ],
            "cargo test --offline --test \"$(basename \"$DEVFLOW_EXPLOIT\" .rs)\" -- \"$DEVFLOW_EXPLOIT_TEST\"",
            "rust:1",
        ),
    ];
    for (files, command, image) in cases {
        let dir = project(files);
        let found = exploit_test(&detected(dir.path(), Machine::default()))
            .unwrap_or_else(|| panic!("an exploit command for {files:?}"));
        assert_eq!(found.command, command, "{files:?}");
        assert_eq!(found.image, image, "{files:?}");
        assert!(!found.source.is_empty(), "{files:?}");
    }
    let dir = project(&[("README.md", "# nothing to run\n")]);
    assert_eq!(
        exploit_test(&detected(dir.path(), Machine::default())),
        None
    );
}

#[test]
fn the_project_says_more_of_its_exploit_test_than_its_test_command() {
    // A composer `test` script runs everything; its PHPUnit runs one test.
    let php = project(&[(
        "composer.json",
        "{ \"scripts\": { \"test\": \"phpunit\" }, \"require-dev\": { \"phpunit/phpunit\": \"11\" } }",
    )]);
    let detected = detected(php.path(), Machine::default());
    assert_eq!(exploit_test(&detected), None);
    let found = exploit_test_at(php.path(), &detected).expect("phpunit");
    assert_eq!(found.command, "vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"");
    assert_eq!(found.image, "composer:2");
    assert!(
        found.source.starts_with("composer.json:"),
        "{}",
        found.source
    );
    let pest = project(&[(
        "composer.json",
        "{ \"scripts\": { \"test\": \"pest\" }, \"require-dev\": { \"pestphp/pest\": \"3\" } }",
    )]);
    assert_eq!(
        exploit_test_at(pest.path(), &detected_at(pest.path()))
            .expect("pest")
            .command,
        "vendor/bin/pest \"$DEVFLOW_EXPLOIT\""
    );
    // Python: the image of the version its venv was made with.
    let python = project(&[
        ("pyproject.toml", "[tool.pytest.ini_options]\n"),
        (".venv/pyvenv.cfg", "home = /usr/bin\n"),
        (".venv/lib/python3.11/site-packages/x.py", ""),
    ]);
    let found = exploit_test_at(python.path(), &detected_at(python.path())).expect("pytest");
    assert_eq!(found.image, "python:3.11");
    assert_eq!(found.command, "python -m pytest \"$DEVFLOW_EXPLOIT\"");
    // Rust: the version its toolchain file pins, never a channel's name.
    for (pin, image) in [
        ("[toolchain]\nchannel = \"1.82.0\"\n", "rust:1.82.0"),
        ("[toolchain]\nchannel = \"stable\"\n", "rust:1"),
    ] {
        let rust = project(&[
            ("Cargo.toml", "[package]\nname = \"x\"\n"),
            ("rust-toolchain.toml", pin),
        ]);
        assert_eq!(
            exploit_test_at(rust.path(), &detected_at(rust.path()))
                .expect("cargo")
                .image,
            image
        );
    }
}

fn detected_at(root: &std::path::Path) -> Detected {
    detected(root, Machine::default())
}

/// A Go project's exploit test runs with the build tags its own tests run
/// with, read from its Makefile (a make variable where it is set) or its
/// CI, a `go test` line first; a value that is no plain tag is never taken.
#[test]
fn a_go_exploit_runs_with_the_build_tags_the_project_tests_with() {
    let made = project(&[
        ("go.mod", "module x\n"),
        ("Makefile", "export TAGS ?= sqlite_fts5 json1 # the store's search\n\nbuild:\n\tgo build -tags netgo ./...\ntest:\n\t# go test -tags old ./...\n\tgo test -tags $(TAGS) ./...\n"),
    ]);
    let found = exploit_test_at(made.path(), &detected_at(made.path())).expect("go");
    assert_eq!(
        found.command,
        GO_EXPLOIT.replace("go test ", "go test -tags sqlite_fts5,json1 ")
    );
    assert_eq!(found.source, "Makefile:7");
    let ci = project(&[
        ("go.mod", "module x\n"),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  t:\n    steps:\n      - run: go test -tags='sqlite_fts5' -race ./...\n",
        ),
    ]);
    let found = exploit_test_at(ci.path(), &detected_at(ci.path())).expect("go");
    assert!(
        found
            .command
            .contains("&& go test -tags sqlite_fts5 -v -run "),
        "{}",
        found.command
    );
    assert_eq!(found.source, ".github/workflows/ci.yml:4");
    for (said, why) in [
        ("go test -tags \"a;rm -rf /\" ./...", "a shell's word"),
        ("go test -tags $(shell id) ./...", "a variable no line sets"),
        ("go test ./...", "no tags"),
        (
            "go test ./...\nlint:\n\tgo vet -tags integration ./...",
            "tests that run with no tags",
        ),
        ("cargo test -tags x", "not go"),
    ] {
        let plain = project(&[
            ("go.mod", "module x\n"),
            ("Makefile", &format!("test:\n\t{said}\n")),
        ]);
        let found = exploit_test_at(plain.path(), &detected_at(plain.path())).expect("go");
        assert!(found.command == GO_EXPLOIT, "{why}: {}", found.command);
        assert_eq!(found.source, "go.mod:1", "{why}");
    }
}

/// A folder of programs that do nothing, to be the whole `PATH`.
fn bin(programs: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for program in programs {
        let path = dir.path().join(program);
        crate::agents::tests::written_apart(&path, "#!/bin/sh\nexit 0\n");
    }
    dir
}

/// The machine with `bin` as its whole `PATH`.
fn on(bin: &tempfile::TempDir) -> Machine {
    Machine {
        path: Some(bin.path().as_os_str().to_owned()),
        ..Machine::default()
    }
}

/// The checks the setup proposes with nothing asked of it.
fn proposed(found: &Detected) -> Vec<String> {
    let setup = crate::proposal::setup(
        &crate::folder::State::Missing,
        crate::preset::Preset::Recommended,
        &serde_json::Map::new(),
        found,
    )
    .expect("a setup");
    setup
        .config
        .stages
        .execution
        .every_check()
        .map(|check| check.name.clone())
        .collect()
}

/// gitleaks on the PATH is offered with the check a yes would add, its
/// SARIF written into the report folder with each secret redacted (gitleaks
/// 8.30.1 writes it whole without `--redact`); the setup adds nothing by
/// itself.
#[test]
fn a_scanner_on_the_path_is_offered_with_the_check_a_yes_adds() {
    let dir = project(&[("Makefile", "test:\n\ttrue\n")]);
    let bin = bin(&["gitleaks"]);
    let found = detected(dir.path(), on(&bin));
    let names: Vec<&str> = found
        .scanners
        .iter()
        .map(|one| one.check.name.as_str())
        .collect();
    assert_eq!(names, ["gitleaks"], "no scanner offered but gitleaks");
    let gitleaks = &found.scanners[0];
    assert_eq!(
        gitleaks.check.run,
        "gitleaks detect --no-banner --redact --report-format sarif --report-path \
         \"$DEVFLOW_REPORT_DIR/gitleaks.sarif\" --exit-code 0"
    );
    assert_eq!(gitleaks.check.report, Report::Sarif);
    assert_eq!(gitleaks.finds, "secrets");
    assert_eq!(gitleaks.network, None);
    let said = open(&found);
    assert!(
        said.iter()
            .any(|one| one.contains("gitleaks") && one.contains("add its check")),
        "{said:?}"
    );
    assert!(
        !proposed(&found).contains(&"gitleaks".to_owned()),
        "offered, never proposed by itself"
    );
}

/// The names of the scanners offered for `root` with `bin` as the PATH.
fn offered(root: &std::path::Path, bin: &tempfile::TempDir) -> Vec<String> {
    detected(root, on(bin))
        .scanners
        .into_iter()
        .map(|one| one.check.name)
        .collect()
}

/// One not installed is not offered, nor one the project does not call
/// for: npm audit reads a package-lock.json, of any size.
#[test]
fn a_scanner_not_on_the_path_is_not_offered() {
    let dir = project(&[("package-lock.json", "{}\n"), ("package.json", "{}\n")]);
    let empty = bin(&[]);
    assert_eq!(offered(dir.path(), &empty), [""; 0], "nothing on the PATH");
    assert!(
        detected(dir.path(), Machine::default()).scanners.is_empty(),
        "no PATH given: nothing is known to be installed"
    );
    let said = open(&detected(dir.path(), on(&empty)));
    assert!(
        said.iter().all(|one| !one.contains("a scanner found here")),
        "{said:?}"
    );
    let npm = bin(&["npm"]);
    assert_eq!(offered(dir.path(), &npm), ["npm-audit"]);
    let big = format!(
        "{{\"lockfileVersion\": 3, \"pad\": \"{}\"}}\n",
        "x".repeat(2 * 1024 * 1024)
    );
    let locked = project(&[
        ("package-lock.json", big.as_str()),
        ("package.json", "{}\n"),
    ]);
    assert_eq!(
        offered(locked.path(), &npm),
        ["npm-audit"],
        "a package-lock.json over 1 MiB is still there"
    );
    let unlocked = project(&[("package.json", "{}\n")]);
    assert_eq!(
        offered(unlocked.path(), &npm),
        [""; 0],
        "no package-lock.json"
    );
}

/// govulncheck is offered for a Go project by the go.mod at its root, never
/// by a module nested under it: this repository's benchmark keeps eleven Go
/// cases under bench/ and is no Go project.
#[test]
fn govulncheck_is_offered_by_the_projects_own_go_mod_never_by_a_nested_one() {
    let govulncheck = bin(&["govulncheck", "go"]);
    let nested_only = project(&[
        (
            "bench/attack/cases/sqli/go.mod",
            "module example.com/sqli\n",
        ),
        ("tools/go.mod", "module example.com/tools\n"),
    ]);
    assert_eq!(offered(nested_only.path(), &govulncheck), [""; 0]);
    let own = project(&[
        ("go.mod", "module example.com/cards\n"),
        (
            "bench/attack/cases/sqli/go.mod",
            "module example.com/sqli\n",
        ),
    ]);
    let found = detected(own.path(), on(&govulncheck));
    let names: Vec<&str> = found
        .scanners
        .iter()
        .map(|one| one.check.name.as_str())
        .collect();
    assert_eq!(names, ["govulncheck"]);
    assert_eq!(
        found.scanners[0].check.run,
        "govulncheck -json ./... > \"$DEVFLOW_REPORT_DIR/vuln.json\""
    );
    assert_eq!(found.scanners[0].check.report, Report::Govulncheck);
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .real()
        .expect("the repository");
    assert!(
        here.join("bench/attack/cases").is_dir(),
        "{}",
        here.display()
    );
    assert_eq!(
        offered(&here, &govulncheck),
        [""; 0],
        "devflow's own repository"
    );
}

/// govulncheck builds the project with `go` as it scans: without `go` on
/// the PATH it is not offered.
#[test]
fn govulncheck_is_offered_only_with_go_on_the_path() {
    let own = project(&[("go.mod", "module example.com/cards\n")]);
    assert_eq!(offered(own.path(), &bin(&["govulncheck"])), [""; 0]);
    assert_eq!(
        offered(own.path(), &bin(&["govulncheck", "go"])),
        ["govulncheck"]
    );
}

/// The variable a `$` in a command starts.
fn variable_at(after: &str) -> &str {
    let end = after
        .find(|one: char| !(one.is_ascii_uppercase() || one.is_ascii_digit() || one == '_'))
        .unwrap_or(after.len());
    &after[..end]
}

/// Each scanner's check reads its context from the environment alone: the
/// report folder's variable, in the host's words, and nothing of this
/// machine or this checkout. Only gitleaks stays off the network.
#[test]
fn a_scanners_check_reads_its_context_only_from_the_environment() {
    let bin = bin(&[
        "gitleaks",
        "osv-scanner",
        "govulncheck",
        "go",
        "npm",
        "semgrep",
    ]);
    let dir = project(&[
        ("go.mod", "module example.com/cards\n"),
        ("package-lock.json", "{}\n"),
    ]);
    let devpit = crate::Dialect {
        env: "DEVPIT",
        ..crate::Dialect::DEVFLOW
    };
    for (dialect, variable) in [
        (&crate::Dialect::DEVFLOW, "DEVFLOW_REPORT_DIR"),
        (&devpit, "DEVPIT_REPORT_DIR"),
    ] {
        let found = detected_in(dialect, dir.path(), on(&bin));
        let names: Vec<&str> = found
            .scanners
            .iter()
            .map(|one| one.check.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "gitleaks",
                "osv-scanner",
                "govulncheck",
                "npm-audit",
                "semgrep"
            ]
        );
        for scanner in &found.scanners {
            let run = &scanner.check.run;
            let read: Vec<&str> = run
                .match_indices('$')
                .map(|(at, _)| variable_at(&run[at + 1..]))
                .collect();
            assert!(
                !read.is_empty() && read.iter().all(|one| *one == variable),
                "{run}"
            );
            for here in [dir.path(), bin.path()] {
                assert!(!run.contains(here.to_str().expect("utf-8")), "{run}");
            }
            assert_eq!(
                scanner.network.is_none(),
                scanner.check.name == "gitleaks",
                "{run}"
            );
        }
    }
    let found = detected(dir.path(), on(&bin));
    let semgrep = found
        .scanners
        .iter()
        .find(|one| one.check.name == "semgrep")
        .expect("semgrep");
    assert_eq!(
        semgrep.check.run,
        "semgrep scan --sarif --output \"$DEVFLOW_REPORT_DIR/semgrep.sarif\" --config p/default --metrics off"
    );
    assert!(
        offer(semgrep).contains("to fetch its rules"),
        "{}",
        offer(semgrep)
    );
}

/// A yes to a scanner is a `set` entry naming its check: the setup adds it,
/// run by a script of its own that takes the report folder from the
/// environment, as every check's script does.
#[test]
fn a_scanner_named_in_set_is_added_as_a_check_its_script_runs() {
    let bin = bin(&["gitleaks", "make"]);
    let dir = project(&[("Makefile", "test:\n\ttrue\n")]);
    let found = detected(dir.path(), on(&bin));
    let (path, check) = found.scanners[0].added();
    assert_eq!(path, "stages.execution.checks.gitleaks");
    let set: serde_json::Map<String, serde_json::Value> = [(path, check)].into_iter().collect();
    let setup = crate::proposal::setup(
        &crate::folder::State::Missing,
        crate::preset::Preset::Recommended,
        &set,
        &found,
    )
    .expect("a setup that adds gitleaks");
    let checks = &setup.config.stages.execution.checks;
    let gitleaks = checks
        .iter()
        .find(|one| one.name == "gitleaks")
        .expect("added");
    assert_eq!(gitleaks.run, "sh .devflow/scripts/check-gitleaks.sh");
    assert_eq!(gitleaks.report, Report::Sarif);
    assert_eq!(checks.len(), 2, "the test check stays beside it");
    crate::setup::write(dir.path(), &setup.files).expect("written");
    let script = std::fs::read_to_string(dir.path().join(".devflow/scripts/check-gitleaks.sh"))
        .expect("its script");
    assert!(script.contains(&found.scanners[0].check.run), "{script}");
    assert!(
        script.contains("DEVFLOW_REPORT_DIR=\"${DEVFLOW_REPORT_DIR:-"),
        "{script}"
    );
    let misnamed: serde_json::Map<String, serde_json::Value> = [(
        "stages.execution.checks.gitleaks".to_owned(),
        serde_json::json!({ "name": "lint", "run": "true", "report": "none" }),
    )]
    .into_iter()
    .collect();
    let refused = crate::proposal::setup(
        &crate::folder::State::Missing,
        crate::preset::Preset::Recommended,
        &misnamed,
        &found,
    );
    assert!(
        refused.is_err(),
        "a check named otherwise is no new `gitleaks`"
    );
}

fn bun_found(files: &[(&str, &str)]) -> Option<(String, String)> {
    let dir = project(files);
    let detected = detected(dir.path(), Machine::default());
    exploit_test_at(dir.path(), &detected).map(|found| (found.command, found.image))
}

/// Bun's own runner, told by the project's test script, or by its packages'
/// under a bun lockfile; a project that tests with another keeps it.
#[test]
fn a_project_that_tests_with_bun_has_an_exploit_command() {
    let bun = Some((BUN_EXPLOIT.to_owned(), "oven/bun:1".to_owned()));
    let script = |test: &str| format!("{{ \"scripts\": {{ \"test\": \"{test}\" }} }}");
    for test in [
        "bun test",
        "NODE_ENV=test bun test --coverage src",
        "tsc && bun test",
    ] {
        assert_eq!(bun_found(&[("package.json", &script(test))]), bun, "{test}");
    }
    let typed =
        "{ \"scripts\": { \"test\": \"bun test\" }, \"devDependencies\": { \"vitest\": \"3\" } }";
    assert_eq!(bun_found(&[("package.json", typed)]), bun);
    let split =
        "{ \"scripts\": { \"test\": \"bun run test:unit\", \"test:unit\": \"bun test src\" } }";
    assert_eq!(bun_found(&[("package.json", split), ("bun.lock", "")]), bun);
    let members = "{ \"workspaces\": [\"packages/*\", \"web\"] }";
    let filtered = "{ \"workspaces\": { \"packages\": [\"packages/*\"] }, \"scripts\": { \"test\": \"turbo test\" } }";
    let api = script("bun test");
    for (root, member) in [
        (members, "packages/api/package.json"),
        (members, "web/package.json"),
        (filtered, "packages/api/package.json"),
    ] {
        for lock in ["bun.lock", "bun.lockb"] {
            assert_eq!(
                bun_found(&[("package.json", root), (lock, ""), (member, &api)]),
                bun,
                "{root} {member}"
            );
        }
        assert_eq!(
            bun_found(&[("package.json", root), (member, &api)]),
            None,
            "no bun lockfile"
        );
    }
    for other in [
        "bun run mocha",
        "bun run test:unit",
        "bunx mocha",
        "node --test",
        "bun testing",
    ] {
        assert_eq!(
            bun_found(&[("package.json", &script(other)), ("bun.lock", "")]),
            None,
            "{other}"
        );
    }
    let vitest =
        "{ \"scripts\": { \"test\": \"vitest run\" }, \"devDependencies\": { \"vitest\": \"3\" } }";
    assert_eq!(
        bun_found(&[("package.json", vitest), ("bun.lock", "")])
            .expect("vitest")
            .0,
        "bunx vitest run \"$DEVFLOW_EXPLOIT\""
    );
}

/// No script says `bun test`, and the files do: a script of the project's own
/// runs its tests, or nothing does. Without Bun's lockfile, or with another
/// runner installed, they prove nothing.
#[test]
fn a_project_whose_files_test_with_bun_has_an_exploit_command() {
    let bun = Some((BUN_EXPLOIT.to_owned(), "oven/bun:1".to_owned()));
    let own = "{ \"workspaces\": [\"packages/*\"], \"scripts\": { \"test:all\": \"bun scripts/test.ts\" } }";
    let none = "{ \"workspaces\": [\"packages/*\"] }";
    let plain = ("packages/api/package.json", "{ \"name\": \"api\" }");
    let test = (
        "packages/api/src/verify.test.ts",
        "import { test } from \"bun:test\";\n",
    );
    let quoted = (
        "packages/api/src/verify.test.ts",
        "import { test } from 'bun:test';\n",
    );
    for (root, one) in [(own, test), (none, test), (own, quoted)] {
        let files = [("package.json", root), ("bun.lock", ""), plain, one];
        assert_eq!(bun_found(&files), bun, "{root} {one:?}");
        assert_eq!(
            bun_found(&[("package.json", root), plain, one]),
            None,
            "no lockfile"
        );
    }
    let set_up = (
        "bunfig.toml",
        "[install]\nexact = true\n\n[test]\npreload = [\"./before.ts\"]\n",
    );
    assert_eq!(
        bun_found(&[("package.json", none), ("bun.lock", ""), plain, set_up]),
        bun
    );
    let others = ("bunfig.toml", "[install]\nexact = true\n");
    let node = (
        "packages/api/src/verify.test.ts",
        "import test from \"node:test\";\n",
    );
    assert_eq!(
        bun_found(&[
            ("package.json", none),
            ("bun.lock", ""),
            plain,
            others,
            node
        ]),
        None
    );
    let vitest = (
        "packages/web/package.json",
        "{ \"devDependencies\": { \"vitest\": \"3\" } }",
    );
    assert_eq!(
        bun_found(&[
            ("package.json", none),
            ("bun.lock", ""),
            plain,
            test,
            vitest
        ]),
        None
    );
    // A dependency's own tests are not the project's.
    let theirs = (
        "node_modules/dep/a.test.ts",
        "import { test } from \"bun:test\";\n",
    );
    assert_eq!(
        bun_found(&[("package.json", none), ("bun.lock", ""), plain, theirs]),
        None
    );
}

/// The image is of the version the project pins, and never what a tag
/// could not be.
#[test]
fn a_bun_projects_image_is_of_the_version_it_pins() {
    let image = |extra: &str, files: &[(&str, &str)]| {
        let package = format!("{{ \"scripts\": {{ \"test\": \"bun test\" }}{extra} }}");
        let mut all = vec![("package.json", package.as_str())];
        all.extend(files);
        bun_found(&all).expect("bun").1
    };
    assert_eq!(image("", &[]), "oven/bun:1");
    assert_eq!(
        image(", \"packageManager\": \"bun@1.2.3+sha256.ab\"", &[]),
        "oven/bun:1.2.3"
    );
    assert_eq!(
        image(
            ", \"packageManager\": \"bun@1.2.3\"",
            &[(".bun-version", "1.1.0\n")]
        ),
        "oven/bun:1.2.3"
    );
    assert_eq!(image("", &[(".bun-version", "v1.1.0\n")]), "oven/bun:1.1.0");
    for (range, tag) in [
        ("1.2.5", "1.2.5"),
        ("~1.2.5", "1.2"),
        ("1.2.x", "1.2"),
        ("^1.2.5", "1"),
        (">=1.1.0", "1"),
        ("1.x", "1"),
        ("*", "1"),
        (">=1.0 <2 --privileged", "1"),
    ] {
        assert_eq!(
            image(&format!(", \"engines\": {{ \"bun\": \"{range}\" }}"), &[]),
            format!("oven/bun:{tag}"),
            "{range}"
        );
    }
    assert_eq!(
        image(", \"packageManager\": \"pnpm@9.1.0\"", &[]),
        "oven/bun:1"
    );
    assert_eq!(
        image("", &[(".bun-version", "canary --network=host\n")]),
        "oven/bun:1"
    );
}
