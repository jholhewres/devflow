use std::path::{Path, PathBuf};

use super::*;

const NO_SANDBOX: &str = "no sandbox here: bwrap is not installed; docker is not installed";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn read(file: &str) -> String {
    std::fs::read_to_string(root().join(file)).unwrap_or_else(|err| panic!("{file}: {err}"))
}

fn docker(image: &str) -> Sandbox {
    Sandbox {
        kind: Kind::Docker,
        program: PathBuf::from("/usr/bin/docker"),
        image: Some(image.to_owned()),
        prlimit: None,
        network: None,
        env: Vec::new(),
        server: None,
        note: None,
    }
}

fn none_here() -> Here {
    Here {
        sandbox: Err(NO_SANDBOX.to_owned()),
        go: None,
        switched: vec![None, None, None],
    }
}

fn named(said: &str, test: &SandboxTest) -> bool {
    said.contains(&format!("  {}: {}\n", test.file, test.test))
}

#[test]
fn with_no_sandbox_each_test_that_needs_one_is_named_with_why_and_it_still_passes() {
    let here = none_here();
    let said = said(&here).join("\n");
    assert!(
        said.starts_with(&format!(
            "sandbox-check: the 45 tests that need a sandbox return early here, not run: {NO_SANDBOX}"
        )),
        "{said}"
    );
    for test in &TESTS {
        assert!(named(&said, test), "{} is not named: {said}", test.test);
    }
    assert!(said
        .contains("docker with DEVFLOW_SANDBOX_IMAGE naming an image with sh and go, runs them"));
    assert!(passes(&here, false), "not asked to require one, it passes");
    assert!(!passes(&here, true), "asked to require one, it fails");
}

#[test]
fn a_sandbox_without_go_leaves_out_only_the_tests_that_run_go() {
    let here = Here {
        sandbox: Ok(docker("node:24-alpine")),
        go: Some(Err("the image node:24-alpine has no go".to_owned())),
        switched: vec![None, None, None],
    };
    let said = said(&here).join("\n");
    assert!(
        said.starts_with("sandbox-check: docker with node:24-alpine: 43 of the 45 tests that need a sandbox run here; 2 return early, not run: they run go in the sandbox, and the image node:24-alpine has no go"),
        "{said}"
    );
    for test in &TESTS {
        assert_eq!(named(&said, test), test.go, "{}: {said}", test.test);
    }
    assert!(passes(&here, false));
    assert!(!passes(&here, true), "required, the Go tests would not run");
}

#[test]
fn a_sandbox_that_runs_go_runs_every_test_that_needs_one_and_a_required_check_passes() {
    let here = Here {
        sandbox: Ok(docker("golang:alpine")),
        go: Some(Ok(())),
        switched: vec![None, None, Some("oven/bun:1".to_owned())],
    };
    let said = said(&here);
    assert_eq!(
        said[0],
        "sandbox-check: docker with golang:alpine: the 45 tests that need a sandbox run here"
    );
    let all = said.join("\n");
    assert!(TESTS.iter().all(|test| !all.contains(test.test)), "{all}");
    assert!(passes(&here, true));
    let without_bun = Here {
        switched: vec![None, None, None],
        ..here
    };
    assert!(!passes(&without_bun, true), "required, Bun's would not run");
}

#[test]
fn a_file_a_variable_switches_on_says_how_until_it_is_on() {
    let off = said(&none_here()).join("\n");
    assert!(off.contains("sandbox-check: crates/engine/tests/a_stack_is_attacked_on_its_private_network.rs did not run: DEVFLOW_STACK_IMAGE switches it on, naming an image with redis-cli, with docker"), "{off}");
    assert!(off.contains("sandbox-check: crates/engine/tests/each_language_runs_its_exploit_in_the_sandbox.rs did not run: DEVFLOW_SANDBOX_LANGUAGES=1 switches it on"), "{off}");
    let mut here = none_here();
    here.switched = vec![
        Some("yes".to_owned()),
        Some("redis:7-alpine".to_owned()),
        None,
    ];
    let on = said(&here).join("\n");
    assert!(on.contains("sandbox-check: DEVFLOW_STACK_IMAGE switches on crates/engine/tests/a_stack_is_attacked_on_its_private_network.rs"), "{on}");
    assert!(
        on.contains("each_language_runs_its_exploit_in_the_sandbox.rs did not run"),
        "only 1 switches the languages on: {on}"
    );
}

/// The list names real tests: each is a test of its file, and each
/// switched file reads its variable.
#[test]
fn each_test_named_is_one_of_its_file() {
    for test in &TESTS {
        let name = test.test.rsplit("::").next().unwrap_or_default();
        assert!(
            read(test.file).contains(&format!("\nfn {name}() {{")),
            "{} has no test {name}",
            test.file
        );
    }
    for group in &SWITCHED {
        assert!(read(group.file).contains(group.variable), "{}", group.file);
    }
}

/// `make check` says last which tests did not run, and passes on a machine
/// with no sandbox.
#[test]
fn make_check_ends_with_the_sandbox_check_never_required() {
    let makefile = read("Makefile");
    let check: Vec<&str> = makefile
        .split("\ncheck:")
        .nth(1)
        .expect("a check target")
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with('\t'))
        .collect();
    assert_eq!(
        check.last().map(|line| line.trim()),
        Some("cargo xtask sandbox-check"),
        "{check:?}"
    );
}

/// Whether `image` is pinned by its digest.
fn pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(_, digest)| {
        digest.len() == 64 && digest.chars().all(|one| one.is_ascii_hexdigit())
    })
}

/// CI's Linux job gives the tests an image pinned by digest and fails
/// before them when any that needs a sandbox would return early.
#[test]
fn ci_requires_on_linux_that_the_tests_needing_a_sandbox_run() {
    let ci = read(".github/workflows/ci.yml");
    let steps: Vec<&str> = ci.split("\n      - ").collect();
    let at = |run: &str| {
        steps
            .iter()
            .position(|step| step.lines().any(|line| line.trim() == run))
            .unwrap_or_else(|| panic!("no step runs {run}"))
    };
    let required = at("run: cargo xtask sandbox-check --require");
    assert!(required < at("run: make test"), "before the tests");
    assert!(steps[required].contains("if: runner.os == 'Linux'"));
    let image = ci
        .lines()
        .find_map(|line| line.trim().strip_prefix("sandbox="))
        .expect("the sandbox's image");
    assert!(pinned(image), "{image}");
    assert!(ci.contains("echo \"DEVFLOW_SANDBOX_IMAGE=$sandbox\""));
    let bun = ci
        .lines()
        .find_map(|line| line.trim().strip_prefix("bun="))
        .expect("bun's image");
    assert!(pinned(bun), "{bun}");
    assert!(ci.contains("echo \"DEVFLOW_BUN_IMAGE=$bun\""));
}
