//! `cargo xtask sandbox-check [--require]`: the sandbox devflow's own tests
//! find here, and which of them return early without one, so a green
//! `make check` never hides that they did not run. With `--require` it
//! fails when any of them would; without, it always passes.

use devflow_engine::sandbox::{self, Kind, Sandbox, SandboxTest, TESTS};

/// A file of tests that runs only where a variable switches it on, and
/// says so when it does not.
pub struct Switched {
    pub variable: &'static str,
    /// The value that switches it on; any but an empty one when `None`.
    pub value: Option<&'static str>,
    /// What switches it on, said when it is not.
    pub how: &'static str,
    pub file: &'static str,
    /// Whether `--require` asks for it.
    pub required: bool,
}

/// The files a variable switches on, apart from the tests that need a
/// sandbox: they install or start more than one image, so they are asked
/// for.
pub const SWITCHED: [Switched; 3] = [
    Switched {
        variable: "DEVFLOW_SANDBOX_LANGUAGES",
        value: Some("1"),
        how: "DEVFLOW_SANDBOX_LANGUAGES=1 switches it on, with docker and each language's image pulled",
        file: "crates/engine/tests/each_language_runs_its_exploit_in_the_sandbox.rs",
        required: false,
    },
    Switched {
        variable: "DEVFLOW_STACK_IMAGE",
        value: None,
        how: "DEVFLOW_STACK_IMAGE switches it on, naming an image with redis-cli, with docker",
        file: "crates/engine/tests/a_stack_is_attacked_on_its_private_network.rs",
        required: false,
    },
    Switched {
        variable: "DEVFLOW_BUN_IMAGE",
        value: None,
        how: "DEVFLOW_BUN_IMAGE switches it on, naming an image with bun, with docker",
        file: "crates/engine/tests/a_bun_project_is_attacked_in_the_sandbox.rs",
        required: true,
    },
];

/// What this machine gives the tests.
pub struct Here {
    /// The sandbox they find, or why there is none.
    pub sandbox: Result<Sandbox, String>,
    /// Whether `go` runs in it, else why not; `None` with no sandbox.
    pub go: Option<Result<(), String>>,
    /// Each of [`SWITCHED`]'s variables, as set here.
    pub switched: Vec<Option<String>>,
}

/// What this machine gives the tests, found as they find it.
pub fn here() -> Here {
    let sandbox = sandbox::for_tests();
    let go = sandbox.as_ref().ok().map(sandbox::go_in);
    let switched = SWITCHED
        .iter()
        .map(|group| std::env::var(group.variable).ok())
        .collect();
    Here {
        sandbox,
        go,
        switched,
    }
}

/// The tests that would return early here, and why.
pub fn not_run(here: &Here) -> (Vec<&'static SandboxTest>, Option<String>) {
    match (&here.sandbox, &here.go) {
        (Err(why), _) => (TESTS.iter().collect(), Some(why.clone())),
        (Ok(_), Some(Err(why))) => (
            TESTS.iter().filter(|test| test.go).collect(),
            Some(format!("they run go in the sandbox, and {why}")),
        ),
        (Ok(_), _) => (Vec::new(), None),
    }
}

/// Whether the check passes: always, unless a sandbox is required and a
/// test that needs one, or a required file, would return early.
pub fn passes(here: &Here, require: bool) -> bool {
    let switched = SWITCHED
        .iter()
        .zip(&here.switched)
        .all(|(group, set)| !group.required || on(group, set.as_deref()));
    !require || (switched && not_run(here).0.is_empty())
}

/// The notice, a line each: the sandbox, the tests that would not run and
/// why, then each switched file.
pub fn said(here: &Here) -> Vec<String> {
    let (not_run, why) = not_run(here);
    let all = TESTS.len();
    let mut lines = vec![match (&here.sandbox, &why) {
        (Ok(found), None) => format!(
            "sandbox-check: {}: the {all} tests that need a sandbox run here",
            described(found)
        ),
        (Ok(found), Some(why)) => format!(
            "sandbox-check: {}: {} of the {all} tests that need a sandbox run here; {} return early, not run: {why}",
            described(found),
            all - not_run.len(),
            not_run.len()
        ),
        (Err(_), _) => format!(
            "sandbox-check: the {all} tests that need a sandbox return early here, not run: {}",
            why.as_deref().unwrap_or_default()
        ),
    }];
    if !not_run.is_empty() {
        lines.extend(
            not_run
                .iter()
                .map(|test| format!("  {}: {}", test.file, test.test)),
        );
        lines.push(format!(
            "sandbox-check: bwrap, or docker with {} naming an image with sh and go, runs them",
            sandbox::TEST_IMAGE
        ));
    }
    for (group, set) in SWITCHED.iter().zip(&here.switched) {
        lines.push(match on(group, set.as_deref()) {
            true => format!(
                "sandbox-check: {} switches on {}",
                group.variable, group.file
            ),
            false => format!("sandbox-check: {} did not run: {}", group.file, group.how),
        });
    }
    lines
}

/// Whether `set` switches `group` on, as its file reads its variable.
fn on(group: &Switched, set: Option<&str>) -> bool {
    match (group.value, set) {
        (Some(value), Some(set)) => set == value,
        (None, Some(set)) => !set.is_empty(),
        (_, None) => false,
    }
}

fn described(found: &Sandbox) -> String {
    match (found.kind, &found.image) {
        (Kind::Docker, Some(image)) => format!("docker with {image}"),
        (kind, _) => kind.word().to_owned(),
    }
}

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;
