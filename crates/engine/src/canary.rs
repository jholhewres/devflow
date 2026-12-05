//! The attack's canary: two tests devflow writes itself, one that fails on
//! its assertion and one that passes, run through the project's own exploit
//! test command in the sandbox at a commit, with no model called. The red
//! one must come back red naming its test and printing its assertion's
//! words ([`FAILS_WITH`]), and the green one green with a test run, as an
//! exploit's run is read ([`crate::attack::ended_of`]): a wrong command,
//! image or sandbox is found before an attack is paid for.
//! Both live only in a throwaway worktree; the checkout is never written.

use std::path::Path;

use crate::sandbox::{Kind, Limits, Outcome, Ran, Sandbox};

/// A test runner the canary has a test for: those
/// [`crate::detect::exploit_test`] writes a command for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runner {
    Jest,
    Vitest,
    Cargo,
    Go,
    Pytest,
    Phpunit,
    Pest,
}

impl Runner {
    pub const ALL: [Runner; 7] = [
        Runner::Jest,
        Runner::Vitest,
        Runner::Cargo,
        Runner::Go,
        Runner::Pytest,
        Runner::Phpunit,
        Runner::Pest,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Runner::Jest => "jest",
            Runner::Vitest => "vitest",
            Runner::Cargo => "cargo",
            Runner::Go => "go",
            Runner::Pytest => "pytest",
            Runner::Phpunit => "phpunit",
            Runner::Pest => "pest",
        }
    }

    /// The runner an exploit test `command` runs, told by its words; none
    /// when it runs something the canary has no test for.
    pub fn of(command: &str) -> Option<Runner> {
        let words: Vec<&str> = command
            .split(|one: char| !(one.is_ascii_alphanumeric() || one == '_' || one == '-'))
            .filter(|word| !word.is_empty())
            .collect();
        let has = |word: &str| words.contains(&word);
        // `cargo test` holds the letters of `go test`: whole words only.
        let go = words.windows(2).any(|pair| pair == ["go", "test"]);
        [
            (has("vitest"), Runner::Vitest),
            (has("jest"), Runner::Jest),
            (has("pytest"), Runner::Pytest),
            (has("phpunit"), Runner::Phpunit),
            (has("pest"), Runner::Pest),
            (has("cargo"), Runner::Cargo),
            (go, Runner::Go),
        ]
        .into_iter()
        .find_map(|(runs, runner)| runs.then_some(runner))
    }
}

/// One canary test: where it goes in the worktree, its name as its runner
/// prints it, and its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    pub path: String,
    pub name: String,
    pub code: String,
}

/// Where a project keeps what the canary goes beside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The folder, from the root; empty for the root itself.
    pub folder: String,
    /// How a JavaScript test file's name ends here (`.test.js`).
    pub suffix: String,
}

impl Place {
    /// Where a canary goes when the project shows no place of its own: the
    /// root, a JavaScript test named `.test.js`.
    pub fn usual() -> Place {
        Place {
            folder: String::new(),
            suffix: ".test.js".to_owned(),
        }
    }

    /// `rest` under the place's folder.
    fn under(&self, rest: &str) -> String {
        match self.folder.as_str() {
            "" => rest.to_owned(),
            folder => format!("{folder}/{rest}"),
        }
    }
}

/// What every canary file says of itself first, after its comment sign.
const WRITTEN_BY: &str = "Written by `devflow doctor --attack` in a throwaway worktree: \
                          a canary for the attack's sandbox, never the project's.";

/// What the red canary's failing assertion prints, as an exploit's
/// `fails_with` says it: its run is held to it as an exploit's is. Every
/// runner's template writes it as is, inside a string, so it holds no
/// quote, `$`, `%`, brace or backslash any language would read.
pub const FAILS_WITH: &str = "devflow canary: 1 + 1 is 2, not 3";

/// What the green canary's assertion would print were 1 + 1 not 2: never
/// printed, its assertion holds.
const GREEN_SAYS: &str = "devflow canary: 1 + 1 is not 2";

/// The red canary and the green one for `runner`, at `place`: one fails on
/// its assertion (1 + 1 is not 3), the other passes. A runner that runs one
/// test by its name (cargo, go) gets both in one file; one that runs a whole
/// file gets a file for each. A PHP or Python test goes in `tests`, a Rust
/// one in its package's `tests`, a Go one in a folder of its own, whose
/// package no file of the project shares.
pub fn pair(runner: Runner, place: &Place) -> (Test, Test) {
    let (fails, passes) = match runner {
        Runner::Jest | Runner::Vitest | Runner::Pest => {
            ("devflow canary fails", "devflow canary passes")
        }
        Runner::Cargo => ("devflow_canary_fails", "devflow_canary_passes"),
        Runner::Go => ("TestDevflowCanaryFails", "TestDevflowCanaryPasses"),
        Runner::Pytest | Runner::Phpunit => {
            ("test_devflow_canary_fails", "test_devflow_canary_passes")
        }
    };
    let one = |colour: &str, name: &str, sum: u8, says: &str| {
        let path = match runner {
            Runner::Jest | Runner::Vitest => {
                place.under(&format!("devflow_canary_{colour}{}", place.suffix))
            }
            Runner::Cargo => place.under("tests/devflow_canary.rs"),
            Runner::Go => place.under("devflow_canary/devflow_canary_test.go"),
            Runner::Pytest => format!("tests/test_devflow_canary_{colour}.py"),
            Runner::Phpunit | Runner::Pest => {
                format!("tests/{}.php", php_class(colour))
            }
        };
        let code = match runner {
            Runner::Jest => format!("// {WRITTEN_BY}\n{}", javascript(name, sum, says)),
            Runner::Vitest => format!(
                "// {WRITTEN_BY}\nimport {{ test }} from \"vitest\";\n\n{}",
                javascript(name, sum, says)
            ),
            Runner::Cargo => format!(
                "//! {WRITTEN_BY}\n\n{}\n{}",
                rust(fails, 3, FAILS_WITH),
                rust(passes, 2, GREEN_SAYS)
            ),
            Runner::Go => format!(
                "// {WRITTEN_BY}\npackage devflow_canary\n\nimport \"testing\"\n\n\
                 func sum(a, b int) int {{ return a + b }}\n\n{}\n{}",
                go(fails, 3, FAILS_WITH),
                go(passes, 2, GREEN_SAYS)
            ),
            Runner::Pytest => format!(
                "# {WRITTEN_BY}\ndef {name}():\n    two = 1 + 1\n    assert two == {sum}, \"{says}\"\n"
            ),
            Runner::Phpunit => format!(
                "<?php\n\n// {WRITTEN_BY}\nuse PHPUnit\\Framework\\TestCase;\n\n\
                 final class {} extends TestCase\n{{\n    public function {name}(): void\n    \
                 {{\n        $two = 1 + 1;\n        \
                 $this->assertSame({sum}, $two, \"{says}\");\n    \
                 }}\n}}\n",
                php_class(colour)
            ),
            Runner::Pest => format!(
                "<?php\n\n// {WRITTEN_BY}\ntest('{name}', function () {{\n    $two = 1 + 1;\n    \
                 expect($two)->toBe({sum}, \"{says}\");\n}});\n"
            ),
        };
        Test {
            path,
            name: name.to_owned(),
            code,
        }
    };
    (
        one("red", fails, 3, FAILS_WITH),
        one("green", passes, 2, GREEN_SAYS),
    )
}

/// The class a PHP canary file holds, named as the file is.
fn php_class(colour: &str) -> String {
    let mut name = colour.to_owned();
    name[..1].make_ascii_uppercase();
    format!("DevflowCanary{name}Test")
}

/// A thrown error, which jest and vitest both print with its message: jest's
/// `expect` takes none.
fn javascript(name: &str, sum: u8, says: &str) -> String {
    format!(
        "test(\"{name}\", () => {{\n  const two = 1 + 1;\n  if (two !== {sum}) {{\n    \
         throw new Error(\"{says}\");\n  }}\n}});\n"
    )
}

fn rust(name: &str, sum: u8, says: &str) -> String {
    format!(
        "#[test]\nfn {name}() {{\n    let two = 1 + 1;\n    \
         assert_eq!(two, {sum}, \"{says}\");\n}}\n"
    )
}

fn go(name: &str, sum: u8, says: &str) -> String {
    format!(
        "func {name}(t *testing.T) {{\n\tif got := sum(1, 1); got != {sum} {{\n\t\t\
         t.Fatal(\"{says}\")\n\t}}\n}}\n"
    )
}

/// The most of a line of a run's output a verdict keeps.
const MOST_LINE: usize = 240;

/// Which canary a run was of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    Red,
    Green,
}

/// How one canary came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Whether it came back as it should: the red one red naming its test,
    /// the green one green with a test run.
    pub ok: bool,
    /// How it ended, in devflow's words.
    pub why: String,
    /// The line of its output that stopped it, when it is not ok and one
    /// says so.
    pub line: Option<String>,
    /// The field of `stages.attack` to change, when it is not ok.
    pub field: Option<&'static str>,
}

/// What a line of a run's output holds when it says why the run stopped.
const SAYS_WHY: [&str; 5] = ["error", "not found", "denied", "no such", "cannot"];

/// How a canary's run in a sandbox of `kind` ended, for the one `wanted`,
/// as an exploit's run is read ([`crate::attack::ended_of`]): the red one
/// must be what confirms a hole, the green one what refutes it.
pub fn judged(wanted: Wanted, kind: Kind, ran: &Ran) -> Verdict {
    let ended = crate::attack::ended_of(ran);
    let (as_it_should, said) = match wanted {
        Wanted::Red => ("confirmed", "red, naming its test"),
        Wanted::Green => ("refuted", "green, its test run"),
    };
    if ended.result == as_it_should {
        return Verdict {
            ok: true,
            why: said.to_owned(),
            line: None,
            field: None,
        };
    }
    let why = match (wanted, ended.result) {
        (Wanted::Red, "refuted") => "green: the command passes when its test fails".to_owned(),
        (Wanted::Green, "confirmed") => "red: the command fails when its test passes".to_owned(),
        _ if ended.why.starts_with(crate::attack::ENV_ERROR) => {
            "its environment or build failed, not its assertion".to_owned()
        }
        _ => ended.why,
    };
    Verdict {
        ok: false,
        why,
        line: stopped_on(ran),
        field: Some(field(kind, ran)),
    }
}

/// The line of a run's output that stopped it: the one that says its
/// environment or build failed, else the first that says why
/// ([`SAYS_WHY`]), else the last it printed; cut short, and with a space
/// for each control character, which a terminal would obey.
fn stopped_on(ran: &Ran) -> Option<String> {
    let lines = || {
        ran.tail
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
    };
    let says_why = |line: &&str| {
        let line = line.to_lowercase();
        SAYS_WHY.iter().any(|sign| line.contains(sign))
    };
    ran.env_error
        .as_deref()
        .or_else(|| lines().find(says_why))
        .or_else(|| lines().next_back())
        .map(|line| {
            let plain = |one: char| if one.is_control() { ' ' } else { one };
            line.trim().chars().take(MOST_LINE).map(plain).collect()
        })
}

/// The field of `stages.attack` a run that did not come back as it should
/// points at: the sandbox when it could not start, the image when docker
/// could not run it (exit 125) or it holds no such program (126, 127), the
/// command for anything else.
fn field(kind: Kind, ran: &Ran) -> &'static str {
    match (&ran.outcome, kind, ran.exit) {
        // Before the sandbox: docker that could not start its image failed.
        (_, Kind::Docker, Some(125..=127)) => "stages.attack.image",
        (Outcome::Failed(_), ..) => "stages.attack.sandbox",
        _ => "stages.attack.test",
    }
}

/// How both canaries came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary {
    pub red: Verdict,
    pub green: Verdict,
}

impl Canary {
    /// Whether the attack is ready: both came back as they should.
    pub fn ready(&self) -> bool {
        self.red.ok && self.green.ok
    }
}

/// The most folders deep a project is searched for where its tests go.
const MOST_DEPTH: usize = 6;
/// The most entries read in that search.
const MOST_ENTRIES: usize = 20_000;
/// The most of a `Cargo.toml` read to tell a package from a workspace.
const MOST_MANIFEST: u64 = 256 * 1024;
/// Folders never searched: what a project builds or keeps as data.
const NOT_ITS_OWN: [&str; 4] = ["target", "dist", "build", "testdata"];
/// How a JavaScript test file's name may end, after `.test` or `.spec`.
const JAVASCRIPT: [&str; 6] = ["js", "jsx", "ts", "tsx", "mjs", "mts"];

/// Where `runner`'s canary goes in the worktree at `tree`, so the runner
/// finds it as a test of the project: the folder of the first `go.mod`, the
/// first Rust package (a workspace's root holds none), or beside the first
/// JavaScript test, named as it is. The usual place when the project shows
/// none.
pub fn place_in(tree: &Path, runner: Runner) -> Place {
    let usual = Place::usual();
    let folder_of = |found: Option<(String, String)>| {
        found.map(|(folder, _)| Place {
            folder,
            suffix: usual.suffix.clone(),
        })
    };
    let found = match runner {
        Runner::Go => folder_of(first(tree, &|_, name| name == "go.mod")),
        Runner::Cargo => folder_of(first(tree, &|at, name| {
            name == "Cargo.toml" && is_package(at)
        })),
        Runner::Jest | Runner::Vitest => first(tree, &|_, name| javascript_test(name).is_some())
            .and_then(|(folder, name)| {
                Some(Place {
                    folder,
                    suffix: javascript_test(&name)?.to_owned(),
                })
            }),
        Runner::Pytest | Runner::Phpunit | Runner::Pest => None,
    };
    found.unwrap_or(usual)
}

/// How `name` ends when it is a JavaScript test's: `.test.ts`, `.spec.js`.
fn javascript_test(name: &str) -> Option<&str> {
    let at = name.find(".test.").or_else(|| name.find(".spec."))?;
    let suffix = &name[at..];
    JAVASCRIPT
        .contains(&&suffix[".test.".len()..])
        .then_some(suffix)
}

/// Whether the `Cargo.toml` at `at` is a package's: tests go in a package.
fn is_package(at: &Path) -> bool {
    std::fs::File::open(at)
        .ok()
        .and_then(|file| crate::fsguard::read_within(file, MOST_MANIFEST).ok()?)
        .is_some_and(|raw| {
            String::from_utf8_lossy(&raw)
                .lines()
                .any(|line| line.trim() == "[package]")
        })
}

/// The first file under `tree` that `wanted` takes, the shallowest and
/// then by name: its folder from the root and its name. No link is
/// followed, no hidden folder, dependency folder or build folder is
/// searched, and the search has a ceiling ([`MOST_DEPTH`], [`MOST_ENTRIES`]).
fn first(tree: &Path, wanted: &dyn Fn(&Path, &str) -> bool) -> Option<(String, String)> {
    let mut seen = 0;
    let mut folders = std::collections::VecDeque::from([(String::new(), 0)]);
    while let Some((folder, depth)) = folders.pop_front() {
        let Ok(entries) = std::fs::read_dir(tree.join(&folder)) else {
            continue;
        };
        // As the folder holds them, never through a link.
        let mut entries: Vec<(String, std::fs::FileType)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                Some((
                    entry.file_name().into_string().ok()?,
                    entry.file_type().ok()?,
                ))
            })
            .collect();
        entries.sort_by(|one, other| one.0.cmp(&other.0));
        seen += entries.len();
        if seen > MOST_ENTRIES {
            return None;
        }
        let under = |name: &str| match folder.as_str() {
            "" => name.to_owned(),
            folder => format!("{folder}/{name}"),
        };
        for (name, kind) in &entries {
            if kind.is_file() && wanted(&tree.join(under(name)), name) {
                return Some((folder, name.clone()));
            }
        }
        let own = |name: &str| {
            !name.starts_with('.')
                && !NOT_ITS_OWN.contains(&name)
                && !crate::sandbox::DEPENDENCIES.contains(&name)
        };
        for (name, kind) in &entries {
            if kind.is_dir() && depth < MOST_DEPTH && own(name) {
                folders.push_back((under(name), depth + 1));
            }
        }
    }
    None
}

/// Both canaries run through `command` in `sandbox`, in a throwaway
/// worktree of `head` under `scratch`, removed afterwards: the checkout at
/// `root` is never written. An error when the command's runner has no
/// canary, or when the worktree or a canary in it could not be made.
pub fn run(
    root: &Path,
    head: &str,
    command: &str,
    sandbox: &Sandbox,
    scratch: &Path,
    limits: Limits,
) -> Result<Canary, String> {
    let runner = Runner::of(command).ok_or("the canary has no test for this command's runner")?;
    let at = scratch.join("canary").join(format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    let tree = crate::sandbox::tree_at(root, head, &at)?;
    let (red, green) = pair(runner, &place_in(&tree.at, runner));
    // As an exploit is placed: a new file, never through a link out.
    crate::sandbox::place(&tree.at, &red.path, &red.code)?;
    if green.path != red.path {
        crate::sandbox::place(&tree.at, &green.path, &green.code)?;
    }
    let ran = |wanted: Wanted, test: &Test| {
        // The red one is held to its words, as an exploit to its `fails_with`.
        let fails = (wanted == Wanted::Red).then_some((FAILS_WITH, test.code.as_str()));
        let ran = crate::sandbox::run_saying(
            sandbox,
            &tree,
            command,
            (&test.path, &test.name),
            fails,
            limits,
        );
        judged(wanted, sandbox.kind, &ran)
    };
    Ok(Canary {
        red: ran(Wanted::Red, &red),
        green: ran(Wanted::Green, &green),
    })
}

#[cfg(test)]
#[path = "canary_tests.rs"]
mod tests;
