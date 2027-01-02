//! What a repository says about itself, read off its own files: the commands
//! that test, lint and run its E2E suite, each with the file and line it came
//! from, and the E2E tool, glossary and ADRs it keeps. Nothing is guessed: a
//! command is found in a file or it is not found. Given the `PATH` checks
//! run with, each is then validated (`available.rs`).
//!
//! The machine's half — the agent CLIs and the Decisions key — is handed in
//! by the app, which already knows it.

use std::path::Path;

use serde::Serialize;

use crate::config::{Agent, Report};

/// The most of one manifest read, checked before reading.
const MOST_BYTES: u64 = 1024 * 1024;

/// A command found in the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    pub command: String,
    /// `file:line`.
    pub source: String,
    pub report: Report,
    /// Why it cannot run on this machine, when validation found it cannot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

/// A test command of a module in a subfolder, which the root's command does
/// not reach: a Go module of its own, say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Nested {
    /// Relative to the root, `/` separated.
    pub folder: String,
    pub test: Found,
}

/// Folders a module is never looked for in: dependencies and build output.
const NOT_SEARCHED: [&str; 5] = ["node_modules", "vendor", ".git", "target", "dist"];
/// The most subfolders looked into, and the most modules kept.
const MOST_FOLDERS: usize = 200;
const MOST_NESTED: usize = 10;

/// An E2E tool the repository is set up for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct E2eTool {
    pub name: String,
    pub source: String,
    /// The command that runs Devflow's specs with it, when devpit writes
    /// that tool a config (`playwright.rs`).
    pub run: Option<String>,
}

/// A scanner found on this machine, offered as a check of its own: the
/// person's yes adds it, detection alone never does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scanner {
    /// What it looks for: `secrets`, `dependencies` or `code`.
    pub finds: &'static str,
    /// Why it reaches the network as it runs, when it does.
    pub network: Option<&'static str>,
    /// The check a yes adds, as devflow.yaml holds one.
    pub check: Offered,
}

impl Scanner {
    /// The `set` entry a yes to it is: its check, named in the list of
    /// checks.
    pub fn added(&self) -> (String, serde_json::Value) {
        (
            format!("stages.execution.checks.{}", self.check.name),
            serde_json::json!(self.check),
        )
    }
}

/// A check offered by its name, as devflow.yaml holds one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offered {
    pub name: String,
    pub run: String,
    pub report: Report,
}

/// An agent CLI on this machine, as the app found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cli {
    pub name: Agent,
    pub installed: bool,
    /// `None` when devpit has no way to tell.
    pub signed_in: Option<bool>,
}

/// What the app knows that the repository's files do not say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Machine {
    pub clis: Vec<Cli>,
    pub decisions_key: bool,
    pub decisions_opted_out: bool,
    /// The repository's local branches, as git lists them.
    pub branches: Vec<String>,
    /// Its recent commits' subjects, newest first.
    pub subjects: Vec<String>,
    /// The skills already installed for the agent CLIs, by name.
    pub installed_skills: Vec<String>,
    /// The `PATH` checks run with; each command found is validated against
    /// it. `None` leaves them unvalidated.
    pub path: Option<std::ffi::OsString>,
}

/// How the repository already works, as hints for a setup: nothing is
/// configured from them by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Hints {
    /// CLAUDE.md, AGENTS.md and CONTRIBUTING.md, where they are.
    pub guides: Vec<String>,
    pub pr_templates: Vec<String>,
    pub issue_templates: Vec<String>,
    /// git-flow's branches, when it has `develop` beside them.
    pub branches: Vec<String>,
    /// The ticket keys its commits name, most used first, such as `LED`.
    pub ticket_keys: Vec<String>,
    /// Skills an own stage can use where they are: `skills/<name>`.
    pub skills: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detected {
    pub test: Vec<Found>,
    pub e2e: Vec<Found>,
    pub lint: Vec<Found>,
    pub typecheck: Vec<Found>,
    /// Modules in subfolders, at depth 1 and 2.
    pub nested: Vec<Nested>,
    pub e2e_tools: Vec<E2eTool>,
    pub clis: Vec<Cli>,
    pub decisions_key: bool,
    pub decisions_opted_out: bool,
    pub glossary: Option<String>,
    pub adrs: Vec<String>,
    pub hints: Hints,
    /// The scanners on the `PATH` the project calls for, each an open
    /// decision.
    pub scanners: Vec<Scanner>,
}

impl Detected {
    /// Every command found, with the kind of check it would be.
    pub fn every(&self) -> impl Iterator<Item = (&Found, &'static str)> {
        let kinds = [
            ("test", &self.test),
            ("e2e", &self.e2e),
            ("lint", &self.lint),
            ("typecheck", &self.typecheck),
        ];
        kinds
            .into_iter()
            .flat_map(|(kind, all)| all.iter().map(move |one| (one, kind)))
            .chain(self.nested.iter().map(|one| (&one.test, "test")))
    }

    pub(crate) fn every_mut(&mut self) -> impl Iterator<Item = &mut Found> {
        self.test
            .iter_mut()
            .chain(&mut self.e2e)
            .chain(&mut self.lint)
            .chain(&mut self.typecheck)
            .chain(self.nested.iter_mut().map(|one| &mut one.test))
    }
}

/// Everything detected about the project at `root`.
pub fn detected(root: &Path, machine: Machine) -> Detected {
    detected_in(&crate::Dialect::DEVFLOW, root, machine)
}

/// [`detected`], each command writing its report where `dialect`'s checks do.
pub fn detected_in(dialect: &crate::Dialect, root: &Path, machine: Machine) -> Detected {
    let files = Files {
        root,
        report: format!("${}", dialect.report_dir()),
    };
    let hints = hints(root, &files, &machine);
    let path = machine.path;
    let mut found = Detected {
        hints,
        test: Vec::new(),
        e2e: Vec::new(),
        lint: Vec::new(),
        typecheck: Vec::new(),
        nested: nested(root, &files),
        e2e_tools: e2e_tools(&files),
        clis: machine.clis,
        decisions_key: machine.decisions_key,
        decisions_opted_out: machine.decisions_opted_out,
        glossary: ["GLOSSARY.md", "CONTEXT.md"]
            .into_iter()
            .find(|name| files.read(name).is_some())
            .map(str::to_owned),
        adrs: adrs(root),
        scanners: path
            .as_deref()
            .map(|path| scanners_of(&files, path))
            .unwrap_or_default(),
    };
    makefile(&files, &mut found);
    package_json(&files, &mut found);
    cargo(&files, &mut found);
    pyproject(&files, &mut found);
    go(&files, &mut found);
    composer(&files, &mut found);
    if let Some(path) = path {
        crate::available::validated(root, &path, &mut found);
    }
    found
}

/// The project's files, each read only once it is resolved inside the root.
struct Files<'a> {
    root: &'a Path,
    /// The variable a detected command writes its report under.
    report: String,
}

impl Files<'_> {
    fn read(&self, name: &str) -> Option<String> {
        let path = crate::fsguard::resolve(self.root, name).ok()?;
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MOST_BYTES {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    /// Whether `name` is a file inside the root, whatever its size: a
    /// lockfile over the read ceiling is still there.
    fn has(&self, name: &str) -> bool {
        crate::fsguard::resolve(self.root, name)
            .ok()
            .and_then(|path| std::fs::metadata(path).ok())
            .is_some_and(|meta| meta.is_file())
    }

    /// Whether any of `names` is there, whatever it holds: a lockfile may
    /// be no text.
    fn any_there(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.has(name))
    }

    fn any(&self, names: &[&str]) -> Option<String> {
        names
            .iter()
            .find(|name| self.read(name).is_some())
            .map(|name| (*name).to_owned())
    }
}

/// The line `needle` first appears on, from 1, else the first.
fn line_of(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|line| line.contains(needle))
        .map_or(1, |at| at + 1)
}

fn found(command: String, file: &str, line: usize, report: Report) -> Found {
    Found {
        command,
        source: format!("{file}:{line}"),
        report,
        unavailable: None,
    }
}

fn makefile(files: &Files, into: &mut Detected) {
    let Some((name, text)) = ["Makefile", "makefile", "GNUmakefile"]
        .into_iter()
        .find_map(|name| files.read(name).map(|text| (name, text)))
    else {
        return;
    };
    let target = |wanted: &[&str]| {
        text.lines().enumerate().find_map(|(at, line)| {
            let (head, rest) = line.split_once(':')?;
            let head = head.trim_end();
            (wanted.contains(&head) && !rest.starts_with('=') && !line.starts_with(['\t', ' ']))
                .then(|| (head.to_owned(), at + 1))
        })
    };
    // Where a make target leaves a report is unknown, so it is said to keep none.
    if let Some((target, line)) = target(&["test", "tests"]) {
        into.test
            .push(found(format!("make {target}"), name, line, Report::Nothing));
    }
    if let Some((target, line)) = target(&["e2e", "test-e2e", "e2e-test"]) {
        into.e2e
            .push(found(format!("make {target}"), name, line, Report::Nothing));
    }
    if let Some((target, line)) = target(&["lint"]) {
        into.lint
            .push(found(format!("make {target}"), name, line, Report::Nothing));
    }
}

/// How the project runs a package's binary, and its package manager, by its lockfile.
fn runner(files: &Files) -> (&'static str, &'static str) {
    if files.read("pnpm-lock.yaml").is_some() {
        ("pnpm exec", "pnpm")
    } else if files.read("yarn.lock").is_some() {
        ("yarn", "yarn")
    } else if files.any(&["bun.lock", "bun.lockb"]).is_some() {
        ("bunx", "bun")
    } else {
        ("npx", "npm")
    }
}

fn package_json(files: &Files, into: &mut Detected) {
    let report = &files.report;
    const FILE: &str = "package.json";
    let Some(text) = files.read(FILE) else {
        return;
    };
    let Ok(package) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let has = |name: &str| {
        ["dependencies", "devDependencies"]
            .iter()
            .any(|deps| package.get(deps).and_then(|deps| deps.get(name)).is_some())
    };
    let script = |name: &str| {
        package
            .get("scripts")
            .and_then(|scripts| scripts.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let (exec, manager) = runner(files);
    let report = format!("--outputFile=\"{report}/tests.json\"");
    let script_line = |name: &str| line_of(&text, &format!("\"{name}\""));
    let test = if has("vitest") {
        Some((
            format!("{exec} vitest run --reporter=default --reporter=json {report}"),
            line_of(&text, "\"vitest\""),
            Report::Vitest,
        ))
    } else if has("jest") {
        Some((
            format!("{exec} jest --json {report}"),
            line_of(&text, "\"jest\""),
            Report::Jest,
        ))
    } else {
        script("test").map(|_| {
            (
                format!("{manager} test"),
                script_line("test"),
                Report::Nothing,
            )
        })
    };
    if let Some((command, line, report)) = test {
        into.test.push(found(command, FILE, line, report));
    }
    if let Some(name) = ["e2e", "test:e2e", "e2e:test"]
        .into_iter()
        .find(|name| script(name).is_some())
    {
        into.e2e.push(found(
            format!("{manager} run {name}"),
            FILE,
            script_line(name),
            Report::Nothing,
        ));
    }
    if script("lint").is_some() {
        into.lint.push(found(
            format!("{manager} run lint"),
            FILE,
            script_line("lint"),
            Report::Nothing,
        ));
    }
    if typechecked_by_tsc(
        has("typescript"),
        files.read("tsconfig.json").is_some(),
        ["typecheck", "type-check"]
            .into_iter()
            .any(|name| script(name).is_some()),
    ) {
        into.typecheck.push(found(
            format!("{exec} tsc --noEmit"),
            FILE,
            line_of(&text, "\"typescript\""),
            Report::Nothing,
        ));
    }
}

/// Whether a project gets `tsc --noEmit` as its typecheck: TypeScript with a
/// tsconfig, and no script of its own that already does it.
pub(crate) fn typechecked_by_tsc(typescript: bool, tsconfig: bool, script: bool) -> bool {
    typescript && tsconfig && !script
}

fn cargo(files: &Files, into: &mut Detected) {
    const FILE: &str = "Cargo.toml";
    let Some(text) = files.read(FILE) else {
        return;
    };
    let line = text
        .lines()
        .position(|line| line.trim() == "[package]" || line.trim() == "[workspace]")
        .map_or(1, |at| at + 1);
    into.test
        .push(found("cargo test".to_owned(), FILE, line, Report::Cargo));
    into.lint.push(found(
        "cargo clippy --all-targets -- -D warnings".to_owned(),
        FILE,
        line,
        Report::Nothing,
    ));
}

fn pyproject(files: &Files, into: &mut Detected) {
    let report = &files.report;
    const FILE: &str = "pyproject.toml";
    let Some(text) = files.read(FILE) else {
        return;
    };
    let runner = if files.read("uv.lock").is_some() {
        "uv run "
    } else if files.read("poetry.lock").is_some() {
        "poetry run "
    } else {
        ""
    };
    if text.contains("[tool.pytest") || text.contains("pytest") {
        let line = line_of(&text, "pytest");
        into.test.push(found(
            format!("{runner}python -m pytest --junitxml=\"{report}/pytest.xml\""),
            FILE,
            line,
            Report::Junit,
        ));
    }
    if text.contains("[tool.ruff") {
        into.lint.push(found(
            format!("{runner}ruff check ."),
            FILE,
            line_of(&text, "[tool.ruff"),
            Report::Nothing,
        ));
    }
}

fn go(files: &Files, into: &mut Detected) {
    let report = &files.report;
    const FILE: &str = "go.mod";
    if files.read(FILE).is_none() {
        return;
    }
    into.test.push(found(
        format!("go test -json ./... > \"{report}/go-test.json\""),
        FILE,
        1,
        Report::Go,
    ));
    let lint = match files.any(&[".golangci.yml", ".golangci.yaml", ".golangci.toml"]) {
        Some(config) => found("golangci-lint run".to_owned(), &config, 1, Report::Nothing),
        None => found("go vet ./...".to_owned(), FILE, 1, Report::Nothing),
    };
    into.lint.push(lint);
}

/// The Go modules in subfolders at depth 1 and 2, each tested from the root
/// with `go -C`: `go test ./...` at the root stops at a module's edge.
fn nested(root: &Path, files: &Files) -> Vec<Nested> {
    let report = &files.report;
    let mut kept = Vec::new();
    for folder in subfolders(root) {
        if kept.len() == MOST_NESTED {
            break;
        }
        let module = format!("{folder}/go.mod");
        if files.read(&module).is_some() {
            kept.push(Nested {
                test: found(
                    format!("go -C {folder} test -json ./... > \"{report}/go-test.json\""),
                    &module,
                    1,
                    Report::Go,
                ),
                folder,
            });
        }
    }
    kept
}

/// The project's folders at depth 1 and 2, sorted, never into dependencies,
/// build output or a hidden folder, and never through a link. A name that
/// would be shell syntax in a command is left out.
pub(crate) fn subfolders(root: &Path) -> Vec<String> {
    let folders_in = |relative: &str| -> Vec<String> {
        let Ok(folder) = crate::fsguard::resolve(root, relative) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(folder) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| plain_folder(name) && !NOT_SEARCHED.contains(&name.as_str()))
            .collect();
        names.sort();
        names
    };
    let mut all = Vec::new();
    for first in folders_in(".") {
        let deeper = folders_in(&first);
        all.push(first.clone());
        all.extend(deeper.into_iter().map(|name| format!("{first}/{name}")));
        if all.len() >= MOST_FOLDERS {
            all.truncate(MOST_FOLDERS);
            break;
        }
    }
    all
}

/// A folder name a command can carry unquoted.
fn plain_folder(name: &str) -> bool {
    !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn composer(files: &Files, into: &mut Detected) {
    let report = &files.report;
    const FILE: &str = "composer.json";
    let Some(text) = files.read(FILE) else {
        return;
    };
    let Ok(composer) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let has = |name: &str| {
        ["require", "require-dev"]
            .iter()
            .any(|deps| composer.get(deps).and_then(|deps| deps.get(name)).is_some())
    };
    let script = |name: &str| {
        composer
            .get("scripts")
            .and_then(|scripts| scripts.get(name))
            .is_some()
    };
    if script("test") {
        into.test.push(found(
            "composer test".to_owned(),
            FILE,
            line_of(&text, "\"test\""),
            Report::Nothing,
        ));
    } else if has("pestphp/pest") {
        into.test.push(found(
            format!("vendor/bin/pest --log-junit \"{report}/pest.xml\""),
            FILE,
            line_of(&text, "\"pestphp/pest\""),
            Report::Junit,
        ));
    } else if has("phpunit/phpunit") {
        into.test.push(found(
            format!("vendor/bin/phpunit --log-junit \"{report}/phpunit.xml\""),
            FILE,
            line_of(&text, "\"phpunit/phpunit\""),
            Report::Junit,
        ));
    }
    if script("lint") {
        into.lint.push(found(
            "composer lint".to_owned(),
            FILE,
            line_of(&text, "\"lint\""),
            Report::Nothing,
        ));
    } else if has("phpstan/phpstan") {
        into.lint.push(found(
            "vendor/bin/phpstan analyse".to_owned(),
            FILE,
            line_of(&text, "\"phpstan/phpstan\""),
            Report::Nothing,
        ));
    } else if has("squizlabs/php_codesniffer") {
        into.lint.push(found(
            "vendor/bin/phpcs".to_owned(),
            FILE,
            line_of(&text, "\"squizlabs/php_codesniffer\""),
            Report::Nothing,
        ));
    }
    if script("e2e") {
        into.e2e.push(found(
            "composer e2e".to_owned(),
            FILE,
            line_of(&text, "\"e2e\""),
            Report::Nothing,
        ));
    }
}

fn e2e_tools(files: &Files) -> Vec<E2eTool> {
    let package = files.read("package.json").unwrap_or_default();
    let mut tools = Vec::new();
    for (name, configs, dependency) in [
        (
            "playwright",
            &[
                "playwright.config.ts",
                "playwright.config.js",
                "playwright.config.mjs",
                "playwright.config.cjs",
            ][..],
            "\"@playwright/test\"",
        ),
        (
            "cypress",
            &[
                "cypress.config.ts",
                "cypress.config.js",
                "cypress.config.mjs",
                "cypress.config.cjs",
                "cypress.json",
            ][..],
            "\"cypress\"",
        ),
    ] {
        let source = files.any(configs).or_else(|| {
            package
                .contains(dependency)
                .then(|| format!("package.json:{}", line_of(&package, dependency)))
        });
        if let Some(source) = source {
            tools.push(E2eTool {
                run: (name == crate::playwright::TOOL).then(|| {
                    let dir = crate::folder::dir(files.root);
                    crate::playwright::command_in(dir, runner(files).0)
                }),
                name: name.to_owned(),
                source,
            });
        }
    }
    tools
}

/// The names of the files in the folder `relative` of the project, sorted.
fn listed(root: &Path, relative: &str) -> Vec<String> {
    let Ok(folder) = crate::fsguard::resolve(root, relative) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.'))
        .map(|name| format!("{relative}/{name}"))
        .collect();
    names.sort();
    names.truncate(20);
    names
}

/// The keys `KEY-123` names in `subjects`, most used first.
pub fn ticket_keys(subjects: &[String]) -> Vec<String> {
    let mut counted: Vec<(String, usize)> = Vec::new();
    for subject in subjects {
        let bytes = subject.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let starts = bytes[at].is_ascii_uppercase()
                && (at == 0 || !bytes[at - 1].is_ascii_alphanumeric());
            if !starts {
                at += 1;
                continue;
            }
            let key_end = (at..bytes.len())
                .find(|end| !(bytes[*end].is_ascii_uppercase() || bytes[*end].is_ascii_digit()))
                .unwrap_or(bytes.len());
            let digits_end = (key_end + 1..bytes.len())
                .find(|end| !bytes[*end].is_ascii_digit())
                .unwrap_or(bytes.len());
            let key = &subject[at..key_end];
            if (2..=10).contains(&key.len())
                && bytes.get(key_end) == Some(&b'-')
                && digits_end > key_end + 1
                && bytes
                    .get(digits_end)
                    .is_none_or(|next| !next.is_ascii_alphanumeric())
            {
                match counted.iter_mut().find(|(seen, _)| seen == key) {
                    Some((_, count)) => *count += 1,
                    None => counted.push((key.to_owned(), 1)),
                }
            }
            at = key_end.max(at + 1);
        }
    }
    counted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    counted.into_iter().take(5).map(|(key, _)| key).collect()
}

/// Whether `relative` exists under that exact spelling. On a case-insensitive
/// disk (macOS, Windows) `PULL_REQUEST_TEMPLATE.md` also opens
/// `pull_request_template.md`, and one file must not be reported twice.
fn spelled_as(root: &Path, relative: &str) -> bool {
    let (folder, name) = relative.rsplit_once('/').unwrap_or(("", relative));
    let Ok(folder) = crate::fsguard::resolve(root, if folder.is_empty() { "." } else { folder })
    else {
        return false;
    };
    std::fs::read_dir(folder).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_str() == Some(name))
    })
}

fn hints(root: &Path, files: &Files, machine: &Machine) -> Hints {
    let present = |names: &[&str]| -> Vec<String> {
        names
            .iter()
            .filter(|name| files.read(name).is_some() && spelled_as(root, name))
            .map(|name| (*name).to_owned())
            .collect()
    };
    let mut pr_templates = present(&[
        ".github/pull_request_template.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "PULL_REQUEST_TEMPLATE.md",
        "docs/pull_request_template.md",
    ]);
    pr_templates.extend(listed(root, ".github/PULL_REQUEST_TEMPLATE"));
    pr_templates.extend(listed(root, ".gitlab/merge_request_templates"));
    let mut issue_templates = present(&[".github/issue_template.md", ".github/ISSUE_TEMPLATE.md"]);
    issue_templates.extend(listed(root, ".github/ISSUE_TEMPLATE"));
    issue_templates.extend(listed(root, ".gitlab/issue_templates"));
    let flow = ["release/", "feature/", "hotfix/"];
    let branches = if machine.branches.iter().any(|name| name == "develop") {
        machine
            .branches
            .iter()
            .filter(|name| *name == "develop" || flow.iter().any(|prefix| name.starts_with(prefix)))
            .take(10)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let mut skills: Vec<String> = listed(root, ".claude/skills")
        .into_iter()
        .filter_map(|path| path.rsplit('/').next().map(str::to_owned))
        .chain(machine.installed_skills.iter().cloned())
        .filter(|name| crate::config::is_name(name))
        .collect();
    skills.sort();
    skills.dedup();
    Hints {
        guides: present(&[
            "CLAUDE.md",
            "AGENTS.md",
            "CONTRIBUTING.md",
            ".github/CONTRIBUTING.md",
        ]),
        pr_templates,
        issue_templates,
        branches,
        ticket_keys: ticket_keys(&machine.subjects),
        skills,
    }
}

/// The ADRs under `docs/adr/`, by name.
fn adrs(root: &Path) -> Vec<String> {
    let Ok(folder) = crate::fsguard::resolve(root, "docs/adr") else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".md"))
        .map(|name| format!("docs/adr/{name}"))
        .collect();
    found.sort();
    found
}

/// A scanner devflow offers when its program is on the `PATH`.
struct Known {
    program: &'static str,
    /// The file at the project's root it reads; `None` for any project.
    wants: Option<&'static str>,
    /// Another program it runs as it scans, which must be on the `PATH` too.
    with: Option<&'static str>,
    finds: &'static str,
    network: Option<&'static str>,
    name: &'static str,
    report: Report,
    /// Its command, `{report}` standing for the report folder's variable.
    run: &'static str,
}

const SCANNERS: [Known; 5] = [
    Known {
        program: "gitleaks",
        wants: None,
        with: None,
        finds: "secrets",
        network: None,
        name: "gitleaks",
        report: Report::Sarif,
        // Without `--redact` the SARIF holds each secret it found, whole.
        run: "gitleaks detect --no-banner --redact --report-format sarif --report-path \"{report}/gitleaks.sarif\" --exit-code 0",
    },
    Known {
        program: "osv-scanner",
        wants: None,
        with: None,
        finds: "dependencies",
        network: Some("to ask osv.dev of each dependency"),
        name: "osv-scanner",
        report: Report::Sarif,
        run: "osv-scanner scan --format sarif --output \"{report}/osv.sarif\" . || true",
    },
    Known {
        program: "govulncheck",
        wants: Some("go.mod"),
        // It builds the packages it scans.
        with: Some("go"),
        finds: "dependencies",
        network: Some("to ask the Go vulnerability database"),
        name: "govulncheck",
        report: Report::Govulncheck,
        run: "govulncheck -json ./... > \"{report}/vuln.json\"",
    },
    Known {
        program: "npm",
        wants: Some("package-lock.json"),
        with: None,
        finds: "dependencies",
        network: Some("to send the dependency tree to the npm registry"),
        name: "npm-audit",
        report: Report::NpmAudit,
        run: "npm audit --json > \"{report}/audit.json\" || true",
    },
    Known {
        program: "semgrep",
        wants: None,
        with: None,
        finds: "code",
        network: Some("to fetch its rules"),
        name: "semgrep",
        report: Report::Sarif,
        run: "semgrep scan --sarif --output \"{report}/semgrep.sarif\" --config p/default --metrics off",
    },
];

/// The scanners on `path` the project at `root` calls for, as [`detected`]
/// finds them given that `PATH`.
pub fn scanners(root: &Path, path: &std::ffi::OsStr) -> Vec<Scanner> {
    let files = Files {
        root,
        report: format!("${}", crate::Dialect::DEVFLOW.report_dir()),
    };
    scanners_of(&files, path)
}

/// The scanners on `path`, each with the check a yes adds. A program is
/// looked up on `path` and never started, so a probe takes no longer than
/// the commands' own validation.
fn scanners_of(files: &Files, path: &std::ffi::OsStr) -> Vec<Scanner> {
    SCANNERS
        .iter()
        .filter(|known| known.wants.is_none_or(|file| files.has(file)))
        .filter(|known| {
            [Some(known.program), known.with]
                .into_iter()
                .flatten()
                .all(|program| crate::env::found_on(path, program.as_ref()).is_some())
        })
        .map(|known| Scanner {
            finds: known.finds,
            network: known.network,
            check: Offered {
                name: known.name.to_owned(),
                run: known.run.replace("{report}", &files.report),
                report: known.report,
            },
        })
        .collect()
}

/// The open decision a scanner found here is, in one sentence.
pub fn offer(scanner: &Scanner) -> String {
    let check = &scanner.check;
    let network = scanner
        .network
        .map(|why| format!(" It reaches the network as it runs, {why}."))
        .unwrap_or_default();
    format!(
        "a scanner found here looks for {}: add its check `{}`? It runs `{}`, read as `{}`.{network}",
        scanner.finds,
        check.name,
        check.run,
        check.report.word()
    )
}

/// The command that runs one exploit test, the attack stage's `test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExploitTest {
    /// Given the exploit's path as `$DEVFLOW_EXPLOIT` and its test's name as
    /// `$DEVFLOW_EXPLOIT_TEST`.
    pub command: String,
    /// Where the runner was found, `file:line`.
    pub source: String,
    /// The image a docker sandbox runs it in.
    pub image: String,
}

/// The Go exploit test: from the folder of the `go.mod` nearest the
/// exploit, its package said from there.
pub const GO_EXPLOIT: &str = "d=$(dirname -- \"$DEVFLOW_EXPLOIT\"); m=$d; while [ \"$m\" != . ] && [ \"$m\" != / ] && [ ! -f \"$m/go.mod\" ]; do m=$(dirname -- \"$m\"); done; p=.; [ \"$d\" != \"$m\" ] && p=./${d#\"$m\"/}; cd -- \"$m\" && go test -v -run \"$DEVFLOW_EXPLOIT_TEST\" \"$p\"";

/// The Bun exploit test: from the folder of the `bunfig.toml` nearest the
/// exploit, which names what its tests load first, else from the root. The
/// exploit is a path (`./`), never a filter; a `pathIgnorePatterns` of the
/// project, which would leave it out, is set aside for it.
pub const BUN_EXPLOIT: &str = "d=$(dirname -- \"$DEVFLOW_EXPLOIT\"); while [ \"$d\" != . ] && [ \"$d\" != / ] && [ ! -f \"$d/bunfig.toml\" ]; do d=$(dirname -- \"$d\"); done; f=./${DEVFLOW_EXPLOIT#\"$d\"/}; cd -- \"$d\" && if grep -qs pathIgnorePatterns bunfig.toml; then set -- --path-ignore-patterns=.devflow-none; fi && bun test \"$@\" \"$f\"";

/// Whether `line` runs Bun's own test runner, as words of a command: not
/// `bun run test`, nor a script named `test:unit`.
pub(crate) fn runs_bun_test(line: &str) -> bool {
    let words: Vec<&str> = line
        .split(|ch: char| ch.is_whitespace() || "\"'`;&|()".contains(ch))
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).any(|pair| pair == ["bun", "test"])
}

/// A `package.json` the project keeps, read.
fn package_at(files: &Files, name: &str) -> Option<serde_json::Value> {
    serde_json::from_str(&files.read(name)?).ok()
}

/// Whether a package's scripts test with Bun's own runner: its `test`, or a
/// `test:…` one that `test` may run. One whose `test` names Vitest or Jest
/// tests with that.
fn scripts_test_with_bun(package: &serde_json::Value) -> bool {
    let Some(scripts) = package["scripts"].as_object() else {
        return false;
    };
    let said = |name: &str| scripts.get(name).and_then(serde_json::Value::as_str);
    if said("test").is_some_and(|test| test.contains("vitest") || test.contains("jest")) {
        return false;
    }
    scripts
        .iter()
        .filter(|(name, _)| *name == "test" || name.starts_with("test:"))
        .filter_map(|(_, run)| run.as_str())
        .any(runs_bun_test)
}

/// Whether a package installs Vitest or Jest.
fn has_another_runner(package: &serde_json::Value) -> bool {
    ["dependencies", "devDependencies"].iter().any(|deps| {
        ["vitest", "jest"]
            .iter()
            .any(|name| package[deps].get(name).is_some())
    })
}

/// The `package.json` of each package the root's `workspaces` names, by
/// folder (`web`) or by a folder's every package (`packages/*`).
fn workspaces(files: &Files, package: &serde_json::Value) -> Vec<serde_json::Value> {
    let said = &package["workspaces"];
    let globs = said.as_array().or_else(|| said["packages"].as_array());
    let mut folders: Vec<String> = Vec::new();
    for glob in globs
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
    {
        let glob = glob.trim_start_matches("./").trim_end_matches('/');
        let Some(parent) = glob.strip_suffix("/*") else {
            folders.push(glob.to_owned());
            continue;
        };
        let Ok(at) = crate::fsguard::resolve(files.root, parent) else {
            continue;
        };
        let mut names: Vec<String> = std::fs::read_dir(at)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        folders.extend(names.iter().map(|name| format!("{parent}/{name}")));
    }
    folders
        .iter()
        .take(MOST_FOLDERS)
        .filter_map(|folder| package_at(files, &format!("{folder}/package.json")))
        .collect()
}

/// Whether a `bunfig.toml` has a `[test]` of its own.
fn bunfig_tests(files: &Files) -> bool {
    files.read("bunfig.toml").is_some_and(|text| {
        text.lines()
            .map(str::trim)
            .any(|line| line == "[test]" || line.starts_with("[test.") || line.starts_with("test."))
    })
}

/// The Bun exploit test, when the project tests with Bun's own runner: its
/// scripts say so, or, under a Bun lockfile with no other runner installed,
/// those of its packages do, its `bunfig.toml` sets that runner up, or its
/// tests import it: a project may run them from a script of its own. Its image is of the version it pins.
fn bun_exploit(files: &Files) -> Option<ExploitTest> {
    const FILE: &str = "package.json";
    let package = package_at(files, FILE)?;
    let own = scripts_test_with_bun(&package);
    let members = || {
        let members = workspaces(files, &package);
        files.any_there(&["bun.lock", "bun.lockb"])
            && !has_another_runner(&package)
            && !members.iter().any(has_another_runner)
            && (members.iter().any(scripts_test_with_bun)
                || bunfig_tests(files)
                || crate::canary::tests_import_bun(files.root))
    };
    if !own && !members() {
        return None;
    }
    let text = files.read(FILE)?;
    let line = match own {
        true => line_of(&text, "\"test\""),
        false => line_of(&text, "\"workspaces\""),
    };
    Some(ExploitTest {
        command: BUN_EXPLOIT.to_owned(),
        source: format!("{FILE}:{line}"),
        image: format!("oven/bun:{}", pinned_bun(files, &package)),
    })
}

/// The Bun version a project pins, as its image's tag: `packageManager`'s,
/// `.bun-version`'s, or what `engines` holds still (`~1.2.5` is `1.2`);
/// `1` when none does.
fn pinned_bun(files: &Files, package: &serde_json::Value) -> String {
    let exact = |said: &str| {
        let parts: Vec<&str> = said.split('.').collect();
        let numbers = parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|one| one.is_ascii_digit()));
        numbers.then(|| said.to_owned())
    };
    let manager = package["packageManager"]
        .as_str()
        .and_then(|said| said.strip_prefix("bun@"))
        .and_then(|said| exact(said.split('+').next().unwrap_or(said)));
    let file = || {
        let said = files.read(".bun-version")?;
        let said = said.trim();
        exact(said.strip_prefix('v').unwrap_or(said))
    };
    let engine = || {
        let said = package["engines"]["bun"].as_str()?.trim();
        if let Some(version) = exact(said) {
            return Some(version);
        }
        let minor = said.starts_with('~') || said.ends_with(".x") || said.ends_with(".*");
        let numbers: Vec<&str> = said
            .trim_start_matches(['^', '~', '>', '=', ' '])
            .split(|one: char| !one.is_ascii_digit())
            .take_while(|part| !part.is_empty())
            .take(if minor { 2 } else { 1 })
            .collect();
        (!numbers.is_empty()).then(|| numbers.join("."))
    };
    manager
        .or_else(file)
        .or_else(engine)
        .unwrap_or_else(|| "1".to_owned())
}

/// The command that runs one exploit test, from the runner the project tests
/// with: none when no runner devflow knows was found.
pub fn exploit_test(detected: &Detected) -> Option<ExploitTest> {
    detected.test.iter().find_map(exploit_of)
}

/// [`exploit_test`] of one test command found.
fn exploit_of(found: &Found) -> Option<ExploitTest> {
    let said = found.command.as_str();
    // What runs the runner: `npx`, `pnpm exec`, `uv run `.
    let before = |word: &str| said.find(word).map(|at| &said[..at]);
    let (command, image) = match found.report {
            Report::Vitest => (
                format!("{}vitest run \"$DEVFLOW_EXPLOIT\"", before("vitest")?),
                "node:22",
            ),
            Report::Jest => (
                format!("{}jest \"$DEVFLOW_EXPLOIT\"", before("jest")?),
                "node:22",
            ),
            Report::Cargo => (
                "cargo test --offline --test \"$(basename \"$DEVFLOW_EXPLOIT\" .rs)\" -- \"$DEVFLOW_EXPLOIT_TEST\""
                    .to_owned(),
                "rust:1",
            ),
            Report::Go => (
                // Run from the module nearest the exploit, a nested one's
                // own `go.mod` (a `go.work` above it is Go's to find): from
                // the root, `go test ./nested` reaches no package of it.
                // `-v` names the test as it starts: a run that times out
                // still says it reached its test.
                GO_EXPLOIT.to_owned(),
                "golang:1",
            ),
            Report::Junit if said.contains("python -m pytest") => (
                format!("{}python -m pytest \"$DEVFLOW_EXPLOIT\"", before("python -m pytest")?),
                "python:3",
            ),
            Report::Junit if said.starts_with("vendor/bin/phpunit") => (
                "vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"".to_owned(),
                "composer:2",
            ),
            // The official php image has no mbstring, which PHPUnit and
            // Pest require; Composer's has it.
            Report::Junit if said.starts_with("vendor/bin/pest") => {
                ("vendor/bin/pest \"$DEVFLOW_EXPLOIT\"".to_owned(), "composer:2")
            }
            _ => return None,
        };
    Some(ExploitTest {
        command,
        source: found.source.clone(),
        image: image.to_owned(),
    })
}

/// [`exploit_test`], from what the project at `root` keeps too: Bun's own
/// runner, when its scripts run that ([`bun_exploit`]); behind a
/// `composer test` script, the PHPUnit or Pest it requires; for Python, the
/// image of the version its venv was made with; for Rust, the image of the
/// version its `rust-toolchain` pins, which a sandbox has no network to
/// fetch.
pub fn exploit_test_at(root: &Path, detected: &Detected) -> Option<ExploitTest> {
    let files = Files {
        root,
        report: String::new(),
    };
    let bun = bun_exploit(&files);
    // In the order the project's commands were found: a package.json's
    // scripts say which runner it is.
    let first =
        detected
            .test
            .iter()
            .find_map(|found| match found.source.starts_with("package.json:") {
                true => bun.clone().or_else(|| exploit_of(found)),
                false => exploit_of(found),
            });
    let mut found = first.or(bun).or_else(|| {
        detected
            .test
            .iter()
            .any(|found| found.command == "composer test")
            .then(|| composer_runner(&files))
            .flatten()
    })?;
    if found.image == "python:3" {
        if let Some(version) = venv_python(root) {
            found.image = format!("python:{version}");
        }
    }
    if found.image == "rust:1" {
        if let Some(version) = pinned_rust(&files) {
            found.image = format!("rust:{version}");
        }
    }
    if found.command.contains("go test ") {
        if let Some((tags, source)) = go_tags(&files) {
            found.command =
                found
                    .command
                    .replacen("go test ", &format!("go test -tags {tags} "), 1);
            found.source = source;
        }
    }
    Some(found)
}

/// Where a project says how it runs its Go tests: its Makefile, its task
/// runners and its CI.
const GO_RUNS: [&str; 6] = [
    "Makefile",
    "GNUmakefile",
    "makefile",
    "Taskfile.yml",
    "justfile",
    ".gitlab-ci.yml",
];

/// The build tags the project's own Go tests run with, and where they are
/// said (`file:line`): the `-tags` of a `go test` line of its Makefile, task
/// runner or CI (`.github/workflows`). Only when no line runs `go test` are a
/// `go build`, `go vet` or `go run` line's tags taken: tests that run with
/// none run with none. An exploit run without them fails on what they build
/// in (`no such module: fts5` without `sqlite_fts5`). A make variable is
/// read where the same file sets it; a commented line is not read. Tags are
/// said as Go reads them, joined by commas, each of letters, digits, `_`
/// and `.` only.
fn go_tags(files: &Files) -> Option<(String, String)> {
    let mut places: Vec<String> = GO_RUNS.iter().map(|name| (*name).to_owned()).collect();
    if let Ok(folder) = crate::fsguard::resolve(files.root, ".github/workflows") {
        let mut flows: Vec<String> = std::fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
            .filter(|name| {
                name.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
            })
            .map(|name| format!(".github/workflows/{name}"))
            .collect();
        flows.sort();
        places.extend(flows);
    }
    let read: Vec<(&String, String)> = places
        .iter()
        .filter_map(|place| files.read(place).map(|text| (place, text)))
        .collect();
    let lines = || {
        read.iter().flat_map(|(place, text)| {
            text.lines()
                .enumerate()
                .filter(|(_, line)| !line.trim_start().starts_with('#'))
                .map(move |(at, line)| (*place, at + 1, line, text.as_str()))
        })
    };
    let tagged = |runs: &[&str]| {
        lines()
            .filter(|(_, _, line, _)| runs.iter().any(|run| go_runs(line, run)))
            .find_map(|(place, at, line, text)| {
                tags_of(line)
                    .and_then(|said| go_tags_said(&said, text))
                    .map(|tags| (tags, format!("{place}:{at}")))
            })
    };
    if lines().any(|(_, _, line, _)| go_runs(line, "test")) {
        return tagged(&["test"]);
    }
    tagged(&["build", "vet", "run"])
}

/// Whether `line` runs `go <run>`, as words of a command: not `cargo test`.
fn go_runs(line: &str, run: &str) -> bool {
    let words: Vec<&str> = line
        .split(|ch: char| ch.is_whitespace() || "\"'`;&|()".contains(ch))
        .filter(|word| !word.is_empty())
        .collect();
    words
        .windows(2)
        .any(|pair| pair[0] == "go" && pair[1] == run)
}

/// What follows `-tags` on a command line: `-tags x`, `-tags=x`, quoted or
/// not.
fn tags_of(line: &str) -> Option<String> {
    let at = line.find("-tags")?;
    let rest = line[at + "-tags".len()..].trim_start_matches('=');
    let rest = rest.trim_start();
    let said = match rest.chars().next()? {
        quote @ ('"' | '\'') => rest[1..].split(quote).next()?,
        _ => rest.split_whitespace().next()?,
    };
    Some(said.to_owned())
}

/// Tags as Go reads them, joined by commas, a make variable (`$(TAGS)`,
/// `${TAGS}`) read where `text` sets it; `None` for anything else.
fn go_tags_said(said: &str, text: &str) -> Option<String> {
    let said = match said
        .strip_prefix("$(")
        .and_then(|name| name.strip_suffix(')'))
        .or_else(|| {
            said.strip_prefix("${")
                .and_then(|name| name.strip_suffix('}'))
        }) {
        Some(name) => text.lines().find_map(|line| {
            let (left, value) = line.split_once('=')?;
            let left = left.trim().trim_end_matches([':', '?', '+']).trim();
            let left = ["export ", "override "]
                .iter()
                .fold(left, |left, word| left.strip_prefix(word).unwrap_or(left))
                .trim();
            let value = value.split('#').next().unwrap_or_default();
            (left == name).then(|| value.trim().trim_matches(['"', '\'']).to_owned())
        })?,
        None => said.to_owned(),
    };
    let tags: Vec<&str> = said
        .split([',', ' '])
        .filter(|tag| !tag.is_empty())
        .collect();
    let plain = |tag: &&str| {
        tag.len() <= 64
            && tag
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.'))
    };
    (!tags.is_empty() && tags.len() <= 16 && tags.iter().all(plain)).then(|| tags.join(","))
}

/// The exploit test a composer project's PHPUnit or Pest runs.
fn composer_runner(files: &Files) -> Option<ExploitTest> {
    const FILE: &str = "composer.json";
    let text = files.read(FILE)?;
    let composer = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    let has = |name: &str| {
        ["require", "require-dev"]
            .iter()
            .any(|deps| composer.get(deps).and_then(|deps| deps.get(name)).is_some())
    };
    let (runner, package) = if has("pestphp/pest") {
        ("pest", "pestphp/pest")
    } else if has("phpunit/phpunit") {
        ("phpunit", "phpunit/phpunit")
    } else {
        return None;
    };
    Some(ExploitTest {
        command: format!("vendor/bin/{runner} \"$DEVFLOW_EXPLOIT\""),
        source: format!("{FILE}:{}", line_of(&text, &format!("\"{package}\""))),
        image: "composer:2".to_owned(),
    })
}

/// The `3.N` of the venv the project at `root` keeps, `.venv` or `venv`.
fn venv_python(root: &Path) -> Option<String> {
    [".venv", "venv"].iter().find_map(|name| {
        let lib = crate::fsguard::resolve(root, &format!("{name}/lib")).ok()?;
        if !crate::fsguard::resolve(root, &format!("{name}/pyvenv.cfg"))
            .is_ok_and(|at| at.is_file())
        {
            return None;
        }
        let mut found: Vec<String> = std::fs::read_dir(lib)
            .ok()?
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter_map(|name| name.strip_prefix("python").map(str::to_owned))
            .filter(|version| {
                version.split_once('.').is_some_and(|(major, minor)| {
                    major == "3"
                        && !minor.is_empty()
                        && minor.chars().all(|one| one.is_ascii_digit())
                })
            })
            .collect();
        found.sort();
        found.into_iter().next()
    })
}

/// The Rust version a `rust-toolchain.toml` or `rust-toolchain` pins, as
/// numbers (`1.82.0`); a channel such as `stable` pins none.
fn pinned_rust(files: &Files) -> Option<String> {
    let said = files
        .read("rust-toolchain.toml")
        .or_else(|| files.read("rust-toolchain"))?;
    let channel = said
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "channel").then(|| value.trim().trim_matches('"').to_owned())
        })
        .unwrap_or_else(|| said.trim().to_owned());
    let numbers = channel.split('.').count() >= 2
        && channel
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|one| one.is_ascii_digit()));
    numbers.then_some(channel)
}

/// What detection could not settle and the person has to: one sentence each.
pub fn open(detected: &Detected) -> Vec<String> {
    let mut open = Vec::new();
    match detected.test.as_slice() {
        [] => open.push("no test command was found".to_owned()),
        [first, rest @ ..] if !rest.is_empty() && !first.command.starts_with("make ") => {
            let said: Vec<String> = detected
                .test
                .iter()
                .map(|one| format!("{} ({})", one.command, one.source))
                .collect();
            open.push(format!(
                "{} test commands found: {}",
                said.len(),
                said.join(" and ")
            ));
        }
        _ => {}
    }
    if detected.e2e.is_empty() {
        for tool in &detected.e2e_tools {
            open.push(format!(
                "{} is set up ({}), but no command in the repo runs it",
                tool.name, tool.source
            ));
        }
    }
    for cli in &detected.clis {
        if cli.installed && cli.signed_in == Some(false) {
            open.push(format!(
                "{} is installed but not signed in, so it cannot review",
                cli.name.word()
            ));
        }
    }
    for (one, kind) in detected.every() {
        if let Some(why) = &one.unavailable {
            open.push(format!(
                "`{}` ({}) cannot run here, so it is not recommended as the {kind} check: {why}",
                one.command, one.source
            ));
        }
    }
    open.extend(detected.scanners.iter().map(offer));
    if detected.decisions_key && detected.decisions_opted_out {
        open.push("a Decisions key is kept, but this project is opted out of Decisions".to_owned());
    }
    open
}

#[cfg(test)]
#[path = "detect_tests.rs"]
mod tests;
