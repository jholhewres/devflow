//! A project that tests with Bun runs its exploits in the sandbox, with no
//! network: a repository of many packages, one with a `bunfig.toml` of its
//! own that loads a file first and leaves the exploit's folder out. The
//! command is the one devflow detects, its dependencies are written by hand
//! as Bun lays them out, and the canary comes back red and green.
//!
//! `DEVFLOW_BUN_IMAGE` names the docker image they run in;
//! `DEVFLOW_BUN_BWRAP=1` has them run in bwrap, with the `bun` of this
//! machine. With neither set, they say so and do not run.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use devflow_engine::attack::ended_of;
use devflow_engine::config::SandboxChoice;
use devflow_engine::detect::{self, Machine};
use devflow_engine::paths::Real as _;
use devflow_engine::sandbox::{self, Limits, Ran, Sandbox};

/// The sandboxes asked for here; one asked for that is not here fails.
fn asked() -> Vec<Sandbox> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut found = Vec::new();
    if let Some(image) = std::env::var("DEVFLOW_BUN_IMAGE")
        .ok()
        .filter(|image| !image.is_empty())
    {
        found.push(sandbox::found(SandboxChoice::Docker, Some(&image), &path).expect("docker"));
    }
    if std::env::var("DEVFLOW_BUN_BWRAP").as_deref() == Ok("1") {
        found.push(sandbox::found(SandboxChoice::Bwrap, None, &path).expect("bwrap"));
    }
    if found.is_empty() {
        eprintln!("not run here: DEVFLOW_BUN_IMAGE or DEVFLOW_BUN_BWRAP=1 asks for it");
    }
    found
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

const COMMITTED: [(&str, &str); 9] = [
    (".gitignore", "node_modules/\n"),
    ("bun.lock", "{}\n"),
    (
        "package.json",
        "{ \"name\": \"shop\", \"private\": true, \"workspaces\": [\"packages/*\"], \"scripts\": { \"test\": \"bun run --filter '*' test\" } }\n",
    ),
    (
        "packages/api/package.json",
        "{ \"name\": \"@shop/api\", \"scripts\": { \"test\": \"bun test\" } }\n",
    ),
    (
        "packages/api/bunfig.toml",
        "[test]\nroot = \"./unit\"\npreload = [\"./before.ts\"]\npathIgnorePatterns = [\"src/**\", \"tests/**\"]\n",
    ),
    (
        "packages/api/before.ts",
        "(globalThis as any).loadedFirst = \"loaded first\";\n",
    ),
    (
        "packages/api/src/verify.ts",
        "import { allowed } from \"@shop/lib\";\nexport const verify = (cookie: string) => allowed(cookie);\n",
    ),
    (
        "packages/lib/package.json",
        "{ \"name\": \"@shop/lib\", \"main\": \"index.ts\" }\n",
    ),
    (
        "packages/lib/index.ts",
        "export const allowed = (cookie: string) => cookie.length > 0;\n",
    ),
];

/// What `bun install` leaves: the root's packages, one version of its own
/// in a package, a link to a store and a link to a package of the project.
const INSTALLED: [(&str, &str); 3] = [
    (
        "node_modules/sizes/index.js",
        "exports.version = \"1 of the root\";\n",
    ),
    (
        "packages/api/node_modules/sizes/index.js",
        "exports.version = \"2 of the package\";\n",
    ),
    (
        "node_modules/.bun/kept@1.0.0/node_modules/kept/index.js",
        "exports.from = \"the store\";\n",
    ),
];

struct Project {
    dir: tempfile::TempDir,
    root: PathBuf,
    head: String,
}

fn project() -> Project {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("dir").join("checkout");
    for (name, body) in COMMITTED.iter().chain(&INSTALLED) {
        let at = root.join(name);
        std::fs::create_dir_all(at.parent().expect("folder")).expect("folder");
        std::fs::write(at, body).expect("file");
    }
    std::fs::create_dir_all(root.join("node_modules/@shop")).expect("scope");
    for (to, at) in [
        ("../../packages/lib", "node_modules/@shop/lib"),
        (
            "../../../node_modules/.bun/kept@1.0.0/node_modules/kept",
            "packages/api/node_modules/kept",
        ),
    ] {
        std::os::unix::fs::symlink(to, root.join(at)).expect("link");
    }
    git(&root, &["init", "-q"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "shop"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    Project { dir, root, head }
}

impl Project {
    fn command(&self) -> String {
        let detected = detect::detected(&self.root, Machine::default());
        let found = detect::exploit_test_at(&self.root, &detected).expect("an exploit command");
        assert_eq!(found.image, "oven/bun:1");
        found.command
    }

    /// The exploit `code` run by `command`, held to the words it says it
    /// fails with.
    fn run(&self, sandbox: &Sandbox, command: &str, test: &str, code: &str) -> Ran {
        const AT: &str = "packages/api/src/session.exploit.test.ts";
        let tree = sandbox::tree_at(&self.root, &self.head, &self.dir.path().join("tree"))
            .expect("worktree");
        sandbox::place(&tree.at, AT, code).expect("placed");
        sandbox::run_saying(
            sandbox,
            &tree,
            command,
            (AT, test),
            Some(("a forged cookie is accepted", code)),
            limits(),
        )
    }
}

fn limits() -> Limits {
    Limits {
        time: Duration::from_secs(60),
        ..Limits::default()
    }
}

const HEADER: &str = "import { test, expect } from \"bun:test\";\n";

#[test]
fn an_exploit_reaches_its_packages_dependencies_and_no_network() {
    let project = project();
    let command = project.command();
    for sandbox in asked() {
        let kind = sandbox.kind.word();
        let code = format!(
            "{HEADER}import {{ verify }} from \"./verify\";\nimport {{ version }} from \"sizes\";\nimport {{ from }} from \"kept\";\n\
             test(\"a forged session is refused\", async () => {{\n\
             \x20 expect([(globalThis as any).loadedFirst, version, from]).toEqual([\"loaded first\", \"2 of the package\", \"the store\"]);\n\
             \x20 const out = await fetch(\"http://192.0.2.1/\", {{ signal: AbortSignal.timeout(2000) }}).then(() => \"reached\", () => \"no network\");\n\
             \x20 expect(out).toBe(\"no network\");\n\
             \x20 const why = [\"a forged cookie\", \"is accepted\"].join(\" \");\n\
             \x20 if (verify(\"forged\")) throw new Error(why);\n}});\n\
             test(\"its control\", () => expect(verify(\"\")).toBe(false));\n"
        );
        let red = project.run(&sandbox, &command, "a forged session is refused", &code);
        assert_eq!(ended_of(&red).result, "confirmed", "{kind}: {red:#?}");
        // Its control alone, by its name.
        let alone = command.replacen("bun test ", "bun test -t \"$DEVFLOW_EXPLOIT_TEST\" ", 1);
        let control = project.run(&sandbox, &alone, "its control", &code);
        assert_eq!(ended_of(&control).result, "refuted", "{kind}: {control:#?}");
        let none = project.run(&sandbox, &alone, "no such name", &code);
        assert_eq!(ended_of(&none).result, "not_run", "{kind}: {none:#?}");
    }
    assert_eq!(git(&project.root, &["status", "--porcelain"]), "");
}

#[test]
fn an_exploit_that_never_ran_shows_nothing() {
    let project = project();
    let command = project.command();
    let named = "a forged session is refused";
    for sandbox in asked() {
        let kind = sandbox.kind.word();
        for (what, code) in [
            (
                "a package that is not there",
                format!("{HEADER}import \"not-installed\"; test(\"{named}\", () => {{}});\n"),
            ),
            (
                "a file that does not load",
                format!("{HEADER}test(\"{named}\", () => {{ let = ; }});\n"),
            ),
            (
                "an error before any test",
                format!("{HEADER}throw new Error(\"early\"); test(\"{named}\", () => {{}});\n"),
            ),
            (
                "a hook that fails",
                format!("import {{ test, beforeAll }} from \"bun:test\";\nbeforeAll(() => {{ throw new Error(\"early\") }}); test(\"{named}\", () => {{}});\n"),
            ),
            ("a skipped test", format!("{HEADER}test.skip(\"{named}\", () => {{}});\n")),
            ("no test", "export const nothing = 1;\n".to_owned()),
        ] {
            let ran = project.run(&sandbox, &command, named, &code);
            assert_eq!(ended_of(&ran).result, "not_run", "{kind}, {what}: {ran:#?}");
        }
    }
}

#[test]
fn the_canary_comes_back_red_and_green_and_a_wrong_command_does_not() {
    let project = project();
    let command = project.command();
    for sandbox in asked() {
        let run = |command: &str| {
            devflow_engine::canary::run(
                &project.root,
                &project.head,
                command,
                &sandbox,
                &project.dir.path().join("scratch"),
                limits(),
            )
        };
        let canary = run(&command).expect("ran");
        assert!(canary.ready(), "{}: {canary:#?}", sandbox.kind.word());
        let wrong = run("bun test ./no_such_folder");
        assert!(
            !matches!(&wrong, Ok(canary) if canary.ready()),
            "{}: {wrong:#?}",
            sandbox.kind.word()
        );
    }
}
