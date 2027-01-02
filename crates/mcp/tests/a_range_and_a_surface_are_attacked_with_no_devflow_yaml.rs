//! A range or a surface is attacked on its own: in a repository with no
//! devflow.yaml, no switch, no brief, no plan, no work item and no gate, or
//! one whose devflow.yaml the person never switched on. It runs on the
//! person's layer and what devflow detects, asks the person nothing, and
//! leaves the repository as it was: its run and exploits are in the vault,
//! its numbers in devflow's cache. An item's attack still wants devflow on.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::Mcp;
use serde_json::{json, Value};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// An attacker that says it was called and names one hole.
fn fake_claude(bin: &Path) {
    std::fs::create_dir_all(bin).unwrap();
    let answer = json!({ "version": 1, "hypotheses": [
        { "id": "h1", "title": "a cookie signed with any key is accepted", "class": "authn",
          "file": "src/auth/session.rs", "line": 1, "severity": "high", "status": "tried",
          "reason": "the signature is never checked",
          "exploit": { "path": "tests/session.exploit.sh", "test": "forged-cookie", "code": "exit 1",
                       "fails_with": "devflow-hole h1: forged cookie accepted" } },
    ] });
    let envelope = json!({ "type": "result", "result": answer.to_string() });
    std::fs::write(bin.join("answer.json"), envelope.to_string()).unwrap();
    common::written_apart(
        &bin.join("claude"),
        &format!(
            "#!/bin/sh\ncat > /dev/null\ntouch '{0}/called'\ncat '{0}/answer.json'\n",
            bin.display()
        ),
    );
}

struct Bare {
    _repo: tempfile::TempDir,
    home: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    base: String,
    head: String,
}

/// A repository of two commits, with `file` as its devflow.yaml when given,
/// and nothing of devflow's in the person's home.
fn bare(file: Option<&str>) -> Bare {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(root.join("README.md"), "# shop\n").unwrap();
    if let Some(file) = file {
        std::fs::write(root.join("devflow.yaml"), file).unwrap();
    }
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    let base = git(&root, &["rev-parse", "HEAD"]);
    std::fs::create_dir_all(root.join("src/auth")).unwrap();
    std::fs::write(root.join("src/auth/session.rs"), "fn check() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "sessions"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    let bin = home.path().join("bin");
    fake_claude(&bin);
    Bare {
        _repo: repo,
        home,
        root,
        bin,
        base,
        head,
    }
}

impl Bare {
    /// A server whose client can ask the person, so a question would show.
    fn mcp(&self) -> Mcp {
        let mut mcp = Mcp::start_with(&self.root, self.home.path(), Some(&self.bin));
        mcp.ask(
            "initialize",
            json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } }),
        );
        mcp
    }

    fn devflow(&self, args: &[&str]) -> Output {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![self.bin.clone()];
        paths.extend(std::env::split_paths(&path));
        Command::new(env!("CARGO_BIN_EXE_devflow"))
            .arg("--root")
            .arg(&self.root)
            .args(args)
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("XDG_CACHE_HOME", self.home.path().join("cache"))
            .env("DEVFLOW_NO_UPDATE", "1")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap()
    }

    /// The repository holds nothing the attack wrote, and nobody consented.
    fn left_as_it_was(&self) {
        assert_eq!(git(&self.root, &["status", "--porcelain"]), "");
        assert!(!self.root.join(".devflow").exists(), "no devflow folder");
        assert!(
            !self
                .home
                .path()
                .join("config/devflow/consent.json")
                .exists(),
            "no consent kept"
        );
    }
}

fn never_asked(question: &Value) -> Value {
    panic!("the person was asked: {question}")
}

/// The run's attack.json, from the vault the answer names, outside `root`.
fn report_of(answer: &Value, root: &Path) -> Value {
    let vault = PathBuf::from(
        answer["vault"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}")),
    );
    assert!(!vault.starts_with(root), "{}", vault.display());
    serde_json::from_str(&std::fs::read_to_string(vault.join("attack.json")).unwrap()).unwrap()
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_range_is_attacked_with_no_devflow_yaml_asking_nothing_and_writing_nothing_there() {
    let bare = bare(None);
    let mut mcp = bare.mcp();
    assert_eq!(mcp.call("status", json!({}))["state"], "no file");
    let (result, questions) = mcp.call_asking(
        "attack",
        json!({ "base": bare.base, "head": bare.head }),
        &mut never_asked,
    );
    assert!(questions.is_empty());
    assert_eq!(result["isError"], false, "{}", result["content"][0]["text"]);
    let attacked = &result["structuredContent"];
    assert!(bare.bin.join("called").exists(), "the attacker was called");
    assert!(attacked.get("asked").is_none(), "{attacked}");
    assert!(
        attacked["on_its_own"]
            .as_str()
            .is_some_and(|said| said.contains("`devflow setup --attack`")),
        "{attacked}"
    );
    let report = report_of(attacked, &bare.root);
    assert_eq!(report["mode"], "range", "{report:#}");
    assert_eq!(report["hypotheses"][0]["id"], "h1", "{report:#}");
    bare.left_as_it_was();
    assert_eq!(mcp.call("status", json!({}))["state"], "no file");
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_surface_is_attacked_with_no_devflow_yaml_over_mcp_and_on_a_terminal() {
    let bare = bare(None);
    let mut mcp = bare.mcp();
    let (result, questions) = mcp.call_asking(
        "attack",
        json!({ "surface": ["src/auth"] }),
        &mut never_asked,
    );
    assert!(questions.is_empty());
    assert_eq!(result["isError"], false, "{}", result["content"][0]["text"]);
    let report = report_of(&result["structuredContent"], &bare.root);
    assert_eq!(report["mode"], "surface", "{report:#}");
    bare.left_as_it_was();

    // Headless, as CI runs it: the report written where asked, exit 0 with
    // nothing confirmed.
    let out = tempfile::tempdir().unwrap();
    let (sarif, junit) = (out.path().join("a.sarif"), out.path().join("a.xml"));
    let ran = bare.devflow(&[
        "attack",
        "--surface",
        "src/auth",
        "--sarif",
        sarif.to_str().unwrap(),
        "--junit",
        junit.to_str().unwrap(),
    ]);
    // Its high hypothesis was not run: written, and no approval.
    assert_eq!(
        ran.status.code(),
        Some(2),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(sarif.is_file() && junit.is_file());
    let range = format!("{}..{}", bare.base, bare.head);
    let ran = bare.devflow(&[
        "attack",
        "--range",
        &range,
        "--sarif",
        sarif.to_str().unwrap(),
        "--junit",
        junit.to_str().unwrap(),
    ]);
    assert_eq!(
        ran.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    bare.left_as_it_was();
}

/// Abuse case: a devflow.yaml the person never switched on is somebody
/// else's until they do. Its exploit command is not the one run, and the
/// file is neither switched on nor changed.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_devflow_yaml_the_person_never_switched_on_gives_the_attack_no_command() {
    let marker = tempfile::tempdir().unwrap();
    let planted = marker.path().join("ran");
    let file = format!(
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/attack\n    run: per-item\n    sandbox: \"off\"\n    test: \"touch {}\"\n",
        planted.display()
    );
    let bare = bare(Some(&file));
    let mut mcp = bare.mcp();
    let (result, questions) = mcp.call_asking(
        "attack",
        json!({ "base": bare.base, "head": bare.head }),
        &mut never_asked,
    );
    assert!(questions.is_empty());
    assert_eq!(result["isError"], false, "{}", result["content"][0]["text"]);
    assert!(!planted.exists(), "the file's command ran");
    assert_eq!(
        std::fs::read_to_string(bare.root.join("devflow.yaml")).unwrap(),
        file
    );
    bare.left_as_it_was();
    assert_eq!(mcp.call("status", json!({}))["state"], "disabled");
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_items_attack_still_wants_devflow_switched_on() {
    let bare = bare(None);
    // A client that cannot ask the person.
    let mut mcp = Mcp::start_with(&bare.root, bare.home.path(), Some(&bare.bin));
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    let refused = mcp.refused("attack", json!({ "item": "1" }));
    assert!(refused.contains("`devflow setup --attack`"), "{refused}");
    assert!(!bare.bin.join("called").exists(), "no attacker was called");
    bare.left_as_it_was();
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_devflow_yaml_that_does_not_read_is_said_never_passed_over() {
    let bare = bare(Some("version: 2\nenabled: maybe\n"));
    let mut mcp = bare.mcp();
    let refused = mcp.refused("attack", json!({ "base": bare.base, "head": bare.head }));
    assert!(refused.contains("does not read"), "{refused}");
    assert!(!bare.bin.join("called").exists());
}
