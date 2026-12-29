//! A project with devflow on and one work item started, for the tests of
//! what an item's change may do to its own review.

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use super::Mcp;

/// The work item.
pub const ITEM: &str = "1";

pub fn git(repo: &Path, args: &[&str]) -> String {
    let done = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8(done.stdout).unwrap().trim().to_owned()
}

pub fn write(root: &Path, path: &str, text: &str) {
    let at = root.join(path);
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    std::fs::write(at, text).unwrap();
}

/// The check: a JUnit report with the one test green.
const CHECK: &str = "#!/bin/sh\nmkdir -p \"$DEVFLOW_REPORT_DIR\"\ncat > \"$DEVFLOW_REPORT_DIR/report.xml\" <<'XML'\n<testsuite name=\"unit\" tests=\"1\" failures=\"0\"><testcase classname=\"rename\" name=\"renames_the_title\"/></testsuite>\nXML\n";

/// devflow.yaml, switched on, with `review` as its review section.
pub fn yaml(review: &str) -> String {
    format!(
        "version: 2\nenabled: true\nstages:\n  execution:\n    checks:\n      - name: unit\n        run: sh check.sh\n        report: junit\nreview:\n{review}"
    )
}

/// What an attack that found no hole says it tried.
pub fn refuted() -> Value {
    json!({ "id": "h1", "title": "a title that runs as markup", "class": "xss", "file": "README.md",
        "line": 1, "severity": "low", "status": "refuted", "reason": "nothing renders it" })
}

pub struct Started {
    pub repo: tempfile::TempDir,
    pub home: tempfile::TempDir,
    pub root: PathBuf,
    pub mcp: Mcp,
}

/// A repository whose first commit holds `files`, and a work item, with
/// devflow switched on by the person and the item started there.
pub fn started(files: &[(&str, &str)]) -> Started {
    started_with(files, &[])
}

/// [`started`], with `later` written after the first commit and before the
/// item starts: in the checkout, in no commit yet.
pub fn started_with(files: &[(&str, &str)], later: &[(&str, &str)]) -> Started {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    write(&root, "README.md", "# shop\n");
    write(&root, "check.sh", CHECK);
    write(&root, ".gitignore", ".devflow/runs/\n.devflow/work/\n");
    for (path, text) in files {
        write(&root, path, text);
    }
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    // The item is the session's, in no commit: its comments are no change.
    write(
        &root,
        ".devflow/work/1.md",
        "---\nid: 1\ntitle: \"[devflow] Rename changes the title\"\nkind: item\nstate: open\ncreated: 20261023T150000Z\n---\n## Acceptance criteria\n- [ ] rename changes the title\n",
    );
    for (path, text) in later {
        write(&root, path, text);
    }
    write(
        home.path(),
        "config/devflow/consent.json",
        &json!({ "enabled": [root.display().to_string()] }).to_string(),
    );
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    mcp.call("start", json!({ "item": ITEM }));
    Started {
        repo,
        home,
        root,
        mcp,
    }
}

impl Started {
    /// Where the item's attacks are kept outside the checkout, whether or
    /// not anything made it yet.
    pub fn copies(&self) -> PathBuf {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(self.root.to_string_lossy().as_bytes());
        let hash: String = hash
            .iter()
            .take(6)
            .map(|one| format!("{one:02x}"))
            .collect();
        let name = self.root.file_name().unwrap().to_string_lossy();
        self.home.path().join(format!(
            "cache/devflow/projects/{name}-{hash}/attacks/{ITEM}"
        ))
    }

    /// An attack of `base..HEAD` that `found`, as devflow keeps it: in the
    /// item's run and in its copy outside the checkout.
    pub fn kept_attack(&self, run: &str, base: &str, found: Value) {
        let mut report = json!({
            "version": 1, "item": ITEM, "run": run, "mode": "item", "base": base,
            "head": git(&self.root, &["rev-parse", "HEAD"]), "covers": { "loose": "" },
            "attackers": [{ "agent": "claude" }], "hypotheses": [refuted()], "verdict": "approve",
        });
        for (key, value) in found.as_object().unwrap() {
            report[key] = value.clone();
        }
        let text = report.to_string();
        write(
            &self.root,
            &format!(".devflow/runs/{ITEM}/{run}/attack.json"),
            &text,
        );
        write(&self.copies(), &format!("{run}/attack.json"), &text);
    }

    /// The item's change: the code, and whatever else `files` changes.
    pub fn changed(&mut self, files: &[(&str, &str)]) {
        write(&self.root, "src.txt", "renamed\n");
        for (path, text) in files {
            write(&self.root, path, text);
        }
        git(&self.root, &["add", "-A"]);
        git(&self.root, &["commit", "-q", "-m", "rename"]);
    }

    /// The checks run, with the criterion mapped to its test.
    pub fn evidence(&mut self) -> Value {
        self.mcp.call(
            "evidence",
            json!({
                "item": ITEM,
                "criteria": [{
                    "criterion": "rename changes the title",
                    "tests": ["rename.renames_the_title"],
                }],
            }),
        )
    }

    /// The item reviewed by the session, the first persona handing back
    /// `findings`, the others none.
    pub fn reviewed(&mut self, findings: Value) -> Value {
        self.reviewed_by(&[findings])
    }

    /// The item reviewed by the session, the persona at each place handing
    /// back the findings at the same place in `each`, the rest none.
    pub fn reviewed_by(&mut self, each: &[Value]) -> Value {
        let review = self.mcp.call("review", json!({ "item": ITEM }));
        let run = review["run"].as_str().unwrap().to_owned();
        let head = git(&self.root, &["rev-parse", "HEAD"]);
        let pending: Vec<String> = review["pending"]
            .as_array()
            .unwrap_or_else(|| panic!("{review}"))
            .iter()
            .map(|one| one.as_str().unwrap().to_owned())
            .collect();
        let reports: Vec<Value> = pending
            .iter()
            .enumerate()
            .map(|(at, persona)| {
                let found = each.get(at).cloned().unwrap_or_else(|| json!([]));
                let blocks = found.as_array().is_some_and(|found| !found.is_empty());
                json!({
                    "version": 1, "card": ITEM, "base": review["base"], "head": head,
                    "reviewers": [{ "agent": "session", "persona": persona }],
                    "verdict": if blocks { "request_changes" } else { "approve" },
                    "findings": found,
                    "done_well": ["a small change with its test"],
                    "verification": { "tests": "read the report", "evidence": "the unit check is green" },
                })
            })
            .collect();
        let mut done = self.mcp.call(
            "review",
            json!({ "item": ITEM, "run": run, "reports": reports }),
        );
        done["first"] = review;
        done
    }

    /// `devflow <args>` in the project, with no terminal: its exit and
    /// what it said.
    pub fn devflow(&self, args: &[&str]) -> (bool, String) {
        let done = self.command(env!("CARGO_BIN_EXE_devflow"), args);
        said_of(done)
    }

    fn command(&self, program: &str, args: &[&str]) -> std::process::Output {
        let home = self.home.path();
        Command::new(program)
            .args(args)
            .current_dir(&self.root)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env_remove("GITHUB_ACTIONS")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }

    /// `devflow config confirm` on a terminal of its own, the person
    /// answering `answer`: `None` where this machine has no `script` to
    /// give it one.
    pub fn confirm_on_a_terminal(&self, answer: &str) -> Option<String> {
        self.on_a_terminal(&format!("config confirm {ITEM}"), answer)
    }

    /// `devflow <args>`, said as a shell reads them, on a terminal of its
    /// own, the person answering `answer`; `None` as above.
    pub fn on_a_terminal(&self, args: &str, answer: &str) -> Option<String> {
        // Git Bash's `script` gives a terminal of its own, not a console of
        // Windows: the answer typed never arrives.
        if cfg!(windows) {
            eprintln!("not run here: no terminal to answer `devflow {args}` on");
            return None;
        }
        let found = Command::new("script").arg("--version").output();
        if !found.is_ok_and(|found| found.status.success()) {
            return None;
        }
        let home = self.home.path();
        // `script` gives the command a terminal on stdin; the answer is
        // typed into it.
        let mut child = Command::new("script")
            .args([
                "-qec",
                &format!("'{}' {args}", env!("CARGO_BIN_EXE_devflow")),
                "/dev/null",
            ])
            .current_dir(&self.root)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(format!("{answer}\n").as_bytes()).unwrap();
        }
        Some(said_of(child.wait_with_output().unwrap()).1)
    }
}

fn said_of(done: std::process::Output) -> (bool, String) {
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    (done.status.success(), said)
}

/// A finding of `severity` on the change's one line.
pub fn finding(severity: &str) -> Value {
    json!([{
        "file": "src.txt", "line": 1, "severity": severity, "axis": "spec",
        "title": "The title is not trimmed", "description": "a title of spaces is kept",
        "evidence": "renamed", "agent": "session", "persona": "devflow-spec",
    }])
}

/// The review's findings.json.
pub fn findings_of(reviewed: &Value) -> Value {
    let path = reviewed["findings_file"].as_str().expect("a findings file");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A finding on `file`, with `extra` over it.
pub fn finding_on(file: &str, line: u64, extra: Value) -> Value {
    let mut one = json!({
        "file": file, "line": line, "severity": "high", "axis": "spec",
        "title": "The title is not trimmed", "description": "a title of spaces is kept",
        "evidence": "renamed", "agent": "session", "persona": "devflow-spec",
        "poc": "rename to three spaces",
    });
    for (key, value) in extra.as_object().unwrap() {
        one[key] = value.clone();
    }
    one
}
