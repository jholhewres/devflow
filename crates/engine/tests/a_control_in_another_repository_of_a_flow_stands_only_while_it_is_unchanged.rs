//! A control an attacker names in another repository of a flow, as
//! `<repository>/<path>`, refutes a hypothesis only while that file stays
//! as it was read: devflow keeps where it read it (`control_at`, the
//! repository and its commit) and carries the refutation to the next attack
//! only while that flow is given again and the file is unchanged there
//! since. The checkout's own repository named is read as the checkout's
//! path, so what changes in the checkout reaches it. The second turn reads
//! a control as the first does.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use devflow_engine::attack;
use devflow_engine::config::{self, Config};
use devflow_engine::workspace::Flowed;
use devflow_engine::Dialect;
use serde_json::{json, Value};

const DIFF: &str = "diff --git a/src/publish.ts b/src/publish.ts\n--- a/src/publish.ts\n+++ b/src/publish.ts\n@@ -1,1 +1,2 @@\n export {}\n+queue.send({ path: req.query.file })\n";

/// The words the exploit here says its failing assertion prints.
const SAYS: &str = "devflow-hole h1: a job reads outside its folder";

fn git(repo: &Path, args: &[&str]) -> String {
    let done = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git");
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8(done.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// Two repositories of a workspace, `api` the checkout attacked and
/// `worker` beside it, with the flow `jobs` between them and a Claude Code
/// that answers each call with the next answer it was given.
struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    api: PathBuf,
    worker: PathBuf,
    flowed: Flowed,
    bin: PathBuf,
    attacks: u64,
}

fn world() -> World {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    for (repo, files) in [
        (
            "api",
            &[
                (
                    "src/publish.ts",
                    "export {}\nqueue.send({ path: req.query.file })\n",
                ),
                (
                    "src/guard.ts",
                    "export const allowed = (path) => !path.includes('..')\n",
                ),
                ("schemas/job.json", "{ \"path\": \"string\" }\n"),
            ][..],
        ),
        (
            "worker",
            &[
                ("src/consume.ts", "fs.readFile(job.path)\n"),
                (
                    "src/jobs_root.ts",
                    "export const under = (path) => resolve(JOBS, path)\n",
                ),
            ][..],
        ),
    ] {
        let home = root.join(repo);
        for (file, text) in files {
            let at = home.join(file);
            std::fs::create_dir_all(at.parent().expect("parent")).expect("dirs");
            std::fs::write(at, text).expect("file");
        }
        git(&home, &["init", "-q"]);
        git(&home, &["config", "user.email", "test@example.invalid"]);
        git(&home, &["config", "user.name", "Test"]);
        git(&home, &["config", "commit.gpgsign", "false"]);
        git(&home, &["add", "-A"]);
        git(&home, &["commit", "-q", "-m", "first"]);
    }
    let api = root.join("api");
    let manifest = json!({ "root": "..", "repositories": { "api": "api", "worker": "worker" },
        "flows": [{ "name": "jobs",
            "writer": { "repo": "api", "path": "src/publish.ts" },
            "reader": { "repo": "worker", "path": "src/consume.ts" },
            "contract": { "repo": "api", "path": "schemas/job.json" } }] });
    let workspace =
        devflow_engine::workspace::parsed(&api, &manifest.to_string()).expect("workspace");
    let flowed = devflow_engine::workspace::flowed(&workspace, "jobs").expect("flowed");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let script = bin.join("claude");
    common::written_apart(&script, &format!(
            "#!/bin/sh\nn=$(($(cat '{0}/count' 2>/dev/null || echo 0) + 1))\necho \"$n\" > '{0}/count'\ncat > \"{0}/prompt-$n.txt\"\nif [ -f \"{0}/answer-$n.json\" ]; then cat \"{0}/answer-$n.json\"; else echo 'the model is overloaded' >&2; exit 3; fi\n",
            bin.display()
        ));
    World {
        _dir: dir,
        worker: root.join("worker"),
        api,
        root,
        flowed,
        bin,
        attacks: 0,
    }
}

impl World {
    /// The next calls' answers, each the hypotheses of one JSON object.
    fn answers(&self, answers: &[Value]) {
        let done: usize = std::fs::read_to_string(self.bin.join("count"))
            .ok()
            .and_then(|count| count.trim().parse().ok())
            .unwrap_or(0);
        for (at, hypotheses) in answers.iter().enumerate() {
            let said = json!({ "version": 1, "hypotheses": hypotheses }).to_string();
            let envelope = json!({ "type": "result", "result": said, "total_cost_usd": 0.01 });
            std::fs::write(
                self.bin.join(format!("answer-{}.json", done + at + 1)),
                envelope.to_string(),
            )
            .expect("answer");
        }
    }

    /// The item attacked at the checkout's HEAD, with the flow or without.
    fn attacked(&mut self, config: &Config, flow: bool) -> Value {
        self.attacks += 1;
        let head = git(&self.api, &["rev-parse", "HEAD"]);
        let files = vec!["src/publish.ts".to_owned()];
        let runs = devflow_engine::runs::Runs {
            dialect: &Dialect::DEVFLOW,
            home: self.root.join("home"),
            checkout: self.api.clone(),
        };
        let claude = self.bin.join("claude");
        let reach =
            move |_: config::Agent| -> Result<String, String> { Ok(claude.display().to_string()) };
        let redact = |text: &str| text.to_owned();
        let scratch = self.root.join("trees");
        let done = attack::attacked(&attack::Given {
            root: &self.api,
            runs: &runs,
            config,
            card: devflow_engine::evidence::Card {
                id: "card_1",
                title: "Jobs",
                body: "",
            },
            git: devflow_engine::review::Git {
                base: &head,
                head: &head,
                files: &files,
                diff: DIFF,
            },
            brief: None,
            evidence: None,
            review: None,
            env: &[],
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_000_000 + 600 * self.attacks),
            timeout: Duration::from_secs(60),
            reach: &reach,
            redact: &redact,
            personas: devflow_engine::review::Personas::default(),
            retro: false,
            scratch: Some(&scratch),
            flow: flow.then_some(&self.flowed),
            stack: None,
            ledger: None,
            lineage: None,
            narrow: None,
        })
        .expect("attacked");
        done.report
    }

    /// The commit `repo` is at.
    fn head_of(&self, repo: &Path) -> String {
        git(repo, &["rev-parse", "HEAD"])
    }
}

/// h1, refuted by the control `control`.
fn refuted(control: &str) -> Value {
    json!({ "id": "h1", "title": "a job reads outside its folder", "class": "traversal",
        "file": "src/publish.ts", "line": 2, "severity": "high", "status": "refuted",
        "reason": "the path is checked before it is read", "control": control })
}

/// The refutations an attack carried from the one before it.
fn carried(report: &Value) -> Vec<Value> {
    report["refuted_before"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Named by its repository, the checkout's own guard is read as the
/// checkout's file: carried while it stands, not once a commit deletes it.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_guard_of_the_checkout_named_by_its_repository_is_not_carried_once_deleted() {
    let mut world = world();
    world.answers(&[json!([refuted("api/src/guard.ts:1")])]);
    let first = world.attacked(&Config::default(), true);
    let one = &first["hypotheses"][0];
    assert_eq!(one["status"], "refuted", "{one:#}");
    assert_eq!(
        one["control"], "src/guard.ts:1",
        "the checkout's path: {one:#}"
    );
    assert!(one.get("control_at").is_none(), "{one:#}");

    world.answers(&[json!([])]);
    let standing = carried(&world.attacked(&Config::default(), true));
    assert_eq!(standing.len(), 1, "nothing changed: {standing:#?}");
    assert_eq!(standing[0]["control"], "src/guard.ts");

    git(&world.api, &["rm", "-q", "src/guard.ts"]);
    git(&world.api, &["commit", "-q", "-m", "drop the guard"]);
    world.answers(&[json!([])]);
    let after = carried(&world.attacked(&Config::default(), true));
    assert!(after.is_empty(), "its guard is gone: {after:#?}");
}

/// A guard of the worker edited or deleted since it was read refutes
/// nothing any more: the next attack tries the hypothesis again.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_worker_guard_edited_or_deleted_since_it_was_read_is_not_carried() {
    for change in ["edited", "deleted"] {
        let mut world = world();
        world.answers(&[json!([refuted("worker/src/jobs_root.ts:1")])]);
        let first = world.attacked(&Config::default(), true);
        let one = &first["hypotheses"][0];
        assert_eq!(one["control"], "worker/src/jobs_root.ts:1", "{one:#}");
        assert_eq!(
            one["control_at"],
            json!({ "repo": "worker", "head": world.head_of(&world.worker) }),
            "{one:#}"
        );
        if change == "edited" {
            std::fs::write(
                world.worker.join("src/jobs_root.ts"),
                "export const under = (path) => path\n",
            )
            .expect("edit");
            git(
                &world.worker,
                &["commit", "-q", "-am", "the guard lets any path by"],
            );
        } else {
            git(&world.worker, &["rm", "-q", "src/jobs_root.ts"]);
            git(&world.worker, &["commit", "-q", "-m", "drop the guard"]);
        }
        world.answers(&[json!([])]);
        let after = carried(&world.attacked(&Config::default(), true));
        assert!(after.is_empty(), "{change}: {after:#?}");
    }
}

/// A guard of the worker no commit touched since it was read stands, kept
/// with where it was read, whatever else the worker changed; an attack with
/// no flow cannot tell, so it does not carry it.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_unchanged_worker_guard_is_carried_with_where_it_was_read_and_only_with_its_flow() {
    let mut world = world();
    world.answers(&[json!([refuted("worker/src/jobs_root.ts:1")])]);
    world.attacked(&Config::default(), true);
    let read_at = world.head_of(&world.worker);
    std::fs::write(
        world.worker.join("src/consume.ts"),
        "fs.readFile(under(job.path))\n",
    )
    .expect("edit");
    git(
        &world.worker,
        &["commit", "-q", "-am", "the reader resolves under its root"],
    );

    world.answers(&[json!([])]);
    let standing = carried(&world.attacked(&Config::default(), true));
    assert_eq!(standing.len(), 1, "{standing:#?}");
    assert_eq!(standing[0]["control"], "worker/src/jobs_root.ts");
    assert_eq!(
        standing[0]["control_at"],
        json!({ "repo": "worker", "head": read_at }),
        "where it was read, kept from run to run"
    );

    world.answers(&[json!([])]);
    let without = carried(&world.attacked(&Config::default(), false));
    assert!(without.is_empty(), "no flow given: {without:#?}");
}

/// The second turn reads a control as the first does: one named in the
/// worker, a file at the worker's HEAD, refutes the hypothesis whose
/// exploit ran green, kept with where it was read.
#[test]
fn the_second_turn_reads_a_control_in_another_repository_as_the_first_does() {
    let Some(sandbox) = devflow_engine::sandbox::for_test() else {
        return;
    };
    let config = config::parse(&format!(
        "version: 1\nstages:\n  attack:\n    run: sensitive\n    model: large\n    test: 'sh \"$DEVFLOW_EXPLOIT\"'\n    image: '{}'\n",
        sandbox.image.unwrap_or_default()
    ))
    .expect("config");
    let mut world = world();
    let tried = json!({ "id": "h1", "title": "a job reads outside its folder", "class": "traversal",
        "file": "src/publish.ts", "line": 2, "severity": "high", "status": "tried",
        "reason": "the path is never checked",
        "exploit": { "path": "tests/outside.sh", "test": "job-outside", "fails_with": SAYS,
                     "code": "echo 'ok job-outside'; exit 0" } });
    world.answers(&[
        json!([tried]),
        json!([{ "id": "h1", "status": "refuted", "reason": "the worker resolves under its root",
                 "control": "worker/src/jobs_root.ts:1" }]),
    ]);
    let report = world.attacked(&config, true);
    let one = &report["hypotheses"][0];
    assert_eq!(one["status"], "refuted", "{one:#}");
    assert_eq!(one["control"], "worker/src/jobs_root.ts:1", "{one:#}");
    assert_eq!(
        one["control_at"],
        json!({ "repo": "worker", "head": world.head_of(&world.worker) }),
        "{one:#}"
    );
    assert_eq!(
        report["feedback"]["controls_named"], 1,
        "{:#}",
        report["feedback"]
    );
}
