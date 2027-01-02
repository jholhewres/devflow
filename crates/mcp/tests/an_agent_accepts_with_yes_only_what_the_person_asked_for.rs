//! `--yes` lets an agent accept, when the person asked for it, what a
//! terminal asks: it is said on the command line each time, each thing
//! accepted is shown and kept as an agent's, and what only the person
//! decides (an open hole, a loosened gate, a target off loopback, the key
//! of Decisions, enforce) is refused, or left out and listed.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::item::{git, write};
use serde_json::{json, Value};

struct Shop {
    _repo: tempfile::TempDir,
    home: tempfile::TempDir,
    root: PathBuf,
}

/// A project nothing set up, testing with jest.
fn shop() -> Shop {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    write(
        &root,
        "package.json",
        "{ \"name\": \"shop\", \"devDependencies\": { \"jest\": \"29\" } }\n",
    );
    Shop {
        _repo: repo,
        home,
        root,
    }
}

impl Shop {
    /// `devflow` run by an agent: no terminal on stdin. Whether it
    /// succeeded, and all it said.
    fn devflow(&self, args: &[&str]) -> (bool, String) {
        let home = self.home.path();
        let done = Command::new(env!("CARGO_BIN_EXE_devflow"))
            .args(args)
            .current_dir(&self.root)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env_remove("OPENROUTER_API_KEY")
            // None of these is a yes.
            .envs([("DEVFLOW_YES", "1"), ("DEVFLOW_ASSUME_YES", "true")])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = [done.stdout, done.stderr].concat();
        (done.status.success(), String::from_utf8(said).unwrap())
    }

    /// Set up and switched on with `--yes`.
    fn on(self) -> Shop {
        let (ok, said) = self.devflow(&["setup", "--no-register", "--no-jev", "--yes"]);
        assert!(ok, "{said}");
        self
    }

    fn yaml(&self) -> String {
        std::fs::read_to_string(self.root.join(".devflow/devflow.yaml")).unwrap_or_default()
    }

    fn consent(&self) -> Value {
        let file = self.home.path().join("config/devflow/consent.json");
        std::fs::read_to_string(file).map_or(Value::Null, |text| {
            serde_json::from_str(&text).expect("consent.json reads")
        })
    }

    fn list(&self, targets: &[&str]) {
        let text = format!("{}security:\n  targets: {}\n", self.yaml(), json!(targets));
        write(&self.root, ".devflow/devflow.yaml", &text);
    }

    /// `args` fail, say each of `words`, and write nothing.
    fn refused(&self, args: &[&str], words: &[&str]) {
        let before = (self.yaml(), self.consent());
        let (ok, said) = self.devflow(args);
        assert!(!ok, "{args:?}: {said}");
        for word in words {
            assert!(said.contains(word), "{args:?}: no `{word}` in {said}");
        }
        assert_eq!((self.yaml(), self.consent()), before, "{args:?}: {said}");
    }
}

fn named(path: &Path) -> String {
    path.display().to_string()
}

#[test]
fn without_the_flag_and_a_terminal_everything_is_refused_as_before() {
    let shop = shop();
    let terminal = "this needs your yes on a terminal";
    shop.refused(&["setup", "--no-register"], &[terminal]);
    if !cfg!(windows) {
        shop.refused(&["setup", "--attack"], &[terminal]);
    }
    let shop = shop.on();
    shop.refused(
        &["config", "set", "stages.plan.model", "large"],
        &[terminal],
    );
    shop.refused(
        &[
            "config",
            "set",
            "security.targets",
            "[\"http://127.0.0.1:8080\"]",
        ],
        &[terminal],
    );
}

#[test]
fn a_setup_with_yes_switches_devflow_on_shows_each_thing_and_keeps_it_as_an_agents() {
    let shop = shop();
    let (ok, said) = shop.devflow(&["setup", "--no-register", "--yes"]);
    assert!(ok, "{said}");
    assert!(shop.yaml().contains("enabled: true"), "{}", shop.yaml());
    let attacks = !cfg!(windows);
    for (shown, here) in [
        (
            "\n  - switches devflow on in this project on this machine\n",
            true,
        ),
        (
            "\n  - sets the exploit test to `npx jest \"$DEVFLOW_EXPLOIT\"`",
            attacks,
        ),
    ] {
        assert_eq!(said.contains(shown), here, "{shown}: {said}");
    }
    assert!(said.contains("version: 2\n"), "the file written: {said}");
    // The key is listed as left, never asked for.
    assert!(said.contains("Not accepted with --yes:"), "{said}");
    assert!(said.contains("`devflow jev setup`"), "{said}");
    let consent = shop.consent();
    assert_eq!(consent["enabled"], json!([named(&shop.root)]));
    for one in consent["given"].as_array().unwrap() {
        assert_eq!(one["how"], "agent", "{consent}");
    }
    assert!(!shop.home.path().join("config/devflow/credentials").exists());
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_attack_set_up_with_yes_shows_its_command_image_and_sandbox() {
    let shop = shop();
    let command = "sh run.sh \"$DEVFLOW_EXPLOIT\"";
    let (ok, said) = shop.devflow(&[
        "setup", "--attack", "--yes", "--test", command, "--image", "node:22",
    ]);
    assert!(ok, "{said}");
    for shown in [
        "switches devflow on here".to_owned(),
        format!("sets the exploit test to `{command}`"),
        "sets the docker image to node:22".to_owned(),
        "version: 2\n".to_owned(),
    ] {
        assert!(said.contains(&shown), "{shown}: {said}");
    }
    assert!(
        said.contains("Exploits run in ") || said.contains("No sandbox here"),
        "{said}"
    );
    // A command in place of the one set decides what a proof shows.
    shop.refused(
        &["setup", "--attack", "--yes", "--test", "true"],
        &["stages.attack.test", "devflow config set", "terminal"],
    );
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_setup_with_both_kinds_applies_the_loopback_target_and_lists_the_other() {
    let shop = shop().on();
    shop.list(&["http://127.0.0.1:8080", "http://host.docker.internal:9000"]);
    // `host.docker.internal` resolves nowhere on most machines, and then no
    // yes could put it in force: the unit test holds what is listed.
    let (ok, said) = shop.devflow(&["setup", "--attack", "--yes"]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Targets allowed: http://127.0.0.1:8080\n"),
        "{said}"
    );
    assert_eq!(
        shop.consent()["targets"][named(&shop.root)],
        json!(["http://127.0.0.1:8080"])
    );
}

#[test]
fn a_field_set_with_yes_is_shown_and_a_loopback_target_is_kept_as_an_agents() {
    let shop = shop().on();
    let (ok, said) = shop.devflow(&["config", "set", "stages.plan.model", "large", "--yes"]);
    assert!(ok, "{said}");
    assert!(
        said.contains("stages.plan.model: null → \"large\""),
        "{said}"
    );
    let target = "http://127.0.0.1:8080";
    let value = json!([target]).to_string();
    let (ok, said) = shop.devflow(&["config", "set", "security.targets", &value, "--yes"]);
    assert!(ok, "{said}");
    assert!(said.contains(&format!("new here: {target}")), "{said}");
    let consent = shop.consent();
    let given = consent["given"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(
        (&given["what"], &given["how"]),
        (&json!("security.targets"), &json!("agent"))
    );
}

#[test]
fn what_only_the_person_decides_is_refused_with_yes_and_says_so() {
    let shop = shop().on();
    let person = ["only the person", "on a terminal"];
    for (path, value) in [
        ("decisions.mode", "enforce"),
        ("decisions", "{\"use\":true,\"mode\":\"enforce\"}"),
        ("review.block_on", "[\"critical\"]"),
        ("stages.attack.rounds", "9"),
        ("stages.plan.approve", "none"),
        ("enabled", "false"),
        ("security.targets", "[\"http://shop-api:8000\"]"),
        ("security.stack", "compose.yaml"),
    ] {
        shop.refused(&["config", "set", path, value, "--yes"], &person);
    }
    // The commands that only ever ask for a gate to give way take no flag.
    for args in [
        &["attack", "1", "--continue", "--yes"][..],
        &["config", "confirm", "1", "--yes"],
        &[
            "coverage",
            "waive",
            "1",
            "c1",
            "--reason",
            "it is read elsewhere",
            "--yes",
        ],
        &["jev", "setup", "--yes"],
    ] {
        shop.refused(args, &["--yes", "only the person", "on a terminal"]);
    }
}

#[test]
fn a_teams_command_is_confirmed_with_yes_shown_whole_and_kept_as_an_agents() {
    use devflow_engine::{config::Extend, layers, pinning};
    let shop = shop();
    let work = shop.home.path().join("acme/flow");
    std::fs::create_dir_all(&work).unwrap();
    let command = "sh checklist.sh --all";
    let layer = format!(
        "version: 2\nstages:\n  - uses: builtin/execution\n  - uses: acme/ticket\n    gate: {{ command: \"{command}\" }}\n"
    );
    write(&work, "devflow.yaml", &layer);
    git(&work, &["init", "-q", "--initial-branch=main"]);
    git(&work, &["config", "user.email", "test@example.invalid"]);
    git(&work, &["config", "user.name", "Test"]);
    git(&work, &["config", "commit.gpgsign", "false"]);
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-q", "-m", "one"]);
    git(&work, &["branch", "v1"]);
    let yaml = json!({ "version": 2, "enabled": true,
        "extends": [{ "git": named(&work), "ref": "v1" }] });
    write(&shop.root, ".devflow/devflow.yaml", &yaml.to_string());
    let home = layers::Home {
        personal: shop.home.path().join("config/devflow"),
        teams: shop.home.path().join("cache/devflow/teams"),
    };
    let pinned = Extend {
        git: named(&work),
        reference: "v1".to_owned(),
    };
    let fetched = pinning::fetched(&shop.root, &pinned, &home).unwrap();
    pinning::approve(&shop.root, &pinned, &fetched.to_commit, &home).unwrap();

    let confirm = ["stage", "confirm", "ticket"];
    shop.refused(&confirm, &["this needs your yes on a terminal"]);
    let (ok, said) = shop.devflow(&[&confirm[..], &["--yes"]].concat());
    assert!(ok, "{said}");
    assert!(said.contains(&format!("\n  {command}\n")), "{said}");
    let given = shop.consent()["given"][0].clone();
    assert_eq!(
        (&given["how"], &given["for"]),
        (&json!("agent"), &json!("stage confirm"))
    );
}
