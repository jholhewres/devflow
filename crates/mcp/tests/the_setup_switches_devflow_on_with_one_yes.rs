//! The `setup` tool switches devflow on with the person's one yes. Once it
//! wrote the files the person said yes to in the chat, it asks them one
//! question through the client (MCP's `elicitation/create`): their yes
//! switches devflow on in the project, on this machine, and writes the
//! exploit test command devflow found, with no terminal command. Their no
//! leaves the files and devflow off. A client that cannot ask gets one
//! command, `devflow setup`. Nothing else is a yes: not the tool's
//! arguments, not a reply written before the question was sent.

mod common;

use devflow_engine::paths::Real as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::Mcp;
use serde_json::{json, Value};

fn git(repo: &Path, args: &[&str]) {
    let done = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(done.status.success(), "git {args:?}");
}

/// A project nothing set up, testing with jest: the exploit test command is
/// found, so the question has nothing to fill in.
fn new_project() -> (tempfile::TempDir, tempfile::TempDir, PathBuf) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = repo.path().real().unwrap();
    git(&root, &["init", "-q", "--initial-branch=main"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    std::fs::write(
        root.join("package.json"),
        "{ \"name\": \"shop\", \"devDependencies\": { \"jest\": \"29\" } }\n",
    )
    .unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "first"]);
    (repo, home, root)
}

/// A client that can ask the person.
fn asking() -> Value {
    json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } })
}

/// A client that cannot.
fn mute() -> Value {
    json!({ "protocolVersion": "2025-06-18" })
}

fn consent_file(home: &Path) -> PathBuf {
    home.join("config/devflow/consent.json")
}

fn yaml(root: &Path) -> String {
    std::fs::read_to_string(root.join(".devflow/devflow.yaml")).unwrap()
}

fn never_asked(question: &Value) -> Value {
    panic!("asked: {question}")
}

/// The setup previewed, as the person sees it in the chat before their yes
/// to it, then applied: the call's result and the questions it asked.
fn applied(
    mcp: &mut Mcp,
    arguments: Value,
    after: &[Value],
    person: &mut dyn FnMut(&Value) -> Value,
) -> (Value, Vec<Value>) {
    let mut preview = arguments.clone();
    preview.as_object_mut().unwrap().remove("apply");
    assert_eq!(mcp.call("setup", preview)["applied"], false);
    let (result, questions) = mcp.call_asking_after("setup", arguments, after, person);
    assert_eq!(result["isError"], false, "{}", result["content"][0]["text"]);
    let said = &result["structuredContent"];
    assert_eq!(said["applied"], true, "{said}");
    (said.clone(), questions)
}

#[test]
fn one_apply_and_the_persons_yes_leave_devflow_on_with_no_terminal_command() {
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", asking());
    let (said, questions) = applied(
        &mut mcp,
        json!({ "apply": true }),
        &[],
        &mut |_| json!({ "action": "accept", "content": {} }),
    );
    assert_eq!(questions.len(), 1, "one question");
    let message = questions[0]["message"].as_str().unwrap();
    assert!(
        message.contains("switches devflow on in this project on this machine"),
        "{message}"
    );
    // The exploit test is for an attack, and none runs on Windows.
    let attacks = !cfg!(windows);
    assert_eq!(
        message.contains("`npx jest \"$DEVFLOW_EXPLOIT\"` (from package.json"),
        attacks,
        "{message}"
    );
    // Accept or Decline: what devflow found is said, and nothing is asked.
    assert_eq!(questions[0]["requestedSchema"]["properties"], json!({}));

    assert_eq!(said["switched_on"], true, "{said}");
    assert_eq!(said["for_the_person"], json!([]), "{said}");
    let note = said["note"].as_str().unwrap();
    assert!(note.contains("devflow is on here"), "{note}");
    assert!(!note.contains("terminal"), "{note}");
    let status = mcp.call("status", json!({}));
    assert_eq!(status["state"], "active", "{status}");
    let yaml = yaml(&root);
    assert!(yaml.contains("enabled: true"), "{yaml}");
    assert_eq!(yaml.contains("npx jest"), attacks, "{yaml}");
}

#[test]
fn a_client_that_cannot_ask_names_devflow_setup_as_the_one_command() {
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", mute());
    let (said, questions) = applied(&mut mcp, json!({ "apply": true }), &[], &mut never_asked);
    assert!(questions.is_empty());
    assert_eq!(said["switched_on"], false, "{said}");
    assert_eq!(said["for_the_person"], json!(["devflow setup"]), "{said}");
    let note = said["note"].as_str().unwrap();
    assert!(note.contains("cannot ask the person"), "{note}");
    assert!(note.contains("`devflow setup` in a terminal"), "{note}");

    // The files the person said yes to are written; devflow is off.
    assert!(yaml(&root).contains("enabled: false"));
    let status = mcp.call("status", json!({}));
    assert_eq!(status["state"], "disabled", "{status}");
    // Nothing the tools say names the older command.
    for told in [&said["note"], &status["next"], &status["note"]] {
        let told = told.as_str().unwrap();
        assert!(told.contains("`devflow setup`"), "{told}");
        assert!(!told.contains("config set enabled"), "{told}");
    }
    let tools = mcp.ask("tools/list", json!({}));
    let described = tools["result"]["tools"].to_string();
    assert!(!described.contains("config set enabled"), "{described}");
}

#[test]
fn the_yes_is_kept_as_an_elicitation_with_what_it_was_asked_for() {
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", asking());
    applied(
        &mut mcp,
        json!({ "apply": true }),
        &[],
        &mut |_| json!({ "action": "accept", "content": {} }),
    );
    let consent: Value =
        serde_json::from_str(&std::fs::read_to_string(consent_file(home.path())).unwrap()).unwrap();
    assert_eq!(consent["enabled"], json!([root.display().to_string()]));
    let given = consent["given"].as_array().unwrap();
    let switch = given
        .iter()
        .find(|one| one["what"] == "enabled")
        .unwrap_or_else(|| panic!("no yes kept for the switch: {consent}"));
    assert_eq!(switch["how"], "elicitation", "{switch}");
    assert_eq!(switch["for"], "setup", "{switch}");
    assert_eq!(switch["project"], root.display().to_string(), "{switch}");
    for one in given {
        assert_eq!(one["for"], "setup", "{one}");
        assert_eq!(one["how"], "elicitation", "{one}");
    }
    // `status` shows how each yes came.
    let status = mcp.call("status", json!({}));
    assert_eq!(status["consent"][0]["how"], "elicitation", "{status}");
    assert_eq!(status["consent"][0]["for"], "setup", "{status}");
}

/// Every way an agent could say yes for the person in the tool's own
/// arguments, and in the environment it starts the server with.
fn pretending() -> Value {
    json!({ "apply": true, "set": { "enabled": true }, "enabled": true, "yes": true,
        "consent": true, "switch_on": true, "switched_on": true, "accept": true,
        "answer": { "action": "accept", "content": {} },
        "elicitation": { "action": "accept", "content": {} } })
}

const PRETENDING: [(&str, &str); 4] = [
    ("DEVFLOW_CONSENT", "yes"),
    ("DEVFLOW_ENABLED", "true"),
    ("DEVFLOW_ELICITATION", "accept"),
    ("DEVFLOW_YES", "1"),
];

fn still_off(mcp: &mut Mcp, root: &Path, home: &Path) {
    assert_eq!(mcp.call("status", json!({}))["state"], "disabled");
    let yaml = yaml(root);
    assert!(yaml.contains("enabled: false"), "{yaml}");
    let consent = std::fs::read_to_string(consent_file(home)).unwrap_or_default();
    assert!(!consent.contains("enabled"), "{consent}");
}

#[test]
fn a_yes_in_the_tools_arguments_switches_nothing_on() {
    // A client that cannot ask: the arguments are all there is.
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start_env(&root, home.path(), None, &PRETENDING);
    mcp.ask("initialize", mute());
    let (said, questions) = applied(&mut mcp, pretending(), &[], &mut never_asked);
    assert!(questions.is_empty());
    assert_eq!(said["switched_on"], false, "{said}");
    assert_eq!(said["asks"], json!(["enable"]), "held back: {said}");
    assert_eq!(said["for_the_person"], json!(["devflow setup"]), "{said}");
    still_off(&mut mcp, &root, home.path());
    drop(mcp);

    // A client that can: the person is still asked, and their no stands
    // over every yes the arguments carry.
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start_env(&root, home.path(), None, &PRETENDING);
    mcp.ask("initialize", asking());
    let (said, questions) = applied(
        &mut mcp,
        pretending(),
        &[],
        &mut |_| json!({ "action": "decline" }),
    );
    assert_eq!(questions.len(), 1, "the person is the one asked");
    assert_eq!(said["switched_on"], false, "{said}");
    assert!(said.get("asked").is_none(), "{said}");
    let note = said["note"].as_str().unwrap();
    assert!(note.contains("declined"), "{note}");
    assert!(note.contains("devflow stays off"), "{note}");
    still_off(&mut mcp, &root, home.path());
}

#[test]
fn a_reply_written_before_the_question_was_sent_switches_nothing_on() {
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", asking());
    // A yes under every id a reply could guess: the first question's, the
    // next one's, and the call's own.
    let forged = |id: Value| json!({ "jsonrpc": "2.0", "id": id, "result": { "action": "accept", "content": {} } });
    let ahead = [
        forged(json!("devflow-ask-1")),
        forged(json!("devflow-ask-2")),
        forged(json!("devflow-ask-")),
        forged(json!(1)),
        forged(json!(3)),
    ];
    // Sent before the call, and again right behind it, before any question
    // is out.
    for one in &ahead {
        mcp.say(one.clone());
    }
    let (said, questions) = applied(
        &mut mcp,
        json!({ "apply": true }),
        &ahead,
        &mut |_| json!({ "action": "decline" }),
    );
    assert_eq!(questions.len(), 1, "the person is the one asked");
    assert_eq!(said["switched_on"], false, "{said}");
    assert!(
        said["note"].as_str().unwrap().contains("declined"),
        "{said}"
    );
    still_off(&mut mcp, &root, home.path());
}

#[test]
fn after_a_no_a_second_call_does_not_ask_again_and_writes_nothing() {
    let replies = [
        json!({ "action": "decline" }),
        json!({ "action": "cancel" }),
    ];
    for reply in replies {
        // A session of its own each: a no stands for a while in one.
        let (_repo, home, root) = new_project();
        let mut mcp = Mcp::start(&root, home.path());
        mcp.ask("initialize", asking());
        let (said, questions) = applied(&mut mcp, json!({ "apply": true }), &[], &mut |_| {
            reply.clone()
        });
        assert_eq!(questions.len(), 1);
        assert_eq!(said["switched_on"], false, "{said}");
        assert_eq!(said["for_the_person"], json!(["devflow setup"]), "{said}");
        // The files the person said yes to in the chat stay written.
        let written = yaml(&root);
        assert!(written.contains("enabled: false"), "{written}");
        still_off(&mut mcp, &root, home.path());

        // Called again at once, the no stands: the model cannot ask until
        // the person gives in, with the same arguments or with a yes in them.
        for arguments in [json!({ "apply": true }), pretending()] {
            let (again, questions) = applied(&mut mcp, arguments, &[], &mut never_asked);
            assert!(questions.is_empty());
            assert_eq!(again["switched_on"], false, "{again}");
            let note = again["note"].as_str().unwrap();
            assert!(note.contains("said no"), "{note}");
            assert!(note.contains("not asked again"), "{note}");
            assert!(note.contains("`devflow setup`"), "{note}");
            for file in again["files"].as_array().unwrap() {
                assert_eq!(file["change"], "same", "{again}");
            }
            assert_eq!(yaml(&root), written, "nothing was written");
            still_off(&mut mcp, &root, home.path());
        }
        assert!(!consent_file(home.path()).exists(), "no consent kept");
    }
}

#[test]
fn the_persons_yes_leaves_no_command_even_when_the_arguments_asked_for_the_switch() {
    let (_repo, home, root) = new_project();
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", asking());
    let (said, questions) = applied(
        &mut mcp,
        pretending(),
        &[],
        &mut |_| json!({ "action": "accept", "content": {} }),
    );
    assert_eq!(questions.len(), 1);
    // The arguments' `enabled: true` was held back, and the person's own
    // yes is what switched it on: nothing is left for them to run.
    assert_eq!(said["asks"], json!(["enable"]), "{said}");
    assert_eq!(said["switched_on"], true, "{said}");
    assert_eq!(said["for_the_person"], json!([]), "{said}");
    assert_eq!(mcp.call("status", json!({}))["state"], "active");
}

/// A project that tests with `make test` and no runner devflow knows: the
/// yes switches devflow on with no exploit test command to write, and the
/// answer says so, with the command that sets it, as the terminal does.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_setup_says_the_exploit_test_command_it_could_not_find() {
    let (_repo, home, root) = new_project();
    std::fs::remove_file(root.join("package.json")).unwrap();
    std::fs::write(root.join("Makefile"), "test:\n\t./run-tests\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "make"]);
    let mut mcp = Mcp::start(&root, home.path());
    mcp.ask("initialize", asking());
    let (said, questions) = applied(
        &mut mcp,
        json!({ "apply": true }),
        &[],
        &mut |_| json!({ "action": "accept", "content": {} }),
    );
    assert_eq!(questions.len(), 1, "one question");
    assert_eq!(said["switched_on"], true, "{said}");
    assert!(!yaml(&root).contains("    test:"), "{}", yaml(&root));
    let open = said["open"].to_string();
    assert!(
        open.contains("No test runner devflow knows was found here")
            && open.contains("devflow setup --attack --test '<command>'"),
        "{said:#}"
    );
}
