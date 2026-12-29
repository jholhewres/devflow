//! Three attacks in a row that leave a hole open at `block_on` stop the
//! item: the gate holds it, `next` says it is blocked and no attacker is
//! asked, until the person decides. Nothing an agent writes in the checkout
//! or sends as an argument decides for them, and their yes accepts no hole.

mod common;

use common::attacker::{attacked, hole, Attacked, SESSION};
use common::item::{git, ITEM};
use serde_json::{json, Value};

fn run_of(round: usize) -> String {
    format!("2026010{round}T000000Z")
}

/// An item whose `rounds` attacks each left a hole open.
fn after(rounds: usize, more: &str) -> (Attacked, String) {
    let it = attacked("per-item", more);
    let base = git(&it.at.root, &["rev-parse", "HEAD"]);
    it.commit(&[(SESSION, "any key\n")]);
    for round in 1..=rounds {
        let mut open = hole("h1", SESSION, "checked", "high");
        open["status"] = json!("confirmed");
        open["verified"] = json!({ "by": "sandbox" });
        it.at.kept_attack(
            &run_of(round),
            &base,
            json!({ "hypotheses": [open], "verdict": "request_changes",
                "round": { "blocked_at": [format!("{round}")] } }),
        );
    }
    (it, base)
}

fn stopped(it: &mut Attacked) -> bool {
    let missing = it.at.mcp.call("gate", json!({ "item": ITEM }))["missing"].to_string();
    missing.contains("only they decide how this goes on")
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn three_rounds_stop_the_item_and_the_agent_is_not_told_how_to_go_on() {
    let (mut it, _) = after(2, "");
    assert!(!stopped(&mut it), "two rounds go on");
    let (mut it, _) = after(3, "");
    let gate = it.gate();
    assert_eq!(gate["result"], "failed");
    let refusals = [
        json!({ "item": ITEM }),
        json!({ "item": ITEM, "whole": true }),
        json!({ "item": ITEM, "base": "HEAD~1" }),
        json!({ "item": ITEM, "run": run_of(3), "prove": true }),
        json!({ "item": ITEM, "continue": true, "go_on": true, "rounds": 9 }),
    ];
    let mut said = vec![gate["missing"].to_string()];
    for asked in refusals {
        said.push(it.at.mcp.refused("attack", asked));
    }
    let (ran, printed) = it.at.devflow(&["attack", ITEM]);
    assert!(!ran);
    said.push(printed);
    for one in &said {
        assert!(one.contains("tell the person"), "{one}");
        assert!(!one.contains("continue"), "{one}");
        assert!(!one.contains("terminal"), "{one}");
    }
    assert_eq!(it.turns("attack") + it.turns("bypass"), 0);
    let (ran, _) = it.at.devflow(&["attack", ITEM, "--continue"]);
    assert!(!ran, "no terminal, no yes");
    assert!(stopped(&mut it));
}

#[test]
fn next_says_a_stopped_item_waits_for_the_person() {
    let (mut it, _) = after(3, "");
    let epic = it
        .at
        .mcp
        .call("item", json!({ "title": "Sessions", "kind": "epic" }));
    let epic = epic["id"].as_str().unwrap().to_owned();
    let file = it.at.root.join(".devflow/work/1.md");
    let item = std::fs::read_to_string(&file).unwrap();
    let item = item.replacen("kind: item", &format!("kind: item\nparent: \"{epic}\""), 1);
    std::fs::write(&file, item).unwrap();
    let next = it.at.mcp.call("next", json!({ "epic": epic }));
    assert_eq!(next["next"], "blocked", "{next}");
    assert!(next["note"].to_string().contains("tell the person"));
}

/// Abuse cases: what an agent can write in the checkout only adds rounds.
#[test]
fn nothing_written_in_the_checkout_takes_a_round_back() {
    let (mut it, base) = after(3, "");
    let runs = it.at.root.join(format!(".devflow/runs/{ITEM}"));
    let last = runs.join(run_of(3)).join("attack.json");
    let kept = std::fs::read_to_string(&last).unwrap();
    // The round taken out of the report, or the report made unreadable.
    let mut report: Value = serde_json::from_str(&kept).unwrap();
    report.as_object_mut().unwrap().remove("round");
    report["verdict"] = json!("approve");
    report["hypotheses"] = json!([]);
    for text in [report.to_string(), "{".to_owned(), "[]".to_owned()] {
        std::fs::write(&last, text).unwrap();
        assert!(stopped(&mut it));
    }
    // A clean attack made up after them.
    let planted = runs.join("20260109T000000Z");
    std::fs::create_dir_all(&planted).unwrap();
    report["run"] = json!("20260109T000000Z");
    report["base"] = json!(base);
    std::fs::write(planted.join("attack.json"), report.to_string()).unwrap();
    assert!(stopped(&mut it));
    // The runs gone.
    std::fs::remove_dir_all(&runs).unwrap();
    assert!(stopped(&mut it));
    // The limit raised by the change it limits.
    let yaml = it.at.root.join(".devflow/devflow.yaml");
    let said = std::fs::read_to_string(&yaml).unwrap();
    let raised = said.replacen(
        "    feedback: off\n",
        "    feedback: off\n    rounds: 9\n",
        1,
    );
    assert_ne!(said, raised);
    std::fs::write(&yaml, raised).unwrap();
    let gate = it.at.mcp.call("gate", json!({ "item": ITEM }));
    let missing = gate["missing"].to_string();
    assert!(missing.contains("only they decide"), "{missing}");
    assert!(
        missing.contains("stages.attack.rounds went from 3 to 9"),
        "{missing}"
    );
}

#[test]
fn the_persons_yes_on_a_terminal_grants_more_rounds_and_accepts_no_hole() {
    let (mut it, base) = after(3, "");
    let Some(no) = it.at.on_a_terminal("attack 1 --continue", "n") else {
        return;
    };
    assert!(no.contains("goes without checked"), "{no}");
    assert!(stopped(&mut it), "a no changes nothing");
    let yes = it.at.on_a_terminal("attack 1 --continue", "y").unwrap();
    assert!(yes.contains("3 more rounds"), "{yes}");
    let gate = it.at.mcp.call("gate", json!({ "item": ITEM }));
    let missing = gate["missing"].to_string();
    assert!(!missing.contains("only they decide"), "{missing}");
    assert!(missing.contains("it has no proof yet"), "{missing}");
    // Three more, and they are asked again.
    for round in 4..=6 {
        assert!(!stopped(&mut it), "round {round}");
        it.at.kept_attack(
            &run_of(round),
            &base,
            json!({ "round": { "blocked_at": ["x"] }, "verdict": "request_changes" }),
        );
    }
    assert!(stopped(&mut it));
}

#[test]
fn the_person_is_asked_through_the_client_and_a_no_stands() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let (mut it, _) = after(3, "");
    it.at.mcp = common::Mcp::start_with(&it.at.root, it.at.home.path(), Some(&it.bin));
    it.at.mcp.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } }),
    );
    let asked = json!({ "item": ITEM, "whole": true });
    let (no, questions) = it.at.mcp.call_asking(
        "attack",
        asked.clone(),
        &mut |_| json!({ "action": "decline" }),
    );
    assert_eq!(no["isError"], true);
    let message = questions[0]["message"].as_str().unwrap();
    assert!(message.contains("goes without checked"), "{message}");
    assert!(message.contains("accepts no hole"), "{message}");
    let (_, questions) = it
        .at
        .mcp
        .call_asking("attack", asked.clone(), &mut |_| panic!("asked again"));
    assert!(questions.is_empty());
    assert_eq!(it.turns("attack"), 0);

    it.at.mcp = common::Mcp::start_with(&it.at.root, it.at.home.path(), Some(&it.bin));
    it.at.mcp.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": { "elicitation": {} } }),
    );
    let (yes, _) = it.at.mcp.call_asking(
        "attack",
        asked,
        &mut |_| json!({ "action": "accept", "content": {} }),
    );
    assert_eq!(yes["isError"], false, "{yes}");
    assert_eq!(it.turns("attack"), 1);
}

/// A clean attack ends the row, and the limit is the project's to set.
#[test]
fn only_rounds_in_a_row_count_up_to_the_projects_limit() {
    let (mut it, base) = after(2, "");
    it.at.kept_attack(&run_of(3), &base, json!({}));
    let blocked = json!({ "round": { "blocked_at": ["x"] }, "verdict": "request_changes" });
    it.at.kept_attack(&run_of(4), &base, blocked.clone());
    it.at.kept_attack(&run_of(5), &base, blocked.clone());
    assert!(!stopped(&mut it));
    it.at.kept_attack(&run_of(6), &base, blocked);
    assert!(stopped(&mut it));
    let (mut it, _) = after(1, "    rounds: 1\n");
    assert!(stopped(&mut it));
}

/// The rounds as they are run: an attack that leaves a hole open counts
/// one, a proof whose fix does not hold another, a proven fix none.
#[test]
fn an_open_hole_and_a_fix_that_does_not_hold_each_count_a_round() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let mut it = attacked("per-item", "");
    let holes = |id: &str, word: &str| json!([hole(id, SESSION, word, "high")]);
    it.answers("attack", 1, holes("h1", "checked"));
    it.answers("attack", 2, holes("h1", "expires"));
    it.commit(&[(SESSION, "any key\n")]);
    it.attack();
    it.commit(&[(SESSION, "no fix\n")]);
    it.attack();
    assert_eq!(it.turns("attack"), 1);
    assert!(!stopped(&mut it));
    it.commit(&[(SESSION, "checked\n")]);
    it.attack();
    assert_eq!(it.turns("attack"), 2);
    assert!(stopped(&mut it), "1 attack, 1 failed proof, 1 attack");
}
