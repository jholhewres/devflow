//! An item's attacker is a session of its own, in the item's checkout, where
//! devflow's Stop hook runs too: the hook leaves it alone, so its last
//! message is the JSON devflow asked for. And an attack nobody answered, or
//! that holds no hypothesis, approves nothing, whichever version wrote it.

mod common;

use common::attacker::{attacked, hole, Attacked, SESSION};
use common::item::{git, refuted, ITEM};
use serde_json::{json, Value};

const PROSE: &str = "The gate is still red, so this item is not done yet.";

/// An item with a change to attack.
fn changed() -> (Attacked, String) {
    let it = attacked("per-item", "");
    let base = git(&it.at.root, &["rev-parse", "HEAD"]);
    it.commit(&[(SESSION, "any key\n")]);
    (it, base)
}

fn said(result: &str) -> String {
    json!({ "type": "result", "result": result }).to_string()
}

/// An agent CLI with devflow's Stop hook installed: sent back by it, its
/// last message is prose, not the JSON it wrote before.
fn hooked(it: &Attacked) {
    let answer = json!({ "version": 1, "hypotheses": [refuted()] }).to_string();
    std::fs::write(it.bin.join("json.json"), said(&answer)).unwrap();
    std::fs::write(it.bin.join("prose.json"), said(PROSE)).unwrap();
    common::written_apart(
        &it.bin.join("claude"),
        &format!(
            "#!/bin/sh\ncat > /dev/null\nhook=$(echo '{{\"hook_event_name\":\"Stop\",\"session_id\":\"reader\"}}' | '{devflow}' hook stop --agent claude)\ncase \"$hook\" in *block*) cat '{bin}/prose.json' ;; *) cat '{bin}/json.json' ;; esac\n",
            devflow = env!("CARGO_BIN_EXE_devflow"),
            bin = it.bin.display()
        ),
    );
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_stop_hook_does_not_send_an_items_attacker_back() {
    let (mut it, _) = changed();
    hooked(&it);
    let done = it.attack();
    assert_eq!(done["counts"]["refuted"], 1, "{done}");
    assert_eq!(done["verdict"], "approve", "{done}");
}

/// The working session in the same checkout is still held by the gate.
#[test]
fn the_working_session_is_still_sent_back() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let (it, _) = changed();
    let home = it.at.home.path();
    let stop = |reader: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_devflow"));
        command.env_remove(devflow_engine::agents::READER_ENV);
        if let Some(set) = reader {
            command.env(devflow_engine::agents::READER_ENV, set);
        }
        let mut child = command
            .args(["hook", "stop", "--agent", "claude"])
            .current_dir(&it.at.root)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let payload = json!({ "hook_event_name": "Stop", "session_id": "s1" });
        writeln!(child.stdin.take().unwrap(), "{payload}").unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    };
    for reader in [None, Some(""), Some("0")] {
        assert!(stop(reader).contains("block"), "{reader:?}");
    }
    assert_eq!(stop(Some("1")), "");
}

/// No readable answer, or no hypothesis: no approval, the gate holds, the
/// status says it did not run, and the same call attacks again.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_attack_with_no_answer_or_no_hypothesis_approves_nothing() {
    for answer in [
        PROSE.to_owned(),
        json!({ "version": 1, "hypotheses": [] }).to_string(),
    ] {
        let (mut it, _) = changed();
        std::fs::write(it.bin.join("attack-1.json"), said(&answer)).unwrap();
        let done = it.attack();
        assert_eq!(done["verdict"], "inconclusive", "{done}");
        assert_eq!(it.gate()["result"], "failed");
        assert_status_says_so(&mut it);

        assert_eq!(it.attack()["verdict"], "approve");
        assert_eq!(it.turns("attack"), 2);
        assert_eq!(it.gate()["result"], "passed");
        let status = it.at.mcp.call("status", json!({}));
        assert!(status["attack"]["did_not_run"].is_null(), "{status}");
    }
}

fn assert_status_says_so(it: &mut Attacked) {
    let status = it.at.mcp.call("status", json!({}));
    assert_eq!(status["attack"]["did_not_run"], json!([ITEM]), "{status}");
    let (_, printed) = it.at.devflow(&["status"]);
    assert!(printed.contains("The attack did not run on 1"), "{printed}");
}

/// The status asks again only where the gate does: a small change is due no
/// attack under `sensitive`, though one asked for by name came back empty.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_status_asks_for_no_attack_the_gate_does_not() {
    let mut it = attacked("sensitive", "");
    it.commit(&[("notes.txt", "a line\n")]);
    it.answers("attack", 1, json!([]));
    assert_eq!(it.attack()["verdict"], "inconclusive");
    let status = it.at.mcp.call("status", json!({}));
    assert!(status["attack"]["did_not_run"].is_null(), "{status}");
}

/// An empty report an older devflow kept as `approve` holds the gate, and
/// is attacked again when asked, though an earlier attack read the change.
#[test]
fn an_empty_approval_already_kept_holds_the_gate() {
    for attackers in [
        json!([{ "agent": "claude" }]),
        json!([{ "agent": "claude", "reason": "its answer holds no JSON object" }]),
        json!([]),
    ] {
        let (mut it, base) = changed();
        it.at.kept_attack("20260101T000001Z", &base, json!({}));
        assert_eq!(it.gate()["result"], "passed");
        let empty = json!({ "hypotheses": [], "attackers": attackers, "verdict": "approve" });
        it.at.kept_attack("20260101T000002Z", &base, empty);
        let gate: Value = it.gate();
        assert_eq!(gate["result"], "failed", "{attackers}: {gate}");
        assert!(
            gate["missing"]
                .to_string()
                .contains("run the attack stage again"),
            "{gate}"
        );
        // No attack runs on Windows: there it goes on holding.
        if cfg!(windows) {
            continue;
        }
        it.attack();
        assert_eq!(it.turns("attack"), 1);
        assert_eq!(it.gate()["result"], "passed");
    }
}

/// An attacker that finds nothing new and names again what was refuted
/// before answered: the item is not asked for the same attack for ever.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn naming_again_what_was_refuted_before_is_an_answer() {
    let (mut it, _) = changed();
    let mut tried = refuted();
    tried["control"] = json!("README.md");
    it.answers("attack", 1, json!([tried]));
    it.answers("attack", 2, json!([tried]));
    assert_eq!(it.attack()["verdict"], "approve");
    it.commit(&[("src/other.txt", "more\n")]);
    let done = it.attack();
    assert_eq!(it.turns("attack"), 2);
    assert_eq!(done["verdict"], "approve", "{done}");
    assert_eq!(it.gate()["result"], "passed");
}

/// A hole run again, green since its fix, is no answer of the attacker's.
#[test]
fn an_earlier_hole_run_again_does_not_stand_for_an_answer() {
    if devflow_engine::sandbox::for_test().is_none() {
        return;
    }
    let (mut it, _) = changed();
    it.answers("attack", 1, json!([hole("h1", SESSION, "checked", "high")]));
    it.answers("attack", 2, json!([]));
    it.attack();
    it.commit(&[(SESSION, "checked\n")]);
    let done = it.attack();
    assert_eq!(it.turns("attack"), 2, "{done}");
    assert_eq!(done["verdict"], "inconclusive", "{done}");
    assert_eq!(it.gate()["result"], "failed");
    assert_eq!(it.attack()["verdict"], "approve");
    assert_eq!(it.gate()["result"], "passed");
}
