//! No answer, one that does not read, or one that leaves a finding out or
//! speaks of it twice: the findings block as before.

use devflow_engine::check::{checked, Case};
use devflow_engine::config::{SecondCheck, Severity, Verify};
use devflow_engine::findings::blocks;
use serde_json::{json, Value};

const BLOCK_ON: [Severity; 3] = [Severity::Critical, Severity::High, Severity::Medium];
const CODE: &str = "def find(cursor, id):\n    id = int(id)\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";

/// A blocking finding whose quote is at HEAD, with `extra` over it.
fn finding(extra: Value) -> Value {
    let mut one = json!({
        "file": "src/db.py", "line": 3, "severity": "medium", "axis": "security",
        "title": "The id reaches the query", "description": "it is joined into the SQL",
        "evidence": "`cursor.execute(`", "confidence": "medium",
        "quote": { "result": "found", "line": 3 },
        "agent": "claude", "persona": "devflow-security",
    });
    for (key, value) in extra.as_object().unwrap() {
        one[key] = value.clone();
    }
    one
}

/// `list` after a check whose readers answer as `ask` says, and what it did.
fn after(
    mut list: Vec<Value>,
    (mode, block_on): (SecondCheck, &[Severity]),
    ask: &(dyn Fn(&str, &str) -> Result<String, String> + Sync),
) -> (Vec<Value>, Option<Value>) {
    let case = Case {
        mode,
        block_on,
        verify: Verify::Off,
        persona: "You check findings.",
        packet: "# Review packet\n\n## Output\nfindings",
        threat_model: None,
        text_at: &|file| Ok((file == "src/db.py").then(|| CODE.to_owned())),
    };
    let did = checked(&mut list, &case, ask);
    (list, did)
}

fn holds(finding: &Value) -> bool {
    blocks(finding, &BLOCK_ON, Verify::Off)
}

#[test]
fn a_missing_checker_answer_leaves_every_finding_blocking() {
    let list = || vec![finding(json!({})), finding(json!({ "line": 2 }))];
    let word = |at: u64| {
        json!({ "finding": at, "verdict": "refuted", "why": "control", "reason": "a number",
            "evidence": "src/db.py:2 `id = int(id)`" })
    };
    for said in [
        Err("not signed in".to_owned()),
        Ok("I could not check these.".to_owned()),
        Ok(json!({ "findings": [] }).to_string()),
    ] {
        let ask = |_: &str, _: &str| said.clone();
        for mode in [SecondCheck::Single, SecondCheck::Council] {
            let (after, did) = after(list(), (mode, &BLOCK_ON), &ask);
            assert!(after.iter().all(holds), "{said:?}");
            let did = did.unwrap();
            assert!(did["refuted"].is_null(), "{did}");
        }
    }
    for (words, left) in [
        (vec![word(0)], [false, true]),
        (vec![word(0), word(0)], [true, true]),
        (vec![word(7)], [true, true]),
    ] {
        let said = json!({ "checks": words }).to_string();
        let ask = |_: &str, _: &str| Ok(said.clone());
        let (after, _) = after(list(), (SecondCheck::Single, &BLOCK_ON), &ask);
        assert_eq!([holds(&after[0]), holds(&after[1])], left, "{said}");
    }
}
