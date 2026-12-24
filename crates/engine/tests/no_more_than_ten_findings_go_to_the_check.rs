//! One check reads ten findings at most, the most severe first; the rest
//! block, and the summary counts them.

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
fn no_more_than_ten_findings_go_to_the_check() {
    let mut list: Vec<Value> = (0..12)
        .map(|at| finding(json!({ "title": format!("problem {at}") })))
        .collect();
    list[11]["severity"] = json!("critical");
    let ask = |_: &str, prompt: &str| {
        assert!(prompt.contains("problem 11") && prompt.contains("problem 8"));
        assert!(!prompt.contains("problem 9\"") && !prompt.contains("problem 10"));
        let words: Vec<Value> = (0..12)
            .map(|at| {
                json!({ "finding": at, "verdict": "refuted", "why": "control",
                    "reason": "a number", "evidence": "src/db.py:2 `id = int(id)`" })
            })
            .collect();
        Ok(json!({ "checks": words }).to_string())
    };
    let (after, did) = after(list, (SecondCheck::Single, &BLOCK_ON), &ask);
    assert_eq!(after.iter().filter(|one| holds(one)).count(), 2);
    assert!(!holds(&after[11]), "the most severe was checked");
    let did = did.unwrap();
    assert_eq!((&did["asked"], &did["past"]), (&json!(10), &json!(2)));
}
