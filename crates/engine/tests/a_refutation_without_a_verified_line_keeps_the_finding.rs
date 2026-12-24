//! A refutation counts only with a line of HEAD, quoted at the place it
//! names; the person can take a counted one back.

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

fn refuting(evidence: &str) -> String {
    json!({ "checks": [{ "finding": 0, "verdict": "refuted", "why": "control",
        "reason": "the id is made a number first", "evidence": evidence }] })
    .to_string()
}

#[test]
fn a_refutation_without_a_verified_line_keeps_the_finding() {
    let after_one = |evidence: &str| {
        let answer = refuting(evidence);
        let ask = |_: &str, _: &str| Ok(answer.clone());
        after(
            vec![finding(json!({}))],
            (SecondCheck::Single, &BLOCK_ON),
            &ask,
        )
        .0
        .remove(0)
    };
    for evidence in [
        "",
        "the caller checks it",
        "src/db.py:2",
        "`id = int(id)`",
        "src/db.py:2 `id = escape(id)`",
        "src/gone.py:2 `id = int(id)`",
    ] {
        let one = after_one(evidence);
        assert!(holds(&one), "{evidence}: {one}");
        assert_eq!(one["check"]["verdict"], "unclear", "{evidence}");
    }
    let mut one = after_one("src/db.py:2 `id = int(id)`");
    assert_eq!(one["check"]["verdict"], "refuted");
    assert!(!holds(&one));
    devflow_engine::findings::person_said(&mut one, false);
    assert!(holds(&one), "restored: {one}");
}
