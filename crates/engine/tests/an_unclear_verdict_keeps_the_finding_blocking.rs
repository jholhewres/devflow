//! `unclear` blocks, and so does what a council does not settle: a judge
//! who upholds a finding leaves it `contested`.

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
fn an_unclear_verdict_keeps_the_finding_blocking() {
    let say = |verdict: &str, severity: &str| {
        json!({ "checks": [{ "finding": 0, "verdict": verdict, "why": "control",
            "severity": severity, "reason": "the id is made a number first",
            "evidence": "src/db.py:2 `id = int(id)`" }] })
        .to_string()
    };
    let one = |mode: SecondCheck, sides: [(&str, &str); 3]| {
        let ask = |role: &str, _: &str| {
            let (verdict, severity) = match role {
                "advocate" | "checker" => sides[0],
                "skeptic" => sides[1],
                _ => sides[2],
            };
            assert_ne!(verdict, "nobody", "{role} is not asked");
            Ok(say(verdict, severity))
        };
        let (list, did) = after(vec![finding(json!({}))], (mode, &BLOCK_ON), &ask);
        assert_eq!(did.unwrap()["asked"], 1);
        let verdict = list[0]["check"]["verdict"].as_str().unwrap().to_owned();
        assert_eq!(list[0]["severity"], "medium", "no severity is raised");
        (verdict, holds(&list[0]))
    };
    let nobody = ("nobody", "");
    let (yes, no, unsure) = (("confirmed", "medium"), ("refuted", ""), ("unclear", ""));
    let single = |side| one(SecondCheck::Single, [side, nobody, nobody]);
    assert_eq!(single(unsure), ("unclear".to_owned(), true));
    assert_eq!(
        single(("confirmed", "critical")),
        ("confirmed".to_owned(), true)
    );
    let council = |sides| one(SecondCheck::Council, sides);
    assert_eq!(council([yes, yes, nobody]), ("confirmed".to_owned(), true));
    assert_eq!(council([no, no, nobody]), ("refuted".to_owned(), false));
    assert_eq!(council([yes, no, yes]), ("contested".to_owned(), true));
    assert_eq!(council([yes, no, no]), ("refuted".to_owned(), false));
    assert_eq!(council([yes, no, unsure]), ("unclear".to_owned(), true));
    let severe = ("confirmed", "high");
    assert_eq!(council([yes, severe, yes]), ("contested".to_owned(), true));
}
