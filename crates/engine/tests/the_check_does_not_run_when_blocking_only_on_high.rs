//! Where only `critical` and `high` block, or with `review.check: off`, no
//! second check is asked.

use devflow_engine::check::{checked, Case};
use devflow_engine::config::{SecondCheck, Severity, Verify};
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

fn never(_: &str, _: &str) -> Result<String, String> {
    panic!("nobody is asked")
}

#[test]
fn the_check_does_not_run_when_blocking_only_on_high() {
    let list = vec![finding(json!({ "severity": "high" }))];
    let high = [Severity::Critical, Severity::High];
    for how in [
        (SecondCheck::Single, &high[..]),
        (SecondCheck::Council, &high[..]),
        (SecondCheck::Off, &BLOCK_ON[..]),
    ] {
        let (after, did) = after(list.clone(), how, &never);
        assert_eq!((after, did), (list.clone(), None));
    }
}
