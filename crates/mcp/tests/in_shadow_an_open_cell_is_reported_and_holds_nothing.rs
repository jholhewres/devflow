//! With coverage in `shadow`, the default, the gate says what it would hold
//! in `would_hold` and passes; with it `off`, it says nothing.

mod common;

use common::item::{started, yaml, ITEM};
use serde_json::{json, Value};

const FIND: &str =
    "def find(cursor, id):\n    cursor.execute(\"SELECT * FROM t WHERE id = \" + id)\n";

fn gate(review: &str) -> Value {
    let mut project = started(&[(".devflow/devflow.yaml", &yaml(review))]);
    project.changed(&[("find.py", FIND)]);
    project.evidence();
    project.reviewed(json!([]));
    project.mcp.call("gate", json!({ "item": ITEM }))
}

#[cfg(unix)]
#[test]
fn in_shadow_an_open_cell_is_reported_and_holds_nothing() {
    let shadow = gate("  block_on: [critical, high]\n");
    assert_eq!(shadow["result"], "passed", "{shadow}");
    assert!(
        shadow["would_hold"][0]
            .as_str()
            .is_some_and(|said| said.contains("`find.py@1` sqli")),
        "{shadow}"
    );
    let off = gate("  coverage: off\n");
    assert_eq!(off["result"], "passed", "{off}");
    assert!(off.get("would_hold").is_none(), "{off}");
}
