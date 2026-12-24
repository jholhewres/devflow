//! With `stages.attack.defender: on`, a hole this machine's sandbox confirmed
//! beside its control is given to the defender, whose patch is on the report;
//! off, nobody is asked. Run where this machine has a sandbox.

mod common;
mod control;

use control::{answered, red_with_control, sandboxed, tried, SENSITIVE};
use serde_json::json;

#[cfg(unix)]
#[test]
fn a_hole_the_sandbox_confirmed_reaches_the_defender() {
    let Some(off) = sandboxed("") else {
        return;
    };
    let on = sandboxed(", defender: on").expect("the same sandbox");
    let code = red_with_control("h1", "h1-owner", 0);
    let patch = format!(
        "--- a/{SENSITIVE}\n+++ b/{SENSITIVE}\n@@ -1 +1 @@\n-fn a() {{}}\n+fn a() {{ verify(); }}\n"
    );
    let answer = json!({ "version": 1, "hypotheses": [tried("h1", &code, Some("h1-owner"))],
        "patches": [{ "for": "h1", "patch": patch, "why": "the token is verified" }] });

    let report = answered(answer.clone(), &on);
    let one = &report["hypotheses"][0];
    assert_eq!(one["status"], "confirmed", "{one:#}");
    assert_eq!(one["defense"]["patch"], "defense/h1.patch", "{one:#}");
    let turn = &report["attackers"][0]["defender"];
    assert_eq!(
        (&turn["asked"], &turn["patches"]),
        (&json!(1), &json!(1)),
        "{turn:#}"
    );
    assert!(report["profile"]["defender_ms"].is_u64());

    let report = answered(answer, &off);
    assert!(report["hypotheses"][0]["defense"].is_null());
    assert!(report["attackers"][0]["defender"].is_null());
}
