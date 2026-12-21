//! Severity floors: a hole of some classes, once an exploit shows it, is
//! never rated below what that class can do. A floor applies only to a
//! hypothesis the sandbox confirmed or a finding whose exploit a run
//! confirmed, after the ceilings, and only ever raises.

use serde_json::{json, Value};

use crate::config::Severity;

/// The least each class is, by devflow's name for its family
/// ([`crate::attack_report::family`]).
pub const FLOORS: [(&str, Severity); 12] = [
    ("command-injection", Severity::Critical),
    ("ssti", Severity::Critical),
    ("authn", Severity::Critical),
    ("sqli", Severity::High),
    ("nosqli", Severity::High),
    ("traversal", Severity::High),
    ("ssrf", Severity::High),
    ("xxe", Severity::High),
    ("authz", Severity::High),
    ("mass-assignment", Severity::High),
    ("upload", Severity::High),
    ("deserialization", Severity::High),
];

/// The floor of a class, said in any of the words devflow reads it by.
pub fn floor_for(class: &str) -> Option<Severity> {
    if class.trim().is_empty() {
        return None;
    }
    let family = crate::attack_report::family(class);
    FLOORS
        .iter()
        .find(|(name, _)| *name == family)
        .map(|(_, floor)| *floor)
}

/// `one` (a hypothesis or a finding, with its `class` and `severity`)
/// raised to its class's floor, keeping what was said and why in `raised`.
/// Only call it on one an exploit showed.
pub fn floored(one: &mut Value) {
    let class = one["class"].as_str().unwrap_or_default().to_owned();
    let Some(floor) = floor_for(&class) else {
        return;
    };
    let Some(said) = crate::findings::severity_of(one["severity"].as_str().unwrap_or_default())
    else {
        return;
    };
    // Worst first: a severity below the floor ranks after it.
    if said > floor {
        one["severity"] = json!(floor.word());
        one["raised"] = json!({
            "from": said.word(),
            "why": format!("raised to {}: {} floor", floor.word(), crate::attack_report::family(&class)),
        });
    }
}

#[cfg(test)]
#[path = "severity_tests.rs"]
mod tests;
