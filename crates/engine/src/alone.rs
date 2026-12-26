//! A control run alone, by its name. An exploit's red run may be of its whole
//! file, but its control shares that file: run whole, the exploit's own
//! failure would read as the control's. Pure.

use crate::canary::Runner;
use crate::sandbox::{Outcome, Ran, EXPLOIT_TEST};

/// The exploit's file, as a command says it.
const FILE: &str = "\"$DEVFLOW_EXPLOIT\"";

/// `command` narrowed to the test `name`, and the name as its runner's filter
/// takes it. Both as they were when the command picks the test itself, or
/// runs something devflow has no filter for.
pub(crate) fn of(command: &str, name: &str) -> (String, String) {
    let whole = || (command.to_owned(), name.to_owned());
    if command.contains(EXPLOIT_TEST) || command.matches(FILE).count() != 1 {
        return whole();
    }
    let last = name.rsplit("::").next().unwrap_or(name).trim();
    let (flag, filter) = match Runner::of(command) {
        // Both match the pattern on the describes' names and the test's.
        Some(Runner::Jest | Runner::Vitest) => {
            let parts: Vec<String> = name.split(" › ").map(escaped).collect();
            ("-t", format!("{}$", parts.join(" ")))
        }
        Some(Runner::Phpunit) => ("--filter", format!("{}( |$)", escaped(last))),
        Some(Runner::Pest) => ("--filter", escaped(name)),
        Some(Runner::Pytest) => {
            let function = last.split('[').next().unwrap_or(last);
            if !function.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return whole();
            }
            ("-k", function.to_owned())
        }
        _ => return whole(),
    };
    let narrowed = format!("{FILE} {flag} \"${EXPLOIT_TEST}\"");
    (command.replacen(FILE, &narrowed, 1), filter)
}

/// Whether a green run of `command` skipped every test: Jest and Vitest end
/// well when a name matches none.
pub(crate) fn skipped_all(command: &str, ran: &Ran) -> bool {
    ran.outcome == Outcome::Green
        && matches!(Runner::of(command), Some(Runner::Jest | Runner::Vitest))
        && ran.tail.contains(" skipped")
        && !ran.tail.contains(" passed")
}

/// `text` as a pattern that matches it and nothing else.
fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if "\\^$.|?*+()[]{}/".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
#[path = "alone_tests.rs"]
mod tests;
