//! Whose yes a command takes: the person's, asked on a terminal, or with
//! `--yes` an agent's, given because the person asked for it. The flag is
//! said on the command line each time: no variable, no file and no tool's
//! argument stands for it. What [`persons_own`] names, an agent's yes never
//! covers.

use devflow_engine::config::{Config, SandboxChoice};
use devflow_engine::preset;
use devflow_engine::security::{target, Pins};
use devflow_engine::weakens::{self, Guarding};
use serde_json::Value;

use crate::consent::How;

/// Who says yes to a command's questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Yes {
    /// The person, on a terminal.
    Person,
    /// An agent, with `--yes`.
    Agent,
}

impl Yes {
    /// What the command's `--yes` says.
    pub fn of(flag: bool) -> Yes {
        if flag {
            Yes::Agent
        } else {
            Yes::Person
        }
    }

    /// How the yes is kept.
    pub fn how(self) -> How {
        match self {
            Yes::Person => How::Terminal,
            Yes::Agent => How::Agent,
        }
    }
}

/// The answer to `question`: the person's, on a terminal, or an agent's
/// yes, said where the person's would be. What is accepted is shown by the
/// caller first, and what is the person's own never gets here.
pub fn ask(yes: Yes, question: &str) -> Result<bool, String> {
    match yes {
        Yes::Person => crate::cli::confirmed(question),
        Yes::Agent => {
            println!("{question} yes (--yes, by an agent at the person's request)");
            Ok(true)
        }
    }
}

/// Why `--yes` does not cover `what`, with the command the person runs.
pub fn persons_own(what: &str, command: &str) -> String {
    format!("{what}: only the person decides it, with `{command}` on a terminal")
}

/// The settings [`weakens`] compares, whichever way they move.
const GUARDED: [&str; 17] = [
    "review.block_on",
    "review.reviewers",
    "review.scale",
    "review.verify",
    "review.check",
    "review.coverage",
    "review.knowledge",
    "review.impact",
    "stages.attack.run",
    "stages.attack.rounds",
    "stages.attack.feedback",
    "stages.attack.bypass",
    "stages.attack.control",
    "stages.attack.coverage",
    "stages.attack.test",
    "stages.attack.sandbox",
    "stages.attack.image",
];

/// Settings no gate reads.
const FREE: [&str; 3] = ["models", "stages.plan.publish", "stages.attack.concurrency"];

/// What a change of devflow.yaml from `before` to `after` takes from what
/// holds the work, or puts past an agent's yes, each in a line. A setting
/// neither known to guard nothing nor only added to is one of them: a new
/// field is the person's until it is said here not to be.
pub fn loosened(before: &Config, after: &Config) -> Vec<String> {
    let mut was = before.clone();
    // Filled in where nothing was set, how the exploits run loosens nothing.
    let (from, to) = (&mut was.stages.attack, &after.stages.attack);
    if from.image.is_none() {
        from.image.clone_from(&to.image);
    }
    let sandboxed = [SandboxChoice::Bwrap, SandboxChoice::Docker];
    if from.sandbox.is_none() && to.sandbox.is_some_and(|one| sandboxed.contains(&one)) {
        from.sandbox = to.sandbox;
    }
    let guarding = |config: &Config| Guarding::of(config, weakens::Texts::default());
    let mut said = weakens::weakens(&guarding(&was), &guarding(after));
    for change in preset::changes(Some(before), after) {
        let path = change.path.as_str();
        let compared = GUARDED
            .iter()
            .any(|one| path.strip_prefix(one).is_some_and(under));
        let free = FREE.contains(&path) || path.ends_with(".model");
        // The targets are asked on their own.
        let apart = path == "security.targets";
        // Pinning a team's layer, and the stack an attack starts.
        let theirs = path == "extends" || path == "security.stack";
        if theirs || !(compared || free || apart || added(&change.before, &change.after)) {
            said.push(format!(
                "{path} goes from {} to {}",
                change.before, change.after
            ));
        }
    }
    said
}

/// What follows a setting's path in one of its own fields'.
fn under(rest: &str) -> bool {
    rest.is_empty() || rest.starts_with('.')
}

/// Whether the change only adds: a list keeps all it had, a switch goes on.
fn added(before: &Value, after: &Value) -> bool {
    match (before, after) {
        (Value::Null, Value::Array(_)) => true,
        (Value::Array(was), Value::Array(is)) => was.iter().all(|one| is.contains(one)),
        (Value::Null | Value::Bool(false), Value::Bool(true)) => true,
        _ => false,
    }
}

/// Whether `url` leads only to this machine's loopback: by its address, or
/// by every address its name resolves to now.
pub fn loopback(url: &str, found: &Pins) -> bool {
    target(url).is_ok_and(|one| {
        !one.named
            || found.get(&one.origin()).is_some_and(|addresses| {
                !addresses.is_empty()
                    && addresses
                        .iter()
                        .all(|address| address.to_canonical().is_loopback())
            })
    })
}

#[cfg(test)]
#[path = "yes_tests.rs"]
mod tests;
