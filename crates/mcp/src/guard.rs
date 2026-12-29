//! A change cannot loosen its own review. What guards a work item's change
//! (review.block_on, its reviewers, review.scale and review.verify, when
//! the attack is due and how far it goes, the reviewers' overlays, the
//! rubrics and the threat model) is compared between the commit the item
//! began at and the checkout as it stands. A change that loosens nothing is
//! read as it stands; one that loosens any of it is reviewed, attacked and
//! gated on what its BASE says, and held at the gate until the person
//! confirms on a terminal, `devflow config confirm <item>`. Their yes is
//! kept outside the checkout, by the digest of the settings it was given
//! for: changed again, they are asked again.
//!
//! A review or an attack without an item is not read here: it runs on the
//! person's own checkout, which the range or pull request it reads cannot
//! change.

use std::path::Path;
use std::process::ExitCode;

use devflow_engine::config::Config;
use devflow_engine::weakens::{self, Guarding};
use devflow_engine::work::WorkItems;
use devflow_engine::{git, State};

use crate::consent::{Consent, How};
use crate::project::{self, Project};

/// What an item's change loosens of its own review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loosened {
    /// The commit the settings in force are read at.
    pub base: String,
    /// Each thing loosened, in a line.
    pub what: Vec<String>,
    /// The settings as the checkout has them, named for a confirmation.
    pub digest: String,
    /// Whether the person confirmed exactly these on a terminal.
    pub confirmed: bool,
    /// Guarding files past the caps on either side, which were not compared.
    pub left_out: usize,
}

/// The most things loosened said in one line; the rest are counted.
pub const MOST_SAID: usize = 5;

/// `what`, as one phrase: the first [`MOST_SAID`], then how many more.
pub fn said(what: &[String]) -> String {
    let mut shown: Vec<String> = what.iter().take(MOST_SAID).cloned().collect();
    if what.len() > MOST_SAID {
        shown.push(format!("and {} more", what.len() - MOST_SAID));
    }
    shown.join("; ")
}

impl Loosened {
    /// The gate's line while the person has not confirmed.
    pub fn hold(&self, item: &str) -> Option<String> {
        (!self.confirmed).then(|| {
            format!(
                "the change loosens devflow's review ({}): until it is confirmed the review, the attack and the gate read these settings as {} has them. The person confirms with `devflow config confirm {item}` on a terminal; no tool does it for them",
                said(&self.what),
                short(&self.base),
            )
        })
    }
}

impl Loosened {
    /// What a review's or an attack's answer says of it.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "base": self.base, "what": self.what, "confirmed": self.confirmed,
            "read_at": "base",
        })
    }
}

fn short(commit: &str) -> &str {
    &commit[..12.min(commit.len())]
}

/// The commit `item` is held to the settings of: where `start` found HEAD, else where HEAD
/// left the default branch. Never a base a tool was given.
pub fn base_of(project: &Project, item: &str) -> Option<String> {
    let root = project.root.as_path();
    let started = project.settings_start_of(item);
    started
        .and_then(|commit| git::commit_of(root, &commit).ok())
        .or_else(|| git::review_base(root, None).ok())
}

/// The configuration in force for `item`'s review, attack and gate, and
/// what its change loosens, when it loosens anything. With no devflow.yaml
/// at its BASE (devflow is being switched on), with one that did not read,
/// or where git cannot say, the checkout's stands and nothing is asked.
pub fn in_force(
    project: &Project,
    consent: &Consent,
    config: &Config,
    item: &str,
) -> (Config, Option<Loosened>) {
    match loosened(project, consent, config, item) {
        Some((held, loosened)) => (held, Some(loosened)),
        None => (config.clone(), None),
    }
}

fn loosened(
    project: &Project,
    consent: &Consent,
    config: &Config,
    item: &str,
) -> Option<(Config, Loosened)> {
    let root = project.root.as_path();
    let base = base_of(project, item)?;
    let file = devflow_engine::folder::file(root);
    // One question to git when nothing that guards the change moved.
    let mut watched = vec![file.clone()];
    watched.extend(weakens::places(root));
    // Named by the command as the checkout has it: where the base's names
    // others, devflow.yaml itself differs.
    watched.extend(weakens::named_by_test(config));
    if !git::differs_from(root, &base, &watched).ok()? {
        return None;
    }
    let text = git::text_at(root, &base, &file, devflow_engine::folder::MOST_BYTES).ok()??;
    let before = devflow_engine::layers::layered(root, &text, &project::home())
        .ok()?
        .config;
    let (base_texts, head_texts) = (weakens::at(root, &base).ok()?, weakens::here(root));
    let left_out = base_texts.left_out + head_texts.left_out;
    let mut held = weakens::held_to(config, &before, &base_texts, &head_texts);
    let (mut was, mut is) = (
        Guarding::of(&before, base_texts),
        Guarding::of(config, head_texts),
    );
    for path in weakens::named_by_test(&before) {
        let most = devflow_engine::folder::MOST_BYTES;
        if let Ok(Some(text)) = git::text_at(root, &base, &path, most) {
            if let Ok(now) = std::fs::read(root.join(&path)) {
                let now = String::from_utf8_lossy(&now).into_owned();
                is.runner.insert(path.clone(), now);
            }
            was.runner.insert(path, text);
        }
    }
    if config.stages.attack.test != before.stages.attack.test {
        // What the item's own command names is confirmed with it.
        for path in weakens::named_by_test(config) {
            if let Ok(now) = std::fs::read(root.join(&path)) {
                let now = String::from_utf8_lossy(&now).into_owned();
                is.runner.insert(path, now);
            }
        }
    }
    let what = weakens::weakens(&was, &is);
    if what.is_empty() {
        return None;
    }
    let digest = is.digest_since(&was);
    let confirmed = consent.loosening_confirmed(root, item, &digest);
    if confirmed {
        // How the exploits run is taken as confirmed: a command put right
        // in the item is the one its holes are proven with.
        let (from, to) = (&config.stages.attack, &mut held.stages.attack);
        to.test = from.test.clone();
        to.sandbox = from.sandbox;
        to.image = from.image.clone();
    }
    Some((
        held,
        Loosened {
            base,
            what,
            digest,
            confirmed,
            left_out,
        },
    ))
}

/// Who confirms, as git names them here: for the record only.
pub(crate) fn who(root: &Path) -> String {
    devflow_engine::env::command("git")
        .arg("-C")
        .arg(root)
        .args(["config", "user.name"])
        .output()
        .ok()
        .filter(|said| said.status.success())
        .map(|said| String::from_utf8_lossy(&said.stdout).trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unnamed".to_owned())
}

/// `devflow config confirm <item>`: what the item's change loosens, shown,
/// and kept as confirmed after the person's yes on a terminal.
pub fn confirming(root: &Path, item: &str, consent: &Consent) -> ExitCode {
    let failed = |why: &str| {
        eprintln!("devflow: {why}");
        ExitCode::FAILURE
    };
    if !devflow_engine::work::plain_id(item) {
        return failed("a work item is named by its id");
    }
    let project = Project::at(root);
    let State::Valid(_, config) = project.read() else {
        return failed("devflow.yaml does not read: `devflow status` says why");
    };
    if !matches!(project.items().get(item), Ok(Some(_))) {
        return failed(&format!("there is no work item `{item}` here"));
    }
    let (_, loosened) = in_force(&project, consent, &config, item);
    let Some(loosened) = loosened else {
        println!("The change of `{item}` loosens nothing of devflow's review: nothing to confirm.");
        return ExitCode::SUCCESS;
    };
    if loosened.confirmed {
        println!("Already confirmed for these settings; changed again, they are asked again.");
        return ExitCode::SUCCESS;
    }
    println!(
        "The change of `{item}` loosens devflow's own review, compared with {}:\n",
        short(&loosened.base)
    );
    for one in &loosened.what {
        println!("  - {one}");
    }
    if loosened.left_out > 0 {
        println!(
            "\n  {} guarding files past devflow's caps were not compared.",
            loosened.left_out
        );
    }
    println!(
        "\nThis item is still reviewed, attacked and gated on the settings of {}; the new ones apply from the next item, but for how the exploits run (stages.attack.test, sandbox and image), which applies once confirmed.",
        short(&loosened.base)
    );
    match crate::cli::confirmed("Let this change loosen the review?") {
        Ok(true) => {
            let kept = consent
                .confirm_loosening(&project.root, item, &loosened.digest)
                .and_then(|()| {
                    consent.record(
                        &project.root,
                        &format!(
                            "{item}'s change may loosen the review ({}), by {}",
                            said(&loosened.what),
                            who(&project.root)
                        ),
                        How::Terminal,
                        "config confirm",
                        std::time::SystemTime::now(),
                    )
                });
            match kept {
                Ok(()) => {
                    println!("Confirmed for these settings; changed again, they are asked again.");
                    ExitCode::SUCCESS
                }
                Err(why) => failed(&why),
            }
        }
        Ok(false) => {
            println!("Not confirmed: the gate keeps holding `{item}`.");
            ExitCode::SUCCESS
        }
        Err(why) => failed(&why),
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
