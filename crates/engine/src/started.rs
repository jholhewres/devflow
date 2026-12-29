//! Where a card's work began in a checkout: `HEAD` when the card was started,
//! kept beside its runs.
//!
//! A card worked in the project's own folder has no base of its own, and a
//! review without one diffed from where `HEAD` left the default branch — a
//! hundred commits that were never the card's. The first start is the one
//! kept: starting again does not move where the work began.

use std::path::Path;

use serde_json::{json, Value};

use crate::runs::Runs;

/// The file, beside the card's runs.
pub const STARTED: &str = "start.json";

/// Keeps `head` as where `card` began, unless a start is kept.
pub fn keep_start(runs: &Runs, card: &str, head: &str) -> Result<(), String> {
    let path = runs.file_in(card, None, STARTED)?;
    if path.exists() {
        return Ok(());
    }
    let text =
        serde_json::to_string_pretty(&json!({ "head": head })).map_err(|err| err.to_string())?;
    std::fs::write(&path, text).map_err(|err| format!("{}: {err}", path.display()))
}

/// Keeps `head` as where `card` began in `home`, the copies outside the
/// checkout, unless a start is kept there.
pub fn keep_copy(home: &Path, card: &str, head: &str) -> Result<(), String> {
    if copy_of(home, card).is_some() || !crate::runs::plain_card(card) {
        return Ok(());
    }
    crate::setup::folders(home, card)?;
    let at = crate::fsguard::resolve(home, card).map_err(|err| err.to_string())?;
    let text = json!({ "head": head }).to_string();
    crate::fsguard::replace(&at, STARTED, text.as_bytes()).map_err(|err| err.to_string())
}

/// The commit `card` began at, as its copy in `home` says.
pub fn copy_of(home: &Path, card: &str) -> Option<String> {
    if !crate::runs::plain_card(card) {
        return None;
    }
    head_in(&crate::fsguard::resolve(home, &format!("{card}/{STARTED}")).ok()?)
}

/// Where `card` began in the repository at `root`: the checkout's word and
/// its copy's, the earlier when they differ, so a start moved forward or
/// taken away in the checkout hides nothing. A copy of a commit the
/// repository does not have is of another one.
pub fn began(root: &Path, runs: &Runs, home: Option<&Path>, card: &str) -> Option<String> {
    match (start_of(runs, card), kept_outside(root, home, card)) {
        (Some(own), Some(copy)) if crate::git::is_ancestor(root, &own, &copy) => Some(own),
        (_, Some(copy)) => Some(copy),
        (own, None) => own,
    }
}

/// The commit `card` began at as its copy in `home` says, where the
/// repository at `root` has it.
pub fn kept_outside(root: &Path, home: Option<&Path>, card: &str) -> Option<String> {
    copy_of(home?, card).filter(|copy| crate::git::commit_of(root, copy).is_ok())
}

/// The commit `card` began at, when one was kept.
pub fn start_of(runs: &Runs, card: &str) -> Option<String> {
    head_in(&runs.found(card, None, STARTED)?)
}

fn head_in(path: &Path) -> Option<String> {
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    kept["head"]
        .as_str()
        .filter(|head| !head.is_empty() && head.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
}

#[cfg(test)]
#[path = "started_tests.rs"]
mod tests;
