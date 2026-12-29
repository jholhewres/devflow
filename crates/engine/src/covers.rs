//! What of an item's change its attacks covered. An attack reads the change
//! from a commit to a commit; together the item's attacks must read all of
//! it: one from where the item began, and one of each change since. What is
//! compared is content, never the clock or the history, so a commit amended
//! or rebased asks only for what it changed. An attack that starts past the
//! item's beginning counts only when it starts where a covered one ended,
//! and only as its copy outside the checkout has it ([`crate::lineage`]).

use crate::paths::Real;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::attack::{MOST_REPORT, REPORT};
use crate::config::Severity;
use crate::git;
use crate::runs::{self, Runs};

/// The most runs of an item read from each place.
const MOST_READ: usize = 32;

/// The item whose attacks are read.
#[derive(Clone, Copy)]
pub struct Item<'a> {
    pub root: &'a Path,
    pub runs: &'a Runs,
    /// The runs' copies outside the checkout, when they can be read.
    pub lineage: Option<&'a Runs>,
    pub card: &'a str,
    /// Where the item's change begins, and HEAD.
    pub base: &'a str,
    pub head: &'a str,
}

/// An attack whose end is covered back to where the item began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    pub run: String,
    pub head: String,
}

/// How the item's change stands against its attacks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Covered {
    /// The newest covered attack; `None` when the whole change is left.
    pub last: Option<Reached>,
    /// The files whose code no attack read as it stands, committed first.
    pub files: Vec<String>,
    /// Of `files`, those with changes in no commit.
    pub loose: Vec<String>,
    /// The untracked files written since the newest covered attack.
    pub untracked: Vec<String>,
    /// The commits a proof ran at whose code is not HEAD's any more.
    pub stale: Vec<String>,
    /// Holes an earlier attack proved shut, not proven for the code as it
    /// stands and not in the newest report.
    pub reopened: Vec<Reopened>,
    /// The copies outside the checkout cannot be read, so no attack counts.
    pub unkept: bool,
}

/// A hole only an earlier attack's proof shuts, and that proof no longer
/// does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reopened {
    pub run: String,
    pub title: String,
    pub severity: Option<Severity>,
}

struct Kept {
    run: String,
    report: Value,
    /// Read from outside the checkout.
    trusted: bool,
    /// The rounds it counts: the most its report or its copy says.
    rounds: usize,
}

/// The round a person decided to go on from: the run, and the rounds it
/// counted then.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Decided {
    pub run: String,
    pub rounds: usize,
}

/// The item's rounds in a row that ended with a hole open at `block_on`,
/// since a clean attack or the person's decision, and what a decision now
/// would be kept as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rounds {
    pub count: usize,
    pub now: Option<Decided>,
}

struct Link {
    run: String,
    head: String,
    /// Where the item began when the whole of it was attacked.
    began: String,
    loose: Option<String>,
}

fn word<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn text_in(runs: &Runs, card: &str, run: &str) -> Option<String> {
    let at = runs.found(card, Some(run), REPORT)?;
    let raw = crate::fsguard::read_within(std::fs::File::open(at).ok()?, MOST_REPORT)
        .ok()
        .flatten()?;
    String::from_utf8(raw).ok()
}

/// A run's report as the copies outside the checkout have it: never one of
/// the checkout's folders, which [`Runs::found`] looks in too.
fn copy_of(copies: &Runs, card: &str, run: &str) -> Option<String> {
    let at = crate::fsguard::resolve(&copies.home, &format!("{card}/{run}/{REPORT}")).ok()?;
    let raw = crate::fsguard::read_within(std::fs::File::open(at).ok()?, MOST_REPORT)
        .ok()
        .flatten()?;
    String::from_utf8(raw).ok()
}

fn names(runs: &Runs, card: &str) -> Vec<String> {
    if !runs::plain_card(card) {
        return Vec::new();
    }
    let home = crate::fsguard::resolve(&runs.home, card).ok();
    let older = crate::fsguard::resolve(&runs.checkout, &format!("{}/{card}", runs::RUNS)).ok();
    [home, older]
        .into_iter()
        .flatten()
        .flat_map(|folder| runs::newest_all_with(&folder, REPORT, MOST_READ))
        .collect()
}

fn real(path: &Path) -> PathBuf {
    path.real().unwrap_or_else(|_| path.to_path_buf())
}

/// The copy's word, with each hole confirmed only in the checkout beside it,
/// never in its place: what either was changed to say lets no hole go.
fn strictest(own: &Value, mut copy: Value) -> Value {
    let confirmed = |one: &Value| one["status"] == "confirmed";
    let own = own["hypotheses"].as_array().into_iter().flatten();
    if let Some(kept) = copy["hypotheses"].as_array_mut() {
        for hole in own.filter(|one| confirmed(one)) {
            if !kept
                .iter()
                .any(|one| confirmed(one) && one["id"] == hole["id"])
            {
                kept.push(hole.clone());
            }
        }
    }
    copy
}

/// The item's attacks, oldest first. A run with no copy outside the checkout
/// is not told from one written there by hand, so it is none.
fn kept(item: &Item) -> Vec<Kept> {
    let mut found = beside(item);
    found.retain(|one| one.trusted);
    found
}

/// The newest run beside the item that holds a report and has no copy
/// outside the checkout.
pub fn uncopied(runs: &Runs, lineage: Option<&Runs>, card: &str) -> Option<String> {
    beside(&of(runs, lineage, card))
        .into_iter()
        .rev()
        .find(|one| !one.trusted)
        .map(|one| one.run)
}

/// Every report kept for the item, with a copy or not, oldest first.
fn beside(item: &Item) -> Vec<Kept> {
    let outside = !real(&item.runs.home).starts_with(real(item.root));
    let mut all: Vec<String> = names(item.runs, item.card);
    all.extend(
        item.lineage
            .map(|copies| names(copies, item.card))
            .unwrap_or_default(),
    );
    all.sort_by(|a, b| runs::order_of(a).cmp(&runs::order_of(b)));
    all.dedup();
    all.into_iter()
        .filter_map(|run| {
            let own = text_in(item.runs, item.card, &run);
            let copy = item
                .lineage
                .and_then(|copies| copy_of(copies, item.card, &run));
            let read = |text: Option<String>| -> Option<Value> {
                serde_json::from_str(&text?).ok().filter(Value::is_object)
            };
            let (own, copy) = (read(own), read(copy));
            let counted = |report: &Option<Value>| {
                report
                    .as_ref()
                    .and_then(|report| report["round"]["blocked_at"].as_array())
                    .map_or(0, Vec::len)
            };
            Some(Kept {
                rounds: counted(&own).max(counted(&copy)),
                trusted: outside || copy.is_some(),
                run,
                report: match (own, copy) {
                    (Some(own), Some(copy)) => strictest(&own, copy),
                    (own, copy) => copy.or(own)?,
                },
            })
        })
        .collect()
}

/// The newest attack of the item, where it is kept.
pub fn newest(runs: &Runs, lineage: Option<&Runs>, card: &str) -> Option<(String, Value)> {
    all(runs, lineage, card).pop()
}

/// The item's attacks, where each is kept, oldest first.
pub fn all(runs: &Runs, lineage: Option<&Runs>, card: &str) -> Vec<(String, Value)> {
    kept(&of(runs, lineage, card))
        .into_iter()
        .map(|one| (one.run, one.report))
        .collect()
}

/// The item, for what asks git nothing.
fn of<'a>(runs: &'a Runs, lineage: Option<&'a Runs>, card: &'a str) -> Item<'a> {
    Item {
        root: &runs.checkout,
        runs,
        lineage,
        card,
        base: "",
        head: "",
    }
}

/// The attacks that reach back to where the item began, oldest first.
fn links(item: &Item, kept: &[Kept]) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    for one in kept {
        let (base, head) = (word(&one.report, "base"), word(&one.report, "head"));
        let named = git::commit_of(item.root, base).is_ok_and(|at| at == base)
            && git::commit_of(item.root, head).is_ok_and(|at| at == head);
        if !named
            || !one.trusted
            || crate::attack::unanswered(&one.report)
            || crate::attack::followed_up(&one.report)
        {
            continue;
        }
        let whole = base == item.base || git::is_ancestor(item.root, base, item.base);
        let began = if whole {
            Some(base.to_owned())
        } else {
            links
                .iter()
                .rev()
                .find(|link| link.head == base)
                .map(|link| link.began.clone())
        };
        if let Some(began) = began {
            links.push(Link {
                run: one.run.clone(),
                head: head.to_owned(),
                began,
                loose: one.report["covers"]["loose"].as_str().map(str::to_owned),
            });
        }
    }
    links
}

/// The item's rounds in a row ([`Rounds`]). What the checkout says can only
/// add to them: a clean attack ends them only as its copy outside has it.
pub fn rounds(item: &Item, decided: Option<&Decided>) -> Rounds {
    let kept = beside(item);
    let reached: Vec<String> = links(item, &kept)
        .into_iter()
        .map(|link| link.run)
        .collect();
    let mut count = 0;
    for one in kept.iter().rev() {
        if let Some(decided) = decided {
            if one.run == decided.run {
                count += one.rounds.saturating_sub(decided.rounds);
                break;
            }
            if runs::order_of(&one.run) < runs::order_of(&decided.run) {
                break;
            }
        }
        count += one.rounds;
        let clean = one.rounds == 0
            && one.trusted
            && one.report["verdict"] == "approve"
            && crate::attack::answered_whole(&one.report)
            && reached.contains(&one.run);
        if clean {
            break;
        }
    }
    Rounds {
        count,
        now: kept
            .iter()
            .rev()
            .find(|one| one.rounds > 0)
            .map(|one| Decided {
                run: one.run.clone(),
                rounds: one.rounds,
            }),
    }
}

/// The tracked files with changes in no commit, devflow's own records aside.
pub fn loose(root: &Path) -> Result<Vec<String>, git::GitError> {
    git::code_since(root, "HEAD", None)
}

/// A print of what `files` hold in the checkout; empty for none.
pub fn print_of(root: &Path, files: &[String]) -> String {
    if files.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    for file in files {
        let at = root.join(file);
        let meta = std::fs::symlink_metadata(&at);
        if meta.as_ref().is_ok_and(runs_as_program) {
            hasher.update(b"executable");
        }
        let held = match meta {
            Ok(meta) if meta.is_symlink() => std::fs::read_link(&at)
                .map(|to| format!("link {}", to.display()).into_bytes())
                .ok(),
            Ok(_) => std::fs::read(&at).ok(),
            Err(_) => None,
        };
        hasher.update((file.len() as u64).to_le_bytes());
        hasher.update(file.as_bytes());
        match held {
            Some(bytes) => {
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            None => hasher.update(u64::MAX.to_le_bytes()),
        }
    }
    format!("sha256:{:x}", hasher.finalize())
}

#[cfg(unix)]
fn runs_as_program(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.is_file() && meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn runs_as_program(_: &std::fs::Metadata) -> bool {
    false
}

/// Whether the checkout still holds exactly what `link` read: the commit it
/// ended at with the uncommitted code it said it read, committed since or
/// not. What was committed since is in the checkout too, or HEAD holds code
/// it did not read. What a submodule holds is never told, so one with changes is not.
fn as_read(item: &Item, link: &Link) -> Result<bool, git::GitError> {
    let Some(print) = link.loose.as_ref().filter(|print| !print.is_empty()) else {
        return Ok(false);
    };
    let now = git::code_since(item.root, &link.head, None)?;
    if now.iter().any(|file| item.root.join(file).is_dir()) || *print != print_of(item.root, &now) {
        return Ok(false);
    }
    for file in git::code_since(item.root, &link.head, Some(item.head))? {
        if !git::holds_as_at(item.root, item.head, &file)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `file` was written after `run` began.
fn written_since(root: &Path, file: &str, run: &str) -> bool {
    let began = runs::seconds_of(run).map(|at| UNIX_EPOCH + Duration::from_secs(at + 1));
    let written = std::fs::symlink_metadata(root.join(file)).and_then(|meta| meta.modified());
    match (began, written) {
        (Some(began), Ok(written)) => written >= began,
        // One that is gone cannot say when.
        _ => true,
    }
}

/// The files whose code changed from `link` to HEAD. A file that holds what
/// the item's base does, and that the item had not changed when `link` read
/// it, came with the base and is no change of the item's.
fn since(item: &Item, link: &Link, own: &BTreeSet<String>) -> Result<Vec<String>, git::GitError> {
    let mut changed = git::code_since(item.root, &link.head, Some(item.head))?;
    if changed.iter().any(|file| !own.contains(file)) {
        let had: BTreeSet<String> = git::code_since(item.root, &link.began, Some(&link.head))?
            .into_iter()
            .collect();
        changed.retain(|file| own.contains(file) || had.contains(file));
    }
    Ok(changed)
}

/// How `item` stands: what its attacks read, and what is left.
pub fn read(item: &Item, proofs: &[String]) -> Result<Covered, git::GitError> {
    let kept = kept(item);
    let links = links(item, &kept);
    let own: BTreeSet<String> = git::code_since(item.root, item.base, Some(item.head))?
        .into_iter()
        .collect();
    let dirty = loose(item.root)?;
    let mut found = Covered::default();
    match links.last() {
        Some(link) => {
            let same = if as_read(item, link)? {
                true
            } else {
                found.files = since(item, link, &own)?;
                match &link.loose {
                    Some(_) => dirty.is_empty(),
                    // An attack kept before it said so is read by the clock.
                    None => {
                        found.files.is_empty()
                            && !dirty
                                .iter()
                                .any(|file| written_since(item.root, file, &link.run))
                    }
                }
            };
            if !same {
                found.loose = dirty;
            }
            found.untracked = git::untracked(item.root)?
                .into_iter()
                .filter(|file| !git::is_record(file) && !proofs.contains(file))
                .filter(|file| written_since(item.root, file, &link.run))
                .collect();
            found.last = Some(Reached {
                run: link.run.clone(),
                head: link.head.clone(),
            });
        }
        None => {
            found.files = own.into_iter().collect();
            found.loose = dirty;
        }
    }
    for file in &found.loose {
        if !found.files.contains(file) {
            found.files.push(file.clone());
        }
    }
    let outside = !real(&item.runs.home).starts_with(real(item.root));
    found.unkept = !outside && item.lineage.is_none();
    proven(item, &kept, &mut found);
    Ok(found)
}

/// The proofs that no longer speak for HEAD, and the holes only they shut.
fn proven(item: &Item, kept: &[Kept], found: &mut Covered) {
    let Some(newest) = kept.last() else {
        return;
    };
    let holes = |report: &Value| -> Vec<Value> {
        report["hypotheses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|one| one["proof"].is_object())
            .cloned()
            .collect()
    };
    let mut asked: Vec<(String, bool)> = Vec::new();
    let mut moved = |commit: &str| -> bool {
        if let Some((_, was)) = asked.iter().find(|(at, _)| at == commit) {
            return *was;
        }
        let is = commit != item.head
            && git::code_since(item.root, commit, Some(item.head))
                .map_or(true, |files| !files.is_empty());
        asked.push((commit.to_owned(), is));
        is
    };
    for one in holes(&newest.report) {
        let commit = word(&one["proof"]["head"], "commit");
        if moved(commit) && !found.stale.iter().any(|at| at == commit) {
            found.stale.push(commit.to_owned());
        }
    }
    // The newest attack ran every open hole again but those proven at its
    // very HEAD: they are its word only while the code is the same. So is a
    // proof an earlier run was given after it.
    let at = word(&newest.report, "head").to_owned();
    let stamp = runs::order_of(&newest.run).map(|(stamp, _)| stamp.to_owned());
    let named = |one: &Value| {
        newest.report["hypotheses"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|now| crate::attack::same_hypothesis(now, one))
    };
    // Of a hole more than one run holds, its last proof is the one said.
    let mut last: Vec<(Reopened, Value)> = Vec::new();
    for kept in &kept[..kept.len() - 1] {
        for one in holes(&kept.report) {
            let proof = &one["proof"];
            let after = stamp
                .as_deref()
                .is_some_and(|stamp| word(proof, "ran_at") >= stamp);
            if (word(&proof["head"], "commit") != at && !after)
                || named(&one)
                || !crate::attack::holds_by_proof(&one)
            {
                continue;
            }
            let hole = Reopened {
                run: kept.run.clone(),
                title: word(&one, "title").to_owned(),
                severity: crate::attack::held_severity(&one),
            };
            match last
                .iter_mut()
                .find(|(_, had)| crate::attack::same_hypothesis(had, &one))
            {
                Some(had) if word(proof, "ran_at") >= word(&had.1["proof"], "ran_at") => {
                    *had = (hole, one.clone());
                }
                Some(_) => {}
                None => last.push((hole, one.clone())),
            }
        }
    }
    found.reopened = last
        .into_iter()
        .filter(|(_, one)| {
            let head = &one["proof"]["head"];
            moved(word(head, "commit")) || word(head, "result") != "green"
        })
        .map(|(hole, _)| hole)
        .collect();
}

#[cfg(test)]
#[path = "covers_tests.rs"]
mod tests;
