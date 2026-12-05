//! An item's attacks, kept where its next attack reads them when its runs'
//! home is in the checkout (devflow as its own host): a copy of each run's
//! report and exploits in the project's cache. A report the repository
//! carries never decides what is refuted ([`crate::attack::earlier_report`]),
//! so only this copy is read back; the gate still reads the run beside the
//! item.

use std::path::{Path, PathBuf};

use crate::runs::Runs;

/// The lineage's folder in the project's cache.
pub const LINEAGE: &str = "attacks";

/// The most runs of one item the lineage keeps: more than an attack reads.
const MOST_RUNS: usize = 16;

/// The most exploit files one run's copy holds, and how deep under its
/// `exploits/` they may lie: an exploit, its earlier tries and a bypass's.
const MOST_FILES: usize = 256;
const MOST_DEPTH: usize = 4;

/// The most a run's report may weigh, as an attack reads it back.
const MOST_REPORT: u64 = 4 * 1024 * 1024;

/// The lineage under `cache`, made when missing; refused when it resolves
/// inside the checkout, before anything is made there.
pub fn home(cache: &Path, checkout: &Path) -> Result<PathBuf, String> {
    crate::vault::outside_as(&cache.join(LINEAGE), checkout, "the attacks' lineage")
}

/// The runs kept in the lineage at `home`, as an attack reads them.
pub fn runs(home: PathBuf, checkout: &Path) -> Runs {
    crate::vault::runs(home, checkout)
}

/// Run `folder` of `card` copied into `<home>/<card>/<run>/`: its report and
/// the files under its `exploits/` as they stand, each read within its
/// ceiling and written through no link, the report last so a copy cut short
/// is never read. Kept again after each rewrite of the report (the session's
/// runs, a proof), the copy is the run's; past [`MOST_RUNS`] the oldest go.
pub fn kept(home: &Path, card: &str, folder: &Path) -> Result<PathBuf, String> {
    copied(home, card, folder, true)
}

/// [`kept`], an exploit the copy holds written over only when `over`.
fn copied(home: &Path, card: &str, folder: &Path, over: bool) -> Result<PathBuf, String> {
    let run = run_of(card, folder)?;
    let report = text_of(folder, crate::attack::REPORT, MOST_REPORT)
        .ok_or_else(|| format!("{} has no {}", folder.display(), crate::attack::REPORT))?;
    let mut exploits = Vec::new();
    exploits_in(folder, crate::attack::EXPLOITS, 0, &mut exploits);
    for (file, code) in &exploits {
        let at = format!("{card}/{run}/{file}");
        if over || crate::fsguard::resolve(home, &at).is_err() {
            crate::attack::put(home, &at, code)?;
        }
    }
    // Renamed into place, so an attack reading it meanwhile sees the old
    // copy or the new one, never half.
    crate::setup::folders(home, &format!("{card}/{run}"))?;
    let at =
        crate::fsguard::resolve(home, &format!("{card}/{run}")).map_err(|err| err.to_string())?;
    crate::fsguard::replace(&at, crate::attack::REPORT, report.as_bytes())
        .map_err(|err| format!("{}: {err}", at.display()))?;
    let item = crate::fsguard::resolve(home, card).map_err(|err| err.to_string())?;
    crate::runs::prune(&item, MOST_RUNS);
    Ok(item.join(run))
}

/// Whether the lineage holds run `folder` of `card` as the run stands: kept
/// by an attack of the item, its report there the run's own byte for byte.
/// Asked before the run is kept again ([`kept_again`]): a run found only in
/// the checkout, or one whose report changed there since, never enters it.
pub fn held(home: &Path, card: &str, folder: &Path) -> Result<(), String> {
    let run = run_of(card, folder)?;
    let report = crate::attack::REPORT;
    let copy = text_of(home, &format!("{card}/{run}/{report}"), MOST_REPORT).ok_or_else(|| {
        format!("run {run} was not kept by an attack of {card}: a run found only in the checkout never enters the lineage")
    })?;
    match text_of(folder, report, MOST_REPORT) {
        Some(own) if own == copy => Ok(()),
        _ => Err(format!(
            "run {run}'s {report} changed in the checkout since its attack kept it"
        )),
    }
}

/// Run `folder` of `card` kept again once the session's runs or a proof
/// rewrote its report, after [`held`] said the lineage holds it: its report,
/// and each exploit file the copy does not hold yet (a bypass's); one it
/// holds is never written over.
pub fn kept_again(home: &Path, card: &str, folder: &Path) -> Result<PathBuf, String> {
    copied(home, card, folder, false)
}

/// The name of run `folder` of `card`, when both are named as an item's id
/// and a run are.
fn run_of<'a>(card: &str, folder: &'a Path) -> Result<&'a str, String> {
    if !crate::runs::plain_card(card) {
        return Err(format!("`{card}` is not an item's id"));
    }
    folder
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| crate::runs::is_run(name))
        .ok_or_else(|| format!("{} is not a run", folder.display()))
}

/// The text files under `relative` in the run's `folder`, by their path in
/// it: no link is followed, and a file past an exploit's size, one that is
/// not text, or past [`MOST_FILES`] or [`MOST_DEPTH`] is left behind.
fn exploits_in(folder: &Path, relative: &str, depth: usize, found: &mut Vec<(String, String)>) {
    let Some(entries) = crate::fsguard::resolve(folder, relative)
        .ok()
        .and_then(|at| std::fs::read_dir(at).ok())
    else {
        return;
    };
    for entry in entries.flatten() {
        let (Some(name), Ok(kind)) = (
            entry.file_name().to_str().map(str::to_owned),
            entry.file_type(),
        ) else {
            continue;
        };
        let path = format!("{relative}/{name}");
        if kind.is_dir() && depth < MOST_DEPTH {
            exploits_in(folder, &path, depth + 1, found);
        } else if kind.is_file() && found.len() < MOST_FILES {
            if let Some(code) = text_of(folder, &path, crate::attack::MOST_CODE as u64) {
                found.push((path, code));
            }
        }
    }
}

/// The text of `relative` in `folder`, through no link out of it, when it
/// is within `ceiling` bytes.
fn text_of(folder: &Path, relative: &str, ceiling: u64) -> Option<String> {
    let at = crate::fsguard::resolve(folder, relative).ok()?;
    let file = std::fs::File::open(at).ok()?;
    let raw = crate::fsguard::read_within(file, ceiling).ok()??;
    String::from_utf8(raw).ok()
}

#[cfg(test)]
#[path = "lineage_tests.rs"]
mod tests;
