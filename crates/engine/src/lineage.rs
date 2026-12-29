//! An item's attacks, kept where its next attack reads them when its runs'
//! home is in the checkout (devflow as its own host): a copy of each run's
//! report and exploits in the project's cache. A report the repository
//! carries never decides what is refuted ([`crate::attack::earlier_report`]),
//! so only this copy is read back; the gate reads it with the run beside
//! the item, and a hole open in either holds ([`crate::covers`]).

use std::path::{Path, PathBuf};

use crate::attack::MOST_REPORT;
use crate::runs::Runs;

/// The lineage's folder in the project's cache.
pub const LINEAGE: &str = "attacks";

/// The most runs of one item the lineage keeps: more than an attack reads.
const MOST_RUNS: usize = 16;

/// The most exploit files one run's copy holds, and how deep under its
/// `exploits/` they may lie: an exploit, its earlier tries and a bypass's.
const MOST_FILES: usize = 256;
const MOST_DEPTH: usize = 4;

/// The lineage under `cache`, made when missing; refused when it resolves
/// inside the checkout, before anything is made there.
pub fn home(cache: &Path, checkout: &Path) -> Result<PathBuf, String> {
    crate::vault::outside_as(&cache.join(LINEAGE), checkout, "the attacks' lineage")
}

/// The runs kept in the lineage at `home`, as an attack reads them.
pub fn runs(home: PathBuf, checkout: &Path) -> Runs {
    crate::vault::runs(home, checkout)
}

/// Run `folder` of `card`, just written by its attack, copied into
/// `<home>/<card>/<run>/`: its report and the files under its `exploits/`
/// as they stand, each read within its ceiling and written through no link,
/// the report last and renamed into place, so a copy cut short or half
/// written is never read. Past [`MOST_RUNS`] the oldest runs go. A run
/// rewritten since (the session's runs, a proof) is kept again by [`held`]
/// and [`kept_again`], never by this.
pub fn kept(home: &Path, card: &str, folder: &Path) -> Result<PathBuf, String> {
    let run = run_of(card, folder)?;
    let report = text_of(folder, crate::attack::REPORT, MOST_REPORT)
        .ok_or_else(|| format!("{} has no {}", folder.display(), crate::attack::REPORT))?;
    let mut exploits = Vec::new();
    exploits_in(folder, crate::attack::EXPLOITS, 0, &mut exploits);
    for (file, code) in &exploits {
        crate::attack::put(home, &format!("{card}/{run}/{file}"), code)?;
    }
    coverage_kept(home, card, run, folder)?;
    report_kept(home, card, run, &report)
}

/// The run's report written into its copy, renamed into place so an attack
/// reading it meanwhile sees the old copy or the new one, never half; past
/// [`MOST_RUNS`] the item's oldest copies go.
fn report_kept(home: &Path, card: &str, run: &str, report: &str) -> Result<PathBuf, String> {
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

/// Run `folder` of `card` put back as its copy has it, when its report or
/// an exploit was changed in the checkout since: what is proven or recorded
/// next is of the attack that ran. Whether it was. A run with no copy is
/// left as it is.
pub fn restored(home: &Path, card: &str, folder: &Path) -> Result<bool, String> {
    let run = run_of(card, folder)?;
    let Ok(copy) = crate::fsguard::resolve(home, &format!("{card}/{run}")) else {
        return Ok(false);
    };
    let report = crate::attack::REPORT;
    let Some(kept) = text_of(&copy, report, MOST_REPORT) else {
        return Ok(false);
    };
    let mut changed = false;
    let mut exploits = Vec::new();
    exploits_in(&copy, crate::attack::EXPLOITS, 0, &mut exploits);
    for (file, code) in &exploits {
        let own = text_of(folder, file, crate::attack::MOST_CODE as u64);
        if own.as_deref() != Some(code) {
            let (name, parent) = (folder.file_name(), folder.parent());
            let (Some(name), Some(parent)) = (name.and_then(|name| name.to_str()), parent) else {
                continue;
            };
            let _ = std::fs::remove_file(folder.join(file));
            crate::attack::put(parent, &format!("{name}/{file}"), code)?;
            changed = true;
        }
    }
    if text_of(folder, report, MOST_REPORT).as_deref() != Some(&kept) {
        crate::fsguard::replace(folder, report, kept.as_bytes())
            .map_err(|err| format!("{}: {err}", folder.display()))?;
        changed = true;
    }
    Ok(changed)
}

/// Run `folder` of `card` kept again once the session's runs or a proof
/// rewrote its report, after [`held`] said the lineage held it: its report,
/// and the exploits the hypotheses it did not hold name (`saved`, a
/// bypass's). No other file of the run's is copied, and an exploit of a
/// hypothesis it held is never written over.
pub fn kept_again(home: &Path, card: &str, folder: &Path) -> Result<PathBuf, String> {
    let run = run_of(card, folder)?;
    let read = |at: &Path, file: &str| {
        text_of(at, file, MOST_REPORT)
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
    };
    let report = text_of(folder, crate::attack::REPORT, MOST_REPORT)
        .ok_or_else(|| format!("{} has no {}", folder.display(), crate::attack::REPORT))?;
    let now: serde_json::Value = serde_json::from_str(&report).map_err(|_| {
        format!(
            "{}'s {} is not JSON",
            folder.display(),
            crate::attack::REPORT
        )
    })?;
    let before = read(home, &format!("{card}/{run}/{}", crate::attack::REPORT))
        .ok_or_else(|| format!("run {run} was not kept by an attack of {card}"))?;
    let ids = |report: &serde_json::Value| -> Vec<serde_json::Value> {
        report["hypotheses"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| one["id"].clone())
            .collect()
    };
    let held = ids(&before);
    for one in now["hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| !held.contains(&one["id"]))
    {
        let tries = one["tries"].as_array().into_iter().flatten();
        for saved in std::iter::once(&one["exploit"])
            .chain(tries.map(|tried| &tried["exploit"]))
            .filter_map(|exploit| exploit["saved"].as_str())
            .filter(|saved| plain_exploit(saved))
        {
            if let Some(code) = text_of(folder, saved, crate::attack::MOST_CODE as u64) {
                crate::attack::put(home, &format!("{card}/{run}/{saved}"), &code)?;
            }
        }
    }
    coverage_kept(home, card, run, folder)?;
    report_kept(home, card, run, &report)
}

/// The run's cells copied beside its report, when it kept any: the next
/// attack counts on from them.
fn coverage_kept(home: &Path, card: &str, run: &str, folder: &Path) -> Result<(), String> {
    match crate::coverage::read(folder) {
        Some(coverage) => {
            crate::setup::folders(home, &format!("{card}/{run}"))?;
            let at = crate::fsguard::resolve(home, &format!("{card}/{run}"))
                .map_err(|err| err.to_string())?;
            crate::coverage::write(&at, &coverage)
        }
        None => Ok(()),
    }
}

/// Whether `saved` names a file under a run's `exploits/` by plain names
/// only: no `..`, no root, nothing that leads beside it.
fn plain_exploit(saved: &str) -> bool {
    let mut parts = Path::new(saved).components();
    parts.next()
        == Some(std::path::Component::Normal(
            crate::attack::EXPLOITS.as_ref(),
        ))
        && parts.clone().next().is_some()
        && parts.all(|part| matches!(part, std::path::Component::Normal(_)))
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
    crate::review::text_in(folder, relative, ceiling, "run's file")
        .ok()
        .flatten()
}

#[cfg(test)]
#[path = "lineage_tests.rs"]
mod tests;
