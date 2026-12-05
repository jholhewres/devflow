//! The attack's numbers. Each run's are kept on its report and in the
//! project's ledger, beside its runs and never in the repository; the
//! project's are the ledger added up, with what the review's security reader
//! missed and the run mode they suggest. The month's budget is read from the
//! same ledger, so a run past it is refused before it starts.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::config::AttackRun;

/// The ledger, one line a run, in the runs' home.
pub const LEDGER: &str = "attack-ledger.jsonl";
/// The most of the ledger read.
const MOST_LEDGER: u64 = 4 * 1024 * 1024;
/// Runs before a mode is suggested.
const SEEN_ENOUGH: usize = 10;
/// The most holes, and keys a control refuted, one ledger line keeps: a
/// line stays small whatever a run holds.
const MOST_HOLES: usize = 50;
const MOST_REFUTED: usize = 50;

fn number(value: &Value) -> f64 {
    value.as_f64().unwrap_or_default()
}

/// One run's numbers: hypotheses by result, cost and time over its
/// attackers, cost per confirmed hypothesis, and how many it confirmed
/// that the review's findings did not start (what the review missed).
pub fn of_report(report: &Value) -> Value {
    let hypotheses = report["hypotheses"].as_array().cloned().unwrap_or_default();
    let count = |status: &str| {
        hypotheses
            .iter()
            .filter(|one| one["status"] == status)
            .count()
    };
    let confirmed = count("confirmed");
    let attackers = report["attackers"].as_array().cloned().unwrap_or_default();
    let cost: f64 = attackers.iter().map(|one| number(&one["cost_usd"])).sum();
    let time: u64 = attackers
        .iter()
        .filter_map(|one| one["duration_ms"].as_u64())
        .sum();
    // A variant outside the diff is no hole the review of the diff could see.
    let missed = hypotheses
        .iter()
        .filter(|one| {
            one["status"] == "confirmed"
                && one["from"] == "attack"
                && !crate::attack::outside_diff(one)
        })
        .count();
    json!({
        "tried": count("tried"), "confirmed": confirmed, "refuted": count("refuted"),
        "not_run": count("not_run"), "cost_usd": cost, "duration_ms": time,
        // Exploits stopped by their environment or build: several say the
        // attack's test command lacks what the project needs.
        "env_error": report["counts"]["env_error"].as_u64().unwrap_or_default(),
        "env_repeated": crate::attack::env_repeated(report),
        "env_held": report["counts"]["env_held"].as_u64().unwrap_or_default(),
        // Of the refuted, those a green run alone refuted, no control named.
        "not_reproduced": report["counts"]["not_reproduced"].as_u64().unwrap_or_default(),
        "wall_ms": report["profile"]["total_ms"].as_u64(),
        "cost_per_confirmed": (confirmed > 0).then(|| cost / confirmed as f64),
        "missed_by_review": missed,
        "by_attacker": attackers.iter().map(|one| json!({
            "agent": one["agent"], "model": one["model"], "lens": one["lens"],
            "cost_usd": one["cost_usd"], "duration_ms": one["duration_ms"],
        })).collect::<Vec<_>>(),
        // Each hole it confirmed, and each place a control was said to stop
        // an attempt: what a later run is held against.
        "holes": holes_of(report),
        "refuted_keys": refuted_keys(report),
    })
}

/// A hole's identity across runs, short hex: its file, the family of its
/// class ([`crate::attack_report::family_of`]) and whether it is a chain
/// ([`crate::attack::chained`]), never the hole at its place. Its title,
/// root and line are the attacker's to say otherwise each run, so they are
/// not in it; nor is any word of the attack's.
pub fn hole_key(one: &Value) -> String {
    use sha2::{Digest, Sha256};
    let file = one["file"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("./");
    let family = crate::attack_report::family_of(one);
    let kind = if crate::attack::chained(one) {
        "chain"
    } else {
        "hole"
    };
    let digest = Sha256::digest(format!("{file}\n{family}\n{kind}").as_bytes());
    format!("{digest:x}").chars().take(16).collect()
}

/// Each hole a run confirmed, a chain one hole, as the ledger keeps it: its
/// key, class and cause (a bypass's its hole's, which it gets past), its
/// severity, when it was confirmed (the run's own time when its run said
/// none) and when a proof showed it shut. At most [`MOST_HOLES`].
fn holes_of(report: &Value) -> Vec<Value> {
    let list = report["hypotheses"].as_array().cloned().unwrap_or_default();
    let run = report["run"].as_str().unwrap_or_default();
    let cause = |one: &Value| {
        let own = crate::attack_report::cause_of(one["cause"].as_str().unwrap_or_default());
        own.or_else(|| {
            let of = one["bypass_of"].as_str()?;
            let hole = list.iter().find(|hole| hole["id"] == of)?;
            crate::attack_report::cause_of(hole["cause"].as_str()?)
        })
    };
    list.iter()
        .filter(|one| one["status"] == "confirmed")
        .take(MOST_HOLES)
        .map(|one| {
            let stamped = |value: &Value| {
                value
                    .as_str()
                    .filter(|at| crate::runs::seconds_of(at).is_some())
                    .map(str::to_owned)
            };
            let confirmed_at = stamped(&one["verified"]["when"])
                .or_else(|| stamped(&one["ran"]["when"]))
                .unwrap_or_else(|| run.to_owned());
            let severity = one["severity"]
                .as_str()
                .filter(|said| crate::findings::severity_of(said).is_some());
            let mut hole = json!({
                "key": hole_key(one), "class": crate::attack_report::family_of(one),
                "cause": cause(one), "severity": severity, "confirmed_at": confirmed_at,
            });
            if let Some(at) = shut_at(&one["proof"]).and_then(|at| stamped(&json!(at))) {
                hole["proven_at"] = json!(at);
            }
            hole
        })
        .collect()
}

/// When a proof showed its hole shut: red at its base (or proven at HEAD
/// only, on the stack) and green at HEAD.
fn shut_at(proof: &Value) -> Option<&str> {
    let base = proof["base"]["result"].as_str().unwrap_or_default();
    let shut = (base == "red" || (base == "skipped" && proof["stack"] == true))
        && proof["head"]["result"] == "green";
    proof["ran_at"].as_str().filter(|_| shut)
}

/// The key of each hypothesis a control was said to stop, once each: one
/// a later run confirms was refuted wrongly. A green run alone refutes
/// nothing that can be wrong. At most [`MOST_REFUTED`].
fn refuted_keys(report: &Value) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for one in report["hypotheses"].as_array().into_iter().flatten() {
        let key = hole_key(one);
        if one["status"] == "refuted"
            && one["refutation"] == "control"
            && !keys.contains(&key)
            && keys.len() < MOST_REFUTED
        {
            keys.push(key);
        }
    }
    keys
}

/// A run's numbers appended to the ledger: a later line for the same run
/// (once the session ran its exploits) stands for it.
pub fn record(home: &Path, item: &str, run: &str, report: &Value) -> Result<(), String> {
    std::fs::create_dir_all(home).map_err(|err| format!("{}: {err}", home.display()))?;
    let at = at_home(home).ok_or_else(|| format!("{LEDGER} leads out of {}", home.display()))?;
    let line = json!({
        "item": item, "run": run, "run_on": report["run_on"], "metrics": of_report(report),
    });
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&at)
        .map_err(|err| format!("{}: {err}", at.display()))?;
    writeln!(file, "{line}").map_err(|err| format!("{}: {err}", at.display()))
}

/// The ledger's place in the runs' home, never through a link out of it.
fn at_home(home: &Path) -> Option<PathBuf> {
    crate::fsguard::resolve_new(home, LEDGER).ok()
}

/// The ledger's runs, the last line of each; none when nothing ran yet.
/// Past its ceiling the newest part is read: what a month spent is never
/// left uncounted for its size. One that is there and cannot be read is an
/// error, never "nothing spent".
pub fn read_ledger(home: &Path) -> Result<Vec<Value>, String> {
    // A project's first attack: nothing ran, so nothing was spent.
    match std::fs::symlink_metadata(home) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("{}: {err}", home.display())),
        Ok(_) => {}
    }
    let at = at_home(home).ok_or_else(|| format!("{LEDGER} leads out of {}", home.display()))?;
    let mut file = match std::fs::File::open(&at) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("{}: {err}", at.display())),
    };
    let size = file
        .metadata()
        .map_err(|err| format!("{}: {err}", at.display()))?
        .len();
    let from = size.saturating_sub(MOST_LEDGER);
    file.seek(SeekFrom::Start(from))
        .map_err(|err| format!("{}: {err}", at.display()))?;
    let mut raw = Vec::new();
    file.take(MOST_LEDGER)
        .read_to_end(&mut raw)
        .map_err(|err| format!("{}: {err}", at.display()))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    // Cut into a line: what is left of it is not a run.
    let text = match (from > 0, text.find('\n')) {
        (true, Some(end)) => text[end + 1..].to_owned(),
        _ => text,
    };
    let mut runs: Vec<Value> = Vec::new();
    for line in text.lines() {
        let Ok(one) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        runs.retain(|had| !(had["item"] == one["item"] && had["run"] == one["run"]));
        runs.push(one);
    }
    Ok(runs)
}

/// [`read_ledger`] for what is only shown: unreadable reads as none.
pub fn ledger(home: &Path) -> Vec<Value> {
    read_ledger(home).unwrap_or_default()
}

/// The calendar month of a run's stamp, `YYYYMM`.
pub fn month_of(stamp: &str) -> &str {
    stamp.get(..6).unwrap_or_default()
}

/// What the month's runs spent, in dollars.
pub fn spent_in(runs: &[Value], month: &str) -> f64 {
    runs.iter()
        .filter(|one| month_of(one["run"].as_str().unwrap_or_default()) == month)
        .map(|one| number(&one["metrics"]["cost_usd"]))
        .sum()
}

/// The project's numbers: every run added up, and the mode they suggest.
pub fn project(runs: &[Value], run_on: AttackRun) -> Value {
    let sum = |key: &str| -> u64 {
        runs.iter()
            .filter_map(|one| one["metrics"][key].as_u64())
            .sum()
    };
    let cost: f64 = runs
        .iter()
        .map(|one| number(&one["metrics"]["cost_usd"]))
        .sum();
    let confirmed = sum("confirmed");
    let mut said = json!({
        "runs": runs.len(), "cost_usd": cost, "duration_ms": sum("duration_ms"),
        "tried": sum("tried"), "confirmed": confirmed, "refuted": sum("refuted"),
        "not_run": sum("not_run"), "not_reproduced": sum("not_reproduced"),
        "missed_by_review": sum("missed_by_review"),
        "cost_per_confirmed": (confirmed > 0).then(|| cost / confirmed as f64),
    });
    if let Some(suggested) = suggestion(runs.len(), confirmed, sum("missed_by_review"), run_on) {
        said["suggestion"] = json!(suggested);
    }
    said["time_to_proof_ms"] = time_to_proof(runs);
    said["refuted_wrongly"] = json!(refuted_wrongly(runs));
    let again = causes_again(runs);
    said["advice"] = json!(advice(&again));
    said["causes_again"] = json!(again
        .iter()
        .map(|(cause, times)| json!({ "cause": cause, "times": times }))
        .collect::<Vec<_>>());
    said
}

/// The causes devflow names that holes of two runs or more were confirmed
/// with, each with in how many runs: the most first. Two holes of one cause
/// in one run (a variant beside its hole) are one run of it.
fn causes_again(runs: &[Value]) -> Vec<(&'static str, usize)> {
    let mut seen: Vec<(&'static str, usize)> = Vec::new();
    for one in stamped(runs) {
        let mut causes: Vec<&'static str> = one["metrics"]["holes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|hole| crate::attack_report::cause_of(hole["cause"].as_str()?))
            .collect();
        causes.sort_unstable();
        causes.dedup();
        for cause in causes {
            match seen.iter_mut().find(|(had, _)| *had == cause) {
                Some((_, times)) => *times += 1,
                None => seen.push((cause, 1)),
            }
        }
    }
    seen.retain(|(_, times)| *times >= 2);
    seen.sort_by(|one, other| other.1.cmp(&one.1).then(one.0.cmp(other.0)));
    seen
}

/// How many holes a control was said to stop in one run and a later run
/// confirmed at the same place (by their key): a green run alone, never
/// shown wrong, is not counted. Runs are ordered by their stamps, whatever
/// the ledger's order.
fn refuted_wrongly(runs: &[Value]) -> usize {
    let when = |one: &Value| {
        let run = one["run"].as_str()?;
        Some((crate::runs::seconds_of(run)?, run.to_owned()))
    };
    let keys = |one: &Value, list: &str, of: &dyn Fn(&Value) -> Option<String>| -> Vec<String> {
        one["metrics"][list]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(of)
            .collect()
    };
    let mut refuted: Vec<((u64, String), String)> = Vec::new();
    let mut confirmed: Vec<((u64, String), String)> = Vec::new();
    for one in runs {
        let Some(at) = when(one) else {
            continue;
        };
        for key in keys(one, "refuted_keys", &|key| key.as_str().map(str::to_owned)) {
            refuted.push((at.clone(), key));
        }
        for key in keys(one, "holes", &|hole| {
            hole["key"].as_str().map(str::to_owned)
        }) {
            confirmed.push((at.clone(), key));
        }
    }
    let mut wrongly: Vec<&str> = refuted
        .iter()
        .filter(|(at, key)| confirmed.iter().any(|(later, of)| of == key && later > at))
        .map(|(_, key)| key.as_str())
        .collect();
    wrongly.sort_unstable();
    wrongly.dedup();
    wrongly.len()
}

/// What the numbers advise, in devflow's words: each cause that comes back
/// written into the security reviewer's overlay, so the review looks for it.
fn advice(again: &[(&str, usize)]) -> Vec<String> {
    again
        .iter()
        .map(|(cause, times)| {
            format!("{cause} was confirmed in {times} runs: write it into reviewers/devflow-security.overlay.md, so the review looks for it")
        })
        .collect()
}

/// The ledger's lines that are runs: named by a run's stamp.
fn stamped(runs: &[Value]) -> impl Iterator<Item = &Value> {
    runs.iter()
        .filter(|one| one["run"].as_str().is_some_and(crate::runs::is_run))
}

/// Each hole of the ledger's runs, by its key, with the second a run says
/// it was confirmed and, when a proof showed it shut, the second of that
/// proof. A time in any other shape is not one.
fn holes_in(runs: &[Value]) -> Vec<(&str, Option<u64>, Option<u64>)> {
    let second = |value: &Value| value.as_str().and_then(crate::runs::seconds_of);
    stamped(runs)
        .flat_map(|one| one["metrics"]["holes"].as_array().into_iter().flatten())
        .filter_map(|hole| {
            let key = hole["key"].as_str()?;
            Some((
                key,
                second(&hole["confirmed_at"]),
                second(&hole["proven_at"]),
            ))
        })
        .collect()
}

/// How long a hole stays open: from the first time its key was confirmed
/// to the first proof after it, a key confirmed again after a proof open
/// anew. The median and the worst, in milliseconds, over the holes that
/// have both, and how many; `null` when none has.
fn time_to_proof(runs: &[Value]) -> Value {
    let holes = holes_in(runs);
    let mut keys: Vec<&str> = holes.iter().map(|(key, _, _)| *key).collect();
    keys.sort_unstable();
    keys.dedup();
    let mut open: Vec<u64> = Vec::new();
    for key in keys {
        // Its proofs and confirmations in time, a proof first on a tie: a
        // way past a fix that its proof confirmed is open from that proof.
        let mut events: Vec<(u64, bool)> = holes
            .iter()
            .filter(|(of, _, _)| *of == key)
            .flat_map(|(_, confirmed, proven)| {
                [confirmed.map(|at| (at, true)), proven.map(|at| (at, false))]
            })
            .flatten()
            .collect();
        events.sort_unstable();
        let mut since: Option<u64> = None;
        for (at, confirmation) in events {
            match (confirmation, since) {
                (true, None) => since = Some(at),
                (false, Some(from)) => {
                    open.push(at.saturating_sub(from).saturating_mul(1_000));
                    since = None;
                }
                _ => {}
            }
        }
    }
    if open.is_empty() {
        return Value::Null;
    }
    open.sort_unstable();
    let middle = open.len() / 2;
    let median = if open.len().is_multiple_of(2) {
        (open[middle - 1] + open[middle]) / 2
    } else {
        open[middle]
    };
    json!({ "median": median, "worst": open[open.len() - 1], "holes": open.len() })
}

/// The run mode the numbers point to, when they are enough to say.
pub fn suggestion(runs: usize, confirmed: u64, missed: u64, run_on: AttackRun) -> Option<String> {
    if runs < SEEN_ENOUGH {
        return None;
    }
    match run_on {
        AttackRun::PerItem if confirmed == 0 => Some(format!(
            "0 confirmed in {runs} per-item runs: consider sensitive"
        )),
        AttackRun::Release | AttackRun::Sensitive if missed > 0 => Some(format!(
            "{missed} confirmed holes the review missed in {runs} runs: consider per-item"
        )),
        _ => None,
    }
}

#[cfg(test)]
#[path = "attack_metrics_tests.rs"]
mod tests;
