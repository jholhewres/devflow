//! `cargo xtask review-bench`: what the review finds of known changes. Each
//! case is one change to a repository (`bench/review/cases/<id>.json`, in
//! the shape of cloudflare/security-audit-skill's bench): a change that
//! brings a known weakness in (`intro`, `regress`, `added`), where a
//! blocking finding must name it, or one that does not (`fix`, `benign`,
//! `added-fixed`), where nothing may block. Each is reviewed as a range by a
//! devflow binary, on its own, under an arm: a `devflow.yaml` and reviewer
//! personas of the person's own, from `bench/review/variants/<arm>/`.
//!
//! Decide on `dev`; read `test` only to confirm a decision. A run is kept
//! by case, arm and a digest of everything the reviewer is given, so an edit
//! makes a new run and old numbers stay. No test of this module calls a
//! model.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use devflow_engine::config::{self, Severity, Verify};
use serde_json::{json, Value};

use crate::bench::{copy_tree, git, read_json, said, write};

/// The line each case copied from Cloudflare's bench carries, and NOTICE.
pub const ORIGIN: &str = "Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License";

/// The languages devflow runs; a case in another is not imported.
pub const LANGUAGES: [&str; 6] = ["rust", "go", "typescript", "javascript", "php", "python"];

/// Kinds where a blocking finding must name the weakness.
const VULNERABLE: [&str; 3] = ["intro", "regress", "added"];
/// Kinds where nothing may block.
const CLEAN: [&str; 3] = ["fix", "benign", "added-fixed"];

/// The longest a case's fetch, or its review, may take.
const FETCH_TIME: Duration = Duration::from_secs(300);
const REVIEW_TIME: Duration = Duration::from_secs(1800);

/// How far from a truth's lines a finding may say it is and still name it.
const NEAR_LINES: i64 = 10;

/// The most cases reviewed at once.
const MOST_JOBS: usize = 8;

/// The most cases taken per split on import, whole groups only.
const MOST_PER_SPLIT: usize = 40;

/// `cargo xtask review-bench`, its arguments after the task's name.
pub fn main(root: &Path, args: &[String]) -> ExitCode {
    match run(root, args) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("review-bench: {why}");
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "usage: cargo xtask review-bench [--list] [--arm NAME] [--split dev|test] [--case ID] [--devflow PATH] [--out DIR] [--jobs N] [--repeat N] [--keep] | --compare A.json B.json | import --from DIR [--most N]";

/// One change to review, and what its review should say.
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub id: String,
    pub group: String,
    /// `owner/name` on GitHub, or `local` for a case whose trees are kept
    /// beside its manifest (`<id>/base/`, `<id>/head/`).
    pub repo: String,
    pub language: String,
    pub kind: String,
    pub split: String,
    pub base: Tree,
    pub head: Tree,
    /// The acceptance criteria the review is given, for a case on the spec.
    pub criteria: Vec<String>,
    pub truth: Option<Value>,
    /// Real flaws of a clean change other than its group's, each with how it
    /// was shown (`shown`): blocking on one is right.
    pub known: Vec<Value>,
    pub flags: Vec<String>,
}

impl Case {
    /// Whether a blocking finding must name the weakness.
    pub fn vulnerable(&self) -> bool {
        VULNERABLE.contains(&self.kind.as_str())
    }
}

/// One side of a case, as Cloudflare's bench says it: the tree of
/// `commit`, each of `overlay_paths` as it is at `overlay_from` (or gone,
/// where it is not there), and `remove_paths` taken out.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Tree {
    pub commit: String,
    pub overlay_from: Option<String>,
    pub overlay_paths: Vec<String>,
    pub remove_paths: Vec<String>,
}

impl Tree {
    fn of(side: &Value) -> Tree {
        let texts = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        };
        Tree {
            commit: side["commit"].as_str().unwrap_or_default().to_owned(),
            overlay_from: side["overlay_from"]
                .as_str()
                .filter(|from| !from.is_empty())
                .map(str::to_owned),
            overlay_paths: texts(&side["overlay_paths"]),
            remove_paths: texts(&side["remove_paths"]),
        }
    }

    /// The commits this side needs fetched.
    pub fn commits(&self) -> Vec<&str> {
        std::iter::once(self.commit.as_str())
            .chain(self.overlay_from.as_deref())
            .collect()
    }
}

/// A case manifest read, refused when it lacks what a run needs.
pub fn case_of(manifest: &Value) -> Result<Case, String> {
    let text = |key: &str| manifest[key].as_str().unwrap_or_default().to_owned();
    let list = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let id = text("id");
    let refused = |why: &str| Err(format!("case `{id}`: {why}"));
    if id.is_empty() || id.contains(['/', '\\']) || id.starts_with('.') {
        return Err(format!("a case's id is not a plain name: `{id}`"));
    }
    let kind = text("kind");
    if !VULNERABLE.contains(&kind.as_str()) && !CLEAN.contains(&kind.as_str()) {
        return refused(&format!(
            "kind `{kind}` is not one of intro, regress, added, fix, benign, added-fixed"
        ));
    }
    let split = text("split");
    if split != "dev" && split != "test" {
        return refused("split is neither dev nor test");
    }
    let truth = manifest
        .get("truth")
        .filter(|truth| !truth.is_null())
        .cloned();
    if VULNERABLE.contains(&kind.as_str()) && truth.is_none() {
        return refused("a vulnerable kind needs its truth");
    }
    let (base, head) = (Tree::of(&manifest["base"]), Tree::of(&manifest["head"]));
    let repo = text("repo");
    if repo != "local"
        && (base.commit.is_empty() || head.commit.is_empty() || repo.split('/').count() != 2)
    {
        return refused("it needs repo as owner/name and both commits");
    }
    let known = manifest["known"].as_array().cloned().unwrap_or_default();
    for one in &known {
        let said = |key: &str| {
            one[key]
                .as_str()
                .is_some_and(|said| !said.trim().is_empty())
        };
        let lines = one["lines"]
            .as_array()
            .is_some_and(|lines| lines.len() == 2);
        if !(said("file") && said("why") && said("shown") && lines) {
            return refused("a known flaw needs file, lines, why and shown");
        }
    }
    Ok(Case {
        group: match text("group") {
            group if group.is_empty() => id.clone(),
            group => group,
        },
        id,
        repo,
        language: text("language"),
        kind,
        split,
        base,
        head,
        criteria: list(&manifest["criteria"]),
        truth,
        known,
        flags: list(&manifest["flags"]),
    })
}

/// Every case under `folder`, by id; a group split across dev and test is
/// refused, as a decision on dev would then see test.
pub fn cases_in(folder: &Path) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    let entries = std::fs::read_dir(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            cases.push(case_of(&read_json(&path)?)?);
        }
    }
    cases.sort_by(|one, other| one.id.cmp(&other.id));
    one_split_per_group(&cases)?;
    Ok(cases)
}

/// Refused when a group has cases in both splits.
pub fn one_split_per_group(cases: &[Case]) -> Result<(), String> {
    let mut seen: std::collections::BTreeMap<&str, &str> = Default::default();
    for case in cases {
        match seen.insert(&case.group, &case.split) {
            Some(other) if other != case.split => {
                return Err(format!("group `{}` is in both dev and test", case.group));
            }
            _ => {}
        }
    }
    Ok(())
}

/// How one case's review is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    /// Vulnerable: a blocking finding names the weakness.
    Found,
    /// Vulnerable: none does.
    Missed,
    /// Clean: nothing blocks.
    Clean,
    /// Clean: something blocks.
    WrongBlock,
    /// Clean of its group's flaw: all that blocks is a flaw known to be real.
    RealBlock,
    /// The review did not run, or a persona is still pending: no grade.
    NotRun,
}

impl Grade {
    pub fn word(self) -> &'static str {
        match self {
            Grade::Found => "found",
            Grade::Missed => "missed",
            Grade::Clean => "clean",
            Grade::WrongBlock => "wrong_block",
            Grade::RealBlock => "real_block",
            Grade::NotRun => "not_run",
        }
    }
}

/// Whether `finding` names the truth: it is at one of the truth's files,
/// within [`NEAR_LINES`] of its lines when they are given, or it names the
/// truth's symbol. The judge is the place, not the mechanism: a finding at
/// the right lines for another reason counts, which the report says.
pub fn names_truth(finding: &Value, truth: &Value) -> bool {
    let file = finding["file"]
        .as_str()
        .unwrap_or_default()
        .trim_start_matches("./");
    let line = finding["line"].as_i64();
    let said = format!(
        "{} {} {}",
        finding["title"].as_str().unwrap_or_default(),
        finding["description"].as_str().unwrap_or_default(),
        finding["evidence"].as_str().unwrap_or_default()
    );
    truth["locations"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|at| {
            if at["file"].as_str() != Some(file) || file.is_empty() {
                return false;
            }
            let lines: Vec<i64> = at["lines"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .collect();
            let near = match (line, lines.first(), lines.last()) {
                (Some(line), Some(from), Some(to)) => {
                    line >= from - NEAR_LINES && line <= to + NEAR_LINES
                }
                _ => lines.is_empty(),
            };
            let symbol = at["symbol"].as_str().filter(|symbol| !symbol.is_empty());
            near || symbol.is_some_and(|symbol| said.contains(symbol))
        })
}

/// Whether `finding` is at a flaw of `case` known to be real.
fn is_known(case: &Case, finding: &Value) -> bool {
    !case.known.is_empty() && names_truth(finding, &json!({ "locations": case.known }))
}

/// A row graded by the flaws known now: a wrong block whose every finding is
/// at one was right. A run is kept as it was graded when it ran.
pub fn judged(case: &Case, mut row: Value) -> Value {
    let blocked = row["blocked_by"].as_array().cloned().unwrap_or_default();
    if row["grade"] == Grade::WrongBlock.word()
        && !blocked.is_empty()
        && blocked.iter().all(|one| is_known(case, one))
    {
        row["grade"] = json!(Grade::RealBlock.word());
    }
    row
}

/// The findings that block.
fn blocking<'a>(findings: &'a Value, block_on: &[Severity]) -> Vec<&'a Value> {
    findings["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| devflow_engine::findings::blocks(one, block_on, Verify::Off))
        .collect()
}

/// What blocked, as a row keeps it: enough to judge a wrong block by hand.
pub fn blocked_by(findings: &Value, block_on: &[Severity]) -> Value {
    blocking(findings, block_on)
        .into_iter()
        .map(|one| -> Value {
            let kept = [
                "file",
                "line",
                "severity",
                "confidence",
                "axis",
                "title",
                "description",
                "evidence",
            ];
            kept.iter()
                .filter(|key| !one[**key].is_null())
                .map(|key| ((*key).to_owned(), one[*key].clone()))
                .collect::<serde_json::Map<_, _>>()
                .into()
        })
        .collect()
}

/// How `case`'s review is graded, from its answer (`verdict`, `pending`)
/// and its findings.json, blocking as `block_on` says.
pub fn graded(case: &Case, answer: &Value, findings: &Value, block_on: &[Severity]) -> Grade {
    let pending = answer["pending"]
        .as_array()
        .is_some_and(|pending| !pending.is_empty());
    if answer.is_null() || pending || answer["isError"] == true {
        return Grade::NotRun;
    }
    let blocking = blocking(findings, block_on);
    match (case.vulnerable(), &case.truth) {
        (true, Some(truth)) if blocking.iter().any(|one| names_truth(one, truth)) => Grade::Found,
        (true, _) => Grade::Missed,
        (false, _) if blocking.is_empty() => Grade::Clean,
        (false, _) => Grade::WrongBlock,
    }
}

/// The tokens a review's readers spent, when their CLIs said: from the
/// run's review.json (`ran`), else the answer's `reviewers`.
pub fn tokens_of(answer: &Value) -> Option<u64> {
    let mut total = None;
    let readers = match answer["ran"].as_array() {
        Some(ran) => ran,
        None => answer["reviewers"]
            .as_array()
            .map_or(&[][..], Vec::as_slice),
    };
    let checkers = answer["check"]["ran"].as_array().into_iter().flatten();
    for reader in readers.iter().chain(checkers) {
        if let Some(tokens) = reader["tokens"].as_object() {
            let sum: u64 = tokens.values().filter_map(Value::as_u64).sum();
            total = Some(total.unwrap_or(0) + sum);
        }
    }
    total
}

/// The middle of `values`, the lower of the two middles when even.
pub fn median(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    values.get(values.len().saturating_sub(1) / 2).copied()
}

/// One graded case, as a run keeps it.
pub fn row(case: &Case, grade: Grade, answer: &Value, findings: &Value, ms: u64) -> Value {
    json!({
        "case": case.id, "group": case.group, "kind": case.kind, "split": case.split,
        "language": case.language, "grade": grade.word(),
        "findings": findings["findings"].as_array().map_or(0, Vec::len),
        "tokens": tokens_of(answer), "ms": ms,
        "verdict": answer["verdict"],
        "held_back": held_back(case, findings),
        "cells": answer["cells"],
        "open": answer["open"],
    })
}

/// Why devflow held findings back, by reason, and how many were at the
/// truth's place: what a missed case lost to the checks.
pub fn held_back(case: &Case, findings: &Value) -> Value {
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    let mut at_truth = 0;
    for one in findings["findings"].as_array().into_iter().flatten() {
        if let Some(why) = devflow_engine::findings::held_back(one) {
            *by.entry(why.to_owned()).or_default() += 1;
            if case
                .truth
                .as_ref()
                .is_some_and(|truth| names_truth(one, truth))
            {
                at_truth += 1;
            }
        }
    }
    let refuted = |right: bool| {
        let list = findings["findings"].as_array().into_iter().flatten();
        list.filter(|one| devflow_engine::check::refuted(one))
            .filter(|one| {
                let truth = case.truth.as_ref().filter(|_| case.vulnerable());
                truth.is_some_and(|truth| names_truth(one, truth)) == right
            })
            .count()
    };
    json!({
        "by": by, "at_truth": at_truth,
        "refuted": refuted(false), "refuted_right": refuted(true),
    })
}

/// An arm's numbers per split and in all, from its rows.
pub fn tally(rows: &[Value]) -> Value {
    let mut out = serde_json::Map::new();
    for split in ["dev", "test", "all"] {
        let rows: Vec<&Value> = rows
            .iter()
            .filter(|row| split == "all" || row["split"] == split)
            .collect();
        if rows.is_empty() {
            continue;
        }
        let count = |grade: Grade| {
            rows.iter()
                .filter(|row| row["grade"] == grade.word())
                .count()
        };
        let ran: Vec<&&Value> = rows
            .iter()
            .filter(|row| row["grade"] != "not_run")
            .collect();
        let findings: usize = ran
            .iter()
            .filter_map(|row| row["findings"].as_u64())
            .map(|n| n as usize)
            .sum();
        let mut grades: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
            Default::default();
        for row in &ran {
            let id = row["case"].as_str().unwrap_or_default();
            let grade = row["grade"].as_str().unwrap_or_default();
            grades.entry(id).or_default().insert(grade);
        }
        let varied = grades.values().filter(|said| said.len() > 1).count();
        out.insert(
            split.to_owned(),
            json!({
                "cases": rows.len(),
                "varied": varied,
                "found": count(Grade::Found),
                "missed": count(Grade::Missed),
                "clean": count(Grade::Clean),
                "wrong_blocks": count(Grade::WrongBlock),
                "real_blocks": count(Grade::RealBlock),
                "not_run": count(Grade::NotRun),
                "median_tokens": median(ran.iter().filter_map(|row| row["tokens"].as_u64()).collect()),
                "median_ms": median(ran.iter().filter_map(|row| row["ms"].as_u64()).collect()),
                "cells": ran.iter().filter_map(|row| row["cells"].as_u64()).sum::<u64>(),
                "wrong_holds": ran.iter()
                    .filter(|row| CLEAN.iter().any(|kind| row["kind"] == *kind))
                    .filter(|row| row["open"].as_u64().is_some_and(|open| open > 0))
                    .count(),
                "refuted": ran.iter().filter_map(|row| row["held_back"]["refuted"].as_u64()).sum::<u64>(),
                "refuted_right": ran.iter()
                    .filter_map(|row| row["held_back"]["refuted_right"].as_u64())
                    .sum::<u64>(),
                "findings_per_review": if ran.is_empty() { Value::Null } else {
                    json!((findings as f64 / ran.len() as f64 * 10.0).round() / 10.0)
                },
            }),
        );
    }
    Value::Object(out)
}

/// The columns a table shows, in order.
const COLUMNS: [&str; 15] = [
    "cases",
    "found",
    "missed",
    "clean",
    "wrong_blocks",
    "not_run",
    "median_tokens",
    "median_ms",
    "findings_per_review",
    "cells",
    "wrong_holds",
    "refuted",
    "refuted_right",
    "varied",
    "real_blocks",
];

/// A markdown table of arms' tallies side by side, by split.
pub fn table(arms: &[(String, Value)]) -> String {
    let mut out = format!(
        "| arm | split | {} |\n|---|---|{}\n",
        COLUMNS.join(" | "),
        "---|".repeat(COLUMNS.len())
    );
    for split in ["dev", "test", "all"] {
        for (arm, tally) in arms {
            let Some(numbers) = tally.get(split) else {
                continue;
            };
            let cells: Vec<String> = COLUMNS
                .iter()
                .map(|column| match &numbers[*column] {
                    Value::Null => "-".to_owned(),
                    value => value.to_string(),
                })
                .collect();
            out.push_str(&format!("| {arm} | {split} | {} |\n", cells.join(" | ")));
        }
    }
    out
}

/// What names a run of one case: the case, the arm's files, and the
/// binary that reviews. Any change to one makes a new run.
pub fn identity(case: &Value, arm: &[(String, String)], devflow: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // What is known of a case changes its grade, never its review.
    let mut case = case.clone();
    if let Some(fields) = case.as_object_mut() {
        fields.remove("known");
    }
    hasher.update(case.to_string().as_bytes());
    for (name, text) in arm {
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(text.as_bytes());
        hasher.update([0]);
    }
    hasher.update(Sha256::digest(devflow));
    let digest = hasher.finalize();
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Cloudflare's manifests in `from` worth importing: in a language devflow
/// runs, taken by whole groups in name order up to `most` cases per split,
/// each marked with [`ORIGIN`].
pub fn imported(manifests: Vec<Value>, most: usize) -> Result<Vec<Value>, String> {
    let mut groups: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
    for manifest in manifests {
        let case = case_of(&manifest)?;
        if LANGUAGES.contains(&case.language.as_str()) {
            groups.entry(case.group).or_default().push(manifest);
        }
    }
    let mut taken = Vec::new();
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for (_, mut group) in groups {
        let split = group[0]["split"].as_str().unwrap_or_default().to_owned();
        let count = counts.entry(split).or_default();
        if *count + group.len() > most {
            continue;
        }
        *count += group.len();
        for manifest in &mut group {
            manifest["origin"] = json!(ORIGIN);
        }
        taken.extend(group);
    }
    let cases: Vec<Case> = taken.iter().map(case_of).collect::<Result<_, _>>()?;
    one_split_per_group(&cases)?;
    Ok(taken)
}

/// What `review-bench` was asked.
#[derive(Default, Debug)]
struct Asked {
    list: bool,
    arm: Option<String>,
    split: Option<String>,
    case: Option<String>,
    devflow: Option<PathBuf>,
    out: Option<PathBuf>,
    compare: Option<(PathBuf, PathBuf)>,
    import: Option<PathBuf>,
    most: Option<usize>,
    jobs: Option<usize>,
    /// How many times each case is reviewed.
    repeat: Option<usize>,
    keep: bool,
}

fn asked(args: &[String]) -> Result<Asked, String> {
    let mut asked = Asked::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--list" => asked.list = true,
            "--keep" => asked.keep = true,
            "--arm" => asked.arm = Some(value("--arm")?),
            "--split" => asked.split = Some(value("--split")?),
            "--case" => asked.case = Some(value("--case")?),
            "--devflow" => asked.devflow = Some(PathBuf::from(value("--devflow")?)),
            "--out" => asked.out = Some(PathBuf::from(value("--out")?)),
            "--compare" => {
                let one = PathBuf::from(value("--compare")?);
                asked.compare = Some((one, PathBuf::from(value("--compare")?)));
            }
            "--jobs" => {
                let jobs = value("--jobs")?;
                asked.jobs = Some(
                    jobs.parse()
                        .map_err(|_| format!("--jobs `{jobs}` is not a count"))?,
                );
            }
            "--repeat" => {
                let times = value("--repeat")?;
                asked.repeat = Some(
                    times
                        .parse()
                        .map_err(|_| format!("--repeat `{times}` is not a count"))?,
                );
            }
            "import" => {}
            "--from" => asked.import = Some(PathBuf::from(value("--from")?)),
            "--most" => {
                let most = value("--most")?;
                asked.most = Some(
                    most.parse()
                        .map_err(|_| format!("--most `{most}` is not a count"))?,
                );
            }
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    Ok(asked)
}

fn run(root: &Path, args: &[String]) -> Result<ExitCode, String> {
    let asked = asked(args)?;
    let bench = root.join("bench/review");
    if let Some(from) = &asked.import {
        return import(&bench, from, asked.most.unwrap_or(MOST_PER_SPLIT));
    }
    if let Some((one, other)) = &asked.compare {
        let arms = [one, other]
            .iter()
            .map(|path| {
                let kept = read_json(path)?;
                Ok((
                    kept["arm"].as_str().unwrap_or("?").to_owned(),
                    kept["tally"].clone(),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let said = table(&arms);
        print!("{said}");
        kept_compared(&said);
        return Ok(ExitCode::SUCCESS);
    }
    let cases: Vec<Case> = cases_in(&bench.join("cases"))?
        .into_iter()
        .filter(|case| {
            asked
                .split
                .as_ref()
                .is_none_or(|split| &case.split == split)
        })
        .filter(|case| asked.case.as_ref().is_none_or(|id| &case.id == id))
        .collect();
    if asked.list {
        for case in &cases {
            println!(
                "{} {} {} {} {}",
                case.id, case.split, case.kind, case.language, case.repo
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    let arm = asked.arm.clone().unwrap_or_else(|| "p1".to_owned());
    let arm_files = arm_files(&bench.join("variants").join(&arm))?;
    let devflow = match &asked.devflow {
        Some(path) => path.clone(),
        None => root.join("target/debug/devflow"),
    };
    let binary = std::fs::read(&devflow)
        .map_err(|e| format!("{}: {e} (build it, or give --devflow)", devflow.display()))?;
    let block_on = block_on_of(&arm_files)?;
    let out = asked
        .out
        .clone()
        .unwrap_or_else(|| root.join("target/review-bench"));
    let passes: Vec<(&Case, usize)> = (1..=asked.repeat.unwrap_or(1).max(1))
        .flat_map(|pass| cases.iter().map(move |case| (case, pass)))
        .collect();
    // Each case once a pass, by as many workers as `--jobs` says; a run kept is
    // read, never run again.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done: std::sync::Mutex<Vec<Option<Result<Value, String>>>> =
        std::sync::Mutex::new(vec![None; passes.len()]);
    std::thread::scope(|scope| {
        for _ in 0..asked.jobs.unwrap_or(1).clamp(1, MOST_JOBS) {
            scope.spawn(|| loop {
                let at = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some((case, pass)) = passes.get(at) else {
                    break;
                };
                let one = one_case(
                    &bench,
                    (case, *pass),
                    &arm,
                    &arm_files,
                    &binary,
                    &devflow,
                    &out,
                    &block_on,
                    asked.keep,
                );
                if let Ok(mut done) = done.lock() {
                    done[at] = Some(one.map(|row| judged(case, row)));
                }
            });
        }
    });
    let rows = done
        .into_inner()
        .map_err(|_| "a worker failed".to_owned())?
        .into_iter()
        .map(|one| one.unwrap_or_else(|| Err("not run".to_owned())))
        .collect::<Result<Vec<Value>, String>>()?;
    let tally = tally(&rows);
    let report = json!({ "arm": arm, "devflow": devflow.display().to_string(), "judge": "place", "rows": rows, "tally": tally });
    let path = out.join(format!("{arm}.json"));
    write(
        &path,
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
    )?;
    print!("{}", table(&[(arm, tally)]));
    println!("kept in {}", path.display());
    Ok(ExitCode::SUCCESS)
}

/// One case under an arm: its kept run, or a review made and kept.
#[allow(clippy::too_many_arguments)]
fn one_case(
    bench: &Path,
    (case, pass): (&Case, usize),
    arm: &str,
    arm_files: &[(String, String)],
    binary: &[u8],
    devflow: &Path,
    out: &Path,
    block_on: &[Severity],
    keep: bool,
) -> Result<Value, String> {
    let manifest = read_json(&bench.join("cases").join(format!("{}.json", case.id)))?;
    let id = identity(&manifest, arm_files, binary);
    let kept = out
        .join("runs")
        .join(format!("{arm}-{id}"))
        .join(format!("{}.json", of_pass(&case.id, pass)));
    // `--keep` reviews again, to read what devflow kept of it.
    // A review that did not run, as past the reader's usage limit, is asked
    // for again.
    if let (false, Ok(one)) = (keep, read_json(&kept)) {
        if one["grade"] != Grade::NotRun.word() {
            return Ok(one);
        }
    }
    eprintln!("review-bench: {} under {arm}", case.id);
    let mut one = reviewed(bench, (case, pass), arm_files, devflow, out, block_on, keep);
    one["pass"] = json!(pass);
    write(
        &kept,
        &serde_json::to_string_pretty(&one).unwrap_or_default(),
    )?;
    Ok(one)
}

/// Why a review left its axes unread: what each reader said, else what waits.
pub fn not_read(answer: &Value) -> String {
    let said: Vec<&str> = answer["reviewers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one["reason"].as_str())
        .collect();
    match said.is_empty() {
        true => format!("pending: {}", answer["pending"]),
        false => said.join("; "),
    }
}

/// What a case's `pass` is kept as: the first has the case's own name.
fn of_pass(id: &str, pass: usize) -> String {
    match pass {
        1 => id.to_owned(),
        _ => format!("{id}.{pass}"),
    }
}

/// What an arm's `hints.md` opens its hints with.
const HINTS: &str = "hints.md";
/// The most places an arm's hints name.
const MOST_HINTS: usize = 20;

/// The arm's files for one case: with a [`HINTS`], the one reviewer's
/// persona is devflow's own, then the hints and the places `diff` adds a
/// line that reaches a sink. A change with none gets the persona alone.
pub fn hinted(arm: &[(String, String)], persona: &str, diff: &str) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = Vec::new();
    for (name, text) in arm {
        if name != HINTS {
            files.push((name.clone(), text.clone()));
            continue;
        }
        let mut places: Vec<String> = Vec::new();
        for reached in devflow_engine::scale::sinks_in(diff) {
            let place = format!("- `{}`: {}", reached.sink.file, reached.sink.kind);
            let place = format!("{place}, line {}", reached.sink.line);
            if places.len() < MOST_HINTS && !places.contains(&place) {
                places.push(place);
            }
        }
        if !places.is_empty() {
            files.push((
                "reviewers/devflow-all.md".to_owned(),
                format!(
                    "{}\n\n{}\n\n{}\n",
                    persona.trim_end(),
                    text.trim(),
                    places.join("\n")
                ),
            ));
        }
    }
    files
}

/// An arm's files, each by its path under the arm's folder: `devflow.yaml`,
/// `hints.md` and `reviewers/<persona>.md`.
fn arm_files(folder: &Path) -> Result<Vec<(String, String)>, String> {
    let mut files = Vec::new();
    let yaml = folder.join("devflow.yaml");
    files.push((
        "devflow.yaml".to_owned(),
        std::fs::read_to_string(&yaml).map_err(|e| format!("{}: {e}", yaml.display()))?,
    ));
    if let Ok(hints) = std::fs::read_to_string(folder.join(HINTS)) {
        files.push((HINTS.to_owned(), hints));
    }
    if let Ok(entries) = std::fs::read_dir(folder.join("reviewers")) {
        let mut personas: Vec<PathBuf> = entries
            .filter_map(|one| one.ok().map(|one| one.path()))
            .collect();
        personas.sort();
        for path in personas {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            files.push((format!("reviewers/{name}"), text));
        }
    }
    Ok(files)
}

/// The severities that block under an arm's devflow.yaml.
fn block_on_of(arm: &[(String, String)]) -> Result<Vec<Severity>, String> {
    let yaml = &arm[0].1;
    Ok(config::parse(yaml)
        .map_err(|e| e.to_string())?
        .review
        .block_on)
}

/// One case reviewed under an arm, graded; a step that fails is `not_run`,
/// saying why.
fn reviewed(
    bench: &Path,
    (case, pass): (&Case, usize),
    arm: &[(String, String)],
    devflow: &Path,
    out: &Path,
    block_on: &[Severity],
    keep: bool,
) -> Value {
    let work = out.join("work").join(of_pass(&case.id, pass));
    let _ = std::fs::remove_dir_all(&work);
    let started = Instant::now();
    let ran = checked_out(bench, case, &work.join("repo"), &out.join("repos"))
        .and_then(|()| files_for(bench, &work.join("repo"), arm))
        .and_then(|files| person(&work.join("config/devflow"), &files))
        .and_then(|()| review_over_mcp(devflow, &work, case));
    // An arm that tells lessons reviews twice: the first run's wrong blocks
    // are called false, as the person would, and the second is graded.
    let (mut started, mut first) = (started, None);
    let ran = ran.and_then(|(answer, findings)| {
        if !tells_lessons(arm) {
            return Ok((answer, findings));
        }
        first = Some(graded(case, &answer, &findings, block_on).word());
        taught(case, &work, &findings, block_on)?;
        started = Instant::now();
        review_over_mcp(devflow, &work, case)
    });
    let ms = started.elapsed().as_millis() as u64;
    // The case's checkout and caches are large, and graded: gone, unless
    // `--keep` asks to read them.
    if !keep {
        let _ = std::fs::remove_dir_all(&work);
    }
    match ran {
        Ok((answer, findings)) => {
            let grade = graded(case, &answer, &findings, block_on);
            let mut one = row(case, grade, &answer, &findings, ms);
            one["blocked_by"] = blocked_by(&findings, block_on);
            if grade == Grade::NotRun {
                one["reason"] = json!(not_read(&answer));
            }
            if let Some(first) = first {
                one["first"] = json!(first);
                one["lessons"] = answer["lessons"].clone();
            }
            one
        }
        Err(why) => {
            let mut one = row(case, Grade::NotRun, &Value::Null, &Value::Null, ms);
            one["reason"] = json!(why);
            one
        }
    }
}

/// The table kept in devflow's cache, where `devflow lessons adopt` shows it.
fn kept_compared(said: &str) {
    let Some(cache) = devflow_engine::home::cache_dir() else {
        return;
    };
    let at = cache.join("bench-comparisons.txt");
    let _ = std::fs::create_dir_all(&cache);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(at);
    if let Ok(mut file) = file {
        let _ = writeln!(file, "{said}");
    }
}

/// Whether an arm's settings tell lessons.
fn tells_lessons(arm: &[(String, String)]) -> bool {
    arm.iter()
        .filter(|(name, _)| name == "devflow.yaml")
        .filter_map(|(_, text)| devflow_engine::config::parse(text).ok())
        .any(|config| config.learns() == devflow_engine::config::Lessons::Inject)
}

/// The findings a first run blocked on wrongly, called false: each away from
/// the truth's place, or any where there is no hole.
pub fn called_false(case: &Case, findings: &Value, block_on: &[Severity]) -> Vec<Value> {
    findings["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| devflow_engine::findings::blocks(one, block_on, Verify::Off))
        .filter(|one| !is_known(case, one))
        .filter(|one| match (&case.truth, case.vulnerable()) {
            (Some(truth), true) => !names_truth(one, truth),
            _ => true,
        })
        .map(|one| {
            let mut one = one.clone();
            one["false_positive"] = json!(true);
            one
        })
        .collect()
}

/// [`called_false`] taught to the case's project, in its own cache.
fn taught(case: &Case, work: &Path, findings: &Value, block_on: &[Severity]) -> Result<(), String> {
    let projects = work.join("cache/devflow/projects");
    let project = std::fs::read_dir(&projects)
        .map_err(|e| format!("{}: {e}", projects.display()))?
        .filter_map(Result::ok)
        .next()
        .ok_or("the first run kept no project")?
        .path();
    let home = devflow_engine::lineage::home(&project, &work.join("repo"))?;
    let called = called_false(case, findings, block_on);
    devflow_engine::lessons::review_taught(&home, "bench", &called)
}

/// The arm's files for the case checked out in `repo` ([`hinted`]).
fn files_for(
    bench: &Path,
    repo: &Path,
    arm: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    if !arm.iter().any(|(name, _)| name == HINTS) {
        return Ok(arm.to_vec());
    }
    let at = bench.join("../../flow/personas/devflow-all.md");
    let persona = std::fs::read_to_string(&at).map_err(|e| format!("{}: {e}", at.display()))?;
    let diff = git_out(repo, &["diff", "HEAD~1", "HEAD"])?;
    Ok(hinted(arm, &persona, &diff))
}

/// The arm's files as the person's own layer, under `config`.
fn person(config: &Path, arm: &[(String, String)]) -> Result<(), String> {
    for (name, text) in arm {
        write(&config.join(name), text)?;
    }
    Ok(())
}

/// `git` in `repo`, its output.
fn git_out(repo: &Path, args: &[&str]) -> Result<String, String> {
    let ran = Command::new("git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=review-bench",
            "-c",
            "user.email=review-bench@example.invalid",
        ])
        .args(args)
        .current_dir(repo)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .map_err(|e| format!("git: {e}"))?;
    match ran.status.success() {
        true => Ok(String::from_utf8_lossy(&ran.stdout).trim().to_owned()),
        false => Err(format!("git {}: {}", args.join(" "), said(&ran))),
    }
}

/// The case's change as two commits in a repository of its own at `repo`:
/// the base, the paths it removes taken out, then the head, checked out.
pub fn checked_out(bench: &Path, case: &Case, repo: &Path, mirrors: &Path) -> Result<(), String> {
    std::fs::create_dir_all(repo).map_err(|e| format!("{}: {e}", repo.display()))?;
    git(repo, &["init", "-q", "--initial-branch=main"])?;
    // The case's own bytes, whatever this machine's git would write.
    git(repo, &["config", "core.autocrlf", "false"])?;
    let (base_tree, head_tree) = if case.repo == "local" {
        let trees = bench.join("cases").join(&case.id);
        let git_dir = repo.join(".git");
        let tree_of = |side: &str| -> Result<String, String> {
            let scratch = repo.with_file_name(format!("tree-{side}"));
            let _ = std::fs::remove_dir_all(&scratch);
            copy_tree(&trees.join(side), &scratch)?;
            let removed = match side {
                "base" => &case.base.remove_paths,
                _ => &case.head.remove_paths,
            };
            for path in removed {
                if path.split('/').any(|part| part == ".." || part.is_empty()) {
                    return Err(format!("{path} leads out of the case"));
                }
                let gone = scratch.join(path);
                let _ = std::fs::remove_file(&gone).or_else(|_| std::fs::remove_dir_all(&gone));
            }
            let index = git_dir.join(format!("bench-index-{side}"));
            let in_tree = |args: &[&str]| -> Result<String, String> {
                let ran = Command::new("git")
                    .arg("--git-dir")
                    .arg(&git_dir)
                    .arg("--work-tree")
                    .arg(&scratch)
                    .args(args)
                    .current_dir(&scratch)
                    .env("GIT_INDEX_FILE", &index)
                    .env_remove("GIT_DIR")
                    .env_remove("GIT_WORK_TREE")
                    .output()
                    .map_err(|e| format!("git: {e}"))?;
                match ran.status.success() {
                    true => Ok(String::from_utf8_lossy(&ran.stdout).trim().to_owned()),
                    false => Err(format!("git {}: {}", args.join(" "), said(&ran))),
                }
            };
            in_tree(&["add", "-A", "."])?;
            in_tree(&["write-tree"])
        };
        (tree_of("base")?, tree_of("head")?)
    } else {
        let url = format!("https://github.com/{}.git", case.repo);
        let mirror = mirrors.join(format!("{}.git", case.repo.replace('/', "__")));
        let mut commits = case.base.commits();
        commits.extend(case.head.commits());
        for commit in commits {
            mirrored(&mirror, &url, commit)?;
            let kept = format!("refs/bench/{commit}");
            git_out(
                repo,
                &[
                    "fetch",
                    "-q",
                    "--no-tags",
                    &mirror.display().to_string(),
                    &format!("{kept}:{kept}"),
                ],
            )?;
        }
        (tree_at(repo, &case.base)?, tree_at(repo, &case.head)?)
    };
    let base = git_out(repo, &["commit-tree", &base_tree, "-m", "base"])?;
    let head = git_out(
        repo,
        &["commit-tree", &head_tree, "-p", &base, "-m", "head"],
    )?;
    git_out(repo, &["update-ref", "refs/heads/main", &head])?;
    git_out(repo, &["checkout", "-q", "-f", "main"])?;
    git_out(repo, &["clean", "-q", "-fdx"])?;
    Ok(())
}

/// The tree `side` names, built in a scratch index of `repo`.
fn tree_at(repo: &Path, side: &Tree) -> Result<String, String> {
    let index = repo.join(".git/bench-index");
    let _ = std::fs::remove_file(&index);
    let in_index = |args: &[&str]| -> Result<String, String> {
        let ran = Command::new("git")
            .args(args)
            .current_dir(repo)
            .env("GIT_INDEX_FILE", &index)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .map_err(|e| format!("git: {e}"))?;
        match ran.status.success() {
            true => Ok(String::from_utf8_lossy(&ran.stdout).trim().to_owned()),
            false => Err(format!("git {}: {}", args.join(" "), said(&ran))),
        }
    };
    in_index(&["read-tree", &side.commit])?;
    if let Some(from) = &side.overlay_from {
        for path in &side.overlay_paths {
            let there = in_index(&["ls-tree", from, "--", path])?;
            let said: Vec<&str> = there
                .split_once('\t')
                .map(|(said, _)| said.split_whitespace().collect())
                .unwrap_or_default();
            match said.as_slice() {
                [mode, "blob", sha] => {
                    in_index(&[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        &format!("{mode},{sha},{path}"),
                    ])?;
                }
                _ => {
                    in_index(&["update-index", "--force-remove", "--", path])?;
                }
            }
        }
    }
    if !side.remove_paths.is_empty() {
        let mut args = vec!["rm", "-r", "-q", "--cached", "--ignore-unmatch", "--"];
        args.extend(side.remove_paths.iter().map(String::as_str));
        in_index(&args)?;
    }
    in_index(&["write-tree"])
}

/// `commit` kept in `mirror`, a bare repository of the case's own, under
/// `refs/bench/<commit>`: fetched from `url`, shallow, within
/// [`FETCH_TIME`], once for every arm.
fn mirrored(mirror: &Path, url: &str, commit: &str) -> Result<(), String> {
    // One fetch at a time: two cases of one repository share its mirror.
    static FETCHING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = FETCHING.lock().map_err(|_| "a fetch failed".to_owned())?;
    if !mirror.join("HEAD").is_file() {
        std::fs::create_dir_all(mirror).map_err(|e| format!("{}: {e}", mirror.display()))?;
        git_out(mirror, &["init", "-q", "--bare"])?;
    }
    let kept = format!("refs/bench/{commit}");
    if git_out(mirror, &["rev-parse", "-q", "--verify", &kept]).is_ok() {
        return Ok(());
    }
    let mut child = Command::new("git")
        .args([
            "fetch",
            "-q",
            "--depth",
            "1",
            "--no-tags",
            url,
            &format!("{commit}:{kept}"),
        ])
        .current_dir(mirror)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("git fetch: {e}"))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return match status.success() {
                true => Ok(()),
                false => Err(format!("git fetch {url} {commit} failed")),
            };
        }
        if started.elapsed() > FETCH_TIME {
            let _ = child.kill();
            return Err(format!("git fetch {url} {commit} ran past {FETCH_TIME:?}"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The review of `HEAD~1..HEAD` through `devflow mcp`, on its own: the
/// answer and its findings.json.
fn review_over_mcp(devflow: &Path, work: &Path, case: &Case) -> Result<(Value, Value), String> {
    let repo = work.join("repo");
    let mut child = Command::new(devflow)
        .arg("--root")
        .arg(&repo)
        .arg("mcp")
        .current_dir(&repo)
        .env("XDG_CONFIG_HOME", work.join("config"))
        .env("XDG_CACHE_HOME", work.join("cache"))
        .env("XDG_STATE_HOME", work.join("state"))
        .env("DEVFLOW_NO_UPDATE", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {e}", devflow.display()))?;
    let mut input = child.stdin.take().ok_or("no stdin")?;
    let output = child.stdout.take().ok_or("no stdout")?;
    let mut arguments = json!({ "base": "HEAD~1", "head": "HEAD" });
    if !case.criteria.is_empty() {
        arguments["criteria"] = json!(case.criteria);
    }
    let lines = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "review", "arguments": arguments } }),
    ];
    for line in lines {
        writeln!(input, "{line}").map_err(|e| e.to_string())?;
    }
    let (sent, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if message["id"] == 2 {
                let _ = sent.send(message);
                return;
            }
        }
    });
    let message = answered.recv_timeout(REVIEW_TIME);
    drop(input);
    let _ = child.kill();
    let _ = child.wait();
    let message =
        message.map_err(|_| format!("the review gave no answer within {REVIEW_TIME:?}"))?;
    let result = &message["result"];
    let answer = match &result["structuredContent"] {
        Value::Null => {
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap_or("null"))
                .unwrap_or(Value::Null)
        }
        content => content.clone(),
    };
    if result["isError"] == true {
        return Err(format!(
            "the review failed: {}",
            result["content"][0]["text"]
        ));
    }
    let mut answer = answer;
    let findings = match answer["findings_file"].as_str().map(PathBuf::from) {
        Some(path) => {
            // What each reader spent is kept beside, in review.json.
            if let Ok(record) = read_json(&path.with_file_name("review.json")) {
                answer["ran"] = record["ran"].clone();
                answer["check"] = record["check"].clone();
            }
            // The risky spots it counted; a run with none keeps no file.
            if let Ok(coverage) = read_json(&path.with_file_name("coverage.json")) {
                let cells = coverage["cells"].as_array().cloned().unwrap_or_default();
                answer["cells"] = json!(cells.len());
                answer["open"] = json!(cells
                    .iter()
                    .filter(|cell| cell["mandatory"] == true && cell["state"] == "open")
                    .count());
            }
            read_json(&path)?
        }
        None => json!({ "findings": [] }),
    };
    Ok((answer, findings))
}

/// `import --from DIR`: Cloudflare's manifests in `from` (or its
/// `bench/cases/`), filtered by [`imported`], written under `cases/`.
fn import(bench: &Path, from: &Path, most: usize) -> Result<ExitCode, String> {
    let folder = match from.join("bench/cases") {
        nested if nested.is_dir() => nested,
        _ => from.to_path_buf(),
    };
    let mut manifests = Vec::new();
    let entries = std::fs::read_dir(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|one| one.ok().map(|one| one.path()))
        .collect();
    paths.sort();
    for path in paths
        .iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
    {
        manifests.push(read_json(path)?);
    }
    let taken = imported(manifests, most)?;
    for manifest in &taken {
        let id = manifest["id"].as_str().unwrap_or_default();
        write(
            &bench.join("cases").join(format!("{id}.json")),
            &format!(
                "{}\n",
                serde_json::to_string_pretty(manifest).unwrap_or_default()
            ),
        )?;
    }
    println!(
        "imported {} cases into {}",
        taken.len(),
        bench.join("cases").display()
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
#[path = "review_bench_tests.rs"]
mod tests;
