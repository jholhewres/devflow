//! `gate`: whether a card's work may be called done. Its
//! checks ran after the last change and passed, every criterion it lists has
//! a test that passed or a proof file, the evidence it asked for is there,
//! and the review blocks nothing (an evidence or doc card with no code needs
//! none); then, where Decisions is set up, the `devflow-done`
//! rubric. At the end of an agent's turn it also says whether the turn may
//! end, without ever sending it back forever.
//!
//! Pure: the app reads the run, the review and the checkout, asks Decisions
//! and keeps each session's streak; this decides.

use serde_json::{json, Value};

use crate::config::{Config, Evidence as Kept, Mode};
use crate::dialect::Dialect;
use crate::evidence::plain;
use crate::plan::PREFIX;

/// The fields the tool takes: the card from an agent, the rest from devpit's
/// own hooks (`project` is an orchestrator's, as on every board tool).
pub const FIELDS: [&str; 9] = [
    "card",
    "kind",
    "event",
    "session",
    "stop_hook_active",
    "agent",
    "transcript",
    "pane",
    "cap",
];

/// How many stops in a row the gate sends back before it only warns:
/// Claude Code's own default.
pub const CAP: usize = 8;
/// Where Claude Code reads its own cap, which the gate then follows.
pub const CAP_ENV: &str = "CLAUDE_CODE_STOP_HOOK_BLOCK_CAP";
/// A cap past this is a loop with a number on it.
const MOST_CAP: usize = 50;
/// The missing items a reason names; the rest are in gate.json.
const NAMED: usize = 6;

/// The cap a session asks for, or [`CAP`].
pub fn cap_of(said: Option<&str>) -> usize {
    said.and_then(|said| said.trim().parse::<usize>().ok())
        .filter(|cap| *cap > 0)
        .map_or(CAP, |cap| cap.min(MOST_CAP))
}

/// The hook events the gate answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Stop,
    SubagentStop,
}

/// A stop, as devpit's own hook passes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    pub event: Event,
    pub session: Option<String>,
    /// The CLI is already going on because a stop hook sent it back.
    pub continued: bool,
    pub agent: Option<String>,
    /// The subagent's transcript, which says when it began.
    pub transcript: Option<String>,
    pub pane: Option<String>,
    pub cap: usize,
}

/// What the tool was asked: a card to judge, or a stop to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub card: Option<String>,
    /// The card's kind when the agent says it, over its body's `Kind:` line.
    pub kind: Option<String>,
    pub hook: Option<Hook>,
}

/// The kinds of card whose deliverable is its proofs, not code.
const PROOF_KINDS: [&str; 2] = ["evidence", "doc"];

/// Whether a card is evidence or a doc: `kind` when the gate was told it,
/// else a `Kind: evidence` or `Kind: doc` line of its body.
pub fn proof_only(body: &str, kind: Option<&str>) -> bool {
    let said = kind.map(str::to_owned).or_else(|| {
        body.lines().find_map(|line| {
            let line = line
                .trim()
                .trim_start_matches(['-', '*', ' '])
                .replace("**", "");
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("kind")
                .then(|| value.trim().to_owned())
        })
    });
    said.is_some_and(|said| PROOF_KINDS.contains(&said.to_ascii_lowercase().as_str()))
}

/// What an evidence or doc card may commit and still have no code to review.
const NOT_CODE: [&str; 12] = [
    "md", "txt", "pdf", "png", "jpg", "jpeg", "gif", "webp", "avif", "mp4", "webm", "mov",
];

/// Whether a branch's changed files are only docs and pictures: an empty
/// diff is, and anything else, a script or a spec included, is code.
pub fn changed_no_code(files: &[String]) -> bool {
    files.iter().all(|file| {
        std::path::Path::new(file)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| NOT_CODE.contains(&ext.to_ascii_lowercase().as_str()))
    })
}

/// A text a hook filled in: a placeholder its CLI left as written, or
/// nothing at all, is no value.
fn filled(value: Option<&Value>) -> Option<String> {
    let text = match value? {
        Value::String(text) => text.trim().to_owned(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    (!text.is_empty() && !text.contains("${")).then_some(text)
}

/// The tool's input, refused with what it takes when it is not that.
pub fn asked(params: &Value) -> Result<Asked, String> {
    asked_in(&Dialect::DEVFLOW, params)
}

/// [`asked`], refused in `dialect`'s words.
pub fn asked_in(dialect: &Dialect, params: &Value) -> Result<Asked, String> {
    let params = &crate::work::as_card(params);
    let field = dialect.item_field;
    let fields = params
        .as_object()
        .ok_or_else(|| format!("the gate takes {{ {field} }} from an agent"))?;
    if let Some(extra) = fields
        .keys()
        .find(|key| !FIELDS.contains(&key.as_str()) && key.as_str() != "project")
    {
        return Err(format!(
            "`{extra}` is not a field of the gate: it takes {{ {field} }}"
        ));
    }
    let card = filled(fields.get("card"));
    let hook = match filled(fields.get("event")).as_deref() {
        None => None,
        Some(word) => Some(Hook {
            event: match word {
                "Stop" => Event::Stop,
                "SubagentStop" => Event::SubagentStop,
                _ => return Err("`event` is Stop or SubagentStop, as a hook sends it".to_owned()),
            },
            session: filled(fields.get("session")),
            continued: matches!(fields.get("stop_hook_active"), Some(Value::Bool(true)))
                || filled(fields.get("stop_hook_active")).as_deref() == Some("true"),
            agent: filled(fields.get("agent")),
            transcript: filled(fields.get("transcript")),
            pane: filled(fields.get("pane")),
            cap: cap_of(filled(fields.get("cap")).as_deref()),
        }),
    };
    if card.is_none() && hook.is_none() {
        return Err(format!("which {}? pass its id as `{field}`", dialect.item));
    }
    let kind = filled(fields.get("kind"));
    if kind
        .as_deref()
        .is_some_and(|kind| kind != "code" && !PROOF_KINDS.contains(&kind))
    {
        return Err("`kind` is code, evidence or doc".to_owned());
    }
    Ok(Asked { card, kind, hook })
}

/// A card the plan made, and so the flow's to hold: titled `[devflow] `,
/// and not the brief's epic, whose stages wait on the person's yes.
pub fn gated_card(title: &str) -> bool {
    title.starts_with(PREFIX) && !title.starts_with(&format!("{PREFIX}Brief:"))
}

/// A run's stamp without the count a second run in the same second takes.
fn second(name: &str) -> &str {
    name.split('-').next().unwrap_or(name)
}

/// Whether `later` is a time after `than`, both as runs are named.
fn after(later: &str, than: &str) -> bool {
    second(later) > second(than)
}

/// A subagent is held only for code it changed: a change after it began.
/// One that cannot be placed in time is let go; its session's stop is held.
pub fn subagent_changed(changed: Option<&str>, began: Option<&str>) -> bool {
    matches!((changed, began), (Some(changed), Some(began)) if after(changed, began))
}

/// The newest run of the card's checks, with what it left in evidence.json.
pub struct Run<'a> {
    pub name: &'a str,
    pub evidence: &'a Value,
}

/// The newest review, its findings.json, and when it was written.
pub struct Review<'a> {
    pub at: &'a str,
    pub findings: &'a Value,
}

/// What the gate looks at.
pub struct Looked<'a> {
    /// The words the gate says what is missing in.
    pub dialect: &'static Dialect,
    pub config: &'a Config,
    pub card: &'a str,
    /// The card's acceptance criteria, as its body lists them.
    pub criteria: &'a [String],
    pub run: Option<Run<'a>>,
    pub review: Option<Review<'a>>,
    /// When the checkout's code last changed, as a run's stamp; `None` when
    /// it cannot be told, and then a green run is enough.
    pub changed: Option<&'a str>,
    /// Each own stage's newest `stage-<name>.json`, by the run it is in.
    pub stages: &'a [(String, Option<(String, Value)>)],
    /// The commit the review read, when code changed between it and `HEAD`:
    /// what was approved is not what would be called done.
    pub unreviewed: Option<&'a str>,
    /// An evidence or doc card whose branch changed no code: there is no
    /// diff to review, so it closes on its proofs.
    pub no_code: bool,
    /// What the item's attacks left unread; `None` when it cannot be told,
    /// and then a per-item attack is held to the clock.
    pub left: Option<&'a Left>,
}

/// What the item's attacks left unread, and whether an attack is due on it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Left {
    /// The newest attack found only in the checkout, when none has its copy
    /// outside: it does not count.
    pub uncopied: Option<String>,
    pub covered: crate::covers::Covered,
    pub due: bool,
    /// The rounds in a row that left a hole open, once they reach the most
    /// `stages.attack.rounds` allows: the person decides.
    pub stopped: Option<usize>,
}

/// One criterion and the evidence it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub criterion: String,
    pub evidence: String,
    pub green: bool,
}

/// What the deterministic checks found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub dialect: &'static Dialect,
    pub card: String,
    pub run: Option<String>,
    pub changed: Option<String>,
    pub rows: Vec<Row>,
    /// Each check of the run and how it ended.
    pub checks: Vec<(String, String)>,
    /// The review's verdict and what blocks, when there is a review.
    pub review: Option<String>,
    pub missing: Vec<String>,
    /// Judged as an evidence or doc card with no code.
    pub no_code: bool,
    /// What `coverage: enforce` would hold; in `shadow` it holds nothing.
    pub would_hold: Vec<String>,
    /// What was found below `block_on` and is still open: it holds nothing.
    pub pending: Vec<String>,
}

impl Checked {
    /// Takes in what the change's coverage says ([`crate::coverage::holds`]):
    /// missing in `enforce`, only said in `shadow`.
    pub fn covered(&mut self, mode: crate::config::Coverage, cells: &crate::coverage::Coverage) {
        let holds = crate::coverage::holds(cells, &self.card);
        match mode {
            crate::config::Coverage::Off => {}
            crate::config::Coverage::Shadow => self.would_hold = holds,
            crate::config::Coverage::Enforce => self.missing.extend(holds),
        }
    }
}

fn word<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The deterministic half of the gate.
pub fn checked(looked: &Looked) -> Checked {
    let config = looked.config;
    let said = looked.dialect;
    let (item, tools) = (said.item, &said.tools);
    let mut missing = Vec::new();
    let configured = &config.stages.execution.checks;
    if configured.is_empty() {
        missing.push(format!(
            "devflow.yaml configures no checks, so nothing can prove the {item}: add one with {} (stages.execution.checks)",
            tools.set
        ));
    }
    let mut checks = Vec::new();
    let mut rows = Vec::new();
    match &looked.run {
        None => missing.push(format!(
            "no run of the {item}'s checks yet: call {} with {} {} and each criterion's tests (devflow-execution)",
            tools.evidence, said.item_field, looked.card
        )),
        Some(run) => {
            if let Some(changed) = looked.changed.filter(|changed| after(changed, run.name)) {
                missing.push(format!(
                    "the code changed after run {} (last change {changed}): run {} again",
                    run.name, tools.evidence
                ));
            }
            for check in list(run.evidence, "checks") {
                checks.push((word(check, "name").to_owned(), word(check, "result").to_owned()));
            }
            for wanted in configured {
                match checks.iter().find(|(name, _)| *name == wanted.name) {
                    None => missing.push(format!(
                        "check `{}` did not run in {}: leave `checks` out of {} to run them all",
                        wanted.name, run.name, tools.evidence
                    )),
                    // Only a check set to write a report is ever inconclusive: one
                    // set to `report: none` is judged by its exit code.
                    Some((_, result)) if result == "inconclusive" => missing.push(format!(
                        "check `{}` left no {} report {} reads: write it to ${}, or set its report to none so its exit code decides (devflow-setup)",
                        wanted.name,
                        wanted.report.word(),
                        said.product,
                        said.report_dir()
                    )),
                    Some((_, result)) if result != "passed" => missing.push(format!(
                        "check `{}` {result} in {}: fix it (devflow-execution) and run the checks again",
                        wanted.name, run.name
                    )),
                    Some(_) => {}
                }
            }
            visual(said, config, run, &mut missing);
            if looked.criteria.is_empty() {
                unread(said, run, &mut missing);
            }
            rows = looked
                .criteria
                .iter()
                .map(|criterion| row(said, criterion, run))
                .collect();
            for row in rows.iter().filter(|row| !row.green) {
                missing.push(format!("criterion \"{}\": {}", row.criterion, row.evidence));
            }
        }
    }
    if looked.run.is_none() {
        rows = looked
            .criteria
            .iter()
            .map(|criterion| Row {
                criterion: criterion.clone(),
                evidence: "no run".to_owned(),
                green: false,
            })
            .collect();
    }
    let review = reviewed(looked, &mut missing);
    own_stages(looked, &mut missing);
    attacked(looked, &mut missing);
    exploits_green(looked, &mut missing);
    Checked {
        dialect: said,
        card: looked.card.to_owned(),
        run: looked.run.as_ref().map(|run| run.name.to_owned()),
        changed: looked.changed.map(str::to_owned),
        rows,
        checks,
        review,
        missing,
        no_code: looked.no_code,
        would_hold: Vec::new(),
        pending: pending(looked),
    }
}

/// The review's findings and the attack's holes still open below `block_on`.
fn pending(looked: &Looked) -> Vec<String> {
    let review = &looked.config.review;
    let findings = looked
        .review
        .as_ref()
        .map_or(&[][..], |seen| list(seen.findings, "findings"));
    let found = findings
        .iter()
        .filter(|one| crate::findings::open_below(one, &review.block_on, review.verify));
    let holes = attack_report(looked)
        .flatten()
        .map(|(_, report)| crate::attack::pending(report, &review.block_on))
        .unwrap_or_default();
    found
        .chain(holes)
        .map(|one| {
            format!(
                "`{}:{}` {} ({})",
                word(one, "file"),
                one["line"].as_u64().unwrap_or_default(),
                word(one, "title"),
                crate::attack::held_severity(one).map_or("unsaid", |severity| severity.word())
            )
        })
        .collect()
}

/// A card whose checkboxes sit under another heading has no criteria the
/// gate can hold it to: it does not pass until the heading is renamed.
fn unread(said: &Dialect, run: &Run, missing: &mut Vec<String>) {
    let seen = &run.evidence["criteria_unread"];
    let Some(count) = seen["count"].as_u64().filter(|count| *count > 0) else {
        return;
    };
    let unread = crate::criteria::Unread {
        heading: word(seen, "heading").to_owned(),
        count: usize::try_from(count).unwrap_or(usize::MAX),
        empty: seen["empty"].as_str().map(str::to_owned),
    };
    let fix = match (&unread.empty, unread.heading.is_empty()) {
        (Some(empty), _) => format!("put them under `## {empty}`"),
        (None, true) => format!("put them under `## {}`", crate::criteria::HEADING),
        (None, false) => format!(
            "rename `## {}` to `## {}`",
            unread.heading,
            crate::criteria::HEADING
        ),
    };
    missing.push(format!(
        "{}: {fix} and run {} again",
        crate::evidence::unread_said(said, &unread),
        said.tools.evidence
    ));
}

fn no_test(said: &Dialect) -> String {
    format!(
        "names no test: map it to its tests, or a proof file, in {}'s criteria",
        said.tools.evidence
    )
}

/// One criterion against the run: green when evidence.json maps it, on the
/// card, to tests that all passed and a proof file that is there.
fn row(said: &Dialect, criterion: &str, run: &Run) -> Row {
    let seen = list(run.evidence, "criteria")
        .iter()
        .find(|seen| plain(word(seen, "criterion")) == plain(criterion));
    let Some(seen) = seen else {
        return Row {
            criterion: criterion.to_owned(),
            evidence: no_test(said),
            green: false,
        };
    };
    let mut tests: Vec<String> = list(seen, "tests")
        .iter()
        .map(|test| format!("`{}` {}", word(test, "test"), word(test, "result")))
        .collect();
    let green = seen.get("green").and_then(Value::as_bool) == Some(true);
    if let Some(proof) = seen.get("proof").filter(|proof| proof.is_object()) {
        let (kind, path) = (word(proof, "kind"), word(proof, "path"));
        tests.push(
            if proof.get("exists").and_then(Value::as_bool) == Some(true) {
                format!("proved by {kind} {path}")
            } else {
                format!("{kind} {path} is not in the run's folder or the checkout")
            },
        );
    }
    Row {
        criterion: criterion.to_owned(),
        evidence: if green {
            format!("{} in run {}", tests.join(", "), run.name)
        } else if tests.is_empty() {
            no_test(said)
        } else {
            format!("{}: make them pass (devflow-execution)", tests.join(", "))
        },
        green,
    }
}

/// Screenshots, when the card has its own E2E spec and a check keeps them:
/// a passing spec with no picture proves nothing a person can see.
fn visual(said: &Dialect, config: &Config, run: &Run, missing: &mut Vec<String>) {
    let spec = run.evidence.get("spec");
    if spec
        .and_then(|spec| spec.get("exists"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return;
    }
    let keeping: Vec<&str> = config
        .stages
        .execution
        .checks
        .iter()
        .filter(|check| check.evidence.contains(&Kept::Screenshots))
        .map(|check| check.name.as_str())
        .collect();
    let pictures: usize = list(run.evidence, "checks")
        .iter()
        .filter(|check| keeping.contains(&word(check, "name")))
        .map(|check| list(check, "screenshots").len())
        .sum();
    if !keeping.is_empty() && pictures == 0 {
        missing.push(format!(
            "the {}'s E2E spec {} kept no screenshot: end each of its tests in one (devflow-execution)",
            said.item,
            word(spec.unwrap_or(&Value::Null), "path")
        ));
    }
}

/// Each own stage with a gate: passed, and since the last change to the code.
fn own_stages(looked: &Looked, missing: &mut Vec<String>) {
    let (stage, item) = (looked.dialect.tools.stage, looked.dialect.item);
    for step in looked.config.own_on() {
        if step
            .own
            .as_ref()
            .and_then(|own| own.gate.as_ref())
            .is_none()
        {
            continue;
        }
        let name = step.name();
        let seen = looked
            .stages
            .iter()
            .find(|(stage, _)| stage == name)
            .and_then(|(_, seen)| seen.as_ref());
        match seen {
            None => missing.push(format!(
                "the stage `{name}` ({}) has not passed its gate: follow its skill, then call {stage} with the {item}",
                step.uses
            )),
            Some((run, record)) if record.get("passed").and_then(Value::as_bool) != Some(true) => {
                missing.push(format!(
                    "the stage `{name}`'s gate failed in {run}: fix what it says and call {stage} again"
                ))
            }
            Some((run, _)) => {
                if let Some(changed) = looked.changed.filter(|changed| after(changed, run)) {
                    missing.push(format!(
                        "the stage `{name}`'s gate passed before the last change ({changed}): call {stage} again"
                    ));
                }
            }
        }
    }
}

/// The review: required where its stage is on, read wherever it exists.
fn reviewed(looked: &Looked, missing: &mut Vec<String>) -> Option<String> {
    let Some(review) = &looked.review else {
        if looked.config.stages.review.enabled && !looked.no_code {
            missing.push(
                "no review yet: run the review stage (devflow-review), which writes findings.json"
                    .to_owned(),
            );
        }
        return None;
    };
    let blocking = crate::findings::blocking(
        list(review.findings, "findings"),
        &looked.config.review.block_on,
        looked.config.review.verify,
    );
    for finding in blocking.iter().take(NAMED) {
        missing.push(format!(
            "finding `{}:{}` {} ({}) is in block_on: fix it (devflow-execution) and review again",
            word(finding, "file"),
            finding
                .get("line")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            word(finding, "title"),
            word(finding, "severity")
        ));
    }
    let pending: Vec<&str> = list(review.findings, "pending")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !pending.is_empty() {
        missing.push(format!(
            "the review has not covered {} yet: review them from its packet and call {} with its run and your reports (devflow-review)",
            pending.join(", "),
            looked.dialect.tools.review
        ));
    }
    if let Some(read) = looked.unreviewed {
        missing.push(format!(
            "the review read {}, and the code changed since: review again (devflow-review)",
            read.get(..12).unwrap_or(read)
        ));
    }
    if let Some(changed) = looked.changed.filter(|changed| after(changed, review.at)) {
        missing.push(format!(
            "the review is older than the last change ({changed}): review again (devflow-review)"
        ));
    }
    let left = crate::findings::left(list(review.findings, "findings")).len();
    Some(format!(
        "verdict {}, {} in block_on{}",
        match word(review.findings, "verdict") {
            "" => "unsaid",
            verdict => verdict,
        },
        blocking.len(),
        if left == 0 {
            String::new()
        } else {
            format!(
                ", {left} unconfirmed attack finding{} followed up",
                if left == 1 { "" } else { "s" }
            )
        }
    ))
}

/// The attack stage's newest report, when the gate was told it is due: an
/// `attack` entry in `stages`, its report once it ran.
fn attack_report<'a>(looked: &'a Looked) -> Option<Option<&'a (String, Value)>> {
    looked
        .stages
        .iter()
        .find(|(stage, _)| stage == crate::config::ATTACK)
        .map(|(_, seen)| seen.as_ref())
}

/// What the attack stage leaves missing; where no attack runs, why asking
/// for it again is no way out, and what is.
fn attacked(looked: &Looked, missing: &mut Vec<String>) {
    let before = missing.len();
    attack_missing(looked, missing);
    let asked = missing[before..]
        .iter()
        .any(|one| one.contains("devflow-attack"));
    if let (true, Err(why)) = (asked, crate::sandbox::attacks_here()) {
        // First: what follows asks for the attack.
        let why = format!("{why}, or the person changes stages.attack.run");
        missing.insert(before, why);
    }
}

/// The attack stage where it is due: it ran on the item, after the last
/// change with `per-item`. What it confirmed is held by its exploit tests.
fn attack_missing(looked: &Looked, missing: &mut Vec<String>) {
    let Some(seen) = attack_report(looked) else {
        return;
    };
    let item = looked.dialect.item;
    let stopped = looked.left.and_then(|left| left.stopped);
    match seen {
        None if stopped.is_some() => missing.extend(stopped.map(stopped_said)),
        None if looked.left.is_some_and(|left| left.uncopied.is_some()) => {
            let run = looked.left.and_then(|left| left.uncopied.as_deref());
            missing.push(format!(
                "the attack in {} has no copy outside the checkout, which devflow keeps of each one it runs, so it does not count (it ran on another machine, devflow's cache was cleared or cannot be written, or the report was not devflow's): run the attack stage again (devflow-attack)",
                run.unwrap_or_default()
            ));
        }
        None => missing.push(format!(
            "the attack stage has not run on this {item}: run it (devflow-attack), which keeps attack.json"
        )),
        Some((run, report)) => {
            if let Some(why) = crate::attack::failed(report) {
                missing.push(format!(
                    "the attack did not run in {run} ({why}): run the attack stage again (devflow-attack), or set stages.attack.run off"
                ));
                return;
            }
            if let Some(rounds) = stopped {
                missing.push(stopped_said(rounds));
                return;
            }
            if crate::attack::unanswered(report) {
                missing.push(format!(
                    "the attack in {run} shows nothing (no attacker's answer read, or no hypothesis tried): run the attack stage again (devflow-attack)"
                ));
            }
            let per_item = looked.config.stages.attack.run == crate::config::AttackRun::PerItem;
            match looked.left {
                Some(left) => unread_by_attacks(left, per_item, missing),
                None => {
                    if let Some(changed) =
                        looked.changed.filter(|changed| per_item && after(changed, run))
                    {
                        missing.push(format!(
                            "the attack is older than the last change ({changed}) and runs per-item: run the attack stage again (devflow-attack)"
                        ));
                    }
                }
            }
            proofs(looked, report, missing);
            past_cap(looked, report, missing);
            could_not_run(looked, report, missing);
            never_run(looked, report, missing);
        }
    }
}

/// Each hypothesis at `block_on` nobody ran ([`crate::attack::unrun`]).
fn never_run(looked: &Looked, report: &Value, missing: &mut Vec<String>) {
    let left = crate::attack::unrun(report, &looked.config.review.block_on);
    missing.extend(left.iter().take(NAMED).map(|one| {
        format!(
            "the hypothesis `{}:{}` {} was never run, so nothing shows its hole is not there: run its exploit in the session and send `verified`, confirmed or refuted (devflow-attack)",
            word(one, "file"),
            one.get("line").and_then(Value::as_u64).unwrap_or_default(),
            word(one, "title")
        )
    }));
    if left.len() > NAMED {
        missing.push(format!(
            "and {} more hypotheses never run (devflow-attack)",
            left.len() - NAMED
        ));
    }
}

/// What an agent is told once the rounds are over.
pub fn stopped_said(rounds: usize) -> String {
    format!(
        "{rounds} rounds of the attack in a row left a hole open at block_on, the most this project allows: stop here. Attack and fix nothing more, tell the person what is still open and wait: only they decide how this goes on"
    )
}

/// The first few of `files`, and how many more.
fn some_of(files: &[String]) -> String {
    let mut said = files
        .iter()
        .take(NAMED)
        .map(|file| format!("`{file}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if files.len() > NAMED {
        said.push_str(&format!(" and {} more", files.len() - NAMED));
    }
    said
}

/// The item's code no attack read as it stands, and the holes whose proof
/// that code left behind.
fn unread_by_attacks(left: &Left, per_item: bool, missing: &mut Vec<String>) {
    let covered = &left.covered;
    if left.due && covered.files.is_empty() && covered.last.is_none() {
        missing.push(
            "HEAD shares no commit with where the work started, so nobody can say what changed: put the work back on the branch it came from (devflow-execution)"
                .to_owned(),
        );
    } else if left.due {
        let files = some_of(&covered.files);
        missing.push(match &covered.last {
            Some(last) => format!(
                "the attack in {} read {}, and {files} changed since: run the attack stage again (devflow-attack), which reads only that change",
                last.run,
                last.head.get(..12).unwrap_or(&last.head)
            ),
            None => format!(
                "no attack read the whole change ({files}): run the attack stage (devflow-attack) with no `base`"
            ),
        });
    }
    if per_item && !covered.untracked.is_empty() {
        missing.push(format!(
            "{} came after the attack and is in no commit: commit or remove it, and run the attack stage again (devflow-attack)",
            some_of(&covered.untracked)
        ));
    }
    if !covered.reopened.is_empty() {
        let titles: Vec<String> = covered
            .reopened
            .iter()
            .take(NAMED)
            .map(|one| format!("{} (run {})", one.title, one.run))
            .collect();
        missing.push(format!(
            "no proof shows these holes shut in the code as it stands: {}: run the attack stage again (devflow-attack), which proves them again first",
            titles.join("; ")
        ));
    }
}

/// The confirmed holes at `block_on` past the most one attack runs again:
/// open, though the newest attack did not run them.
fn past_cap(looked: &Looked, report: &Value, missing: &mut Vec<String>) {
    let block_on = &looked.config.review.block_on;
    let held = crate::attack::past_cap(report)
        .filter(|one| {
            crate::attack::held_severity(one).is_some_and(|severity| block_on.contains(&severity))
        })
        .count();
    if held > 0 {
        missing.push(format!(
            "{held} confirmed hypotheses were past the most one attack runs again, so they are still open: fix them and run the attack stage again (devflow-attack)"
        ));
    }
}

/// Each hypothesis the attack could not run for its environment or build
/// that holds the item ([`crate::attack::env_held`]): at `block_on`, or a
/// hole an earlier run confirmed. An attack that could not run is no
/// evidence; below `block_on`, a new one is only the report's warning.
fn could_not_run(looked: &Looked, report: &Value, missing: &mut Vec<String>) {
    let held = crate::attack::env_held(report, &looked.config.review.block_on);
    missing.extend(held.iter().take(NAMED).map(|one| {
        format!(
            "the hypothesis `{}:{}` {} could not run (env_error: its environment or build failed, not its assertion): fix stages.attack.test and run the attack again, or run its exploit in the session and send `verified` (devflow-attack)",
            word(one, "file"),
            one.get("line").and_then(Value::as_u64).unwrap_or_default(),
            word(one, "title")
        )
    }));
    if held.len() > NAMED {
        missing.push(format!(
            "and {} more hypotheses that could not run (devflow-attack)",
            held.len() - NAMED
        ));
    }
}

/// Each hypothesis the sandbox confirmed, closed only by its proof: red at
/// its base, green at HEAD, and no older than the last change. So is a hole
/// it confirmed before and a run shows shut since ([`crate::attack::fixed`]).
/// A variant found outside the diff is followed up apart, and needs none.
fn proofs(looked: &Looked, report: &Value, missing: &mut Vec<String>) {
    let block_on = &looked.config.review.block_on;
    // Every one is checked; the messages name the first few.
    let open: Vec<String> = list(report, "hypotheses")
        .iter()
        .filter(|one| crate::attack::holds_by_proof(one))
        .filter(|one| {
            crate::attack::held_severity(one).is_some_and(|severity| block_on.contains(&severity))
        })
        .filter_map(|one| {
            let named = format!(
                "the {} `{}:{}` {}",
                if crate::attack::fixed(one) {
                    "hole confirmed before and green since"
                } else {
                    "confirmed hypothesis"
                },
                word(one, "file"),
                one.get("line").and_then(Value::as_u64).unwrap_or_default(),
                word(one, "title")
            );
            if let Some(why) = crate::attack::unproven(one) {
                return Some(format!("{named}: {why} (devflow-attack)"));
            }
            let proven = word(&one["proof"], "ran_at");
            let at = word(&one["proof"]["head"], "commit");
            if looked
                .left
                .is_some_and(|left| left.covered.stale.iter().any(|stale| stale == at))
            {
                return Some(format!(
                    "{named}: its proof ({proven}) ran at {}, and the code changed since: prove it again (devflow-attack)",
                    at.get(..12).unwrap_or(at)
                ));
            }
            looked.changed.filter(|changed| after(changed, proven)).map(|changed| {
                format!(
                    "{named}: its proof ({proven}) is older than the last change ({changed}): prove it again (devflow-attack)"
                )
            })
        })
        .collect();
    missing.extend(open.iter().take(NAMED).cloned());
    if open.len() > NAMED {
        missing.push(format!(
            "and {} more confirmed hypotheses without a proof that holds (devflow-attack)",
            open.len() - NAMED
        ));
    }
}

/// The exploit tests the review and the attack confirmed, each wanted green
/// in the newest run: the hole they showed must stay shut. A test is green
/// when the run saw it pass, as a red test now green or a criterion's.
fn exploits_green(looked: &Looked, missing: &mut Vec<String>) {
    let Some(run) = &looked.run else {
        return;
    };
    let mut wanted = Vec::new();
    if let Some(review) = &looked.review {
        let kept = crate::findings::exploits_in(review.findings);
        let confirmed = crate::findings::exploits(list(review.findings, "findings"));
        wanted = crate::findings::with_exploits(&kept, &confirmed);
        // One below `block_on` is pending: its hole asks for no fix now.
        // Each list lets go only of its own.
        let rules = &looked.config.review;
        let findings = list(review.findings, "findings");
        let below = crate::findings::exploits_below(findings, &rules.block_on, rules.verify);
        wanted.retain(|exploit| {
            let test = word(exploit, "test").trim();
            let holds = |finding: &&Value| {
                crate::findings::blocks(finding, &rules.block_on, rules.verify)
                    && word(&finding["verified"], "test").trim() == test
            };
            !below.iter().any(|one| one == test) || findings.iter().any(|one| holds(&one))
        });
    }
    if let Some(Some((_, report))) = attack_report(looked) {
        let test = |one: &Value| word(&one["exploit"], "test").trim().to_owned();
        let pending = crate::attack::pending(report, &looked.config.review.block_on);
        let below: Vec<String> = pending.iter().map(|one| test(one)).collect();
        let held: Vec<String> = list(report, "hypotheses")
            .iter()
            .filter(|one| word(one, "status") == "confirmed" && !pending.contains(one))
            .map(test)
            .collect();
        let mut shown = crate::attack::exploits(report);
        shown.retain(|exploit| {
            let test = word(exploit, "test").trim().to_owned();
            !below.contains(&test) || held.contains(&test)
        });
        wanted = crate::findings::with_exploits(&wanted, &shown);
    }
    let passed = |test: &str| {
        list(run.evidence, "red")
            .iter()
            .any(|red| word(red, "test").trim() == test && word(red, "now") == "passed")
            || list(run.evidence, "criteria").iter().any(|seen| {
                list(seen, "tests")
                    .iter()
                    .any(|one| word(one, "test").trim() == test && word(one, "result") == "passed")
            })
    };
    let red: Vec<&Value> = wanted
        .iter()
        .filter(|exploit| !passed(word(exploit, "test").trim()))
        .collect();
    for exploit in red.iter().take(NAMED) {
        missing.push(format!(
            "the exploit test `{}` (`{}:{}` {}) is not green in run {}: keep it, fix the hole it shows, and pass it to {} in `red` or a criterion's tests (devflow-execution)",
            word(exploit, "test"),
            word(exploit, "file"),
            exploit.get("line").and_then(Value::as_u64).unwrap_or_default(),
            word(exploit, "title"),
            run.name,
            looked.dialect.tools.evidence
        ));
    }
}

/// What Decisions said of the `devflow-done` rubric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub rubric: String,
    pub mode: Mode,
    /// `pass`, `grey`, `fail` or `skipped`.
    pub outcome: String,
    /// Why it was skipped, or the questions that failed.
    pub said: Vec<String>,
}

/// The gate: the checks, and what Decisions said when it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub checked: Checked,
    pub decisions: Option<Judged>,
    /// When it was run, as a run's stamp.
    pub at: String,
}

impl Gate {
    /// The gate; a failing rubric holds the card only in `enforce`, which
    /// is the person's click. A skip never does: without Decisions the
    /// checks alone decide.
    pub fn new(mut checked: Checked, decisions: Option<Judged>, at: &str) -> Gate {
        if let Some(judged) = decisions
            .as_ref()
            .filter(|judged| judged.mode == Mode::Enforce && judged.outcome == "fail")
        {
            checked.missing.push(format!(
                "Decisions judged {} failing ({}): look again at what it names",
                judged.rubric,
                judged.said.join(", ")
            ));
        }
        Gate {
            checked,
            decisions,
            at: at.to_owned(),
        }
    }

    pub fn passed(&self) -> bool {
        self.checked.missing.is_empty()
    }

    /// The criteria with evidence, of all the card lists.
    pub fn counted(&self) -> (usize, usize) {
        let rows = &self.checked.rows;
        (rows.iter().filter(|row| row.green).count(), rows.len())
    }

    /// The one line the comment starts with.
    pub fn headline(&self) -> String {
        let (with, of) = self.counted();
        format!("{PREFIX}gate: {with} of {of} criteria with evidence")
    }

    /// What tells one failing look from the next: a turn that changed none
    /// of it made no progress.
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}",
            self.checked.run.as_deref().unwrap_or_default(),
            self.checked.changed.as_deref().unwrap_or_default(),
            self.checked.missing.join("|")
        )
    }

    /// Why a stop is sent back: short, and what to do about it.
    pub fn reason(&self) -> String {
        let missing = &self.checked.missing;
        let dialect = self.checked.dialect;
        let mut said = format!(
            "{} — the {} is not done yet:\n",
            self.headline(),
            dialect.item
        );
        for item in missing.iter().take(NAMED) {
            said.push_str(&format!("- {item}\n"));
        }
        if missing.len() > NAMED {
            said.push_str(&format!(
                "- and {} more in gate.json\n",
                missing.len() - NAMED
            ));
        }
        said.push_str(&format!(
            "Fix what is listed, run {} and call {} before \
             saying it is done. If you are stopping for the person's answer instead, ask it and stop.",
            dialect.tools.evidence, dialect.tools.gate
        ));
        said
    }
}

fn decisions_json(gate: &Gate) -> Value {
    gate.decisions.as_ref().map_or(Value::Null, |judged| {
        json!({
            "rubric": judged.rubric,
            "mode": judged.mode.word(),
            "outcome": judged.outcome,
            "said": judged.said,
        })
    })
}

/// `gate.json`: everything the gate looked at and decided.
pub fn recorded(gate: &Gate) -> Value {
    let (with, of) = gate.counted();
    let checked = &gate.checked;
    json!({
        "card": checked.card,
        "at": gate.at,
        "passed": gate.passed(),
        "run": checked.run,
        "changed": checked.changed,
        "criteria_with_evidence": with,
        "criteria": of,
        "rows": checked.rows.iter().map(|row| json!({
            "criterion": row.criterion, "evidence": row.evidence, "green": row.green,
        })).collect::<Vec<_>>(),
        "checks": checked.checks.iter().map(|(name, result)| json!({ "name": name, "result": result })).collect::<Vec<_>>(),
        "review": checked.review,
        "missing": checked.missing,
        "would_hold": checked.would_hold,
        "pending": checked.pending,
        "no_code": checked.no_code,
        "decisions": decisions_json(gate),
    })
}

/// What the agent is answered: passed, or what is missing.
pub fn answer(gate: &Gate, file: Option<&str>) -> Value {
    let (with, of) = gate.counted();
    let said = gate.checked.dialect;
    let mut answer = json!({
        "result": if gate.passed() { "passed" } else { "failed" },
        "criteria": format!("{with} of {of}"),
        "missing": gate.checked.missing,
        "run": gate.checked.run,
        "gate": file,
        "decisions": decisions_json(gate),
        "next": if gate.passed() {
            format!(
                "Write the handoff note with {}, then {}.",
                said.tools.handoff, said.tools.finish
            )
        } else {
            format!(
                "Leave the {} where it is: fix what is missing in the stage named, then call the gate again.",
                said.item
            )
        },
    });
    if !gate.checked.would_hold.is_empty() {
        answer["would_hold"] = json!(gate.checked.would_hold);
    }
    if !gate.checked.pending.is_empty() {
        answer["pending"] = json!(gate.checked.pending);
    }
    answer
}

/// A cell of the comment's table, kept to one line.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// The most pending findings the comment lists.
const MOST_PENDING: usize = 10;

/// The comment devpit signs on the card, in the completion skill's table.
pub fn comment(gate: &Gate) -> String {
    let checked = &gate.checked;
    let fresh = match (&checked.run, &checked.changed) {
        (Some(run), Some(changed)) if after(changed, run) => "no",
        (Some(_), Some(_)) => "yes",
        (Some(_), None) => "unknown",
        (None, _) => "no",
    };
    let mut text = format!(
        "{}\n\n| Claim | Evidence | Fresh |\n|---|---|---|\n",
        gate.headline()
    );
    for row in &checked.rows {
        text.push_str(&format!(
            "| {} | {} | {} |\n",
            cell(&row.criterion),
            cell(&row.evidence),
            if row.green { fresh } else { "no" }
        ));
    }
    let checks: Vec<String> = checked
        .checks
        .iter()
        .map(|(name, result)| format!("`{name}` {result}"))
        .collect();
    text.push_str(&format!(
        "| checks green | {} | {fresh} |\n",
        cell(&if checks.is_empty() {
            "no run".to_owned()
        } else {
            checks.join(", ")
        })
    ));
    if let Some(review) = &checked.review {
        text.push_str(&format!("| review clear | {} | |\n", cell(review)));
    }
    if let Some(judged) = &gate.decisions {
        text.push_str(&format!(
            "| Decisions | {}: {} ({}) | |\n",
            judged.rubric,
            judged.outcome,
            judged.mode.word()
        ));
    }
    if gate.passed() {
        text.push_str("\nPassed.\n");
    } else {
        text.push_str("\nNot done yet:\n");
        for item in &checked.missing {
            text.push_str(&format!("- {item}\n"));
        }
    }
    if !checked.would_hold.is_empty() {
        text.push_str("\nHolds nothing, but would with `coverage: enforce`:\n");
        for item in &checked.would_hold {
            text.push_str(&format!("- {item}\n"));
        }
    }
    if !checked.pending.is_empty() {
        text.push_str("\nPending, below `block_on`: holds nothing and asks for no other round:\n");
        for item in checked.pending.iter().take(MOST_PENDING) {
            text.push_str(&format!("- {}\n", item.replace('\n', " ")));
        }
        if checked.pending.len() > MOST_PENDING {
            text.push_str(&format!(
                "- and {} more, in gate.json\n",
                checked.pending.len() - MOST_PENDING
            ));
        }
    }
    text
}

/// One session's stops sent back in a row, and what the last one looked like.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Streak {
    pub blocks: usize,
    pub last: Option<String>,
}

/// What a stop is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// The turn ends.
    Let,
    /// The turn goes on, told why.
    Block(String),
    /// The turn ends with the gate failing, and the person is told.
    Warn(String),
}

/// A stop answered: let go when the gate passed, sent back when it failed,
/// and only warned about once the session has been sent back `cap` times in
/// a row — or sent back and came back with nothing changed, which is a
/// turn waiting on the person, not one making progress. A stop the CLI did
/// not continue starts the count again.
pub fn said(hook: &Hook, streak: &mut Streak, failed: Option<(String, String)>) -> Said {
    if !hook.continued {
        *streak = Streak::default();
    }
    let Some((fingerprint, reason)) = failed else {
        *streak = Streak::default();
        return Said::Let;
    };
    let stuck = hook.continued && streak.last.as_deref() == Some(fingerprint.as_str());
    if streak.blocks >= hook.cap || stuck {
        let sent_back = streak.blocks;
        *streak = Streak::default();
        return Said::Warn(format!(
            "Devflow's gate let this turn end without its evidence, after sending it back {sent_back} time{}. {reason}",
            if sent_back == 1 { "" } else { "s" }
        ));
    }
    streak.blocks += 1;
    streak.last = Some(fingerprint);
    Said::Block(reason)
}

/// The hook's reply, as Claude Code and Codex both read it: nothing lets
/// the turn end, a block sends it on with the reason as its next prompt.
pub fn reply(said: &Said) -> Value {
    match said {
        Said::Let => json!({}),
        Said::Block(reason) => json!({ "decision": "block", "reason": reason }),
        Said::Warn(message) => json!({ "systemMessage": message }),
    }
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
