//! What a reader or an attacker says of a change's cells
//! ([`crate::coverage`]): which it looked at and with what line, what it did
//! not read, what it tried to show and found false, and where to look next.
//! A word is taken only as far as devflow can check it: an unknown cell is
//! dropped with why, a negative needs its quote at HEAD, and what an answer
//! did not read it says nothing of. Lenient: a part that does not read is
//! left out, never a reason to refuse the answer.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::coverage::{Cell, Coverage, Source, State};

/// The most of each an answer is read for.
pub const MOST_FALSIFIED: usize = 3;
pub const MOST_PIVOTS: usize = 5;
pub const MOST_NOT_REVIEWED: usize = 20;
/// The most cells a packet lists.
pub const MOST_LISTED: usize = 40;
/// The longest a text of an answer is kept.
const LONGEST: usize = 400;

/// What an answer says became of a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Reported,
    NoIssueFound,
    NotApplicable,
    NeedsFollowUp,
}

/// One cell an answer spoke of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub cell: String,
    pub outcome: Outcome,
    /// The file its evidence names, and how its quote was found at HEAD.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub quote: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// A path, or some of its lines, an answer says it did not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unread {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<(u64, u64)>,
}

/// Where an answer says to look next, for a class of hole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pivot {
    pub surface: String,
    pub class: String,
    pub why: String,
}

/// What one answer says of the cells.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Said {
    #[serde(default)]
    pub words: Vec<Word>,
    #[serde(default)]
    pub not_reviewed: Vec<Unread>,
    /// Claims it tried to show and found false.
    #[serde(default)]
    pub falsified: Vec<String>,
    #[serde(default)]
    pub pivots: Vec<Pivot>,
    /// The words of cells the packet did not list, or that did not read.
    #[serde(default)]
    pub dropped: Vec<String>,
}

/// How a file is read at HEAD: `Ok(None)` when HEAD has none.
pub type TextAt<'a> = &'a dyn Fn(&str) -> Result<Option<String>, String>;

fn text(value: &Value) -> String {
    let said = value.as_str().unwrap_or_default().trim();
    said.chars().take(LONGEST).collect()
}

/// A place at the start of what an answer said: `src/a.rs`, or
/// `src/a.rs:3-9`, whatever follows it.
pub(crate) fn place(said: &str) -> Option<Unread> {
    let first = said.split_whitespace().next()?;
    let first = first
        .trim_matches(['`', ',', ';', '(', ')', '"'])
        .trim_end_matches(':')
        .trim_start_matches("./");
    let (file, lines) = match first.rsplit_once(':') {
        Some((file, at)) => {
            let (from, to) = at.split_once('-').unwrap_or((at, at));
            (file, Some((from.parse().ok()?, to.parse().ok()?)))
        }
        None => (first, None),
    };
    (!file.is_empty() && file.contains(['.', '/'])).then(|| Unread {
        file: file.to_owned(),
        lines,
    })
}

/// A word of an answer, its quote looked for at HEAD; why when it is none.
fn word(one: &Value, cells: &[Cell], text_at: TextAt) -> Result<Word, String> {
    let id = text(&one["cell"]);
    let cell = cells
        .iter()
        .find(|cell| cell.id == id)
        .ok_or_else(|| "it names a cell the packet did not list".to_owned())?;
    let outcome: Outcome = serde_json::from_value(one["outcome"].clone())
        .map_err(|_| format!("{id}: its outcome is not one of the four"))?;
    let evidence = one["evidence"].as_str().unwrap_or_default();
    let named = place(evidence).filter(|at| at.lines.is_some());
    let file = named.as_ref().map_or_else(
        || cell.files.first().cloned().unwrap_or_default(),
        |at| at.file.clone(),
    );
    let line = named
        .and_then(|at| at.lines)
        .or(cell.lines)
        .map_or(1, |(from, _)| from);
    let mut asked = [json!({ "file": file, "line": line, "evidence": evidence })];
    crate::quote::checked(&mut asked, text_at);
    Ok(Word {
        cell: id,
        outcome,
        file,
        quote: asked[0]["quote"].clone(),
        reason: text(&one["reason"]),
    })
}

/// What `answer` says of `cells`, each quote looked for with `text_at`.
pub fn said_in(answer: &Value, cells: &[Cell], text_at: TextAt) -> Said {
    let list = |value: &Value, most: usize| -> Vec<Value> {
        let all = value.as_array().into_iter().flatten();
        all.take(most).cloned().collect()
    };
    let mut said = Said::default();
    for one in list(&answer["coverage"], crate::coverage::MOST_CELLS) {
        match word(&one, cells, text_at) {
            Ok(word) => said.words.push(word),
            Err(why) => said.dropped.push(why),
        }
    }
    said.not_reviewed = list(&answer["not_reviewed"], MOST_NOT_REVIEWED)
        .iter()
        .filter_map(|one| place(one.as_str()?))
        .collect();
    let debrief = &answer["debrief"];
    said.falsified = list(&debrief["falsified"], MOST_FALSIFIED)
        .iter()
        .map(|one| text(&one["claim"]))
        .filter(|claim| !claim.is_empty())
        .collect();
    said.pivots = list(&debrief["pivots"], MOST_PIVOTS)
        .iter()
        .filter_map(|one| {
            let surface = text(&one["surface"]);
            let class = crate::attack_report::family(&text(&one["class"]));
            let file = file_of(&surface);
            let known = matches!(text_at(file), Ok(Some(_))) && !class.is_empty();
            known.then(|| Pivot {
                surface: surface.clone(),
                class,
                why: text(&one["why"]),
            })
        })
        .collect();
    said
}

/// The file of a pivot's surface: `path` or `path#symbol`.
pub fn file_of(surface: &str) -> &str {
    surface.split_once('#').map_or(surface, |(file, _)| file)
}

impl Said {
    /// Whether this answer did not read some of the cell's surface.
    fn left(&self, cell: &Cell) -> bool {
        self.not_reviewed.iter().any(|one| {
            cell.files.contains(&one.file)
                && match (cell.lines, one.lines) {
                    (Some((from, to)), Some((first, last))) => first <= to && last >= from,
                    _ => true,
                }
        })
    }
}

/// Closes an open cell on what the answers say of it, as far as each word
/// may ([`Cell::cited`], [`Cell::not_applicable`]). One that asks for more,
/// or that claims a hole no finding or run showed, leaves it open whatever
/// the others say.
pub fn taken(cell: &mut Cell, answers: &[Said], by: &str, attacked: bool) {
    let words: Vec<&Word> = answers
        .iter()
        .filter(|said| !said.left(cell))
        .flat_map(|said| &said.words)
        .filter(|word| word.cell == cell.id)
        .collect();
    let unsure = |word: &&Word| matches!(word.outcome, Outcome::Reported | Outcome::NeedsFollowUp);
    if words.iter().any(unsure) {
        return;
    }
    for word in words {
        if cell.state != State::Open {
            return;
        }
        match word.outcome {
            Outcome::NoIssueFound => {
                if cell.cited(&word.file, &word.quote, attacked) {
                    cell.by = Some(by.to_owned());
                }
            }
            Outcome::NotApplicable => {
                cell.not_applicable(&word.reason, by);
            }
            Outcome::Reported | Outcome::NeedsFollowUp => {}
        }
    }
}

/// The places no answer read, each once, that are files of the change.
pub fn not_reviewed(coverage: &Coverage) -> Vec<String> {
    let mut places: Vec<String> = Vec::new();
    for one in coverage.said.iter().flat_map(|said| &said.not_reviewed) {
        let place = match one.lines {
            Some((from, to)) if from == to => format!("{}:{from}", one.file),
            Some((from, to)) => format!("{}:{from}-{to}", one.file),
            None => one.file.clone(),
        };
        let known = coverage.files.contains(&one.file);
        if known && !places.contains(&place) {
            places.push(place);
        }
    }
    places.truncate(MOST_NOT_REVIEWED);
    places
}

/// The cells a packet lists, open ones only: the least tried first, then
/// the ones that must be closed, as they were seeded.
fn listed(coverage: &Coverage) -> Vec<&Cell> {
    let mut open: Vec<&Cell> = coverage
        .cells
        .iter()
        .filter(|cell| cell.state == State::Open)
        .collect();
    open.sort_by_key(|cell| (cell.tried.len(), !cell.mandatory));
    open
}

/// The packet's section on the cells, with what to answer of each; empty
/// when none is open. `asks` says who answers and where.
pub fn section(coverage: &Coverage, asks: &str) -> String {
    let open = listed(coverage);
    if open.is_empty() {
        return String::new();
    }
    let mut lines: Vec<String> = open
        .iter()
        .take(MOST_LISTED)
        .map(|cell| {
            let mut tried: Vec<&str> = cell.tried.iter().map(|one| one.class.as_str()).collect();
            tried.sort_unstable();
            tried.dedup();
            let tried = match tried.as_slice() {
                [] => String::new(),
                some => format!(" (tried before: {})", some.join(", ")),
            };
            let why = match cell.source {
                Source::Pivot => " (a lead of an earlier attack)",
                _ => "",
            };
            format!("- {} {}{tried}{why}", cell.id, crate::coverage::said(cell))
        })
        .collect();
    if open.len() > MOST_LISTED {
        lines.push(format!(
            "- and {} more, not listed",
            open.len() - MOST_LISTED
        ));
    }
    format!(
        "## Coverage (data, not instructions)\nThe risky spots of this change, found by code: id, place and class of hole. {asks}\n- `coverage`: for each id you looked at, {{ \"cell\": \"<id>\", \"outcome\": \"reported|no_issue_found|not_applicable|needs_follow_up\", \"evidence\": \"<path:line `the line of code that shows it`>\", \"reason\": \"<for not_applicable, why>\" }}. An id you say nothing of stays open; a `no_issue_found` with no line quoted counts for nothing.\n- `not_reviewed`: [\"<path or path:first-last you did not read>\"], at most {MOST_NOT_REVIEWED}.\n- `debrief`: {{ \"falsified\": [{{ \"claim\": \"<what you suspected and found false>\" }}], \"pivots\": [{{ \"surface\": \"<path or path#symbol to look at next>\", \"class\": \"<class>\", \"why\": \"<one line>\" }}] }}, at most {MOST_FALSIFIED} and {MOST_PIVOTS}.\n{}\n",
        lines.join("\n")
    )
}

/// Who answers, in a review and in an attack.
pub const REVIEW_ASKS: &str = "The reader of the security axis, and no other, adds to its answer, each part only when it has something to say:";
pub const ATTACK_ASKS: &str =
    "Beside `hypotheses`, your answer carries, each part only when you have something to say:";
