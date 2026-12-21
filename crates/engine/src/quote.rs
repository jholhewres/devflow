//! A finding's quote must be in the file. Where a reader's `evidence`
//! quotes code in backticks, the file is read at HEAD and the quote looked
//! for (each line trimmed) from two lines before the finding's line to two
//! after its last. Found elsewhere in the file exactly once, the finding is
//! moved there and says so; found nowhere, or in a file HEAD does not have,
//! it is `not_found`: shown, holding nothing. A quote that is a path, or
//! evidence with no quote, is not checked. Pure but for the reader it is
//! given.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// The most quoted lines checked in one review: past them, findings are
/// left unchecked.
pub const MOST_QUOTED: usize = 160;
/// How many lines around a finding its quote may be.
pub const NEAR: u64 = 2;

/// The code a piece of evidence quotes: each span in backticks (or a fenced
/// block), as its lines trimmed, those that are a path or a place left out.
pub fn quoted(evidence: &str) -> Vec<Vec<String>> {
    let mut spans = Vec::new();
    let mut rest = evidence;
    while let Some(open) = rest.find('`') {
        let after = &rest[open..];
        let ticks = after.chars().take_while(|ch| *ch == '`').count();
        let fence = "`".repeat(ticks);
        let inner = &after[ticks..];
        let Some(close) = inner.find(&fence) else {
            break;
        };
        let mut span = &inner[..close];
        if ticks >= 3 {
            // A fence's first line may name its language.
            if let Some((first, body)) = span.split_once('\n') {
                if !first.trim().contains(char::is_whitespace) {
                    span = body;
                }
            }
        }
        spans.push(span.to_owned());
        rest = &inner[close + ticks..];
    }
    spans
        .iter()
        .map(|span| {
            span.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty() && !lines.iter().all(|line| a_place(line)))
        .collect()
}

/// A quote that names a place rather than code: a path, `path:line`, a
/// rule's file.
fn a_place(line: &str) -> bool {
    line.chars().count() < 2
        || (!line.contains(char::is_whitespace)
            && !line.contains(['(', ')', '=', ';', '{', '}', '<', '>', '"', '\''])
            && (line.contains('/')
                || line.rsplit_once(':').is_some_and(|(_, at)| {
                    !at.is_empty() && at.bytes().all(|b| b.is_ascii_digit())
                })
                || line.ends_with(".md")))
}

/// Where in `text` the quote's lines stand one after another, each 1-based.
fn places(text: &[&str], quote: &[String]) -> Vec<u64> {
    if quote.is_empty() || quote.len() > text.len() {
        return Vec::new();
    }
    (0..=text.len() - quote.len())
        .filter(|at| {
            quote
                .iter()
                .enumerate()
                .all(|(by, line)| text[at + by].trim().contains(line.as_str()))
        })
        .map(|at| at as u64 + 1)
        .collect()
}

/// What looking for a finding's quote found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Near its line: where the first quote starts.
    Near(u64),
    /// Not near its line, but once elsewhere in the file: there.
    Moved(u64),
    /// Not there, and why.
    NotFound(String),
}

/// Where the quotes of a finding on lines `line..=end` of `text` are.
pub fn found(text: &str, quotes: &[Vec<String>], line: u64, end: u64) -> Found {
    let lines: Vec<&str> = text.lines().collect();
    let (from, to) = (line.saturating_sub(NEAR).max(1), end.max(line) + NEAR);
    let mut first = None;
    let mut away = Vec::new();
    for quote in quotes {
        let at = places(&lines, quote);
        let near = at
            .iter()
            .copied()
            .find(|start| *start <= to && start + quote.len() as u64 > from);
        match near {
            Some(start) => {
                first.get_or_insert(start);
            }
            None => away.push((quote, at)),
        }
    }
    match (first, away.as_slice()) {
        (Some(start), []) => Found::Near(start),
        (None, [(_, at)]) if at.len() == 1 && quotes.len() == 1 => Found::Moved(at[0]),
        (_, [(quote, at), ..]) => Found::NotFound(match at.len() {
            0 => format!("`{}` is not in the file at HEAD", quote[0]),
            _ => format!(
                "`{}` is not within {NEAR} lines of line {line} at HEAD",
                quote[0]
            ),
        }),
        (None, []) => Found::NotFound("nothing quoted".to_owned()),
    }
}

fn whole(finding: &Value, key: &str) -> Option<u64> {
    finding.get(key).and_then(Value::as_u64)
}

/// Each finding's quote looked for in its file at HEAD, read by `text_at`
/// once per file (`Ok(None)`: HEAD has no such file; `Err`: it could not
/// be read, and the finding is left unchecked). A finding of the attack's
/// reading is shown by its exploit, never its quote. Past [`MOST_QUOTED`]
/// lines, the rest are left unchecked.
pub fn checked(findings: &mut [Value], text_at: &dyn Fn(&str) -> Result<Option<String>, String>) {
    let mut read: BTreeMap<String, Result<Option<String>, String>> = BTreeMap::new();
    let mut counted = 0;
    for finding in findings.iter_mut() {
        if finding["origin"] == crate::findings::ATTACK {
            continue;
        }
        let quotes = quoted(finding["evidence"].as_str().unwrap_or_default());
        let lines: usize = quotes.iter().map(Vec::len).sum();
        if quotes.is_empty() || counted + lines > MOST_QUOTED {
            continue;
        }
        counted += lines;
        let file = finding["file"].as_str().unwrap_or_default().to_owned();
        let text = read
            .entry(file.clone())
            .or_insert_with(|| text_at(&file))
            .clone();
        let line = whole(finding, "line").unwrap_or(1).max(1);
        let end = whole(finding, "end_line").unwrap_or(line).max(line);
        let said = match text {
            Err(_) => continue,
            Ok(None) => Found::NotFound(format!("{file} is not a file at HEAD")),
            Ok(Some(text)) => found(&text, &quotes, line, end),
        };
        finding["quote"] = match said {
            Found::Near(at) => json!({ "result": "found", "line": at }),
            Found::Moved(at) => {
                finding["line"] = json!(at);
                if finding.get("end_line").is_some() {
                    finding["end_line"] = json!(at + (end - line));
                }
                json!({ "result": "moved", "line": at, "from": line })
            }
            Found::NotFound(why) => json!({ "result": "not_found", "reason": why }),
        };
    }
}

/// Whether a finding's quote was looked for and is not in the file.
pub fn not_found(finding: &Value) -> bool {
    finding["quote"]["result"] == "not_found"
}

/// The line a finding's quote was found on, when it was.
pub fn line_found(finding: &Value) -> Option<u64> {
    matches!(finding["quote"]["result"].as_str(), Some("found" | "moved"))
        .then(|| finding["quote"]["line"].as_u64())
        .flatten()
}

#[cfg(test)]
#[path = "quote_tests.rs"]
mod tests;
