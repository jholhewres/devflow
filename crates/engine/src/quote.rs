//! A finding's quotes must be somewhere. Where a reader's `evidence`
//! quotes code in backticks, each quote is looked for at HEAD: in the file a
//! place before it names (`sbmh.js:48 \`...\``), else in the finding's own
//! file. A quote of its own file within two lines of the finding keeps it
//! where it is; with none near, it is moved to the one quote found there
//! once, and says so. A finding is `not_found`, shown and holding nothing,
//! only when no quote it gives can be found anywhere it was looked for:
//! invented code. More context than needed is never held against it. A
//! quote that is a path, or evidence with no quote, is not checked. Pure but
//! for the reader it is given.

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
    quoted_at(evidence)
        .into_iter()
        .map(|quote| quote.lines)
        .collect()
}

/// One quote of a piece of evidence, and the file a place just before it
/// names, when one does (`api/handle.go:9 \`...\``, or a span that is the
/// place: \`api/handle.go:9\` \`...\`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub at: Option<String>,
    pub lines: Vec<String>,
}

/// [`quoted`], each quote with the file named just before it.
pub fn quoted_at(evidence: &str) -> Vec<Quote> {
    let mut quotes = Vec::new();
    let mut named: Option<String> = None;
    let mut rest = evidence;
    while let Some(open) = rest.find('`') {
        // The last word before the span, when it is a place, names its
        // file; words that are not, and no place, name none; punctuation
        // alone (` / `, ` · `) keeps the file named before.
        let between = &rest[..open];
        if let Some(place) = between
            .split_whitespace()
            .last()
            .map(|word| word.trim_end_matches([':', ',']))
            .filter(|word| names_a_place(word))
        {
            named = Some(file_of(place));
        } else if between.contains(char::is_alphanumeric) {
            named = None;
        }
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
        let lines: Vec<String> = span
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        match lines.as_slice() {
            [one] if names_a_place(one) => named = Some(file_of(one)),
            [] => {}
            _ if lines.iter().all(|line| a_place(line)) => {}
            _ => quotes.push(Quote {
                at: named.clone(),
                lines,
            }),
        }
        rest = &inner[close + ticks..];
    }
    quotes
}

/// The file a place names: `src/a.rs:12-14` is `src/a.rs`.
fn file_of(place: &str) -> String {
    match place.rsplit_once(':') {
        Some((file, at))
            if !at.is_empty() && at.bytes().all(|b| b.is_ascii_digit() || b == b'-') =>
        {
            file.to_owned()
        }
        _ => place.to_owned(),
    }
}

/// Whether a place's file is `file`: the same path, or its last parts
/// (`sbmh.js` names `deps/streamsearch/sbmh.js`).
pub fn names_file(place: &str, file: &str) -> bool {
    let place = place.trim_start_matches("./");
    let file = file.trim_start_matches("./");
    place == file || file.ends_with(&format!("/{place}"))
}

/// A word that names a file: a place with a dot or a slash in it.
fn names_a_place(word: &str) -> bool {
    word.chars().count() >= 3 && a_place(word) && word.contains(['.', '/'])
}

/// A quote that names a place rather than code: a path, `path:line`, a
/// rule's file.
fn a_place(line: &str) -> bool {
    line.chars().count() < 2
        || (!line.contains(char::is_whitespace)
            && !line.contains(['(', ')', '=', ';', '{', '}', '<', '>', '"', '\''])
            && (line.contains('/')
                || line.rsplit_once(':').is_some_and(|(_, at)| {
                    at.starts_with(|ch: char| ch.is_ascii_digit())
                        && at.bytes().all(|b| b.is_ascii_digit() || b == b'-')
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

/// What looking for a finding's quotes in its own file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// A quote near its line: where it starts.
    Near(u64),
    /// None near its line, but one found once elsewhere in the file: there.
    Moved(u64),
    /// Found in the file, but only where it cannot say which: it stays.
    Away(u64),
    /// No quote of it in the file, and why.
    NotFound(String),
}

/// Where the quotes of a finding on lines `line..=end` of `text` are: near
/// when any is near, moved to the first found exactly once when none is,
/// left where it is when each found is found more than once.
pub fn found(text: &str, quotes: &[Vec<String>], line: u64, end: u64) -> Found {
    let lines: Vec<&str> = text.lines().collect();
    let (from, to) = (line.saturating_sub(NEAR).max(1), end.max(line) + NEAR);
    let at: Vec<(&Vec<String>, Vec<u64>)> = quotes
        .iter()
        .map(|quote| (quote, places(&lines, quote)))
        .collect();
    let near = at.iter().find_map(|(quote, starts)| {
        starts
            .iter()
            .copied()
            .find(|start| *start <= to && start + quote.len() as u64 > from)
    });
    if let Some(start) = near {
        return Found::Near(start);
    }
    if let Some((_, starts)) = at.iter().find(|(_, starts)| starts.len() == 1) {
        return Found::Moved(starts[0]);
    }
    if let Some(start) = at
        .iter()
        .flat_map(|(_, starts)| starts.iter().copied())
        .min_by_key(|start| start.abs_diff(line))
    {
        return Found::Away(start);
    }
    match quotes.first() {
        Some(quote) => Found::NotFound(format!("`{}` is not in the file at HEAD", quote[0])),
        None => Found::NotFound("nothing quoted".to_owned()),
    }
}

fn whole(finding: &Value, key: &str) -> Option<u64> {
    finding.get(key).and_then(Value::as_u64)
}

/// The most files other than its own a review's quotes are looked for in.
pub const MOST_OTHER_FILES: usize = 32;

/// Each finding's quotes looked for at HEAD, each file read by `text_at`
/// once (`Ok(None)`: HEAD has no such file; `Err`: it could not be read).
/// A quote a place names in another file is looked for there; one whose
/// file cannot be read is not counted either way. A finding of the
/// attack's reading is shown by its exploit, never its quote. Past
/// [`MOST_QUOTED`] lines, the rest are left unchecked.
pub fn checked(findings: &mut [Value], text_at: &dyn Fn(&str) -> Result<Option<String>, String>) {
    let mut read: BTreeMap<String, Result<Option<String>, String>> = BTreeMap::new();
    let mut counted = 0;
    for finding in findings.iter_mut() {
        if finding["origin"] == crate::findings::ATTACK {
            continue;
        }
        let quotes = quoted_at(finding["evidence"].as_str().unwrap_or_default());
        let lines: usize = quotes.iter().map(|quote| quote.lines.len()).sum();
        if quotes.is_empty() || counted + lines > MOST_QUOTED {
            continue;
        }
        counted += lines;
        let file = finding["file"].as_str().unwrap_or_default().to_owned();
        let (own, other): (Vec<Quote>, Vec<Quote>) = quotes
            .into_iter()
            .partition(|quote| quote.at.as_deref().is_none_or(|at| names_file(at, &file)));
        let mut text_of = |path: &str| -> Result<Option<String>, String> {
            let others = read.keys().filter(|one| *one != &file).count();
            if !read.contains_key(path) && path != file && others >= MOST_OTHER_FILES {
                return Err("past the files a review reads".to_owned());
            }
            read.entry(path.to_owned())
                .or_insert_with(|| text_at(path))
                .clone()
        };
        let line = whole(finding, "line").unwrap_or(1).max(1);
        let end = whole(finding, "end_line").unwrap_or(line).max(line);
        let own_lines: Vec<Vec<String>> = own.iter().map(|quote| quote.lines.clone()).collect();
        let mine = match (own_lines.is_empty(), text_of(&file)) {
            (true, _) | (_, Err(_)) => None,
            (false, Ok(None)) => Some(Found::NotFound(format!("{file} is not a file at HEAD"))),
            (false, Ok(Some(text))) => Some(found(&text, &own_lines, line, end)),
        };
        // Quotes of another file: found there, absent there, or unread.
        let mut elsewhere = None;
        let mut absent = None;
        for quote in &other {
            let at = quote.at.clone().unwrap_or_default();
            if let Ok(Some(text)) = text_of(&at) {
                let lines: Vec<&str> = text.lines().collect();
                match places(&lines, &quote.lines).first() {
                    Some(start) => {
                        elsewhere.get_or_insert((at, *start));
                    }
                    None => {
                        absent
                            .get_or_insert(format!("`{}` is not in {at} at HEAD", quote.lines[0]));
                    }
                }
            }
        }
        let said = match (mine, elsewhere, absent) {
            (Some(Found::Near(at)), _, _) => json!({ "result": "found", "line": at }),
            (Some(Found::Away(at)), _, _) => json!({ "result": "found", "line": at }),
            (Some(Found::Moved(at)), _, _) => {
                finding["line"] = json!(at);
                if finding.get("end_line").is_some() {
                    finding["end_line"] = json!(at + (end - line));
                }
                json!({ "result": "moved", "line": at, "from": line })
            }
            (_, Some((at, start)), _) => {
                json!({ "result": "elsewhere", "file": at, "line": start })
            }
            (Some(Found::NotFound(why)), None, _) => {
                json!({ "result": "not_found", "reason": why })
            }
            (None, None, Some(why)) => json!({ "result": "not_found", "reason": why }),
            (None, None, None) => continue,
        };
        finding["quote"] = said;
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
