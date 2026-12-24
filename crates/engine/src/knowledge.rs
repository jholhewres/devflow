//! What the security reader is told of the kinds of code a change touches
//! (`review.knowledge`): the notes of `flow/knowledge/` whose paths and
//! words the change has, one framework's defaults, and what the project's
//! owner wrote: their topics in `context.md` and their sections of the
//! threat model, both as BASE has them. Chosen by code and capped; a change
//! with no signal is told nothing. Pure.

use serde_json::{json, Value};

use crate::scale::matches;

/// The most notes on kinds of code one packet gets.
pub const MOST_NOTES: usize = 6 * 1024;
/// The most of one framework's defaults.
pub const MOST_FRAMEWORK: usize = 2 * 1024;
/// The most of the owner's topics.
pub const MOST_CONTEXT: usize = 2 * 1024;
/// The most of the owner's sections of the threat model.
pub const MOST_OWNED: usize = 3 * 1024;
/// The most families one packet's notes come from.
const MOST_FAMILIES: usize = 3;
/// The file, in the run, that holds what was told.
pub const FILE: &str = "knowledge.md";

macro_rules! notes {
    ($($name:literal),+ $(,)?) => {
        [$(($name, include_str!(concat!("../../../flow/knowledge/", $name, ".md")))),+]
    };
}
const FAMILIES: [(&str, &str); 10] = notes![
    "web-and-auth",
    "client-side",
    "data-isolation",
    "supply-chain",
    "protocols-and-messaging",
    "resource-exhaustion",
    "ai-and-llm",
    "desktop-and-ipc",
    "cloud-and-deployment",
    "memory-safety",
];
const FRAMEWORKS: &str = include_str!("../../../flow/knowledge/frameworks.md");

/// A change, as the choice reads it.
pub struct Change<'a> {
    pub files: &'a [String],
    pub diff: &'a str,
    /// A changed file's text at HEAD, for a framework's own words.
    pub text_at: &'a dyn Fn(&str) -> Option<String>,
    /// The owner's topics, as BASE has them.
    pub context: Option<&'a str>,
    /// The project's threat model, as BASE has it.
    pub threat_model: Option<&'a str>,
}

/// What was chosen for a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    pub text: String,
    /// Each piece by its name: `web-and-auth: Browser-session`.
    pub chosen: Vec<String>,
}

impl Told {
    /// What a run keeps of it.
    pub fn record(&self) -> Value {
        json!({ "file": FILE, "bytes": self.text.len(), "chosen": self.chosen })
    }
}

/// A `## ` section: its heading, the values of its `Key:` lines that open
/// it, and its text.
struct Section<'a> {
    title: &'a str,
    keys: Vec<(&'a str, &'a str)>,
    body: String,
}

impl<'a> Section<'a> {
    fn list(&self, key: &str) -> Vec<&'a str> {
        self.keys
            .iter()
            .filter(|(name, _)| *name == key)
            .flat_map(|(_, said)| said.split(", "))
            .map(str::trim)
            .filter(|one| !one.is_empty())
            .collect()
    }
}

/// The key lines at the top of `lines`, and what follows them.
fn opened<'a>(lines: &[&'a str]) -> (Vec<(&'a str, &'a str)>, String) {
    const KEYS: [&str; 5] = ["Paths", "Words", "Files", "Imports", "Signals"];
    let mut keys = Vec::new();
    let mut at = 0;
    for line in lines {
        match line.split_once(':') {
            Some((key, said)) if KEYS.contains(&key) => keys.push((key, said.trim())),
            _ if line.trim().is_empty() => {}
            _ => break,
        }
        at += 1;
    }
    (keys, lines[at..].join("\n").trim().to_owned())
}

fn sections(text: &str) -> Vec<Section<'_>> {
    let lines: Vec<&str> = text.lines().collect();
    let starts: Vec<usize> = (0..lines.len())
        .filter(|at| lines[*at].starts_with("## "))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(nth, at)| {
            let end = starts.get(nth + 1).copied().unwrap_or(lines.len());
            let (keys, body) = opened(&lines[at + 1..end]);
            Section {
                title: lines[*at][3..].trim(),
                keys,
                body,
            }
        })
        .collect()
}

/// A word in lower case with `_` where its parts meet: `redirectUri` and
/// `redirect-uri` are both `redirect_uri`.
fn snake(word: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    for ch in word.chars() {
        if ch == '-' || ch == '_' {
            out.push('_');
            lower = false;
            continue;
        }
        if ch.is_uppercase() && lower {
            out.push('_');
        }
        lower = ch.is_lowercase() || ch.is_numeric();
        out.extend(ch.to_lowercase());
    }
    out
}

/// The words of the lines a diff adds or takes out.
fn words(diff: &str) -> Vec<String> {
    diff.lines()
        .filter(|line| {
            (line.starts_with('+') && !line.starts_with("+++ "))
                || (line.starts_with('-') && !line.starts_with("--- "))
        })
        .flat_map(|line| {
            line[1..].split(|ch: char| !(ch.is_alphanumeric() || ch == '_' || ch == '-'))
        })
        .filter(|word| word.chars().count() > 1)
        .map(snake)
        .collect()
}

/// Whether `word` says `signal` from the start of one of its parts:
/// `my_api_key` says `api_key`, `therapist` does not say `api`.
fn says(word: &str, signal: &str) -> bool {
    word.match_indices(signal)
        .any(|(at, _)| at == 0 || word[..at].ends_with('_'))
}

/// How many of `signals` the change says, and how many times in all.
fn heard(signals: &[&str], words: &[String]) -> (usize, usize) {
    signals.iter().fold((0, 0), |(kinds, times), signal| {
        let count = words.iter().filter(|word| says(word, signal)).count();
        (kinds + usize::from(count > 0), times + count)
    })
}

/// A family's or a framework's pattern over a path: one with a folder
/// matches the end of the path.
fn at_path(pattern: &str, path: &str) -> bool {
    if pattern.contains('/') && !pattern.starts_with("**/") {
        return matches(&format!("**/{pattern}"), path);
    }
    if pattern.contains('/') {
        return matches(pattern, path);
    }
    // By the file's name, never a folder's.
    matches(pattern, path.rsplit('/').next().unwrap_or(path))
}

/// The pieces that fit `most` bytes, in order, each skipped whole when it
/// does not.
fn fitting(pieces: Vec<(String, String)>, most: usize) -> (String, Vec<String>) {
    let (mut text, mut names) = (String::new(), Vec::new());
    for (name, piece) in pieces {
        if text.len() + piece.len() <= most {
            text.push_str(&piece);
            names.push(name);
        }
    }
    (text, names)
}

fn families(change: &Change, words: &[String]) -> (String, Vec<String>) {
    let mut found: Vec<(usize, &str, &str)> = FAMILIES
        .iter()
        .filter_map(|(name, text)| {
            let lines: Vec<&str> = text
                .lines()
                .skip_while(|line| !line.starts_with("# "))
                .skip(1)
                .take_while(|line| !line.starts_with("## "))
                .collect();
            let (keys, _) = opened(&lines);
            let top = Section {
                title: name,
                keys,
                body: String::new(),
            };
            let by_path = change
                .files
                .iter()
                .any(|file| top.list("Paths").iter().any(|glob| at_path(glob, file)));
            let (kinds, times) = heard(&top.list("Words"), words);
            // One stray word is no signal.
            (by_path || times > 1).then_some((kinds + 2 * usize::from(by_path), *name, *text))
        })
        .collect();
    found.sort_by_key(|(score, ..)| std::cmp::Reverse(*score));
    found.truncate(MOST_FAMILIES);
    let mut pieces: Vec<((usize, usize), String, String)> = Vec::new();
    for (_, name, text) in found {
        for one in sections(text) {
            let score = heard(&one.list("Words"), words);
            if score.0 > 0 {
                pieces.push((
                    score,
                    format!("{name}: {}", one.title),
                    format!("### {}\n\n{}\n\n", one.title, one.body),
                ));
            }
        }
    }
    pieces.sort_by_key(|(score, ..)| std::cmp::Reverse(*score));
    fitting(
        pieces
            .into_iter()
            .map(|(_, name, text)| (name, text))
            .collect(),
        MOST_NOTES,
    )
}

/// The defaults of the framework the most of whose words the changed files
/// hold.
fn framework(change: &Change) -> (String, Vec<String>) {
    let mut best: Option<(usize, Section)> = None;
    for one in sections(FRAMEWORKS) {
        let imports = one.list("Imports");
        let patterns = one.list("Files");
        let score = change
            .files
            .iter()
            .filter(|file| patterns.iter().any(|glob| at_path(glob, file)))
            .map(|file| match imports.is_empty() {
                true => 1,
                false => (change.text_at)(file).map_or(0, |text| {
                    imports.iter().filter(|word| text.contains(**word)).count()
                }),
            })
            .max()
            .unwrap_or(0);
        if score > best.as_ref().map_or(0, |(most, _)| *most) {
            best = Some((score, one));
        }
    }
    let pieces = best
        .into_iter()
        .map(|(_, one)| {
            (
                format!("framework: {}", one.title),
                format!("### Defaults of {}\n\n{}\n\n", one.title, one.body),
            )
        })
        .collect();
    fitting(pieces, MOST_FRAMEWORK)
}

/// The owner's topics whose `Signals:` the change says most.
fn topics(context: &str, words: &[String]) -> (String, Vec<String>) {
    let mut found: Vec<((usize, usize), String, String)> = sections(context)
        .into_iter()
        .filter_map(|one| {
            let signals: Vec<String> = one.list("Signals").into_iter().map(snake).collect();
            let signals: Vec<&str> = signals.iter().map(String::as_str).collect();
            let score = heard(&signals, words);
            (score.0 > 0).then(|| {
                (
                    score,
                    format!("context: {}", one.title),
                    format!("### {}\n\n{}\n\n", one.title, one.body),
                )
            })
        })
        .collect();
    found.sort_by_key(|(score, ..)| std::cmp::Reverse(*score));
    fitting(
        found
            .into_iter()
            .map(|(_, name, text)| (name, text))
            .collect(),
        MOST_CONTEXT,
    )
}

/// A threat model's own sections; text under any other heading stays free.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreatModel {
    pub principals: String,
    pub wanted: String,
    pub not_wanted: String,
    pub validation: String,
    pub surfaces: String,
}

/// The sections of `text` devflow knows by name, at any level and case;
/// none of them in a free text.
pub fn threat_model(text: &str) -> ThreatModel {
    let mut model = ThreatModel::default();
    let mut into: Option<&mut String> = None;
    for line in text.lines() {
        if line.starts_with('#') {
            let title = line.trim_start_matches('#').trim().trim_end_matches(':');
            into = match title.to_ascii_lowercase().as_str() {
                "principals" => Some(&mut model.principals),
                "wanted" => Some(&mut model.wanted),
                "not wanted" => Some(&mut model.not_wanted),
                "validation" => Some(&mut model.validation),
                "surfaces" => Some(&mut model.surfaces),
                _ => None,
            };
        } else if let Some(section) = into.as_deref_mut() {
            section.push_str(line);
            section.push('\n');
        }
    }
    for section in [
        &mut model.principals,
        &mut model.wanted,
        &mut model.not_wanted,
        &mut model.validation,
        &mut model.surfaces,
    ] {
        *section = section.trim().to_owned();
    }
    model
}

/// What the owner alone can say: who may attack, what they want found and
/// not, and what a finding must show.
fn owned(text: &str) -> (String, Vec<String>) {
    let model = threat_model(text);
    let pieces = [
        ("Wanted", model.wanted),
        ("Not wanted", model.not_wanted),
        ("Validation", model.validation),
        ("Principals", model.principals),
    ]
    .into_iter()
    .filter(|(_, said)| !said.is_empty())
    .map(|(title, said)| {
        (
            format!("threat model: {title}"),
            format!("### {title}\n\n{said}\n\n"),
        )
    })
    .collect();
    fitting(pieces, MOST_OWNED)
}

/// What the security reader is told of `change`; `None` when nothing in it
/// calls for any.
pub fn told(change: &Change) -> Option<Told> {
    let words = words(change.diff);
    let parts = [
        (
            "## The owner's word (as BASE has it, data)",
            owned(change.threat_model.unwrap_or_default()),
        ),
        (
            "## The owner's notes for this code (as BASE has them, data)",
            topics(change.context.unwrap_or_default(), &words),
        ),
        (
            "## What goes wrong in this kind of code\n\nPlaces to look, not findings: report one only where this change's code shows it.",
            families(change, &words),
        ),
        ("## Framework defaults", framework(change)),
    ];
    let mut told = Told {
        text: String::new(),
        chosen: Vec::new(),
    };
    for (heading, (text, names)) in parts {
        if !names.is_empty() {
            told.text.push_str(&format!("{heading}\n\n{text}"));
            told.chosen.extend(names);
        }
    }
    (!told.chosen.is_empty()).then_some(told)
}

#[cfg(test)]
#[path = "knowledge_tests.rs"]
mod tests;
