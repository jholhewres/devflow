//! `review.scale`: a review sized to its change. A small diff that touches no
//! sensitive path is read once, every axis in one reading, by `devflow-all`;
//! anything else gets the configured reviewers. A first review is sized only
//! when devflow.yaml asks: the security persona alone has brought a real PR's
//! only blocking findings. A re-review reads one fix's delta, so it is read
//! once unless the file says `scale: false`.

use serde::Serialize;

use crate::config::{Review, Reviewer};

/// The persona that covers spec, standards and security in one reading.
pub const ALL_AXES: &str = "devflow-all";

/// At most this many changed lines is a small diff, unless the file says.
pub const SMALL_LINES: u32 = 80;

/// The paths a change to which always gets every reviewer: auth, routes,
/// migrations, dependency manifests and lockfiles, secrets, CI. A pattern
/// without `/` is matched against each part of the path.
pub const SENSITIVE: &[&str] = &[
    "*auth*",
    "*login*",
    "*password*",
    "*permission*",
    "*crypto*",
    "*secret*",
    "*credential*",
    "*route*",
    "urls.py",
    "*middleware*",
    "*migration*",
    "*migrate*",
    "*.sql",
    "Cargo.toml",
    "*.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "requirements*.txt",
    "pyproject.toml",
    "Pipfile",
    "Gemfile",
    "composer.json",
    "pom.xml",
    "build.gradle*",
    ".env*",
    "*.pem",
    "*.key",
    ".github/workflows/**",
    ".gitlab-ci.yml",
    ".circleci/**",
    "Jenkinsfile",
    ".devpit/devflow/**",
];

/// `review.scale` as devflow.yaml sets it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Scale {
    pub small_lines: u32,
    /// Globs; the built-in [`SENSITIVE`] when the file names none.
    pub sensitive: Vec<String>,
    /// Whether a line the diff adds that reaches a sink ([`sink_in`]) makes
    /// it not small; `sinks: false` goes back to names and size alone.
    pub sinks: bool,
}

impl Default for Scale {
    fn default() -> Self {
        Scale {
            small_lines: SMALL_LINES,
            sensitive: SENSITIVE.iter().map(|one| (*one).to_owned()).collect(),
            sinks: true,
        }
    }
}

/// Which way a scaled review went, and why, as the reply says it.
#[derive(Debug, Clone, PartialEq)]
pub struct Sized {
    /// One `devflow-all` reviewer instead of `review.reviewers`.
    pub one: bool,
    pub why: String,
}

/// Whether this change is read by one reviewer or by the configured ones.
pub fn sized(scale: &Scale, files: &[String], diff: &str) -> Sized {
    let all = "→ the configured reviewers";
    if let Some((file, pattern)) = files.iter().find_map(|file| {
        scale
            .sensitive
            .iter()
            .find(|pattern| matches(pattern, file))
            .map(|pattern| (file, pattern))
    }) {
        return Sized {
            one: false,
            why: format!("not scaled: {file} is a sensitive path ({pattern}) {all}"),
        };
    }
    let Some(lines) = changed_lines(diff) else {
        return Sized {
            one: false,
            why: format!("not scaled: a binary or submodule change no line count measures {all}"),
        };
    };
    if lines > u64::from(scale.small_lines) {
        return Sized {
            one: false,
            why: format!(
                "not scaled: {lines} changed lines, past {} {all}",
                scale.small_lines
            ),
        };
    }
    // Said in devflow's words: the kind, the file and the line, never the code.
    if let Some(sink) = scale.sinks.then(|| sink_in(diff)).flatten() {
        return Sized {
            one: false,
            why: format!(
                "not scaled: {}:{} reaches a sink ({}) {all}",
                sink.file, sink.line, sink.kind
            ),
        };
    }
    Sized {
        one: true,
        why: format!(
            "scaled: small diff ({lines} changed lines), no sensitive path → one reviewer ({ALL_AXES})"
        ),
    }
}

/// A line a diff adds that reaches a sink: its kind, its file and its line
/// on the new side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sink {
    pub kind: &'static str,
    pub file: String,
    pub line: u64,
}

/// The calls through which outside text reaches something that acts on it,
/// by kind. A heuristic, said as one: a needle is a call or module name,
/// found where it starts and ends a name (`system(` is not `filesystem(`)
/// in a line's code with its strings kept, since a module is named in one
/// (`require('child_process')`).
pub const SINKS: &[(&str, &[&str])] = &[
    (
        "command",
        &[
            "exec.Command",
            "exec.CommandContext",
            "os/exec",
            "child_process",
            "subprocess.",
            "os.system",
            "popen",
            "Runtime.getRuntime",
            "shell_exec",
            "proc_open",
            "passthru(",
            "system(",
            "eval(",
            "process::Command",
        ],
    ),
    (
        "query",
        &[
            "db.Query",
            ".QueryRow(",
            ".Exec(",
            "cursor.execute",
            ".raw(",
            "$wpdb->",
            "sequelize.query",
            "sqlx::query",
            "executeQuery(",
            "mysqli_query",
        ],
    ),
    (
        "path",
        &[
            "os.Open",
            "os.OpenFile",
            "os.ReadFile",
            "os.WriteFile",
            "ioutil.ReadFile",
            "fs.readFile",
            "fs.readFileSync",
            "fs.writeFile",
            "fs.writeFileSync",
            "open(",
            "fopen(",
            "File::open",
            "File::create",
            "file_get_contents",
            "file_put_contents",
            "path.join",
            "filepath.Join",
            "sendFile(",
            "send_file(",
        ],
    ),
    (
        "fetch",
        &[
            "http.Get",
            "http.Post",
            "http.NewRequest",
            "fetch(",
            "axios",
            "requests.",
            "urllib",
            "reqwest::",
            "curl_init",
            "HttpClient",
            "wp_remote_get",
        ],
    ),
    (
        "deserialize",
        &[
            "pickle.loads",
            "pickle.load",
            "yaml.load",
            "unserialize(",
            "ObjectInputStream",
            "Marshal.load",
            "BinaryFormatter",
        ],
    ),
    (
        "template",
        &[
            "template.HTML",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "dangerouslySetInnerHTML",
            "document.write",
            "render_template_string",
            "v-html",
            "Template(",
            "mark_safe",
            "|safe",
        ],
    ),
];

/// The calls that run a command only when called on their own, as Node's
/// `child_process` functions and Python's `exec` are: after a `.`, a `::`
/// or a `->` the same name is a method or a path's (`regex.exec(`,
/// `thread::spawn(`, `$pdo->exec(`), and after `fn`, `def`, `function` or
/// `func` it is being defined. A function of that name called bare is
/// taken for one, as a heuristic.
const CALLED_ALONE: (&str, &[&str]) = (
    COMMAND,
    &[
        "exec(",
        "execSync(",
        "execFile(",
        "execFileSync(",
        "spawn(",
        "spawnSync(",
    ],
);

/// The kind of sink that runs a command.
const COMMAND: &str = "command";

/// What a definition starts with, before the name it defines.
const DEFINES: &[&str] = &["fn", "def", "function", "func"];

/// The kinds told by a word of a name rather than a call: `cookie` in
/// `getCookie` or `$_COOKIE`, never in `tokenizer`. These words are common,
/// so they are read only in code: a comment, or a string with a space in
/// it, that says them is prose, and a log line about a token reaches
/// nothing; a string with none is a key, as a header's name is. `session`
/// is left out: a database's, a model's or an agent's session outnumber a
/// login's, whose cookie still says `cookie`.
pub const SINK_WORDS: &[(&str, &[&str])] = &[
    (
        "crypto",
        &["md5", "sha1", "hmac", "bcrypt", "jwt", "crypto", "rand"],
    ),
    (
        "auth",
        &[
            "password",
            "passwd",
            "token",
            "cookie",
            "cookies",
            "authorization",
            "secret",
            "secrets",
            "credential",
            "credentials",
        ],
    ),
];

/// Files whose added lines are prose, never code.
const PROSE: &[&str] = &[".md", ".markdown", ".txt", ".rst", ".adoc"];

/// What a line starts with when all of it is a comment.
const COMMENTS: &[&str] = &["//", "#", "*", "/*", "--", "<!--"];

/// The first line the diff adds that reaches a sink ([`SINKS`],
/// [`SINK_WORDS`]), read through each hunk so that an added line that
/// looks like a `+++` header is a line, not a file. Removed and context
/// lines, comment lines and lines of a prose file reach none.
pub fn sink_in(diff: &str) -> Option<Sink> {
    let mut first = None;
    each_sink(diff, &mut |reached| {
        first = Some(reached.sink);
        false
    });
    first
}

/// One added line that reaches a sink, with its code and its hunk's lines
/// on the new side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    pub sink: Sink,
    pub code: String,
    pub hunk: (u64, u64),
}

/// Every line the diff adds that reaches a sink, read as [`sink_in`] reads
/// the first.
pub fn sinks_in(diff: &str) -> Vec<Reached> {
    let mut all = Vec::new();
    each_sink(diff, &mut |reached| {
        all.push(reached);
        true
    });
    all
}

/// Each added line that reaches a sink handed to `take`, until it says to
/// stop.
fn each_sink(diff: &str, take: &mut dyn FnMut(Reached) -> bool) {
    let mut file: Option<String> = None;
    // Whether the file's lines shown so far bring in `process::Command`.
    let mut commands = false;
    // Whether the line before was a `---` header, which a `+++` one follows.
    let mut after_old = false;
    // The next new-side line, and what the open hunk has left of each side.
    let (mut at, mut old, mut new) = (0u64, 0u64, 0u64);
    let mut hunk = (0u64, 0u64);
    for line in diff.lines() {
        if old > 0 || new > 0 {
            match line.chars().next() {
                Some('+') => {
                    commands |= imports_command(&line[1..]);
                    let kind = file.as_deref().filter(|file| !prose(file)).and_then(|_| {
                        sink_kind(&line[1..])
                            .or_else(|| (commands && runs_command(&line[1..])).then_some(COMMAND))
                    });
                    if let (Some(kind), Some(file)) = (kind, &file) {
                        let reached = Reached {
                            sink: Sink {
                                kind,
                                file: file.clone(),
                                line: at,
                            },
                            code: line[1..].to_owned(),
                            hunk,
                        };
                        if !take(reached) {
                            return;
                        }
                    }
                    (at, new) = (at + 1, new.saturating_sub(1));
                    continue;
                }
                Some('-') => {
                    old = old.saturating_sub(1);
                    continue;
                }
                Some(' ') | None => {
                    commands |= line.get(1..).is_some_and(imports_command);
                    (at, old, new) = (at + 1, old.saturating_sub(1), new.saturating_sub(1));
                    continue;
                }
                Some('\\') => continue,
                _ => (old, new) = (0, 0),
            }
        }
        if line.starts_with("diff --git ") {
            (file, commands) = (None, false);
        } else if let Some(path) = line.strip_prefix("+++ ").filter(|_| after_old) {
            file = new_path(path);
        } else if let Some((start, from, to)) = crate::findings::new_side(line) {
            (at, old, new) = (start, from, to);
            hunk = (start, start + to.saturating_sub(1));
        }
        after_old = line.starts_with("--- ");
    }
}

/// Whether a line's code brings in a process's `Command`
/// (`use std::process::Command;`, `use tokio::process::{Command, Stdio};`),
/// after which `Command::new(` runs one ([`runs_command`]).
fn imports_command(line: &str) -> bool {
    let (code, _) = code_of(line);
    let code = code.trim_start();
    code.starts_with("use ") && code.contains("process::") && called(code, "Command")
}

/// Whether a line's code calls `Command::new(`: a command run only where
/// the file brings in a process's `Command` ([`imports_command`]), since a
/// type of the same name (clap's) runs none.
fn runs_command(line: &str) -> bool {
    !COMMENTS
        .iter()
        .any(|comment| line.trim_start().starts_with(comment))
        && called(&code_of(line).0, "Command::new(")
}

/// The path a `+++` header names: without its `b/`, without the tab git
/// puts after a name holding a space, `None` for a deleted file. A quoted
/// name stays as git escaped it, so it carries no control character.
fn new_path(header: &str) -> Option<String> {
    let path = header.split('\t').next().unwrap_or_default();
    if path == "/dev/null" || path.is_empty() {
        return None;
    }
    if let Some(quoted) = path
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return Some(quoted.strip_prefix("b/").unwrap_or(quoted).to_owned());
    }
    Some(path.strip_prefix("b/").unwrap_or(path).to_owned())
}

fn prose(file: &str) -> bool {
    let file = file.to_ascii_lowercase();
    PROSE.iter().any(|extension| file.ends_with(extension))
}

/// The kind of sink a line of code reaches, if any ([`SINKS`],
/// [`SINK_WORDS`]), read as [`sink_in`] reads an added line: a comment, or
/// prose in a string, reaches none.
pub fn sink_of(line: &str) -> Option<&'static str> {
    sink_kind(line)
}

/// The kind of sink an added line's code reaches, if any.
fn sink_kind(line: &str) -> Option<&'static str> {
    if COMMENTS
        .iter()
        .any(|comment| line.trim_start().starts_with(comment))
    {
        return None;
    }
    let (code, bare) = code_of(line);
    if let Some((kind, _)) = SINKS
        .iter()
        .find(|(_, needles)| needles.iter().any(|needle| called(&code, needle)))
    {
        return Some(kind);
    }
    let (kind, alone) = CALLED_ALONE;
    if alone.iter().any(|needle| called_alone(&code, needle)) {
        return Some(kind);
    }
    let words = words(&bare);
    SINK_WORDS
        .iter()
        .find(|(_, needles)| {
            needles
                .iter()
                .any(|needle| words.iter().any(|word| word == needle))
        })
        .map(|(kind, _)| *kind)
}

/// A line's code up to a comment that ends it: as written, and with the
/// text of each string that holds a space blanked, for the words only code
/// may say. A string with no space is a key (`"Authorization"`,
/// `"API_TOKEN"`) and stays; one left open at the line's end is prose.
fn code_of(line: &str) -> (String, String) {
    let chars: Vec<char> = line.chars().collect();
    let (mut code, mut bare) = (String::new(), String::new());
    // The open string's quote and its text so far.
    let mut open: Option<(char, String)> = None;
    let mut escaped = false;
    for (at, &ch) in chars.iter().enumerate() {
        if let Some((quote, text)) = &mut open {
            code.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == *quote {
                if !text.chars().any(char::is_whitespace) {
                    bare.push_str(text);
                }
                bare.push(' ');
                open = None;
                continue;
            }
            text.push(ch);
            continue;
        }
        let rest: String = chars[at..].iter().take(4).collect();
        let hash = ch == '#' && at > 0 && chars[at - 1].is_whitespace();
        if hash
            || ["//", "/*", "<!--"]
                .iter()
                .any(|start| rest.starts_with(start))
        {
            break;
        }
        if matches!(ch, '"' | '\'' | '`') && !lifetime(&chars, at) {
            open = Some((ch, String::new()));
            bare.push(' ');
        } else {
            bare.push(ch);
        }
        code.push(ch);
    }
    (code, bare)
}

/// Whether the `'` at `at` starts a Rust lifetime or label, which opens no
/// string: a name with no `'` closing it, after `<` or `&` (`<'a`, `&'a`)
/// or before `>` (`'b>`, `'static>`). One after a space or a comma may be a
/// string that opens with a word (`'tokens left'`), so it stays one.
fn lifetime(chars: &[char], at: usize) -> bool {
    let name = chars[at + 1..]
        .iter()
        .take_while(|ch| is_name(**ch))
        .count();
    let starts = chars
        .get(at + 1)
        .is_some_and(|ch| ch.is_alphabetic() || *ch == '_');
    let next = chars.get(at + 1 + name).copied();
    let before = at.checked_sub(1).map(|before| chars[before]);
    starts && next != Some('\'') && (matches!(before, Some('<' | '&')) || next == Some('>'))
}

fn is_name(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Whether `needle` is in `code` where it starts and ends a name: a needle
/// that begins (ends) with a name's character needs none just before (after).
fn called(code: &str, needle: &str) -> bool {
    let starts = needle.chars().next().is_some_and(is_name);
    let ends = needle.chars().last().is_some_and(is_name);
    code.match_indices(needle).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + needle.len()..].chars().next();
        let joined_before = starts && before.is_some_and(is_name);
        let joined_after = ends && after.is_some_and(is_name);
        !joined_before && !joined_after
    })
}

/// Whether `needle` is called on its own in `code`: no name, `.`, `:` or
/// `>` just before it, and no word of a definition ([`DEFINES`]).
fn called_alone(code: &str, needle: &str) -> bool {
    code.match_indices(needle).any(|(at, _)| {
        let before = &code[..at];
        let joined = before
            .chars()
            .next_back()
            .is_some_and(|ch| is_name(ch) || matches!(ch, '.' | ':' | '>'));
        let before = before.trim_end();
        let word = &before[before.trim_end_matches(is_name).len()..];
        !joined && !DEFINES.contains(&word)
    })
}

/// The words of each name in `code`, lowercase: split at `_` and where its
/// case turns (`getCookie`, `HTTPCookie`, `$_COOKIE` all hold `cookie`).
fn words(code: &str) -> Vec<String> {
    let mut words = Vec::new();
    for name in code.split(|ch: char| !is_name(ch)) {
        let chars: Vec<char> = name.chars().collect();
        let mut word = String::new();
        for (at, &ch) in chars.iter().enumerate() {
            if ch == '_' {
                words.push(std::mem::take(&mut word));
                continue;
            }
            let previous = at.checked_sub(1).map(|before| chars[before]);
            let next = chars.get(at + 1);
            let turns = ch.is_uppercase()
                && previous.is_some_and(|before| {
                    before.is_lowercase()
                        || before.is_ascii_digit()
                        || (before.is_uppercase() && next.is_some_and(|after| after.is_lowercase()))
                });
            if turns {
                words.push(std::mem::take(&mut word));
            }
            word.extend(ch.to_lowercase());
        }
        words.push(word);
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Which way a review goes: a re-review of `previous` by one `devflow-all`
/// unless `review.scale: false` is said, else as `review.scale` sizes it;
/// `None` with it off.
pub fn chosen(
    review: &Review,
    previous: Option<&str>,
    files: &[String],
    diff: &str,
) -> Option<Sized> {
    let off = review.scale_off && review.scale.is_none();
    if let Some(run) = previous.filter(|_| !off) {
        return Some(Sized {
            one: true,
            why: format!("re-review of run {run} → one reviewer ({ALL_AXES})"),
        });
    }
    review.scale.as_ref().map(|scale| sized(scale, files, diff))
}

/// Who runs: the first configured reviewer's CLI and model on `devflow-all`
/// when scaled, else `review.reviewers` as they are.
pub fn reviewers(review: &Review, one: bool) -> Vec<Reviewer> {
    if !one {
        return review.reviewers.clone();
    }
    review
        .reviewers
        .first()
        .map(|first| Reviewer {
            agent: first.agent,
            persona: ALL_AXES.to_owned(),
            model: first.model.clone(),
        })
        .into_iter()
        .collect()
}

/// The lines a unified diff adds and removes, counted through each hunk so
/// a removed `-- comment` is not taken for a header. `None` when part of it
/// is binary or a submodule, which no count of lines measures.
pub fn changed_lines(diff: &str) -> Option<u64> {
    let (mut changed, mut old, mut new) = (0u64, 0u64, 0u64);
    for line in diff.lines() {
        if old > 0 || new > 0 {
            match line.chars().next() {
                Some('+') => {
                    (changed, new) = (changed + 1, new.saturating_sub(1));
                    continue;
                }
                Some('-') => {
                    (changed, old) = (changed + 1, old.saturating_sub(1));
                    continue;
                }
                Some(' ') | None => {
                    (old, new) = (old.saturating_sub(1), new.saturating_sub(1));
                    continue;
                }
                Some('\\') => continue,
                _ => (old, new) = (0, 0),
            }
        }
        if line.starts_with("Binary files ")
            || line.starts_with("GIT binary patch")
            || line.starts_with("Submodule ")
        {
            return None;
        }
        if let Some((_, from, to)) = crate::findings::new_side(line) {
            (old, new) = (from, to);
        }
    }
    Some(changed)
}

/// A glob over a repo-relative path, ignoring case: `*` and `?` stay within
/// a part, `**` spans parts, and a pattern without `/` matches any one part.
pub fn matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let path = path.to_ascii_lowercase();
    let parts: Vec<&str> = path.split('/').collect();
    if !pattern.contains('/') {
        return parts.iter().any(|part| part_matches(&pattern, part));
    }
    let globs: Vec<&str> = pattern.split('/').collect();
    parts_match(&globs, &parts)
}

fn parts_match(globs: &[&str], parts: &[&str]) -> bool {
    match globs.split_first() {
        None => parts.is_empty(),
        Some((&"**", rest)) => (0..=parts.len()).any(|skip| parts_match(rest, &parts[skip..])),
        Some((glob, rest)) => parts
            .split_first()
            .is_some_and(|(part, after)| part_matches(glob, part) && parts_match(rest, after)),
    }
}

fn part_matches(glob: &str, part: &str) -> bool {
    let glob: Vec<char> = glob.chars().collect();
    let part: Vec<char> = part.chars().collect();
    // Where the last `*` was, and the part's position it was tried at.
    let (mut g, mut p, mut star) = (0, 0, None);
    while p < part.len() {
        if g < glob.len() && (glob[g] == '?' || glob[g] == part[p]) {
            (g, p) = (g + 1, p + 1);
        } else if g < glob.len() && glob[g] == '*' {
            star = Some((g, p));
            g += 1;
        } else if let Some((at, from)) = star {
            (g, p) = (at + 1, from + 1);
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    glob[g..].iter().all(|ch| *ch == '*')
}

#[cfg(test)]
#[path = "scale_tests.rs"]
mod tests;
