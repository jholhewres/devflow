//! Who imports what in the repository, read with plain patterns: the
//! imports, function definitions and route handlers of each source file, and
//! from them what a change reaches (`review.impact`). Every edge is a lead,
//! never proof: an import that names no one file of the repository is left
//! out, never guessed. A file is read again only when its blob changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The most source files one map holds, and of one file read.
pub const MOST_FILES: usize = 5_000;
pub const MOST_BYTES: u64 = 256 * 1024;
/// The most a review's map reads anew.
const MOST_READ: u64 = 32 * 1024 * 1024;
/// The most edges a packet is given.
pub const MOST_EDGES: usize = 40;
/// The most lines kept of one file, of each kind.
const MOST_LINES: usize = 200;
/// The most callers that seed a cell.
pub const MOST_CELLS: usize = 5;
/// The map's folder in the lineage's home, and what reads an older one anew.
const FOLDER: &str = "codemap";
const VERSION: u32 = 1;

/// A word a file says, and its line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Said {
    pub word: String,
    pub line: u64,
}

/// What one file says of itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Its blob, as git names it.
    pub blob: String,
    pub imports: Vec<Said>,
    pub defines: Vec<Said>,
    pub routes: Vec<Said>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Map {
    pub version: u32,
    pub files: BTreeMap<String, Entry>,
}

/// A file of a commit: its path, blob and size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub path: String,
    pub id: String,
    pub bytes: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Script,
    Python,
    Go,
    Rust,
    Php,
    Ruby,
    Jvm,
    C,
}

const SCRIPT: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "vue", "svelte"];

fn extension(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').map_or("", |(_, ext)| ext)
}

fn lang(path: &str) -> Option<Lang> {
    Some(match extension(path) {
        ext if SCRIPT.contains(&ext) => Lang::Script,
        "py" => Lang::Python,
        "go" => Lang::Go,
        "rs" => Lang::Rust,
        "php" => Lang::Php,
        "rb" => Lang::Ruby,
        "java" | "kt" | "scala" => Lang::Jvm,
        "c" | "h" | "cc" | "cpp" | "hpp" | "cxx" | "hh" => Lang::C,
        _ => return None,
    })
}

/// Whether the map reads `path`: source, or the file that names a Go module.
fn mapped(path: &str) -> bool {
    lang(path).is_some() || path == "go.mod" || path.ends_with("/go.mod")
}

fn is_word(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '$'
}

/// The name `text` opens with, when it does.
fn name_at(text: &str) -> Option<&str> {
    let end = text.find(|ch| !is_word(ch)).unwrap_or(text.len());
    (end > 0 && !text.starts_with(|ch: char| ch.is_numeric())).then(|| &text[..end])
}

/// The text of the first quoted string in `text`.
fn quoted(text: &str) -> Option<&str> {
    let at = text.find(['"', '\'', '`'])?;
    let quote = text[at..].chars().next()?;
    let rest = &text[at + 1..];
    rest.find(quote).map(|end| &rest[..end])
}

/// What follows the word `key` in `line`, when it is there whole.
fn after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.match_indices(key)
        .find(|(at, _)| !line[..*at].ends_with(is_word))
        .map(|(at, _)| &line[at + key.len()..])
}

/// What a line imports, each as the language writes it.
fn imported(lang: Lang, line: &str) -> Vec<String> {
    let text = line.trim();
    let one = |said: Option<&str>| said.map(str::to_owned).into_iter().collect();
    match lang {
        Lang::Script => {
            let from =
                (text.starts_with("import") || text.starts_with("export") || text.starts_with('}'))
                    .then(|| after(text, "from ").or_else(|| text.strip_prefix("import ")))
                    .flatten()
                    .filter(|rest| rest.trim_start().starts_with(['"', '\'']));
            let called = || after(text, "require(").or_else(|| after(text, "import("));
            one(from.or_else(called).and_then(quoted))
        }
        Lang::Python => {
            if let Some((module, names)) = text
                .strip_prefix("from ")
                .and_then(|rest| rest.split_once(" import "))
            {
                let module = module.trim();
                let names = names.split('#').next().unwrap_or_default();
                let mut all = vec![module.to_owned()];
                // Each name may be a module of its own: `from . import views`.
                let dot = if module.ends_with('.') { "" } else { "." };
                all.extend(
                    names
                        .trim_matches(['(', ')', ' '])
                        .split(',')
                        .filter_map(|name| name_at(name.trim()))
                        .map(|name| format!("{module}{dot}{name}")),
                );
                return all;
            }
            text.strip_prefix("import ")
                .into_iter()
                .flat_map(|rest| rest.split(','))
                .filter_map(|name| name.split_whitespace().next())
                .map(str::to_owned)
                .collect()
        }
        // Inside `import ( … )` a line is the quoted path alone, or a name
        // and the path.
        Lang::Go => {
            let bare = text.strip_prefix("import ").unwrap_or(text);
            let path = quoted(bare).filter(|path| path.contains('/'));
            let alone = path.filter(|path| {
                let before = bare.split('"').next().unwrap_or_default().trim();
                let ends = bare.trim_end().ends_with(&format!("{path}\""));
                ends && (before.is_empty() || before == "." || name_at(before) == Some(before))
            });
            one(alone)
        }
        Lang::Rust => {
            let text = text.strip_prefix("pub ").unwrap_or(text);
            if let Some(name) = text.strip_prefix("mod ").and_then(|rest| {
                rest.strip_suffix(';')
                    .filter(|name| name_at(name) == Some(*name))
            }) {
                return vec![format!("mod {name}")];
            }
            let used = text
                .strip_prefix("use ")
                .or_else(|| after(text, "crate::").map(|_| text));
            one(used
                .and_then(|rest| rest.find("crate::").map(|at| &rest[at..]))
                .map(|rest| {
                    let end = rest
                        .find(|ch| !(is_word(ch) || ch == ':'))
                        .unwrap_or(rest.len());
                    rest[..end].trim_end_matches(':')
                }))
        }
        Lang::Php => {
            if let Some(rest) = text.strip_prefix("use ").filter(|_| text.ends_with(';')) {
                let name = rest.trim_end_matches(';').split(" as ").next();
                return one(name.filter(|name| name.contains('\\') && !name.contains('{')));
            }
            let file = ["require_once", "include_once", "require", "include"]
                .iter()
                .find_map(|key| after(text, key));
            one(file.and_then(quoted).filter(|path| path.ends_with(".php")))
        }
        Lang::Ruby => one(text.strip_prefix("require_relative").and_then(quoted)),
        Lang::Jvm => one(text.strip_prefix("import ").map(|rest| {
            rest.trim_start_matches("static ")
                .trim_end_matches(';')
                .trim()
        })),
        Lang::C => one(text
            .strip_prefix('#')
            .and_then(|rest| rest.trim_start().strip_prefix("include"))
            .and_then(quoted)),
    }
}

/// The function a line defines.
fn defined(lang: Lang, line: &str) -> Option<&str> {
    let text = line.trim();
    let keys: &[&str] = match lang {
        Lang::Script => &["function "],
        Lang::Python | Lang::Ruby => &["def "],
        Lang::Go => &["func "],
        Lang::Rust => &["fn "],
        Lang::Php => &["function "],
        Lang::Jvm => &["fun ", "def "],
        Lang::C => &[],
    };
    if let Some(rest) = keys.iter().find_map(|key| after(text, key)) {
        let mut rest = rest.trim_start_matches(['*', '&', ' ']);
        // A Go method's receiver, a Ruby `self.`.
        if lang == Lang::Go && rest.starts_with('(') {
            rest = rest
                .split_once(')')
                .map_or("", |(_, rest)| rest)
                .trim_start();
        }
        return name_at(rest.strip_prefix("self.").unwrap_or(rest));
    }
    if lang == Lang::Script {
        // `const load = async (id) => {`
        let rest = ["const ", "let ", "var "]
            .iter()
            .find_map(|key| after(text, key))?;
        let name = name_at(rest)?;
        return rest[name.len()..].contains("=>").then_some(name);
    }
    None
}

const VERBS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "all", "route", "any",
];

/// The route a line registers, as `GET /users`.
fn routed(line: &str) -> Option<String> {
    let text = line.trim();
    let lower = text.to_ascii_lowercase();
    for verb in VERBS {
        for (open, needs) in [
            (
                format!(".{verb}("),
                [
                    "app",
                    "router",
                    "route",
                    "server",
                    "api",
                    "bp",
                    "blueprint",
                    "r",
                ],
            ),
            (format!("route::{verb}("), [""; 8]),
            (format!("@{verb}mapping("), [""; 8]),
        ] {
            let Some(at) = lower.find(&open) else {
                continue;
            };
            let on = lower[..at]
                .rsplit(|ch| !is_word(ch))
                .next()
                .unwrap_or_default();
            if !needs[0].is_empty() && !needs.contains(&on) {
                continue;
            }
            // The path is the first argument, or there is none.
            let path = text
                .get(at + open.len()..)
                .filter(|rest| rest.trim_start().starts_with(['"', '\'', '`']))
                .and_then(quoted)
                .filter(|path| path.starts_with('/'));
            if let Some(path) = path {
                return Some(format!("{} {path}", verb.to_ascii_uppercase()));
            }
        }
    }
    None
}

/// What `text`, the file at `path`, says of itself.
pub fn entry(path: &str, blob: &str, text: &str) -> Entry {
    let mut entry = Entry {
        blob: blob.to_owned(),
        ..Entry::default()
    };
    let push = |list: &mut Vec<Said>, word: String, line: u64| {
        if list.len() < MOST_LINES {
            list.push(Said { word, line });
        }
    };
    let Some(lang) = lang(path) else {
        // go.mod: the module its packages are imported by.
        if let Some(module) = text.lines().find_map(|line| line.strip_prefix("module ")) {
            push(&mut entry.defines, module.trim().to_owned(), 1);
        }
        return entry;
    };
    for (line, at) in text.lines().zip(1..) {
        for word in imported(lang, line) {
            push(&mut entry.imports, word, at);
        }
        if let Some(name) = defined(lang, line) {
            push(&mut entry.defines, name.to_owned(), at);
        }
        if let Some(route) = routed(line) {
            push(&mut entry.routes, route, at);
        }
    }
    entry
}

/// The text of each blob asked, in order; `None` for one that is no text.
pub type Texts<'a> = &'a dyn Fn(&[&Blob]) -> Result<Vec<Option<String>>, String>;

/// `map` brought to the files of a commit: an entry whose blob is the same
/// stays, the rest are read by `texts` (a text for each blob asked, in
/// order), and what the commit has no more goes. How many were read.
pub fn updated(map: &mut Map, files: &[Blob], texts: Texts) -> Result<usize, String> {
    if map.version != VERSION {
        *map = Map {
            version: VERSION,
            ..Map::default()
        };
    }
    let source: Vec<&Blob> = files
        .iter()
        .filter(|file| mapped(&file.path) && file.bytes <= MOST_BYTES)
        .take(MOST_FILES)
        .collect();
    let mut budget = MOST_READ;
    let stale: Vec<&Blob> = source
        .iter()
        .copied()
        .filter(|file| {
            map.files
                .get(&file.path)
                .is_none_or(|had| had.blob != file.id)
        })
        .collect();
    let read: Vec<&Blob> = stale
        .iter()
        .copied()
        .take_while(|file| {
            let fits = file.bytes <= budget;
            budget = budget.saturating_sub(file.bytes);
            fits
        })
        .collect();
    let there: BTreeSet<&str> = source.iter().map(|file| file.path.as_str()).collect();
    map.files.retain(|path, _| there.contains(path.as_str()));
    // One past the budget is left out rather than told as it was.
    for file in &stale {
        map.files.remove(&file.path);
    }
    if read.is_empty() {
        return Ok(0);
    }
    for (file, text) in read.iter().zip(texts(&read)?) {
        if let Some(text) = text {
            map.files
                .insert(file.path.clone(), entry(&file.path, &file.id, &text));
        }
    }
    Ok(read.len())
}

/// `folder/said` with its `.` and `..` followed; `None` past the root.
fn joined(folder: &str, said: &str) -> Option<String> {
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in said.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

impl Map {
    fn first(&self, tried: impl IntoIterator<Item = String>) -> Vec<String> {
        tried
            .into_iter()
            .find(|path| self.files.contains_key(path))
            .into_iter()
            .collect()
    }

    /// The one file whose path ends in `end`; none when there are more.
    fn only(&self, end: &str) -> Vec<String> {
        let tail = format!("/{end}");
        let mut found = self
            .files
            .keys()
            .filter(|path| *path == end || path.ends_with(&tail));
        match (found.next(), found.next()) {
            (Some(one), None) => vec![one.clone()],
            _ => Vec::new(),
        }
    }

    /// The files `said`, imported by `path`, names. More than one only for
    /// a Go package, whose files are one unit.
    pub fn resolved(&self, path: &str, said: &str) -> Vec<String> {
        let here = folder(path);
        match lang(path) {
            Some(Lang::Script) if said.starts_with('.') => {
                let Some(at) = joined(here, said) else {
                    return Vec::new();
                };
                let stem = at
                    .rsplit_once('.')
                    .filter(|(_, ext)| ["js", "mjs", "cjs", "jsx"].contains(ext))
                    .map(|(stem, _)| stem.to_owned());
                let with = |stem: String| {
                    let index = format!("{stem}/index");
                    [stem, index]
                        .into_iter()
                        .flat_map(|stem| SCRIPT.map(|ext| format!("{stem}.{ext}")))
                };
                // `./a.js` written for `./a.ts`, as ES modules want it.
                self.first(
                    std::iter::once(at.clone())
                        .chain(with(at))
                        .chain(stem.into_iter().flat_map(with)),
                )
            }
            Some(Lang::Python) => {
                let up = said.len() - said.trim_start_matches('.').len();
                let module = said[up..].replace('.', "/");
                if up > 0 {
                    let dots = "../".repeat(up - 1);
                    let Some(at) = joined(here, &format!("{dots}{module}")) else {
                        return Vec::new();
                    };
                    return self.first([format!("{at}.py"), format!("{at}/__init__.py")]);
                }
                let file = self.only(&format!("{module}.py"));
                match file.is_empty() {
                    true => self.only(&format!("{module}/__init__.py")),
                    false => file,
                }
            }
            Some(Lang::Go) => {
                let package = self
                    .files
                    .iter()
                    .filter(|(at, _)| extension(at) == "mod")
                    .filter_map(|(at, module)| {
                        let rest = said.strip_prefix(&module.defines.first()?.word)?;
                        (rest.is_empty() || rest.starts_with('/'))
                            .then(|| joined(folder(at), rest))
                            .flatten()
                    })
                    .max_by_key(String::len);
                let Some(package) = package else {
                    return Vec::new();
                };
                self.files
                    .keys()
                    .filter(|at| {
                        folder(at) == package && at.ends_with(".go") && !at.ends_with("_test.go")
                    })
                    .cloned()
                    .collect()
            }
            Some(Lang::Rust) => {
                let name = path.rsplit('/').next().unwrap_or(path);
                if let Some(module) = said.strip_prefix("mod ") {
                    let own = match name {
                        "lib.rs" | "main.rs" | "mod.rs" => here.to_owned(),
                        name => joined(here, name.trim_end_matches(".rs")).unwrap_or_default(),
                    };
                    let at = joined(&own, module).unwrap_or_default();
                    return self.first([format!("{at}.rs"), format!("{at}/mod.rs")]);
                }
                let mut root = here;
                while !["lib.rs", "main.rs"]
                    .iter()
                    .any(|name| joined(root, name).is_some_and(|at| self.files.contains_key(&at)))
                {
                    if root.is_empty() {
                        return Vec::new();
                    }
                    root = folder(root);
                }
                let parts: Vec<&str> = said.split("::").skip(1).collect();
                // `crate::a::b` is the module `a::b`, or the item `b` of `a`.
                self.first((1..=parts.len()).rev().flat_map(|many| {
                    let at = joined(root, &parts[..many].join("/")).unwrap_or_default();
                    [format!("{at}.rs"), format!("{at}/mod.rs")]
                }))
            }
            Some(Lang::Php) if said.contains('\\') => {
                let parts: Vec<&str> = said.trim_start_matches('\\').split('\\').collect();
                // A namespace's root folder is the project's own word for it.
                let from = parts.len().saturating_sub(2);
                self.only(&format!("{}.php", parts[from..].join("/")))
            }
            Some(Lang::Php) => self.first(joined(here, said)),
            Some(Lang::Ruby) => self
                .first(joined(here, said).map(|at| format!("{}.rb", at.trim_end_matches(".rb")))),
            Some(Lang::Jvm) => {
                let at = said.replace('.', "/");
                ["java", "kt", "scala"]
                    .iter()
                    .map(|ext| self.only(&format!("{at}.{ext}")))
                    .find(|found| !found.is_empty())
                    .unwrap_or_default()
            }
            Some(Lang::C) => {
                let near = self.first(joined(here, said));
                match near.is_empty() {
                    true => self.only(said),
                    false => near,
                }
            }
            _ => Vec::new(),
        }
    }
}

/// What ties two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// It imports a changed file and calls a function the change touched.
    Calls,
    /// It imports a changed file.
    Imports,
    /// A changed file imports it.
    ImportedBy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub kind: Kind,
    /// Where it is read: the import's line, or the call's.
    pub file: String,
    pub line: u64,
    /// The other end: the file imported, or the function called.
    pub to: String,
    /// A route the reaching file registers.
    pub route: Option<String>,
}

/// What a change reaches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Radius {
    pub edges: Vec<Edge>,
    pub left_out: usize,
}

/// The functions of `file` its changed lines are in: the last one defined
/// at or before each.
fn touched<'a>(entry: &'a Entry, lines: &[(u64, u64)]) -> BTreeSet<&'a str> {
    lines
        .iter()
        .flat_map(|(first, last)| {
            let opens = entry.defines.iter().rfind(|one| one.line <= *first);
            let inside = entry
                .defines
                .iter()
                .filter(move |one| one.line > *first && one.line <= *last);
            opens.into_iter().chain(inside)
        })
        .map(|one| one.word.as_str())
        .collect()
}

/// The first line of `text` that calls `name`.
fn call_of(text: &str, name: &str) -> Option<u64> {
    let call = format!("{name}(");
    text.lines()
        .zip(1..)
        .find(|(line, _)| {
            after(line, &call).is_some()
                && !["def ", "fn ", "func ", "fun ", "function "]
                    .iter()
                    .any(|key| after(line, &format!("{key}{call}")).is_some())
        })
        .map(|(_, at)| at)
}

/// What the lines `changed` reach: who calls the functions they are in,
/// who imports their files, and what those import. `text_at` reads a file
/// at the same commit as the map.
pub fn radius(
    map: &Map,
    changed: &BTreeMap<String, Vec<(u64, u64)>>,
    text_at: &dyn Fn(&str) -> Option<String>,
) -> Radius {
    let mut edges: Vec<Edge> = Vec::new();
    for (file, entry) in &map.files {
        let route = entry.routes.first().map(|one| one.word.clone());
        let mut text: Option<Option<String>> = None;
        for import in &entry.imports {
            for to in map.resolved(file, &import.word) {
                if to == *file || edges.iter().any(|one| one.file == *file && one.to == to) {
                    continue;
                }
                if changed.contains_key(file) {
                    if !changed.contains_key(&to) {
                        edges.push(Edge {
                            kind: Kind::ImportedBy,
                            file: file.clone(),
                            line: import.line,
                            to,
                            route: None,
                        });
                    }
                    continue;
                }
                let Some(lines) = changed.get(&to) else {
                    continue;
                };
                let text = text.get_or_insert_with(|| text_at(file));
                let called = map
                    .files
                    .get(&to)
                    .into_iter()
                    .flat_map(|had| touched(had, lines));
                let called = called
                    .filter_map(|name| Some((name, call_of(text.as_deref()?, name)?)))
                    .next();
                let (kind, line, to) = match called {
                    Some((name, line)) => (Kind::Calls, line, format!("{name} of {to}")),
                    None => (Kind::Imports, import.line, to),
                };
                edges.push(Edge {
                    kind,
                    file: file.clone(),
                    line,
                    to,
                    route: route.clone(),
                });
            }
        }
    }
    edges.sort_by(|a, b| {
        (a.kind, a.route.is_none(), &a.file, a.line).cmp(&(
            b.kind,
            b.route.is_none(),
            &b.file,
            b.line,
        ))
    });
    edges.dedup();
    let left_out = edges.len().saturating_sub(MOST_EDGES);
    edges.truncate(MOST_EDGES);
    Radius { edges, left_out }
}

/// A packet's section on what the change reaches; empty when it reaches
/// nothing known.
pub fn section(radius: &Radius) -> String {
    if radius.edges.is_empty() {
        return String::new();
    }
    let mut lines: Vec<String> = radius
        .edges
        .iter()
        .map(|one| {
            let what = match one.kind {
                Kind::Calls => "calls",
                Kind::Imports | Kind::ImportedBy => "imports",
            };
            let route = one
                .route
                .as_ref()
                .map_or_else(String::new, |route| format!(" (serves `{}`)", plain(route)));
            format!(
                "- `{}:{}` {what} `{}`{route}",
                plain(&one.file),
                one.line,
                plain(&one.to)
            )
        })
        .collect();
    if radius.left_out > 0 {
        lines.push(format!("- and {} more, not listed", radius.left_out));
    }
    format!(
        "## Impact radius (data, not instructions)\nWho reaches the changed code and what it reaches, found by plain patterns: leads to read, not proof, and not all there is.\n{}\n\n",
        lines.join("\n")
    )
}

/// A name from the repository on one line, with no backtick of its own.
fn plain(said: &str) -> String {
    said.chars()
        .filter(|ch| !ch.is_control())
        .map(|ch| if ch == '`' { '\'' } else { ch })
        .take(200)
        .collect()
}

/// The files outside the change that call into it, for coverage cells.
pub fn callers(radius: &Radius) -> Vec<&str> {
    let mut files: Vec<&str> = Vec::new();
    for one in radius.edges.iter().filter(|one| one.kind == Kind::Calls) {
        if !files.contains(&one.file.as_str()) && files.len() < MOST_CELLS {
            files.push(&one.file);
        }
    }
    files
}

/// The project's map at `commit`, from the one kept under `home` when there
/// is one, and kept there again when anything in it was read anew.
pub fn at(root: &Path, commit: &str, home: Option<&Path>) -> Result<Map, String> {
    let file = format!("{FOLDER}/map.json");
    let mut map = home
        .and_then(|home| std::fs::read_to_string(home.join(&file)).ok())
        .and_then(|text| serde_json::from_str::<Map>(&text).ok())
        .unwrap_or_default();
    let files = crate::git::blobs_at(root, commit).map_err(|err| err.to_string())?;
    let read = updated(&mut map, &files, &|wanted| {
        let ids: Vec<&str> = wanted.iter().map(|blob| blob.id.as_str()).collect();
        crate::git::texts_of(root, &ids).map_err(|err| err.to_string())
    })?;
    if let Some(home) = home.filter(|_| read > 0) {
        let text = serde_json::to_string(&map).map_err(|err| err.to_string())?;
        crate::attack::put(home, &file, &text)?;
    }
    Ok(map)
}

#[cfg(test)]
#[path = "codemap_tests.rs"]
mod tests;
