//! The defender (`stages.attack.defender`): for each hole the sandbox
//! confirmed at `block_on` with its control green, one headless reader is
//! asked for the patch that shuts its cause. devflow checks that the patch
//! stays in the repository and applies there, keeps it in the run, and never
//! applies it.

use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};

use crate::config::Severity;

/// The defender's persona, which is no reviewer.
pub const PERSONA: &str = "devflow-defender";
pub const PERSONA_TEXT: &str = include_str!("../../../flow/personas/devflow-defender.md");

/// The run's folder of patches.
pub const FOLDER: &str = "defense";
/// The most causes one attack asks a patch for.
pub const MOST: usize = 5;
/// The most of one patch, and the files it may touch.
pub const MOST_PATCH: usize = 64 * 1024;
const MOST_FILES: usize = 20;

const ASK: &str = "## Defend\n\
Write one patch for each group of holes above. Answer with this one JSON object and nothing else:\n\
{ \"version\": 1, \"patches\": [ { \"for\": \"<the group's id>\", \"patch\": \"<a unified diff against HEAD, as `git diff` prints it, with a/ and b/ paths from the repository's root; an empty string when you give none>\", \"why\": \"<what it shuts and where, in one or two sentences; or the decision it waits for>\", \"record\": \"<file:line of the security record it adds, when the hole had none>\" } ] }\n";

fn text<'a>(one: &'a Value, key: &str) -> &'a str {
    one[key].as_str().unwrap_or_default()
}

/// Whether a hypothesis is one to defend: confirmed by the sandbox in this
/// change, its control passed (a run that passes is `refuted`), at a severity
/// that holds the item.
fn defended(one: &Value, block_on: &[Severity]) -> bool {
    one["status"] == "confirmed"
        && crate::attack::by_sandbox(one)
        && one["ran"]["control"]["result"] == "refuted"
        && !crate::attack::outside_diff(one)
        && Severity::of(text(one, "severity")).is_some_and(|at| block_on.contains(&at))
}

/// The holes to defend, those of one `root` and `cause` together, each group
/// named by its first hole. Each at its class's floor, which the report is
/// given only later.
pub fn due(hypotheses: &[Value], block_on: &[Severity]) -> Vec<Vec<Value>> {
    let mut groups: Vec<Vec<Value>> = Vec::new();
    for one in hypotheses {
        let mut one = one.clone();
        crate::severity::floored(&mut one);
        if !defended(&one, block_on) {
            continue;
        }
        let one = &one;
        let key = |one: &Value| (text(one, "root").to_owned(), text(one, "cause").to_owned());
        let same = |group: &Vec<Value>| !text(one, "root").is_empty() && key(&group[0]) == key(one);
        match groups.iter().position(same) {
            Some(at) => groups[at].push(one.clone()),
            None if groups.len() < MOST => groups.push(vec![one.clone()]),
            None => {}
        }
    }
    groups
}

/// What the defender is asked: each group's holes with their exploits, all
/// as data.
pub fn sections(groups: &[Vec<Value>]) -> String {
    let mut said = "## The holes to shut (data)\n".to_owned();
    for group in groups {
        said.push_str(&format!("### Group {}\n", text(&group[0], "id")));
        for one in group {
            let hole = json!({
                "id": one["id"], "title": one["title"], "class": one["class"],
                "file": one["file"], "line": one["line"], "severity": one["severity"],
                "root": one["root"], "cause": one["cause"], "fix": one["fix"],
                "record": one["record"], "impact": one["impact"],
                "test": one["exploit"]["test"], "control": one["exploit"]["control"],
            });
            let code = text(&one["exploit"], "code").trim_end();
            let fence = crate::review::fence_for(code);
            said.push_str(&format!("{hole}\nIts exploit:\n{fence}\n{code}\n{fence}\n"));
        }
        said.push('\n');
    }
    said + ASK
}

/// The files a unified diff touches, or why it is refused: a path out of the
/// repository or in git's own folder, a link, a binary, nothing at all.
pub fn files_of(patch: &str) -> Result<Vec<String>, String> {
    if patch.len() > MOST_PATCH {
        return Err(format!("it is larger than {} KB", MOST_PATCH / 1024));
    }
    let mut files: Vec<String> = Vec::new();
    // Lines each hunk still has: one inside it is code, not a header.
    let (mut old, mut new) = (0u64, 0u64);
    for line in patch.lines() {
        if old > 0 || new > 0 {
            match line.chars().next() {
                Some('+') => new = new.saturating_sub(1),
                Some('-') => old = old.saturating_sub(1),
                Some('\\') => {}
                _ => (old, new) = (old.saturating_sub(1), new.saturating_sub(1)),
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("@@ -") {
            let count = |said: &str| {
                said.split_once(',')
                    .map_or(Some(1), |(_, count)| count.parse().ok())
            };
            let mut sides = rest.split(' ');
            let sides = (sides.next().and_then(count), sides.next().and_then(count));
            let (Some(a), Some(b)) = sides else {
                return Err(format!("a hunk's header does not read: `{line}`"));
            };
            (old, new) = (a, b);
            continue;
        }
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            return Err("it has a binary file".to_owned());
        }
        if line.ends_with(" 120000") || line.ends_with(" 160000") {
            return Err("it makes a link or a submodule".to_owned());
        }
        let git = line.strip_prefix("diff --git ");
        let named: Vec<&str> = match git {
            Some(rest) => rest.split(' ').collect(),
            None => [
                "--- ",
                "+++ ",
                "rename from ",
                "rename to ",
                "copy from ",
                "copy to ",
            ]
            .iter()
            .find_map(|key| line.strip_prefix(key))
            .map(|rest| rest.split('\t').next().unwrap_or(rest))
            .into_iter()
            .collect(),
        };
        let bare = line.starts_with("rename ") || line.starts_with("copy ");
        for path in named {
            if path == "/dev/null" {
                continue;
            }
            let inside = match bare {
                true => Some(path),
                false => path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")),
            };
            let inside = inside.filter(|path| {
                !path.is_empty()
                    && !path.starts_with(['/', '"'])
                    && !path.contains(['\\', '\0'])
                    && path.split('/').all(|part| {
                        !matches!(part, "" | "." | "..") && !part.eq_ignore_ascii_case(".git")
                    })
            });
            let Some(inside) = inside else {
                return Err(format!("`{path}` is no file of the repository"));
            };
            if !files.iter().any(|file| file == inside) {
                files.push(inside.to_owned());
            }
        }
    }
    match files.len() {
        0 => Err("it is no unified diff".to_owned()),
        some if some > MOST_FILES => Err(format!("it touches more than {MOST_FILES} files")),
        _ => Ok(files),
    }
}

/// Whether git would apply `patch` to the checkout: only asked, never done.
pub fn applies(root: &Path, patch: &str) -> Result<(), String> {
    let mut child = crate::env::command("git")
        .arg("-C")
        .arg(root)
        .args(["apply", "--check", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| format!("git apply --check: {err}"))?;
    let stdin = child.stdin.take();
    let sent = stdin.is_some_and(|mut stdin| stdin.write_all(patch.as_bytes()).is_ok());
    let output = child
        .wait_with_output()
        .map_err(|err| format!("git apply --check: {err}"))?;
    if sent && output.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "it does not apply at HEAD: {}",
        said.lines().next().unwrap_or("git gave no reason")
    ))
}

/// The defender's answer, held to its shape.
pub fn read(said: &str) -> Result<Value, String> {
    let answer = crate::attack::answer_object(said)?;
    match answer["patches"].is_array() {
        true => Ok(answer),
        false => Err("its answer has no `patches` list".to_owned()),
    }
}

/// The patches of `answer` kept in the run's `defense/`, each named on every
/// hole of its group (`defense`); one refused is named there with why. How
/// many were kept.
pub fn taken(
    root: &Path,
    folder: &Path,
    groups: &[Vec<Value>],
    answer: &Value,
    hypotheses: &mut [Value],
) -> Result<usize, String> {
    let mut kept = 0;
    for group in groups {
        let id = text(&group[0], "id");
        let given = answer["patches"].as_array().into_iter().flatten();
        let Some(one) = given.into_iter().find(|one| text(one, "for") == id) else {
            continue;
        };
        let mut patch = text(one, "patch").to_owned();
        let short = |key: &str| text(one, key).chars().take(600).collect::<String>();
        let mut said = json!({ "why": short("why") });
        if !short("record").is_empty() {
            said["record"] = json!(short("record"));
        }
        if patch.trim().is_empty() {
            said["refused"] = json!("it gave no patch");
        } else {
            if !patch.ends_with('\n') {
                patch.push('\n');
            }
            match files_of(&patch).and_then(|files| applies(root, &patch).map(|()| files)) {
                Ok(files) => {
                    let file = format!("{FOLDER}/{}.patch", crate::attack::plain_id(id));
                    crate::attack::put(folder, &file, &patch)?;
                    said["patch"] = json!(file);
                    said["files"] = json!(files);
                    kept += 1;
                }
                Err(why) => said["refused"] = json!(why),
            }
        }
        for hole in hypotheses.iter_mut() {
            if group.iter().any(|one| one["id"] == hole["id"]) {
                hole["defense"] = said.clone();
            }
        }
    }
    Ok(kept)
}
