//! A surface of the project: files and folders of the repository attacked
//! as they stand at HEAD, with no change to read. What may be named as one,
//! the files it holds, and the name its runs are kept under in the vault.

use crate::paths::Real;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The most paths one surface names.
pub const MOST_PATHS: usize = 20;
/// The most files one surface holds: past it, fewer or narrower paths.
pub const MOST_FILES: usize = 200;
/// The longest path a surface names, in bytes.
const MOST_PATH: usize = 1_024;
/// What a surface's runs are named with in the vault, before its hash.
const PREFIX: &str = "surface-";

/// The paths asked, each a file or folder of the repository at `root`, as
/// plain relative paths, sorted with no repeat. Refused when there are none
/// or more than [`MOST_PATHS`], and when one is absolute, climbs with `..`,
/// is hidden, names the repository whole, is not there, or leads through a
/// link or out of the repository.
pub fn paths(root: &Path, asked: &[String]) -> Result<Vec<String>, String> {
    if asked.is_empty() || asked.len() > MOST_PATHS {
        return Err(format!(
            "a surface names 1 to {MOST_PATHS} files or folders of the repository"
        ));
    }
    let top = root
        .real()
        .map_err(|err| format!("{}: {err}", root.display()))?;
    let mut named = asked
        .iter()
        .map(|said| plain(said).and_then(|path| within(&top, said, path)))
        .collect::<Result<Vec<_>, _>>()?;
    named.sort();
    named.dedup();
    Ok(named)
}

/// `said` as a plain relative path, `./` and a trailing `/` taken off.
fn plain(said: &str) -> Result<String, String> {
    if said.is_empty() || said.len() > MOST_PATH || said.chars().any(char::is_control) {
        return Err(format!(
            "each path of a surface is one line of 1 to {MOST_PATH} bytes"
        ));
    }
    if said.starts_with('/') || Path::new(said).is_absolute() {
        return Err(format!(
            "`{said}` is absolute: name it from the repository's top"
        ));
    }
    let parts: Vec<&str> = said
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(format!(
            "`{said}` climbs with `..`: a surface is named inside the repository"
        ));
    }
    // `.git`, devflow's own folder, `.env` and the like: never code to attack.
    if parts.iter().any(|part| part.starts_with('.')) {
        return Err(format!(
            "`{said}` is hidden: a surface names the code, never `.git`, devflow's folder or a dotfile"
        ));
    }
    if parts.is_empty() {
        return Err(format!(
            "`{said}` is the repository whole: name its files or folders"
        ));
    }
    Ok(parts.join("/"))
}

/// `path` as it resolves in the repository at `top`: refused when it is not
/// there, or when it resolves anywhere but where it is named, through a link
/// in or out of the repository.
fn within(top: &Path, said: &str, path: String) -> Result<String, String> {
    let resolved = crate::fsguard::resolve(top, &path).map_err(|err| match err {
        crate::fsguard::TreeError::Outside { .. } => {
            format!("`{said}` leads out of the repository")
        }
        crate::fsguard::TreeError::Unreadable { .. } => {
            format!("`{said}` is not a file or folder of the repository")
        }
    })?;
    if resolved != top.join(&path) {
        return Err(format!(
            "`{said}` leads through a link: name the file or folder it leads to"
        ));
    }
    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) if meta.is_file() || meta.is_dir() => Ok(path),
        _ => Err(format!(
            "`{said}` is not a file or folder of the repository"
        )),
    }
}

/// The files a surface holds, and how many it left out for their names
/// ([`held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub files: Vec<String>,
    pub left_out: usize,
}

/// The plain files git holds at `head` under `paths`, sorted, none hidden:
/// a link or a submodule is not one. Refused when a path holds none, and
/// past [`MOST_FILES`], saying it.
pub fn files(root: &Path, head: &str, paths: &[String]) -> Result<Vec<String>, String> {
    held(root, head, paths).map(|held| held.files)
}

/// [`files`], with how many were left out because their name holds a line
/// break or a control character: listed in the attacker's prompt, it would
/// read as lines of it.
pub fn held(root: &Path, head: &str, paths: &[String]) -> Result<Held, String> {
    let (mut found, mut left_out) = (Vec::new(), 0);
    for path in paths {
        let (held, unsaid): (Vec<String>, Vec<String>) =
            crate::git::files_at(root, head, std::slice::from_ref(path))
                .map_err(|err| err.to_string())?
                .into_iter()
                .filter(|file| !file.split('/').any(|part| part.starts_with('.')))
                .partition(|file| !file.chars().any(char::is_control));
        left_out += unsaid.len();
        if held.is_empty() {
            return Err(format!(
                "`{path}` holds no file git keeps at HEAD under a name of one plain line: a surface is the code as committed"
            ));
        }
        found.extend(held);
        found.sort();
        found.dedup();
        if found.len() > MOST_FILES {
            return Err(format!(
                "the surface holds more than {MOST_FILES} files, the most one attack reads: name fewer or narrower paths"
            ));
        }
    }
    Ok(Held {
        files: found,
        left_out,
    })
}

/// What the attack's answer says of the files [`held`] left out.
pub fn left_out_said(count: usize) -> String {
    let files = if count == 1 { "file" } else { "files" };
    format!(
        "{count} {files} under the surface left out: a name that holds a line break or a control character is never listed to an attacker"
    )
}

/// The name a surface's runs are kept under: `surface-`, then twelve hex
/// characters of its paths' SHA-256 and twelve of its head, as a range's
/// base and head are, so the same paths at a newer head find it.
pub fn label(paths: &[String], head: &str) -> String {
    let mut sorted = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    let hash = format!("{:x}", Sha256::digest(sorted.join("\n").as_bytes()));
    let short = |hex: &str| hex.chars().take(12).collect::<String>();
    format!("{PREFIX}{}-{}", short(&hash), short(head))
}

/// The paths' hash a surface's name holds, when `name` is one's: twelve hex
/// characters, then its head's twelve.
pub fn of(name: &str) -> Option<&str> {
    let (hash, head) = name.strip_prefix(PREFIX)?.split_once('-')?;
    [hash, head]
        .iter()
        .all(|part| part.len() == 12 && part.chars().all(|one| one.is_ascii_hexdigit()))
        .then_some(hash)
}

/// The most names of the vault read for a surface's run kept at another
/// HEAD.
const MOST_NAMES: usize = 10_000;

/// The head, twelve hex characters, of the same paths as `label`'s attacked
/// at another HEAD whose run `run` holds `file`: where that run is kept
/// once HEAD moved. `None` when no such run is in the vault.
pub fn moved_from(runs: &crate::runs::Runs, label: &str, run: &str, file: &str) -> Option<String> {
    let hash = of(label)?;
    std::fs::read_dir(&runs.home)
        .ok()?
        .take(MOST_NAMES)
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name != label && of(name) == Some(hash))
        .find(|name| runs.found(name, Some(run), file).is_some())
        .and_then(|name| name.rsplit('-').next().map(str::to_owned))
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;
