//! Where an attack with no work item keeps its runs and exploits: a vault in
//! devflow's cache for the project, never inside the checkout, so an exploit
//! of code already merged is never left in the repository. `devflow attack
//! promote` copies one in, at its path, when the person wants it there.

use crate::paths::Real;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::runs::Runs;

/// The vault's folder in the project's cache.
pub const VAULT: &str = "vault";

/// The vault under `cache`, made when missing; refused when it resolves
/// inside the checkout.
pub fn home(cache: &Path, checkout: &Path) -> Result<PathBuf, String> {
    outside(&cache.join(VAULT), checkout)
}

/// `folder`, made when missing, as it resolves; refused when that is inside
/// the checkout: an exploit is never kept in the repository.
pub fn outside(folder: &Path, checkout: &Path) -> Result<PathBuf, String> {
    outside_as(folder, checkout, "the vault")
}

/// [`outside`], the folder told as `what` when it is refused.
pub(crate) fn outside_as(folder: &Path, checkout: &Path, what: &str) -> Result<PathBuf, String> {
    // Compared as the system resolves both: the form others take is not one
    // every path has on Windows.
    let tree = std::fs::canonicalize(checkout).unwrap_or_else(|_| checkout.to_path_buf());
    let inside = |real: &Path| {
        Err(format!(
            "{what} {} is inside the checkout: an exploit is never kept in the repository; set XDG_CACHE_HOME outside it",
            real.display()
        ))
    };
    // Judged where it would resolve before anything is made: the nearest
    // folder that exists, as it resolves, with the rest of the path.
    let mut existing = folder;
    let mut rest = Vec::new();
    while std::fs::symlink_metadata(existing).is_err() {
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            break;
        };
        rest.push(name);
        existing = parent;
    }
    if let Ok(real) = std::fs::canonicalize(existing) {
        let would = rest.iter().rev().fold(real, |at, name| at.join(name));
        if would.starts_with(&tree) {
            return inside(&would);
        }
    }
    std::fs::create_dir_all(folder).map_err(|err| format!("{}: {err}", folder.display()))?;
    let failed = |err| format!("{}: {err}", folder.display());
    let real = std::fs::canonicalize(folder).map_err(failed)?;
    if real.starts_with(&tree) {
        return inside(&real);
    }
    folder.real().map_err(failed)
}

/// The runs kept in the vault at `home`.
pub fn runs(home: PathBuf, checkout: &Path) -> Runs {
    Runs {
        dialect: &crate::Dialect::DEVFLOW,
        home,
        checkout: checkout.to_path_buf(),
    }
}

/// Copies hypothesis `id`'s exploit, kept in the run's `folder`, into the
/// repository at `root` at its own path. A path that leads out of the
/// repository, through `..` or a link, is refused, and so is one already
/// there.
pub fn promote(root: &Path, folder: &Path, report: &Value, id: &str) -> Result<String, String> {
    promote_after(root, folder, report, id, &|_| Ok(true))
}

/// Hosts an exploit may name: documentation addresses, `.test`,
/// `.example`, `.invalid` and `localhost` names, and the loopback.
fn a_documentation_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    ["192.0.2.", "198.51.100.", "203.0.113.", "127."]
        .iter()
        .any(|prefix| host.starts_with(prefix))
        || host.starts_with("2001:db8:")
        || host == "::1"
        || host == "localhost"
        || [".test", ".example", ".invalid", ".localhost"]
            .iter()
            .any(|end| host.ends_with(end))
        || ["example.com", "example.net", "example.org"]
            .iter()
            .any(|name| host == *name || host.ends_with(&format!(".{name}")))
}

/// The commands an exploit should never need, each with what it does.
const RISKY: [(&str, &str); 11] = [
    ("| sh", "pipes text into a shell"),
    ("|sh", "pipes text into a shell"),
    ("| bash", "pipes text into a shell"),
    ("|bash", "pipes text into a shell"),
    ("eval ", "runs text as code (eval)"),
    ("eval(", "runs text as code (eval)"),
    ("base64 -d", "decodes text, which may then run"),
    ("base64 --decode", "decodes text, which may then run"),
    ("rm -r", "removes files recursively"),
    ("sudo ", "runs as root"),
    ("chmod +x", "makes a file runnable"),
];

/// What an exploit's code reaches or runs that a test should not, said
/// before it is copied into the repository: a host that is not a
/// documentation or `.test` address, and risky commands. Each said once.
pub fn looked(code: &str) -> Vec<String> {
    let mut said: Vec<String> = Vec::new();
    let mut say = |line: String| {
        if !said.contains(&line) {
            said.push(line);
        }
    };
    for (at, _) in code.match_indices("://") {
        let host: String = code[at + 3..]
            .chars()
            .take_while(|ch| {
                !matches!(
                    ch,
                    '/' | '?' | '#' | '"' | '\'' | '`' | ' ' | '\n' | ')' | '@'
                )
            })
            .collect();
        // `user@host`: the host is after the `@`.
        let rest = &code[at + 3..];
        let host = match rest.split(['/', ' ', '\n', '"', '\'']).next() {
            Some(part) if part.contains('@') => {
                part.rsplit('@').next().unwrap_or_default().to_owned()
            }
            _ => host,
        };
        let name = match host.rsplit_once(':') {
            Some((name, port))
                if port.bytes().all(|b| b.is_ascii_digit()) && !name.ends_with(':') =>
            {
                name
            }
            _ => host.as_str(),
        };
        if !name.is_empty() && !a_documentation_host(name) {
            say(format!(
                "it reaches `{name}`, a host that is not a documentation or .test address"
            ));
        }
    }
    for (pattern, what) in RISKY {
        if code.contains(pattern) {
            say(format!("it {what}: `{}`", pattern.trim()));
        }
    }
    said
}

/// [`promote`], what [`looked`] found in the exploit shown to `ask` first:
/// copied only when `ask` says yes. Nothing found asks nothing.
pub fn promote_after(
    root: &Path,
    folder: &Path,
    report: &Value,
    id: &str,
    ask: &dyn Fn(&[String]) -> Result<bool, String>,
) -> Result<String, String> {
    let one = report["hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|one| one["id"] == id)
        .ok_or_else(|| format!("the report has no hypothesis `{id}`"))?;
    let path = one["exploit"]["path"]
        .as_str()
        .ok_or_else(|| format!("{id} has no exploit"))?;
    let path = crate::attack::exploit_path(path)?;
    // Never where a tool runs a file on its own: a hidden folder or file
    // (`.github/workflows`, `.husky`, `.vscode`).
    if Path::new(&path)
        .components()
        .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
    {
        return Err(format!(
            "{path} is hidden, where a tool may run it on its own: an exploit belongs with the tests"
        ));
    }
    let saved = one["exploit"]["saved"]
        .as_str()
        .ok_or_else(|| format!("{id}'s exploit was not kept"))?;
    let source = crate::fsguard::resolve(folder, saved)
        .map_err(|_| format!("{saved} leads out of its run"))?;
    let file =
        std::fs::File::open(&source).map_err(|err| format!("{}: {err}", source.display()))?;
    let raw = crate::fsguard::read_within(file, crate::attack::MOST_CODE as u64)
        .map_err(|err| format!("{}: {err}", source.display()))?
        .ok_or_else(|| format!("{saved} is larger than an exploit"))?;
    let code = String::from_utf8(raw).map_err(|_| format!("{saved} is not text"))?;
    if std::fs::symlink_metadata(root.join(&path)).is_ok() {
        return Err(format!("{path} is there already: nothing is overwritten"));
    }
    let found = looked(&code);
    if !found.is_empty() && !ask(&found)? {
        return Err(format!("{id}'s exploit was not copied"));
    }
    // Each folder on the way and the file itself, never through a link out.
    crate::attack::put(root, &path, &code)?;
    Ok(path)
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod tests;
