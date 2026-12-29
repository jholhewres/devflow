//! Paths as the rest of devflow takes them: resolved through links, and said
//! with `/`, on Windows as on Unix.
//!
//! Windows resolves a path to its `\\?\` form, which git refuses and `sh`
//! misreads, and joins with `\`, which no devflow.yaml, diff or report uses.

use std::path::{Path, PathBuf};

/// A path resolved through links, in the form other programs take.
pub trait Real {
    fn real(&self) -> std::io::Result<PathBuf>;
}

impl Real for Path {
    fn real(&self) -> std::io::Result<PathBuf> {
        dunce::canonicalize(self)
    }
}

/// `path` as text, its parts apart by `/`.
pub fn slashed(path: &Path) -> String {
    let said = path.display().to_string();
    if cfg!(windows) {
        said.replace('\\', "/")
    } else {
        said
    }
}

/// Whether a part of `relative` is one Windows reads as something else than
/// it says: a stream or a drive (`a:b`), a name it cuts short (`.git.`,
/// `.git `) or the short name of another (`GIT~1`). Never on Unix, where
/// each is a plain name.
pub fn misread(relative: &str) -> bool {
    cfg!(windows) && misread_by_windows(relative)
}

fn misread_by_windows(relative: &str) -> bool {
    relative.split(['/', '\\']).any(|part| {
        let short = part
            .rsplit_once('~')
            .is_some_and(|(_, number)| number.starts_with(|one: char| one.is_ascii_digit()));
        let cut = !matches!(part, "." | "..") && part.ends_with(['.', ' ']);
        part.contains(':') || cut || short
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_windows_reads_as_another_is_told_from_a_plain_one() {
        for part in [
            ".git::$INDEX_ALLOCATION/config",
            "src/.git./config",
            ".git /config",
            "GIT~1/config",
            "C:evil",
        ] {
            assert!(misread_by_windows(part), "{part}");
        }
        for part in ["", ".", "../a", "src/a.rs", "./a b/c.txt", "notes~", "a~b"] {
            assert!(!misread_by_windows(part), "{part}");
        }
    }

    #[test]
    fn a_resolved_path_is_one_other_programs_take() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().real().expect("real");
        assert!(!slashed(&real).starts_with("//?/"), "{}", real.display());
        #[cfg(windows)]
        assert!(!slashed(&real).contains('\\'));
    }
}
