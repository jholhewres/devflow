//! What review, gate and evidence ask of the project's repository.

use std::path::Path;

use super::GitError;

/// git in `root`, strict: a non-zero exit is an error. `core.quotepath=false`
/// so a path with bytes past 0x7f comes back as written. History is read as
/// it was committed (no replaced object, no graft) and a diff as git writes
/// it, never through a program the repository's settings name.
pub(crate) fn run(root: &Path, args: &[&str]) -> Result<String, GitError> {
    let mut args = args.to_vec();
    if let Some(at) = args.iter().take(2).position(|arg| *arg == "diff") {
        args.splice(at + 1..at + 1, ["--no-ext-diff", "--no-textconv"]);
    }
    let output = crate::env::command("git")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("-C")
        .arg(root)
        .args(&args)
        .output()
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => GitError::Missing,
            _ => GitError::Failed {
                command: args.join(" "),
                stderr: err.to_string(),
            },
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.contains("not a git repository") {
            return Err(GitError::NotARepository {
                path: root.to_path_buf(),
            });
        }
        return Err(GitError::Failed {
            command: args.join(" "),
            stderr,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// git over the network, which never asks for a credential: with nobody at a
/// terminal a prompt hangs.
fn talk(root: &Path, args: &[&str]) -> Result<(), GitError> {
    let output = crate::env::command("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => GitError::Missing,
            _ => GitError::Failed {
                command: args.join(" "),
                stderr: err.to_string(),
            },
        })?;
    if !output.status.success() {
        return Err(GitError::Failed {
            command: args.join(" "),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

fn names(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// The repository's top folder, for a folder inside it.
pub fn toplevel(at: &Path) -> Result<String, GitError> {
    Ok(run(at, &["rev-parse", "--show-toplevel"])?
        .trim()
        .to_owned())
}

/// The commit `HEAD` is.
pub fn head_of(root: &Path) -> Result<String, GitError> {
    Ok(run(root, &["rev-parse", "HEAD"])?.trim().to_owned())
}

/// The branch a checkout is on, empty when `HEAD` is detached.
pub fn branch_at(root: &Path) -> Result<String, GitError> {
    Ok(run(root, &["branch", "--show-current"])?.trim().to_owned())
}

/// Every local branch's name.
pub fn branches(root: &Path) -> Result<Vec<String>, GitError> {
    Ok(names(&run(
        root,
        &["for-each-ref", "--format=%(refname:short)", "refs/heads/"],
    )?))
}

/// The subjects of the newest `limit` commits: nothing in a repository with
/// no commit yet.
pub fn subjects(root: &Path, limit: u32) -> Vec<String> {
    run(root, &["log", &format!("-n{limit}"), "--format=%s"])
        .map(|raw| names(&raw))
        .unwrap_or_default()
}

/// Where a review's diff starts: the merge base of `HEAD` and `base`, or of
/// `HEAD` and the default branch — origin's, else `main`, else `master`.
pub fn review_base(root: &Path, base: Option<&str>) -> Result<String, GitError> {
    let tried: Vec<String> = match base {
        Some(base) if !super::plain_revision(base) => {
            return Err(GitError::Refused(format!(
                "`{base}` is not a branch or a commit"
            )))
        }
        Some(base) => vec![base.to_owned()],
        None => run(
            root,
            &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        )
        .ok()
        .map(|said| said.trim().to_owned())
        .into_iter()
        .chain(["main".to_owned(), "master".to_owned()])
        .collect(),
    };
    tried
        .iter()
        .find_map(|one| run(root, &["merge-base", "HEAD", one]).ok())
        .map(|sha| sha.trim().to_owned())
        .ok_or_else(|| {
            GitError::Refused(format!(
                "no common commit between HEAD and {}: pass the base branch as `base`",
                tried.join(" or ")
            ))
        })
}

/// The files changed against `base_ref`, work not committed yet included.
pub fn changed_since(root: &Path, base_ref: &str) -> Result<Vec<String>, GitError> {
    if !super::plain_revision(base_ref) {
        return Err(GitError::Refused(format!("`{base_ref}` is not a commit")));
    }
    Ok(names(&run(root, &["diff", "--name-only", base_ref])?))
}

/// The paths `git status` names: changed, staged or untracked.
pub fn dirty(root: &Path) -> Result<Vec<String>, GitError> {
    let raw = run(
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    let mut paths = Vec::new();
    let mut records = raw.split('\0').filter(|record| !record.is_empty());
    while let Some(record) = records.next() {
        let Some(path) = record.get(3..) else {
            continue;
        };
        paths.push(path.to_owned());
        // A rename's original path is its own record.
        if record.starts_with('R') || record.starts_with('C') {
            records.next();
        }
    }
    Ok(paths)
}

/// Whether git tracks `relative`: a file the repository carries.
pub fn tracked(root: &Path, relative: &str) -> Result<bool, GitError> {
    let raw = run(root, &["ls-files", "-z", "--", relative])?;
    Ok(raw.split('\0').any(|path| !path.is_empty()))
}

/// The untracked files git does not ignore.
pub fn untracked(root: &Path) -> Result<Vec<String>, GitError> {
    let raw = run(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    Ok(raw
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

/// A print of what the tracked files hold that `HEAD` does not, staged or
/// not: the SHA-256 of that diff, read as git writes it and never held
/// whole. The untracked files are left out.
pub fn tracked_print(root: &Path) -> Result<String, GitError> {
    use sha2::{Digest, Sha256};
    let args = ["diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD"];
    let failed = |stderr: String| GitError::Failed {
        command: args.join(" "),
        stderr,
    };
    let mut child = crate::env::command("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => GitError::Missing,
            _ => failed(err.to_string()),
        })?;
    let mut hasher = Sha256::new();
    let copied = child
        .stdout
        .take()
        .map(|mut out| std::io::copy(&mut out, &mut hasher));
    let status = child.wait().map_err(|err| failed(err.to_string()))?;
    match copied {
        Some(Ok(_)) if status.success() => Ok(format!("sha256:{:x}", hasher.finalize())),
        _ => Err(failed(format!("exited {status}"))),
    }
}

/// Every file a commit since `since` (seconds since the epoch) touched.
pub fn touched_since(root: &Path, since: u64) -> Vec<String> {
    let after = format!("--since=@{since}");
    let Ok(raw) = run(root, &["log", &after, "--name-only", "--format=", "-z"]) else {
        return Vec::new();
    };
    let mut touched: Vec<String> = raw
        .split(['\0', '\n'])
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();
    touched.sort();
    touched.dedup();
    touched
}

/// The files and the diff a review of `base..head` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reviewed {
    pub files: Vec<String>,
    pub diff: String,
    /// The commits in `base..head`.
    pub commits: u32,
}

/// The heading the work not yet committed is put under, after the commits.
pub const UNCOMMITTED: &str = "# Not committed yet: the working tree against HEAD";

/// The commits `base..head`, a submodule's as its log, and then what the
/// tracked files hold that `HEAD` does not.
pub fn review_diff(root: &Path, base: &str, head: &str) -> Result<Reviewed, GitError> {
    for revision in [base, head] {
        if !super::plain_revision(revision) {
            return Err(GitError::Refused(format!("`{revision}` is not a commit")));
        }
    }
    let range = format!("{base}..{head}");
    let mut files = names(&run(root, &["diff", "--name-only", &range])?);
    let mut diff = run(root, &["diff", "--submodule=log", &range])?;
    let loose = run(root, &["diff", "--submodule=log", "HEAD"])?;
    if !loose.trim().is_empty() {
        for name in names(&run(root, &["diff", "--name-only", "HEAD"])?) {
            if !files.contains(&name) {
                files.push(name);
            }
        }
        diff.push_str(&format!("\n{UNCOMMITTED}\n\n{loose}"));
    }
    let commits = run(root, &["rev-list", "--count", &range])?
        .trim()
        .parse()
        .unwrap_or(0);
    Ok(Reviewed {
        files,
        diff,
        commits,
    })
}

/// Whether code changed from `from` to `to`, leaving devflow's folders aside:
/// what devflow writes about a work item is not its code.
pub fn code_changed_between(root: &Path, from: &str, to: &str) -> Result<bool, GitError> {
    Ok(!files_changed_between(root, from, to)?.is_empty())
}

/// The files whose code changed from `from` to `to`, devflow's folders
/// aside ([`code_changed_between`]); a renamed file by both its paths.
pub fn files_changed_between(root: &Path, from: &str, to: &str) -> Result<Vec<String>, GitError> {
    for revision in [from, to] {
        if !super::plain_revision(revision) {
            return Err(GitError::Refused(format!("`{revision}` is not a commit")));
        }
    }
    let raw = run(
        root,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            from,
            to,
            "--",
            ".",
            ":(exclude).devflow",
            ":(exclude).devpit",
        ],
    )?;
    Ok(names(&raw))
}

/// What devflow and its host write of the work itself, which is never code:
/// the items, their runs and the project agent's memory. Everything else in
/// their folders (devflow.yaml, scripts, e2e specs) is.
const RECORDS: [&str; 5] = [
    ".devflow/work",
    ".devflow/runs",
    ".devpit/devflow/work",
    ".devpit/devflow/runs",
    ".devpit/project-agent",
];

/// Whether `file` is one of devflow's own records.
pub fn is_record(file: &str) -> bool {
    RECORDS.iter().any(|folder| {
        file.strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The tracked files that differ from `from` to `to`, or to the checkout
/// with none, but devflow's own records; a renamed file by both its paths.
pub fn code_since(root: &Path, from: &str, to: Option<&str>) -> Result<Vec<String>, GitError> {
    for revision in [Some(from), to].into_iter().flatten() {
        if !super::plain_revision(revision) {
            return Err(GitError::Refused(format!("`{revision}` is not a commit")));
        }
    }
    let mut args = vec![
        "diff",
        "--name-only",
        "--no-renames",
        "--no-ext-diff",
        "--ignore-submodules=none",
        "-z",
        from,
    ];
    args.extend(to);
    args.push("--");
    Ok(run(root, &args)?
        .split('\0')
        .filter(|file| !file.is_empty() && !is_record(file))
        .map(str::to_owned)
        .collect())
}

/// The commit of the default branch the newest merge in `from..to` brought
/// in: origin's, or the local `main` or `master` where there is no origin's.
/// A merge the default branch holds itself brought its other side to it.
pub fn merged_from_default(root: &Path, from: &str, to: &str) -> Option<String> {
    let names = [
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
        "refs/heads/main",
        "refs/heads/master",
    ];
    let default = names.iter().find_map(|name| commit_of(root, name).ok())?;
    let range = format!("{from}..{to}");
    let raw = run(
        root,
        &[
            "rev-list",
            "--merges",
            "--first-parent",
            "--parents",
            &range,
        ],
    )
    .ok()?;
    raw.lines()
        .filter_map(|line| {
            let mut commits = line.split_whitespace();
            Some((commits.next()?, commits.nth(1)?))
        })
        .find(|(merge, parent)| {
            is_ancestor(root, parent, &default) && !is_ancestor(root, merge, &default)
        })
        .map(|(_, parent)| parent)
        .map(str::to_owned)
}

/// The most paths one `git diff` is given.
const MOST_PATHS: usize = 500;

/// The diff of `files` from `from` to `head`, then of `loose` from HEAD to
/// the checkout, as [`review_diff`] writes a whole one.
pub fn diff_of(
    root: &Path,
    (from, head): (&str, &str),
    files: &[String],
    loose: &[String],
) -> Result<String, GitError> {
    for revision in [from, head] {
        if !super::plain_revision(revision) {
            return Err(GitError::Refused(format!("`{revision}` is not a commit")));
        }
    }
    let part = |ends: &[&str], files: &[String]| -> Result<String, GitError> {
        let mut diff = String::new();
        for some in files.chunks(MOST_PATHS) {
            let mut args = vec!["--literal-pathspecs", "diff", "--submodule=log"];
            args.extend(ends);
            args.push("--");
            args.extend(some.iter().map(String::as_str));
            diff.push_str(&run(root, &args)?);
        }
        Ok(diff)
    };
    let mut diff = part(&[from, head], files)?;
    let uncommitted = part(&["HEAD"], loose)?;
    if !uncommitted.trim().is_empty() {
        diff.push_str(&format!("\n{UNCOMMITTED}\n\n{uncommitted}"));
    }
    Ok(diff)
}

/// The plain files `commit` holds under `paths`, by their path in the
/// repository: a link or a submodule is not one. Each path is taken as
/// written, never as a pattern or a pathspec's magic.
pub fn files_at(root: &Path, commit: &str, paths: &[String]) -> Result<Vec<String>, GitError> {
    if !super::plain_revision(commit) {
        return Err(GitError::Refused(format!("`{commit}` is not a commit")));
    }
    let mut args = vec![
        "--literal-pathspecs",
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        commit,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    // Each record is `<mode> <type> <object>\t<path>`.
    Ok(run(root, &args)?
        .split('\0')
        .filter_map(|record| {
            let (meta, path) = record.split_once('\t')?;
            matches!(meta.split(' ').next(), Some("100644" | "100755")).then(|| path.to_owned())
        })
        .collect())
}

/// Every file `commit` has, with its blob and size.
pub fn blobs_at(root: &Path, commit: &str) -> Result<Vec<crate::codemap::Blob>, GitError> {
    if !super::plain_revision(commit) {
        return Err(GitError::Refused(format!("`{commit}` is not a commit")));
    }
    // Each record is `<mode> blob <object> <size>\t<path>`.
    Ok(
        run(root, &["ls-tree", "-r", "-l", "-z", "--full-tree", commit])?
            .split('\0')
            .filter_map(|record| {
                let (meta, path) = record.split_once('\t')?;
                let mut meta = meta.split_whitespace();
                let file = matches!(meta.next(), Some("100644" | "100755"));
                let id = meta.nth(1)?.to_owned();
                let bytes = meta.next()?.parse().ok()?;
                file.then(|| crate::codemap::Blob {
                    path: path.to_owned(),
                    id,
                    bytes,
                })
            })
            .collect(),
    )
}

/// The text of each blob, in order; `None` for one git does not have or
/// that is not UTF-8.
pub fn texts_of(root: &Path, blobs: &[&str]) -> Result<Vec<Option<String>>, GitError> {
    use std::io::Write;
    let failed = |stderr: String| GitError::Failed {
        command: "cat-file --batch".to_owned(),
        stderr,
    };
    if !blobs.iter().all(|blob| full_commit(blob)) {
        return Err(failed("not a blob's id".to_owned()));
    }
    let mut child = crate::env::command("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "--batch"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| failed(err.to_string()))?;
    let asked = blobs.join("\n") + "\n";
    let stdin = child.stdin.take();
    // Written beside the reading: git answers before it was asked it all.
    let writer = std::thread::spawn(move || {
        stdin.is_some_and(|mut stdin| stdin.write_all(asked.as_bytes()).is_ok())
    });
    let output = child
        .wait_with_output()
        .map_err(|err| failed(err.to_string()))?;
    if !writer.join().unwrap_or(false) || !output.status.success() {
        return Err(failed("it ended early".to_owned()));
    }
    // Each answer is `<object> blob <size>\n<bytes>\n`, or one line without.
    let mut rest = output.stdout.as_slice();
    let mut texts = Vec::with_capacity(blobs.len());
    for _ in blobs {
        let end = rest.iter().position(|byte| *byte == b'\n');
        let end = end.ok_or_else(|| failed("a short answer".to_owned()))?;
        let head = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 1..];
        let size = match head.split(' ').collect::<Vec<_>>()[..] {
            [_, "blob", size] => size.parse::<usize>().ok(),
            _ => None,
        };
        let Some(size) = size else {
            texts.push(None);
            continue;
        };
        if rest.len() <= size {
            return Err(failed("a short answer".to_owned()));
        }
        texts.push(std::str::from_utf8(&rest[..size]).ok().map(str::to_owned));
        rest = &rest[size + 1..];
    }
    Ok(texts)
}

/// Whether `commit` has `path` as a file: what the repository carried
/// there, never a file written into the checkout since.
pub fn has_file_at(root: &Path, commit: &str, path: &str) -> bool {
    super::plain_revision(commit)
        && !path.is_empty()
        && !path.starts_with('/')
        && !path.split('/').any(|part| part == "..")
        && run(root, &["cat-file", "-e", &format!("{commit}:{path}")]).is_ok()
        && run(root, &["cat-file", "-t", &format!("{commit}:{path}")])
            .is_ok_and(|kind| kind.trim() == "blob")
}

/// How many lines `path` has at `commit`: `None` when the commit has no such
/// file. Refused past `most` bytes before it is read.
pub fn lines_at(
    root: &Path,
    commit: &str,
    path: &str,
    most: u64,
) -> Result<Option<usize>, GitError> {
    if !super::plain_revision(commit)
        || path.starts_with('/')
        || path.split('/').any(|part| part == "..")
    {
        return Err(GitError::Refused(format!(
            "`{commit}:{path}` is not a file of a commit"
        )));
    }
    let object = format!("{commit}:{path}");
    if run(root, &["cat-file", "-e", &object]).is_err() {
        return Ok(None);
    }
    let size: u64 = run(root, &["cat-file", "-s", &object])?
        .trim()
        .parse()
        .unwrap_or(u64::MAX);
    if size > most {
        return Err(GitError::Refused(format!(
            "{path} is larger than {} KB",
            most / 1024
        )));
    }
    let text = run(root, &["cat-file", "blob", &object])?;
    Ok(Some(text.lines().count()))
}

/// What `path` says at `commit`: `None` when the commit has no such file.
/// Refused past `most` bytes before it is read, and when it is not UTF-8.
pub fn text_at(
    root: &Path,
    commit: &str,
    path: &str,
    most: u64,
) -> Result<Option<String>, GitError> {
    if !super::plain_revision(commit)
        || path.is_empty()
        || path.starts_with('/')
        || path.split('/').any(|part| part == "..")
    {
        return Err(GitError::Refused(format!(
            "`{commit}:{path}` is not a file of a commit"
        )));
    }
    // A commit git does not have is an error, never a file it lacks.
    commit_of(root, commit)?;
    if !has_file_at(root, commit, path) {
        return Ok(None);
    }
    let object = format!("{commit}:{path}");
    let size: u64 = run(root, &["cat-file", "-s", &object])?
        .trim()
        .parse()
        .unwrap_or(u64::MAX);
    if size > most {
        return Err(GitError::Refused(format!(
            "{path} is larger than {} KB",
            most / 1024
        )));
    }
    let output = crate::env::command("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "blob", &object])
        .output()
        .map_err(|err| GitError::Failed {
            command: "cat-file blob".to_owned(),
            stderr: err.to_string(),
        })?;
    if !output.status.success() {
        return Err(GitError::Failed {
            command: "cat-file blob".to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    String::from_utf8(output.stdout)
        .map(Some)
        .map_err(|_| GitError::Refused(format!("{path} is not UTF-8 text")))
}

/// `bytes` with each CRLF as a LF.
fn without_cr(bytes: &[u8]) -> Vec<u8> {
    let ends = |at: usize| bytes[at] == b'\r' && bytes.get(at + 1) == Some(&b'\n');
    (0..bytes.len())
        .filter(|at| !ends(*at))
        .map(|at| bytes[at])
        .collect()
}

/// Whether the checkout holds `path` byte for byte as `commit` does, asked of
/// the file itself: the index may be told not to look. On Windows git may
/// write each line's end as CRLF, which is the same file.
pub fn holds_as_at(root: &Path, commit: &str, path: &str) -> Result<bool, GitError> {
    let at = root.join(path);
    let here = match std::fs::symlink_metadata(&at) {
        Ok(meta) if meta.is_symlink() => std::fs::read_link(&at)
            .map(|to| to.to_string_lossy().into_owned().into_bytes())
            .ok(),
        Ok(_) => std::fs::read(&at).ok(),
        Err(_) => None,
    };
    if !has_file_at(root, commit, path) {
        return Ok(here.is_none());
    }
    let output = crate::env::command("git")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "blob", &format!("{commit}:{path}")])
        .output()
        .map_err(|err| GitError::Failed {
            command: "cat-file blob".to_owned(),
            stderr: err.to_string(),
        })?;
    let same = |here: Vec<u8>| {
        here == output.stdout || (cfg!(windows) && without_cr(&here) == output.stdout)
    };
    Ok(output.status.success() && here.is_some_and(same))
}

/// Whether anything git keeps under `paths` differs between `commit` and
/// the checkout as it stands, uncommitted edits included. Each path is
/// taken as written, never as a pattern.
pub fn differs_from(root: &Path, commit: &str, paths: &[String]) -> Result<bool, GitError> {
    if !super::plain_revision(commit) {
        return Err(GitError::Refused(format!("`{commit}` is not a commit")));
    }
    let mut args = vec![
        "--literal-pathspecs",
        "diff",
        "--name-only",
        "--no-renames",
        commit,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    Ok(!run(root, &args)?.trim().is_empty())
}

/// A full commit id.
fn full_commit(said: &str) -> bool {
    matches!(said.len(), 40 | 64) && said.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The commit `revision` names here, refused when it names none.
pub fn commit_of(root: &Path, revision: &str) -> Result<String, GitError> {
    if !super::plain_revision(revision) {
        return Err(GitError::Refused(format!(
            "`{revision}` is not a branch or a commit"
        )));
    }
    let asked = format!("{revision}^{{commit}}");
    run(root, &["rev-parse", "--verify", "--quiet", &asked])
        .map(|sha| sha.trim().to_owned())
        .map_err(|_| GitError::Refused(format!("`{revision}` names no commit here")))
}

/// Where `a` and `b` meet.
pub fn merge_base(root: &Path, a: &str, b: &str) -> Result<String, GitError> {
    let (a, b) = (commit_of(root, a)?, commit_of(root, b)?);
    Ok(run(root, &["merge-base", &a, &b])?.trim().to_owned())
}

/// Pull request `number`'s head from `origin`, into the object store and
/// `FETCH_HEAD` only: no checkout moves.
pub fn fetch_pull(root: &Path, number: u64) -> Result<(), GitError> {
    let reference = format!("refs/pull/{number}/head");
    talk(root, &["fetch", "-q", "--no-tags", "origin", &reference])
}

/// `commit` checked out, detached, in a new worktree at `at`: never the
/// person's checkout, never a branch anyone is on.
pub fn add_detached(root: &Path, at: &Path, commit: &str) -> Result<(), GitError> {
    if !full_commit(commit) {
        return Err(GitError::Refused(format!("`{commit}` is not a commit id")));
    }
    if at.exists() {
        return Err(GitError::Refused(format!(
            "{} is not a new folder",
            at.display()
        )));
    }
    if let Some(parent) = at.parent() {
        std::fs::create_dir_all(parent).map_err(|err| GitError::Refused(err.to_string()))?;
    }
    let target = at.to_string_lossy();
    run(
        root,
        &["worktree", "add", "-q", "--detach", &target, commit],
    )
    .map(|_| ())
}

/// The worktree [`add_detached`] made, gone, and git's record of it with it.
pub fn remove_detached(root: &Path, at: &Path) {
    let target = at.to_string_lossy();
    if run(root, &["worktree", "remove", "--force", &target]).is_err() {
        let _ = std::fs::remove_dir_all(at);
        let _ = run(root, &["worktree", "prune"]);
    }
}

/// Whether the commit `ancestor` is in `of`'s history, or is it. Only whole
/// commit ids are asked: anything else is no.
pub fn is_ancestor(root: &Path, ancestor: &str, of: &str) -> bool {
    let whole = |sha: &str| sha.len() == 40 && sha.chars().all(|one| one.is_ascii_hexdigit());
    whole(ancestor)
        && whole(of)
        && run(root, &["merge-base", "--is-ancestor", ancestor, of]).is_ok()
}

/// The worktrees of the repository, by path.
pub fn worktrees(root: &Path) -> Result<Vec<String>, GitError> {
    Ok(run(root, &["worktree", "list", "--porcelain"])?
        .lines()
        .filter_map(|line| line.strip_prefix("worktree "))
        .map(str::to_owned)
        .collect())
}

#[cfg(test)]
#[path = "repo_tests.rs"]
mod tests;
