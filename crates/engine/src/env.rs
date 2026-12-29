//! The programs devflow runs on the person's behalf, found where their shell
//! finds them.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// How a host that embeds the engine starts a program: devpit's finds it on
/// the login shell's `PATH` and takes its own AppImage out of the child.
pub type Spawner = fn(&OsStr) -> Command;

static SPAWNER: std::sync::OnceLock<Spawner> = std::sync::OnceLock::new();

/// Every program the engine starts from now on is started by `spawner`. Set
/// once, before the first; a second call is refused.
pub fn spawn_with(spawner: Spawner) -> Result<(), String> {
    SPAWNER
        .set(spawner)
        .map_err(|_| "the engine's spawner is already set".to_owned())
}

/// `Command::new` for a program that runs on the person's behalf: git, a
/// check's shell, an agent CLI. A bare name is looked up on `PATH` first, so
/// the spawn gets a path; a host's [`Spawner`] decides instead when it set one.
/// Its stdin is empty unless the caller gives one: `devflow mcp`'s own is
/// always being read, and on Windows a child that inherits it waits for ever.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = named(program.as_ref());
    command.stdin(std::process::Stdio::null());
    command
}

fn named(program: &OsStr) -> Command {
    if let Some(spawner) = SPAWNER.get() {
        return spawner(program);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = if Path::new(program).components().count() == 1 {
        found_on(&path, program)
    } else {
        runnable(Path::new(program))
    };
    match found {
        Some(found) => Command::new(found),
        None => Command::new(program),
    }
}

/// `sh -c <script>`: what a check runs in.
#[cfg(unix)]
pub fn shell(script: &str) -> Result<Command, String> {
    let mut command = command("sh");
    command.arg("-c").arg(script);
    Ok(command)
}

/// `script` in the `sh` Git for Windows brings: a check is written for `sh`
/// everywhere. It is handed over in the environment, for a program built on
/// Cygwin does not read a command line as Windows programs do.
#[cfg(windows)]
pub fn shell(script: &str) -> Result<Command, String> {
    const SCRIPT: &str = "DEVFLOW_SH_SCRIPT";
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut command = Command::new(sh_on(&path).ok_or(NO_SH)?);
    command
        .arg("-c")
        .arg(format!(
            "devflow_sh=${SCRIPT}; unset {SCRIPT}; eval \"$devflow_sh\""
        ))
        .env(SCRIPT, script);
    Ok(command)
}

/// Why a check cannot start on a Windows without Git for Windows.
#[cfg(windows)]
pub const NO_SH: &str = "no `sh` here: a check runs in the one Git for Windows installs \
     (https://git-scm.com/download/win)";

/// Git for Windows's `sh`: beside the `git` on `path`, else on `path`, else
/// where its installer puts it. Never `bash`, which may be WSL's.
#[cfg(windows)]
pub fn sh_on(path: &OsStr) -> Option<PathBuf> {
    let beside_git = found_on(path, OsStr::new("git")).and_then(|git| {
        git.ancestors()
            .skip(1)
            .take(3)
            .map(|dir| dir.join("bin").join("sh.exe"))
            .find(|sh| sh.is_file())
    });
    let installed = || {
        [
            ("ProgramFiles", "Git"),
            ("LocalAppData", "Programs\\Git"),
            ("ProgramFiles(x86)", "Git"),
        ]
        .iter()
        .filter_map(|(base, git)| Some(PathBuf::from(std::env::var_os(base)?).join(git)))
        .map(|git| git.join("bin").join("sh.exe"))
        .find(|sh| sh.is_file())
    };
    beside_git
        .or_else(|| found_on(path, OsStr::new("sh")))
        .or_else(installed)
}

/// `path` as a check sees it: on Windows, `sh` adds the folders of its own
/// tools (`grep`, `sed`), which Git for Windows leaves off the `PATH`.
pub fn of_sh(path: &OsStr) -> std::ffi::OsString {
    #[cfg(windows)]
    if let Some(git) = sh_on(path).as_deref().and_then(|sh| sh.ancestors().nth(2)) {
        let own = ["bin", "usr\\bin", "mingw64\\bin"].map(|dir| git.join(dir));
        let all = std::env::split_paths(path).chain(own);
        if let Ok(all) = std::env::join_paths(all) {
            return all;
        }
    }
    path.to_owned()
}

/// The first file `program` runs as in the `PATH`-style `path`.
pub fn found_on(path: &OsStr, program: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| runnable(&dir.join(program)))
}

/// The file `at` runs as, when it is one that does.
#[cfg(unix)]
pub fn runnable(at: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    at.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .then(|| at.to_path_buf())
}

/// The file `at` runs as, when it is one that does: as it is named with its
/// extension, else with the first of them that is there. npm leaves a script
/// for `sh`, with no extension, beside the `.cmd` Windows runs.
#[cfg(not(unix))]
pub fn runnable(at: &Path) -> Option<PathBuf> {
    const RUN: [&str; 4] = ["exe", "com", "cmd", "bat"];
    let named = at
        .extension()
        .is_some_and(|had| RUN.iter().any(|one| had.eq_ignore_ascii_case(one)));
    if named {
        return at.is_file().then(|| at.to_path_buf());
    }
    RUN.iter()
        .map(|one| {
            let mut name = at.as_os_str().to_owned();
            name.push(".");
            name.push(one);
            PathBuf::from(name)
        })
        .find(|one| one.is_file())
}

/// `CREATE_NO_WINDOW`, for a child that must not open a console window.
#[cfg(windows)]
pub const NO_WINDOW: u32 = 0x0800_0000;
