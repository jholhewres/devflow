//! What the engine's integration tests share.
#![allow(dead_code)]

use std::path::Path;

/// A script written by a child process: a file this process held open for
/// writing is inherited by whatever another test forks meanwhile, and
/// running it then fails with "text file busy". Every test that writes a
/// program and runs it writes it so.
#[cfg(unix)]
pub fn written_apart(path: &Path, text: &str) {
    let done = std::process::Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            text,
        ])
        .arg(path)
        .status()
        .expect("sh");
    assert!(done.success(), "{done}");
}

/// A link at `link` to `target`, a file, a folder or nothing.
pub fn linked(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    if target.as_ref().is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

/// The same on Windows, which runs no script by its first line: a `.cmd`
/// beside it hands it to `sh`.
#[cfg(windows)]
pub fn written_apart(path: &Path, text: &str) {
    let sh = devflow_engine::env::sh_on(&std::env::var_os("PATH").unwrap_or_default());
    std::fs::write(path, text).expect("script");
    std::fs::write(
        path.with_extension("cmd"),
        format!("@\"{}\" \"%~dpn0\" %*\r\n", sh.expect("sh").display()),
    )
    .expect("shim");
}
