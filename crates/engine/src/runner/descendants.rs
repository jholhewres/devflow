//! Ending a command run, and everything it started.
//!
//! A command step is almost never one process. `make test` is `sh`'s child and
//! `cargo` is its grandchild and the test binary is its great-grandchild, and
//! signalling the shell alone leaves the suite running under a card that says
//! it stopped. That is worse than no Cancel at all: the window reports an end
//! that did not happen, and the next run fights the last one for the port, the
//! lock file, the tmux pane.
//!
//! So the shell is given a session of its own at spawn, which makes it the
//! leader of a process group nothing else is in, and the whole group is
//! signalled together. The group exists because this module created it — this
//! never signals a group it did not make, which is also why the tmux server,
//! living in its own session, is out of reach here by construction.
//!
//! Windows has no sessions or signals: the command is put in a job object
//! before it runs, and the job is ended — the same promise, kept for a
//! grandchild whose parent is already gone too.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// How long the group is given to end on the polite signal before the one it
/// cannot catch. Long enough for a test runner to drop a lock file, short
/// enough that a person waiting on Cancel does not wonder.
const GRACE: Duration = Duration::from_millis(500);

/// How often the group is looked at while it ends.
const LOOK: Duration = Duration::from_millis(20);

/// A running command, and everything it started.
#[derive(Debug)]
pub struct Tree {
    pub child: Child,
    #[cfg(windows)]
    job: super::job::Job,
}

/// Starts `command` so that [`Tree::end`] ends all it starts.
#[cfg(unix)]
pub fn started(command: &mut Command) -> std::io::Result<Tree> {
    let child = in_a_session_of_its_own(command).spawn()?;
    Ok(Tree { child })
}

/// Starts `command` so that [`Tree::end`] ends all it starts: suspended
/// until its job holds it.
#[cfg(windows)]
pub fn started(command: &mut Command) -> std::io::Result<Tree> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED};
    command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED | crate::env::NO_WINDOW);
    let mut child = command.spawn()?;
    match super::job::Job::around(&child) {
        Ok(job) => Ok(Tree { child, job }),
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(err)
        }
    }
}

impl Tree {
    /// Ends the command and everything under it, and does not return until
    /// they are gone.
    pub fn end(&mut self) {
        #[cfg(unix)]
        end_it_all(&mut self.child);
        #[cfg(windows)]
        {
            self.job.end(GRACE);
            gone(&mut self.child, GRACE);
        }
    }
}

/// Puts the command in a session of its own, so its descendants share one
/// process group and can be ended together.
#[cfg(unix)]
pub fn in_a_session_of_its_own(command: &mut Command) -> &mut Command {
    use std::io;
    use std::os::unix::process::CommandExt;
    // SAFETY: `setsid` is async-signal-safe and touches nothing shared with
    // this process after the fork — which is the whole contract of `pre_exec`.
    unsafe {
        command.pre_exec(|| match libc::setsid() {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        })
    }
}

/// Ends the run and everything under it, and does not return until the group
/// is gone.
///
/// Terminate first, so a runner that cleans up after itself gets to; then kill
/// what is left. Reporting an end before observing one is the bug this module
/// exists to remove, so the wait is not optional.
#[cfg(unix)]
pub fn end_it_all(child: &mut Child) {
    let group = child.id() as i32;
    signal(group, libc::SIGTERM);
    if gone(child, GRACE) {
        return;
    }
    signal(group, libc::SIGKILL);
    // SIGKILL cannot be caught, so what is left is the kernel reaping. A
    // group that outlives this is a process stuck in the kernel, which no
    // signal would have moved either.
    gone(child, GRACE);
}

/// Signals the whole group, by the negative pid `kill` reads as one.
///
/// Only a group this module made: `group` is the pid of a shell spawned
/// through [`in_a_session_of_its_own`], which `setsid` made the leader.
#[cfg(unix)]
fn signal(group: i32, signal: i32) {
    let _ = signal_group(group, signal);
}

/// Signals the process group `group` leads, and nothing else: refused for
/// a pid of 1 or less (`kill(-1)` is every process the user owns, `kill(0)`
/// this process's own group), for this process's own group, and for a pid
/// that does not lead a group of its own. Never through the `kill` program,
/// whose parsing of `-<group>` differs between versions: one read
/// `kill -KILL -1507` as `kill(-1)`.
#[cfg(unix)]
pub fn signal_group(group: i32, signal: i32) -> Result<(), String> {
    if group <= 1 {
        return Err(format!("{group} is no process group of its own"));
    }
    // SAFETY: plain syscalls on ids; no memory is shared.
    let (own, led) = unsafe { (libc::getpgrp(), libc::getpgid(group)) };
    if group == own {
        return Err("that is this process's own group".to_owned());
    }
    if led != group {
        return Err(format!("{group} leads no process group"));
    }
    // SAFETY: a signal to a group checked above to be one a spawn of this
    // process leads; the worst answer is ESRCH, the group already gone.
    match unsafe { libc::kill(-group, signal) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error().to_string()),
    }
}

/// Waits for the shell itself to be reaped, up to `patience`.
///
/// The shell is the group's leader, so it outlives what it started in every
/// ordinary shape of this: it is waiting on them.
fn gone(child: &mut Child, patience: Duration) -> bool {
    let waited = Instant::now();
    while waited.elapsed() < patience {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return true,
            Ok(None) => std::thread::sleep(LOOK),
        }
    }
    false
}

#[cfg(all(test, unix))]
#[path = "descendants_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tree_tests;
