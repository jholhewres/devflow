//! A Windows job object: every process a command starts is in it, however
//! deep and whether or not its parent is still there, and it ends them all.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::Child;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    QueryInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
};
use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

#[derive(Debug)]
pub struct Job(OwnedHandle);

impl Job {
    /// A job holding `child`, which was started suspended: nothing it starts
    /// is outside the job. Then it runs.
    pub fn around(child: &Child) -> io::Result<Job> {
        // SAFETY: no name and no attributes; the handle is owned from here.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a handle just made, that nothing else closes.
        let job = Job(unsafe { OwnedHandle::from_raw_handle(job) });
        // SAFETY: both handles are open for as long as they are borrowed.
        if unsafe { AssignProcessToJobObject(job.handle(), child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        resumed(child.id())?;
        Ok(job)
    }

    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    /// Ends every process in the job, and waits up to `patience` for them to
    /// be gone.
    pub fn end(&self, patience: Duration) {
        // SAFETY: the job's own handle.
        unsafe { TerminateJobObject(self.handle(), 1) };
        let waited = Instant::now();
        while self.running() > 0 && waited.elapsed() < patience {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How many processes of the job still run; none when it cannot say.
    fn running(&self) -> u32 {
        let mut said = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the buffer is the class's own type, and its size is given.
        let read = unsafe {
            QueryInformationJobObject(
                self.handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut said).cast(),
                size_of_val(&said) as u32,
                std::ptr::null_mut(),
            )
        };
        if read == 0 {
            0
        } else {
            said.ActiveProcesses
        }
    }
}

/// Lets a process started suspended run: its one thread is resumed.
fn resumed(pid: u32) -> io::Result<()> {
    // SAFETY: a snapshot of the machine's threads, owned from here.
    let taken = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if taken == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle just made, that nothing else closes.
    let taken = unsafe { OwnedHandle::from_raw_handle(taken) };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: the entry's size is set, as both calls ask.
    let mut more = unsafe { Thread32First(taken.as_raw_handle(), &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: opened, resumed and closed here.
            unsafe {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if thread.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let thread = OwnedHandle::from_raw_handle(thread);
                match ResumeThread(thread.as_raw_handle()) {
                    u32::MAX => return Err(io::Error::last_os_error()),
                    // Not suspended: another program's thread put in it.
                    0 => {}
                    _ => return Ok(()),
                }
            }
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(taken.as_raw_handle(), &mut entry) };
    }
    Err(io::Error::other(
        "the process started has no thread to resume",
    ))
}
