use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

const FIRST_PAST_THE_STANDARD_STREAMS: libc::c_uint = 3;

pub(super) fn keep_only_the_standard_streams(command: &mut Command) {
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are sound; it makes one close_range system call, allocates
    // nothing, takes no lock and touches no memory shared with the parent.
    unsafe { command.pre_exec(mark_every_other_descriptor_close_on_start) };
}

#[cfg(target_os = "linux")]
fn mark_every_other_descriptor_close_on_start() -> io::Result<()> {
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets the close-on-exec flag of
    // this process's own descriptors in the range; it reads and writes no memory.
    let marked = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST_PAST_THE_STANDARD_STREAMS,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if marked == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn mark_every_other_descriptor_close_on_start() -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}
