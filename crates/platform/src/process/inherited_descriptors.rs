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

fn mark_every_other_descriptor_close_on_start() -> io::Result<()> {
    mark_close_on_start(FIRST_PAST_THE_STANDARD_STREAMS, libc::c_uint::MAX)
}

pub(super) fn mark_close_on_start_all_but(kept: &[libc::c_uint]) -> io::Result<()> {
    let mut kept: Vec<libc::c_uint> = kept
        .iter()
        .copied()
        .filter(|descriptor| *descriptor >= FIRST_PAST_THE_STANDARD_STREAMS)
        .collect();
    kept.sort_unstable();
    kept.dedup();
    let mut first = FIRST_PAST_THE_STANDARD_STREAMS;
    for descriptor in kept {
        if let Some(last) = descriptor.checked_sub(1)
            && last >= first
        {
            mark_close_on_start(first, last)?;
        }
        first = descriptor.saturating_add(1);
    }
    mark_close_on_start(first, libc::c_uint::MAX)
}

#[cfg(target_os = "linux")]
fn mark_close_on_start(first: libc::c_uint, last: libc::c_uint) -> io::Result<()> {
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets the close-on-exec flag of
    // this process's own descriptors in the range; it reads and writes no memory.
    let marked = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            last,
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
fn mark_close_on_start(_first: libc::c_uint, _last: libc::c_uint) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::ffi::OsString;
    use std::os::fd::AsRawFd as _;
    use std::path::Path;
    use std::time::Duration;

    use crate::process::{HowItEnded, Program, run_to_end};

    const INHERITABLE_AT_LEAST: libc::c_int = 100;

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn a_descriptor_the_parent_left_inheritable_is_not_open_in_the_child() {
        let file = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: F_DUPFD reads no memory; it makes a new descriptor, without the
        // close-on-start flag, for the open file `file` holds for the whole call.
        let inheritable =
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, INHERITABLE_AT_LEAST) };
        assert!(inheritable >= INHERITABLE_AT_LEAST);
        let listing: Vec<OsString> = ["-c", "ls /proc/self/fd 1>&2"]
            .iter()
            .map(OsString::from)
            .collect();
        let end = run_to_end(
            &Program::at(Path::new("/bin/sh")).unwrap(),
            &listing,
            Duration::from_secs(60),
        )
        .unwrap();
        let listed = String::from_utf8_lossy(&end.error_output).into_owned();
        assert_eq!(end.how, HowItEnded::Exited(0), "{listed}");
        assert!(
            !listed
                .split_whitespace()
                .any(|number| number == inheritable.to_string()),
            "descriptor {inheritable} reached the child: {listed}"
        );
    }
}
