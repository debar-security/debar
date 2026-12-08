use std::io;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const WAIT_BETWEEN_REAPS: Duration = Duration::from_millis(5);

pub(super) struct ProcessGroup {
    leader: libc::pid_t,
}

impl ProcessGroup {
    pub(super) fn led_by(child: &Child) -> io::Result<Self> {
        let leader = libc::pid_t::try_from(child.id())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Ok(Self { leader })
    }

    pub(super) fn end_and_reap_every_member(&self, within: Duration) -> io::Result<()> {
        let group = self
            .leader
            .checked_neg()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        // SAFETY: kill reads no memory; a negative process number sends the signal to every
        // process of that group, which the child leads from its start, which no member can
        // leave, and which outlives the leader while any member still runs.
        let sent = unsafe { libc::kill(group, libc::SIGKILL) };
        if sent != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        reap_every_member(group, within)
    }
}

fn reap_every_member(group: libc::pid_t, within: Duration) -> io::Result<()> {
    let started_at = Instant::now();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid writes one int into `status`, which lives for the whole call; a
        // negative process number reaps only this process's children in that group.
        let reaped = unsafe { libc::waitpid(group, &raw mut status, libc::WNOHANG) };
        if reaped > 0 {
            continue;
        }
        if reaped == 0 {
            if started_at.elapsed() >= within {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "a member of the child's process group had not ended",
                ));
            }
            std::thread::sleep(WAIT_BETWEEN_REAPS);
            continue;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ECHILD) => return Ok(()),
            Some(libc::EINTR) => {}
            _ => return Err(error),
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn adopt_orphaned_descendants() -> io::Result<()> {
    let on: libc::c_ulong = 1;
    let unused: libc::c_ulong = 0;
    // SAFETY: PR_SET_CHILD_SUBREAPER reads no memory; it only makes this process the one
    // its descendants are handed to when their parent ends, so it can reap them.
    let set = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, on, unused, unused, unused) };
    if set == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn adopt_orphaned_descendants() -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(target_os = "linux")]
pub(super) fn keep_every_descendant_in_the_group(command: &mut Command) -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;

    use super::no_new_privileges::forbid_new_privileges;
    use super::system_call_filter::SystemCallFilter;

    let filter = SystemCallFilter::keeping_every_process_in_its_group()
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are sound; it makes two prctl system calls with a filter
    // built before the fork, allocates nothing, takes no lock and touches no memory shared
    // with the parent.
    unsafe {
        command.pre_exec(move || {
            forbid_new_privileges()?;
            filter.install_on_this_process()
        })
    };
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn keep_every_descendant_in_the_group(_command: &mut Command) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}
