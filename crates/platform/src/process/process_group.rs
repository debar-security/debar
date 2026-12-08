use std::io;
use std::process::{Child, Command};
use std::time::Duration;

use crate::stopwatch::Stopwatch;

const WAIT_BETWEEN_REAPS: Duration = Duration::from_millis(5);
pub(super) const TIME_TO_END_THE_GROUP: Duration = Duration::from_secs(5);

pub(super) struct ChildGroup {
    leader: Child,
    ended: bool,
}

impl ChildGroup {
    pub(super) fn led_by(leader: Child) -> Self {
        Self {
            leader,
            ended: false,
        }
    }

    pub(super) fn leader(&mut self) -> &mut Child {
        &mut self.leader
    }

    pub(super) fn end_and_reap_every_member(&mut self, within: Duration) -> io::Result<()> {
        self.ended = true;
        let group = libc::pid_t::try_from(self.leader.id())
            .ok()
            .and_then(libc::pid_t::checked_neg)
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

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.end_and_reap_every_member(TIME_TO_END_THE_GROUP);
        }
    }
}

fn reap_every_member(group: libc::pid_t, within: Duration) -> io::Result<()> {
    let started_at = Stopwatch::start();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid writes one int into `status`, which lives for the whole call; a
        // negative process number reaps only this process's children in that group.
        let reaped = unsafe { libc::waitpid(group, &raw mut status, libc::WNOHANG) };
        if reaped < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ECHILD) => return Ok(()),
                Some(libc::EINTR) => {}
                _ => return Err(error),
            }
        }
        if started_at.elapsed() >= within {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "a member of the child's process group had not ended",
            ));
        }
        if reaped == 0 {
            std::thread::sleep(WAIT_BETWEEN_REAPS);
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
            filter.install_on_every_thread_of_this_process()
        })
    };
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn keep_every_descendant_in_the_group(_command: &mut Command) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::zombie_processes)]

    use std::os::unix::process::CommandExt as _;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::reap_every_member;

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn reaping_stops_at_its_bound_even_while_members_are_still_being_reaped() {
        let member = Command::new("/bin/true").process_group(0).spawn().unwrap();
        let leader = libc::pid_t::try_from(member.id()).unwrap();
        let stat = format!("/proc/{leader}/stat");
        let started = Instant::now();
        while !std::fs::read_to_string(&stat)
            .unwrap()
            .rsplit(')')
            .next()
            .unwrap()
            .trim_start()
            .starts_with('Z')
        {
            assert!(started.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5));
        }

        let reaped = reap_every_member(-leader, Duration::ZERO);

        assert_eq!(
            reaped.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::TimedOut)
        );
        assert!(!std::path::Path::new(&stat).exists());
    }
}
