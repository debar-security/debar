use std::io;
use std::process::{Child, Command};
use std::time::Duration;

use super::HowItEnded;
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

    fn leader_number(&self) -> io::Result<libc::pid_t> {
        libc::pid_t::try_from(self.leader.id())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }

    pub(super) fn how_the_leader_ended(&self) -> io::Result<Option<HowItEnded>> {
        let leader = libc::id_t::try_from(self.leader_number()?)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        // SAFETY: an all-zero siginfo_t is a valid value of that plain C struct, and a zero
        // process number in it is how waitid reports that no child has ended.
        let mut seen: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: waitid writes one siginfo_t into `seen`, which lives for the whole
            // call; WNOWAIT leaves the leader unreaped, so its process number, and so its
            // group's number, stay its own until it is reaped.
            let looked = unsafe {
                libc::waitid(
                    libc::P_PID,
                    leader,
                    &raw mut seen,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if looked == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
        }
        // SAFETY: after a waitid that succeeded, the child fields of `seen` hold either
        // zeros or the ended child's process number, written by the kernel.
        let ended = unsafe { seen.si_pid() };
        if ended == 0 {
            return Ok(None);
        }
        // SAFETY: waitid reported an ended child, so the kernel wrote its status into the
        // child fields of `seen`.
        let status = unsafe { seen.si_status() };
        match seen.si_code {
            libc::CLD_EXITED => Ok(Some(HowItEnded::Exited(status))),
            libc::CLD_KILLED | libc::CLD_DUMPED => Ok(Some(HowItEnded::EndedBySignal(status))),
            _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
        }
    }

    pub(super) fn end_and_reap_every_member(&mut self, within: Duration) -> io::Result<()> {
        self.ended = true;
        let group = self
            .leader_number()?
            .checked_neg()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        // SAFETY: kill reads no memory; a negative process number sends the signal to every
        // process of that group. The leader is not yet reaped, only observed, so the
        // group's number is still its own and names no other group; no member can leave
        // it, so every descendant of the child receives the signal.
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
fn end_with_the_parent(parent: u32) -> io::Result<()> {
    let unused: libc::c_ulong = 0;
    let signal = libc::c_ulong::from(libc::SIGKILL.unsigned_abs());
    // SAFETY: PR_SET_PDEATHSIG reads no memory; it only has the kernel send this process
    // the signal when the thread that started it ends.
    let set = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal, unused, unused, unused) };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    if std::os::unix::process::parent_id() == parent {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::ESRCH))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn bind_every_descendant_to_this_process_and_the_group(
    command: &mut Command,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;

    use super::no_new_privileges::forbid_new_privileges;
    use super::system_call_filter::SystemCallFilter;

    let filter = SystemCallFilter::keeping_every_process_in_its_group()
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let parent = std::process::id();
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are sound; it makes two prctl, one getppid and one seccomp
    // system call with a number and a filter taken before the fork, allocates nothing,
    // takes no lock and touches no memory shared with the parent.
    unsafe {
        command.pre_exec(move || {
            end_with_the_parent(parent)?;
            forbid_new_privileges()?;
            filter.install_on_every_thread_of_this_process()
        })
    };
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn bind_every_descendant_to_this_process_and_the_group(
    _command: &mut Command,
) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::process::CommandExt as _;
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{ChildGroup, HowItEnded, reap_every_member};

    fn wait_until_a_zombie(stat: &str) {
        let started = Instant::now();
        while !std::fs::read_to_string(stat)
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
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn reaping_stops_at_its_bound_even_while_members_are_still_being_reaped() {
        let mut member = Command::new("/bin/true").process_group(0).spawn().unwrap();
        let leader = libc::pid_t::try_from(member.id()).unwrap();
        let stat = format!("/proc/{leader}/stat");
        wait_until_a_zombie(&stat);

        let reaped = reap_every_member(-leader, Duration::ZERO);

        assert_eq!(
            reaped.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::TimedOut)
        );
        assert!(!Path::new(&stat).exists());
        assert!(member.wait().is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn the_leader_s_end_is_seen_without_reaping_it_until_the_group_is_ended() {
        let leader = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .process_group(0)
            .spawn()
            .unwrap();
        let stat = format!("/proc/{}/stat", leader.id());
        let mut group = ChildGroup::led_by(leader);
        let started = Instant::now();
        let ended = loop {
            if let Some(ended) = group.how_the_leader_ended().unwrap() {
                break ended;
            }
            assert!(started.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5));
        };

        assert_eq!(ended, HowItEnded::Exited(7));
        assert_eq!(
            group.how_the_leader_ended().unwrap(),
            Some(HowItEnded::Exited(7))
        );
        assert!(
            Path::new(&stat).exists(),
            "the leader was reaped before its group was ended"
        );
        group
            .end_and_reap_every_member(Duration::from_secs(5))
            .unwrap();
        assert!(!Path::new(&stat).exists());
    }
}
