use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

const FIRST_PAST_THE_STANDARD_STREAMS: libc::c_int = 3;
const MOST_DESCRIPTORS_A_KERNEL_ALLOWS_BY_DEFAULT: libc::c_int = 1 << 20;

pub(super) fn keep_only_the_standard_streams(command: &mut Command) {
    let descriptors_this_process_may_hold = descriptors_this_process_may_hold();
    let mark_every_other_descriptor =
        move || mark_close_on_start_from_the_third(descriptors_this_process_may_hold);
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are sound; it makes only the close_range and ioctl system
    // calls, allocates nothing, takes no lock and touches no memory shared with the parent.
    unsafe { command.pre_exec(mark_every_other_descriptor) };
}

fn descriptors_this_process_may_hold() -> libc::c_int {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit into the struct it is handed, which lives
    // for the whole call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    if read != 0 {
        return MOST_DESCRIPTORS_A_KERNEL_ALLOWS_BY_DEFAULT;
    }
    libc::c_int::try_from(limit.rlim_cur)
        .unwrap_or(libc::c_int::MAX)
        .min(MOST_DESCRIPTORS_A_KERNEL_ALLOWS_BY_DEFAULT)
}

fn mark_close_on_start_from_the_third(descriptors_bound: libc::c_int) -> io::Result<()> {
    if marked_every_one_at_once() {
        return Ok(());
    }
    for descriptor in FIRST_PAST_THE_STANDARD_STREAMS..descriptors_bound {
        mark_close_on_start(descriptor);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn marked_every_one_at_once() -> bool {
    let first = libc::c_uint::try_from(FIRST_PAST_THE_STANDARD_STREAMS).unwrap_or(0);
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets the close-on-exec flag of
    // this process's own descriptors in the range; it reads and writes no memory.
    let marked = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    marked == 0
}

#[cfg(not(target_os = "linux"))]
fn marked_every_one_at_once() -> bool {
    false
}

fn mark_close_on_start(descriptor: libc::c_int) {
    // SAFETY: FIOCLEX takes no argument and only sets the close-on-exec flag of one of
    // this process's descriptors; on a number that names none it fails with EBADF.
    unsafe { libc::ioctl(descriptor, libc::FIOCLEX) };
}
