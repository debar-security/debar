use std::io;

pub(super) fn this_process_keeps_its_children_s_status() -> io::Result<bool> {
    // SAFETY: an all-zero sigaction is a valid value of that plain C struct.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: with no new action sigaction changes nothing; it writes this process's
    // action for SIGCHLD into `current`, which lives for the whole call.
    let read = unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &raw mut current) };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(keeps_its_children_s_status(
        current.sa_sigaction,
        current.sa_flags,
    ))
}

fn keeps_its_children_s_status(action: libc::sighandler_t, flags: libc::c_int) -> bool {
    action != libc::SIG_IGN && flags & libc::SA_NOCLDWAIT == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_that_ignores_sigchld_or_asks_not_to_wait_discards_its_children_s_status() {
        assert!(keeps_its_children_s_status(libc::SIG_DFL, 0));
        assert!(keeps_its_children_s_status(libc::SIG_DFL, libc::SA_RESTART));
        assert!(!keeps_its_children_s_status(libc::SIG_IGN, 0));
        assert!(!keeps_its_children_s_status(
            libc::SIG_DFL,
            libc::SA_NOCLDWAIT
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not model signal actions")]
    fn this_test_process_keeps_its_children_s_status() {
        assert!(this_process_keeps_its_children_s_status().unwrap());
    }
}
