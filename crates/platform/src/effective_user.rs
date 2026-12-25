use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectiveUser(u32);

pub(crate) const ADMINISTRATOR: u32 = 0;
pub(crate) const FLAGS_THAT_ASK_WHO_OWNS_A_FILE: libc::c_int = libc::O_NOATIME;

impl EffectiveUser {
    pub(crate) fn of_this_process() -> Self {
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        Self(unsafe { libc::geteuid() })
    }

    pub(crate) fn is(self, user: u32) -> bool {
        user == self.0
    }

    pub(crate) fn trusts_files_owned_by(self, owner: u32) -> bool {
        owner == self.0 || owner == ADMINISTRATOR
    }
}

pub(crate) fn ask_the_kernel_whether_this_user_owns(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor is open for as long as file, and F_SETFL takes a number and
    // touches no memory.
    let outcome = unsafe {
        libc::fcntl(
            file.as_raw_fd(),
            libc::F_SETFL,
            FLAGS_THAT_ASK_WHO_OWNS_A_FILE,
        )
    };
    if outcome == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
