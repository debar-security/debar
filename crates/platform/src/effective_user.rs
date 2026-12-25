use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use crate::directory_descriptor::{NOT_WAITING_ON_A_PIPE, path_of_the_open};
use crate::process::{ConfinementInForce, confinement_in_force};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectiveUser(u32);

pub(crate) const ADMINISTRATOR: u32 = 0;
const OWNED_BY_THE_MACHINE_S_ADMINISTRATOR: &str = "/proc";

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
    asked_of_the_kernel(file, Path::new(OWNED_BY_THE_MACHINE_S_ADMINISTRATOR))
}

fn asked_of_the_kernel(file: &File, of_the_administrator: &Path) -> io::Result<()> {
    // SAFETY: the descriptor is open for as long as file, and F_SETFL takes a number and
    // touches no memory.
    let outcome = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NOATIME) };
    if outcome == 0 {
        return Ok(());
    }
    let refused = io::Error::last_os_error();
    let opening_asks_too = confinement_in_force() == ConfinementInForce::Confined
        || opened_leaving_no_access_time(of_the_administrator)
            .is_err_and(|refused| refused.raw_os_error() == Some(libc::EPERM));
    if opening_asks_too {
        opened_leaving_no_access_time(&path_of_the_open(file))
    } else {
        Err(refused)
    }
}

fn opened_leaving_no_access_time(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(NOT_WAITING_ON_A_PIPE | libc::O_NOATIME)
        .open(path)
        .map(drop)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "Miri has no O_PATH")]
    fn opening_is_not_believed_where_it_refuses_no_one() {
        let opened_by_this_user = std::env::current_exe().unwrap();
        let one_only_opening_answers_about = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&opened_by_this_user)
            .unwrap();
        let answer = asked_of_the_kernel(&one_only_opening_answers_about, &opened_by_this_user);
        assert_eq!(answer.unwrap_err().raw_os_error(), Some(libc::EBADF));
    }
}
