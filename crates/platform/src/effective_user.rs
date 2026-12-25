use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::directory_descriptor::NOT_WAITING_ON_A_PIPE;

const ADMINISTRATOR: u32 = 0;
const NUMBER_SHOWN_FOR_USERS_WITHOUT_ONE: &str = "/proc/sys/kernel/overflowuid";
const THIS_PROCESS: &str = "/proc/self/status";
const ROOT: &str = "/";
const EFFECTIVE_CAPABILITIES: &str = "CapEff:";
const ACTING_AS_ANY_OWNER: u64 = 1 << 3;
const HEXADECIMAL: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectiveUser(u32);

impl EffectiveUser {
    pub(crate) fn of_this_process() -> Self {
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        Self(unsafe { libc::geteuid() })
    }

    pub(crate) fn is(self, user: UserShown) -> bool {
        user.told_apart && self.looks_like(user)
    }

    pub(crate) fn looks_like(self, user: UserShown) -> bool {
        user.number == self.0
    }

    pub(crate) fn trusts_files_owned_by(self, owner: UserShown) -> bool {
        self.is(owner) || (owner.told_apart && owner.number == ADMINISTRATOR)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct UserShown {
    number: u32,
    told_apart: bool,
}

impl UserShown {
    pub(crate) fn owning(file: &File) -> io::Result<Self> {
        Self::owning_in(
            file,
            Numbering::in_force(),
            Asking::in_force,
            EffectiveUser::of_this_process(),
        )
    }

    pub(crate) fn answering(peer: &libc::ucred) -> Self {
        Self {
            number: peer.uid,
            told_apart: Numbering::in_force().gives_to_one_user_only(peer.uid),
        }
    }

    fn owning_in(
        file: &File,
        numbering: Numbering,
        asking: impl FnOnce() -> Asking,
        this_user: EffectiveUser,
    ) -> io::Result<Self> {
        let number = file.metadata()?.uid();
        let told_apart = numbering.gives_to_one_user_only(number)
            || (number == this_user.0 && asking().proves_the_owner_of(file)?);
        Ok(Self { number, told_apart })
    }

    pub(crate) fn number(self) -> u32 {
        self.number
    }

    pub(crate) fn is_the_same_as(self, other: Self) -> bool {
        self.told_apart && other.told_apart && self.number == other.number
    }
}

pub(crate) struct RefusedOwner(pub(crate) u32);

impl fmt::Display for RefusedOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let number = self.0;
        if number == EffectiveUser::of_this_process().0 {
            write!(
                formatter,
                "a user who cannot be told from this one ({number} is shown for every user this user namespace has no number for)"
            )
        } else {
            write!(formatter, "user {number}")
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Numbering {
    shown_for_users_without_one: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct Asking {
    this_process_acts_as_any_owner: bool,
    opening_asks_who_owns_a_file: bool,
}

static KEPT_FOR_A_CONFINED_PROCESS: OnceLock<(Numbering, Asking)> = OnceLock::new();

pub(crate) fn keep_the_numbering_for_a_confined_process() {
    let _ = KEPT_FOR_A_CONFINED_PROCESS.set((Numbering::read(), Asking::read()));
}

impl Numbering {
    fn in_force() -> Self {
        KEPT_FOR_A_CONFINED_PROCESS
            .get()
            .map_or_else(Self::read, |(numbering, _)| *numbering)
    }

    fn read() -> Self {
        Self {
            shown_for_users_without_one: std::fs::read_to_string(
                NUMBER_SHOWN_FOR_USERS_WITHOUT_ONE,
            )
            .ok()
            .and_then(|number| number.trim().parse().ok()),
        }
    }

    fn gives_to_one_user_only(self, number: u32) -> bool {
        match self.shown_for_users_without_one {
            Some(shared) => number != shared,
            None => number == ADMINISTRATOR,
        }
    }
}

impl Asking {
    fn in_force() -> Self {
        KEPT_FOR_A_CONFINED_PROCESS
            .get()
            .map_or_else(Self::read, |(_, asking)| *asking)
    }

    fn read() -> Self {
        let status = std::fs::read_to_string(THIS_PROCESS).unwrap_or_default();
        Self {
            this_process_acts_as_any_owner: effective_capabilities_in(&status)
                .is_none_or(|held| held & ACTING_AS_ANY_OWNER != 0),
            opening_asks_who_owns_a_file: opened_leaving_no_time(Path::new(ROOT))
                .is_err_and(|refused| refused.raw_os_error() == Some(libc::EPERM)),
        }
    }

    fn proves_the_owner_of(self, file: &File) -> io::Result<bool> {
        let kind = file.metadata()?.file_type();
        if self.this_process_acts_as_any_owner || !(kind.is_file() || kind.is_dir()) {
            return Ok(false);
        }
        let reached = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        Ok(if self.opening_asks_who_owns_a_file {
            opened_leaving_no_time(&reached).is_ok()
        } else {
            opened(&reached, 0).is_ok_and(|apart| may_leave_no_time(&apart))
        })
    }
}

fn effective_capabilities_in(status: &str) -> Option<u64> {
    let held = status
        .lines()
        .find_map(|line| line.strip_prefix(EFFECTIVE_CAPABILITIES))?;
    u64::from_str_radix(held.trim(), HEXADECIMAL).ok()
}

fn opened(path: &Path, flags: libc::c_int) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(NOT_WAITING_ON_A_PIPE | flags)
        .open(path)
}

fn opened_leaving_no_time(path: &Path) -> io::Result<File> {
    opened(path, libc::O_NOATIME)
}

fn may_leave_no_time(file: &File) -> bool {
    // SAFETY: the descriptor is open for as long as file, and F_SETFL takes a number
    // and touches no memory.
    let outcome = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NOATIME) };
    outcome == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::{PermissionsExt as _, chown};
    use std::os::unix::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    const THIS_USER: u32 = 54_321;
    const ANOTHER_USER: u32 = 54_322;
    const FOLDER_JUDGED: &str = "DEBAR_TEST_FOLDER_JUDGED_BY_THE_KERNEL";
    const JUDGING: &str = "effective_user::tests::asks_the_kernel_who_owns_what_it_is_handed";

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn an_owner_shown_under_a_shared_number_is_this_user_only_where_the_kernel_says_so() {
        let base = std::env::temp_dir().join(format!("debar-shared-number-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (name, owner) in [("own", THIS_USER), ("another", ANOTHER_USER)] {
            let folder = base.join(name);
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("file"), b"").unwrap();
            for path in [folder.join("file"), folder] {
                chown(path, Some(owner), Some(owner)).unwrap();
            }
        }
        let tests = base.join("tests");
        std::fs::copy(std::env::current_exe().unwrap(), &tests).unwrap();
        std::fs::set_permissions(&tests, std::fs::Permissions::from_mode(0o755)).unwrap();

        let judging = Command::new(&tests)
            .args(["--exact", JUDGING, "--ignored"])
            .env(FOLDER_JUDGED, &base)
            .uid(THIS_USER)
            .gid(THIS_USER)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&base).unwrap();

        let said = String::from_utf8_lossy(&judging.stdout);
        assert!(
            judging.status.success() && said.contains("1 passed"),
            "{said}"
        );
    }

    #[test]
    #[ignore = "run only by an_owner_shown_under_a_shared_number_is_this_user_only_where_the_kernel_says_so"]
    fn asks_the_kernel_who_owns_what_it_is_handed() {
        let base = PathBuf::from(std::env::var_os(FOLDER_JUDGED).unwrap());
        assert_eq!(Numbering::read().shown_for_users_without_one, Some(65_534));
        let read = Asking::read();
        assert!(!read.this_process_acts_as_any_owner);
        assert!(read.opening_asks_who_owns_a_file);
        for (name, owner) in [("own", THIS_USER), ("another", ANOTHER_USER)] {
            for path in [base.join(name), base.join(name).join("file")] {
                for flags in [0, libc::O_PATH] {
                    for opening_asks_who_owns_a_file in [true, false] {
                        for shown_for_users_without_one in [Some(owner), None] {
                            let numbering = Numbering {
                                shown_for_users_without_one,
                            };
                            let asking = Asking {
                                opening_asks_who_owns_a_file,
                                ..read
                            };
                            let file = opened(&path, flags).unwrap();
                            let looking_like_the_owner = EffectiveUser(owner);
                            let is_this_user = |asking| {
                                looking_like_the_owner.is(UserShown::owning_in(
                                    &file,
                                    numbering,
                                    || asking,
                                    looking_like_the_owner,
                                )
                                .unwrap())
                            };
                            let case =
                                format!("{}: {flags:o} {numbering:?} {asking:?}", path.display());
                            assert_eq!(is_this_user(asking), owner == THIS_USER, "{case}");
                            assert!(
                                !is_this_user(Asking {
                                    this_process_acts_as_any_owner: true,
                                    ..asking
                                }),
                                "{case}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn only_the_shared_number_is_given_to_more_than_one_user() {
        let sharing = |shown_for_users_without_one| Numbering {
            shown_for_users_without_one,
        };
        for (shared, number, one_user_only) in [
            (Some(65_534), 65_534, false),
            (Some(65_534), 1000, true),
            (Some(65_534), ADMINISTRATOR, true),
            (Some(ADMINISTRATOR), ADMINISTRATOR, false),
            (None, ADMINISTRATOR, true),
            (None, 1000, false),
        ] {
            assert_eq!(
                sharing(shared).gives_to_one_user_only(number),
                one_user_only,
                "{shared:?} {number}"
            );
        }
    }

    #[test]
    fn the_right_to_act_as_any_owner_is_read_from_the_effective_capabilities() {
        let held =
            |line: &str| effective_capabilities_in(&format!("CapPrm:\tff\n{line}\nCapBnd:\tff"));
        assert_eq!(held("CapEff:\t0000000000000008"), Some(ACTING_AS_ANY_OWNER));
        assert_eq!(held("CapEff:\t0000000000000000"), Some(0));
        assert_eq!(held("CapEff:\tnot a number"), None);
        assert_eq!(held("CapInh:\t0000000000000008"), None);
    }
}
