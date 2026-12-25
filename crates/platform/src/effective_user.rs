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
const FOLDERS_NO_ONE_USER_OWNS_BOTH_OF: [&str; 2] = ["/", "/proc"];
const CAPABILITY_SETS_OF_64_BITS: u32 = 0x2008_0522;
const THIS_THREAD: u32 = 0;
const ACTING_AS_ANY_OWNER: u32 = 1 << 3;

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
                "a user who cannot be told from this one ({})",
                WhyNotToldApart(number)
            )
        } else {
            write!(formatter, "user {number}")
        }
    }
}

pub(crate) struct WhyNotToldApart(pub(crate) u32);

impl fmt::Display for WhyNotToldApart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let number = self.0;
        match Numbering::in_force().shown_for_users_without_one {
            Some(_) => write!(
                formatter,
                "{number} is shown for every user this user namespace has no number for"
            ),
            None => write!(
                formatter,
                "{NUMBER_SHOWN_FOR_USERS_WITHOUT_ONE} cannot be read, so {number} may be shown for every user this user namespace has no number for"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Numbering {
    shown_for_users_without_one: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct Asking {
    opening_asks_who_owns_a_file: bool,
}

static KEPT_FOR_A_CONFINED_PROCESS: OnceLock<(Numbering, Asking)> = OnceLock::new();

pub(crate) fn keep_the_numbering_for_a_confined_process() {
    let _ = KEPT_FOR_A_CONFINED_PROCESS.set((Numbering::read(), Asking::found_out()));
}

#[cfg(test)]
pub(crate) fn share_this_user_s_number() {
    let numbering = Numbering {
        shown_for_users_without_one: Some(EffectiveUser::of_this_process().0),
    };
    KEPT_FOR_A_CONFINED_PROCESS
        .set((numbering, Asking::found_out()))
        .unwrap_or_default();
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
            .map_or_else(Self::found_out, |(_, asking)| *asking)
    }

    fn found_out() -> Self {
        Self::found_out_from(&FOLDERS_NO_ONE_USER_OWNS_BOTH_OF.map(Path::new))
    }

    fn found_out_from(folders: &[&Path]) -> Self {
        let refused_as_not_the_owner = |folder: &&Path| {
            opened_leaving_no_time(folder)
                .is_err_and(|refused| refused.raw_os_error() == Some(libc::EPERM))
        };
        Self {
            opening_asks_who_owns_a_file: without_acting_as_any_owner(|| {
                folders.iter().any(refused_as_not_the_owner)
            }),
        }
    }

    fn proves_the_owner_of(self, file: &File) -> io::Result<bool> {
        let kind = file.metadata()?.file_type();
        if !(kind.is_file() || kind.is_dir()) {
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

fn without_acting_as_any_owner<Answer>(ask: impl FnOnce() -> Answer) -> Answer {
    let set_down = CapabilitySets::of_this_thread().ok().and_then(|held| {
        held.acting_as_any_owner_set_down()?.take_effect().ok()?;
        Some(held)
    });
    let answer = ask();
    if let Some(held) = set_down {
        let _ = held.take_effect();
    }
    answer
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct CapabilitySets {
    in_effect_of_the_low_half: u32,
    the_others: [u32; 5],
}

#[derive(Clone, Copy)]
enum Exchange {
    ReadingWhatIsHeld,
    PuttingInForce,
}

impl CapabilitySets {
    fn of_this_thread() -> io::Result<Self> {
        let mut held = Self {
            in_effect_of_the_low_half: 0,
            the_others: [0; 5],
        };
        held.exchanged(Exchange::ReadingWhatIsHeld)?;
        Ok(held)
    }

    fn take_effect(mut self) -> io::Result<()> {
        self.exchanged(Exchange::PuttingInForce)
    }

    fn acting_as_any_owner_set_down(self) -> Option<Self> {
        let in_effect = self.in_effect_of_the_low_half;
        (in_effect & ACTING_AS_ANY_OWNER != 0).then_some(Self {
            in_effect_of_the_low_half: in_effect & !ACTING_AS_ANY_OWNER,
            ..self
        })
    }

    fn exchanged(&mut self, how: Exchange) -> io::Result<()> {
        let call = match how {
            Exchange::ReadingWhatIsHeld => libc::SYS_capget,
            Exchange::PuttingInForce => libc::SYS_capset,
        };
        let mut header = [CAPABILITY_SETS_OF_64_BITS, THIS_THREAD];
        // SAFETY: call is capget or capset, which read and write a header of two
        // 32-bit numbers and, for the version named in it, six more laid out as repr(C) lays out
        // self, borrowed like the header for the whole call, which keeps neither.
        let outcome = unsafe { libc::syscall(call, header.as_mut_ptr(), &raw mut *self) };
        if outcome == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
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

    use std::os::unix::fs::chown;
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

        for capabilities in [&[][..], &["--inh-caps=+fowner", "--ambient-caps=+fowner"]] {
            let judging = Command::new("setpriv")
                .args(["--reuid", &THIS_USER.to_string()])
                .args(["--regid", &THIS_USER.to_string(), "--clear-groups"])
                .args(capabilities)
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", JUDGING, "--ignored"])
                .env(FOLDER_JUDGED, &base)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&judging.stdout);
            assert!(
                judging.status.success() && said.contains("1 passed"),
                "{capabilities:?}: {said}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[ignore = "run only by an_owner_shown_under_a_shared_number_is_this_user_only_where_the_kernel_says_so"]
    fn asks_the_kernel_who_owns_what_it_is_handed() {
        let base = PathBuf::from(std::env::var_os(FOLDER_JUDGED).unwrap());
        assert_eq!(Numbering::read().shown_for_users_without_one, Some(65_534));
        let held = CapabilitySets::of_this_thread().unwrap();
        assert!(Asking::found_out().opening_asks_who_owns_a_file);
        let (own, of_another) = (base.join("own"), base.join("another"));
        for (folders, asks) in [
            (&[own.as_path(), &of_another][..], true),
            (&[own.as_path()], false),
            (&[&base.join("missing")], false),
        ] {
            let found_out = Asking::found_out_from(folders);
            assert_eq!(found_out.opening_asks_who_owns_a_file, asks, "{folders:?}");
        }
        assert_eq!(CapabilitySets::of_this_thread().unwrap(), held);
        let acts_as_any_owner = held.acting_as_any_owner_set_down().is_some();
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
                            };
                            let file = opened(&path, flags).unwrap();
                            let looking_like_the_owner = EffectiveUser(owner);
                            let is_this_user = looking_like_the_owner.is(UserShown::owning_in(
                                &file,
                                numbering,
                                || asking,
                                looking_like_the_owner,
                            )
                            .unwrap());
                            let case =
                                format!("{}: {flags:o} {numbering:?} {asking:?}", path.display());
                            assert_eq!(
                                is_this_user,
                                owner == THIS_USER || acts_as_any_owner,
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
    fn a_user_not_told_apart_is_trusted_as_no_one_and_is_no_ones_equal() {
        let told = |number| UserShown {
            number,
            told_apart: true,
        };
        let untold = |number| UserShown {
            number,
            told_apart: false,
        };
        let this_user = EffectiveUser(THIS_USER);
        for number in [THIS_USER, ADMINISTRATOR] {
            assert!(this_user.trusts_files_owned_by(told(number)), "{number}");
            assert!(!this_user.trusts_files_owned_by(untold(number)), "{number}");
            assert!(told(number).is_the_same_as(told(number)), "{number}");
            for (one, other) in [
                (told(number), untold(number)),
                (untold(number), told(number)),
                (untold(number), untold(number)),
                (told(number), told(ANOTHER_USER)),
            ] {
                assert!(!one.is_the_same_as(other), "{one:?} {other:?}");
            }
        }
        assert!(!this_user.trusts_files_owned_by(told(ANOTHER_USER)));
    }

    #[test]
    fn only_the_right_to_act_as_any_owner_is_set_down() {
        let held = CapabilitySets {
            in_effect_of_the_low_half: ACTING_AS_ANY_OWNER | 1,
            the_others: [u32::MAX; 5],
        };
        let set_down = CapabilitySets {
            in_effect_of_the_low_half: 1,
            ..held
        };
        assert_eq!(held.acting_as_any_owner_set_down(), Some(set_down));
        assert_eq!(set_down.acting_as_any_owner_set_down(), None);
    }
}
