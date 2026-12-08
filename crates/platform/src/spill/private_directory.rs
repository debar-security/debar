use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, TryLockError};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::SpillSetupError;
use super::directory_descriptor::{ChildFile, DirectoryDescriptor, NotOpenedWithoutLinks};
use crate::effective_user::EffectiveUser;
use crate::randomness::fill_with_random_bytes;

const NAME_PREFIX: &str = "debar-spill-";
const BEING_MADE_PREFIX: &str = "debar-spill-making-";
const RANDOM_NAME_BYTES: usize = 16;
const LOCK_FILE: &str = "lock";
const ONLY_THIS_USER: u32 = 0o700;
const PERMISSION_BITS: u32 = 0o7777;
const MOST_NAMES_DRAWN: usize = 64;
const DEEPEST_LEVEL_SWEPT: usize = 16;
const WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o022;
const STICKY: u32 = 0o1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTrustedBecause {
    OwnedBy(u32),
    WritableByOthersWithoutStickyBit,
    ALinkInItsPath(PathBuf),
    AParentStepInItsPath,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepOutcome {
    pub removed: usize,
    pub not_checked: usize,
    pub not_removed: Vec<NotRemoved>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRemoved {
    pub path: PathBuf,
    pub because: KeptBecause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptBecause {
    RefilledWhileRemoved,
    RemovalFailed(io::ErrorKind),
}

pub(super) struct PrivateDirectory {
    path: PathBuf,
    name: OsString,
    spill: DirectoryDescriptor,
    directory: DirectoryDescriptor,
    lock: File,
}

impl PrivateDirectory {
    pub(super) fn make_in(spill_directory: &Path) -> Result<Self, SpillSetupError> {
        let spill = open_the_spill_directory(spill_directory)?;
        for _ in 0..MOST_NAMES_DRAWN {
            let being_made_name =
                OsString::from(random_name(RANDOM_NAME_BYTES, BEING_MADE_PREFIX)?);
            let being_made = spill_directory.join(&being_made_name);
            match spill.make_child_directory(&being_made_name, ONLY_THIS_USER) {
                Ok(()) => {}
                Err(clash) if clash.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(reason) => {
                    return Err(SpillSetupError::MakeDirectory {
                        path: being_made,
                        reason,
                    });
                }
            }
            let Some((directory, lock)) =
                take_the_lock(&spill, &being_made_name).map_err(|reason| {
                    SpillSetupError::Lock {
                        path: being_made.join(LOCK_FILE),
                        reason,
                    }
                })?
            else {
                continue;
            };
            let Some(name) = publish(
                &spill,
                spill_directory,
                &being_made_name,
                (&directory, &lock),
                || random_name(RANDOM_NAME_BYTES, NAME_PREFIX).map(OsString::from),
            )?
            else {
                continue;
            };
            return Ok(Self {
                path: spill_directory.join(&name),
                name,
                spill,
                directory,
                lock,
            });
        }
        Err(SpillSetupError::NoUnusedName {
            spill_directory: spill_directory.to_path_buf(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn descriptor(&self) -> &DirectoryDescriptor {
        &self.directory
    }

    pub(super) fn still_holds_its_lock(&self) -> io::Result<bool> {
        holds_its_lock(&self.directory, &self.lock)
    }

    pub(super) fn sweep_the_others(&self) -> Result<SweepOutcome, SpillSetupError> {
        let spill_directory = self.path.parent().unwrap_or(&self.path);
        let names = self
            .spill
            .names()
            .map_err(|reason| SpillSetupError::Sweep {
                path: spill_directory.to_path_buf(),
                reason,
            })?;
        let mut outcome = SweepOutcome::default();
        for name in names {
            if name == self.name || !is_a_spill_directory_name(&name) {
                continue;
            }
            let checked = left_by_an_ended_process(&self.spill, &name);
            tally(&mut outcome, &self.spill, spill_directory, &name, checked);
        }
        Ok(outcome)
    }
}

fn tally(
    outcome: &mut SweepOutcome,
    spill: &DirectoryDescriptor,
    spill_directory: &Path,
    name: &OsStr,
    checked: Checked,
) {
    match checked {
        Checked::NotOurs | Checked::InUse => {}
        Checked::CouldNotCheck => {
            outcome.not_checked = outcome.not_checked.saturating_add(1);
        }
        Checked::Left { directory, _lock } => {
            let because = match remove_the_left(spill, name, &directory) {
                Removal::Removed => {
                    outcome.removed = outcome.removed.saturating_add(1);
                    return;
                }
                Removal::Gone => return,
                Removal::Refilled => KeptBecause::RefilledWhileRemoved,
                Removal::Failed(reason) => KeptBecause::RemovalFailed(reason.kind()),
            };
            outcome.not_removed.push(NotRemoved {
                path: spill_directory.join(name),
                because,
            });
        }
    }
}

pub(super) fn random_name(random_bytes: usize, prefix: &str) -> Result<String, SpillSetupError> {
    let mut drawn = vec![0; random_bytes];
    fill_with_random_bytes(&mut drawn).map_err(SpillSetupError::Randomness)?;
    let mut name = String::from(prefix);
    for byte in drawn {
        name.extend(char::from_digit(u32::from(byte >> 4), 16));
        name.extend(char::from_digit(u32::from(byte & 0xf), 16));
    }
    Ok(name)
}

fn open_the_spill_directory(
    spill_directory: &Path,
) -> Result<DirectoryDescriptor, SpillSetupError> {
    let failed = |reason| SpillSetupError::MakeDirectory {
        path: spill_directory.to_path_buf(),
        reason,
    };
    let not_trusted = |because| SpillSetupError::SpillDirectoryNotTrusted {
        spill_directory: spill_directory.to_path_buf(),
        because,
    };
    let spill =
        DirectoryDescriptor::open_without_links(spill_directory).map_err(
            |refused| match refused {
                NotOpenedWithoutLinks::ALinkInItsPath(link) => {
                    not_trusted(NotTrustedBecause::ALinkInItsPath(link))
                }
                NotOpenedWithoutLinks::AParentStepInItsPath => {
                    not_trusted(NotTrustedBecause::AParentStepInItsPath)
                }
                NotOpenedWithoutLinks::Failed(reason) => failed(reason),
            },
        )?;
    let found = spill.metadata().map_err(failed)?;
    match why_not_trusted(&found) {
        None => Ok(spill),
        Some(because) => Err(not_trusted(because)),
    }
}

fn why_not_trusted(spill_directory: &Metadata) -> Option<NotTrustedBecause> {
    if !EffectiveUser::of_this_process().trusts_files_owned_by(spill_directory.uid()) {
        return Some(NotTrustedBecause::OwnedBy(spill_directory.uid()));
    }
    let others_may_write = spill_directory.mode() & WRITABLE_BY_GROUP_OR_OTHERS != 0;
    let only_owners_rename = spill_directory.mode() & STICKY != 0;
    (others_may_write && !only_owners_rename)
        .then_some(NotTrustedBecause::WritableByOthersWithoutStickyBit)
}

fn publish(
    spill: &DirectoryDescriptor,
    spill_directory: &Path,
    being_made_name: &OsStr,
    (directory, lock): (&DirectoryDescriptor, &File),
    mut draw_a_name: impl FnMut() -> Result<OsString, SpillSetupError>,
) -> Result<Option<OsString>, SpillSetupError> {
    for _ in 0..MOST_NAMES_DRAWN {
        let name = draw_a_name()?;
        let path = spill_directory.join(&name);
        match spill.rename_child_without_replacing(being_made_name, &name) {
            Ok(()) => {}
            Err(swept) if swept.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(taken) if taken.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(unsupported)
                if matches!(
                    unsupported.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS)
                ) =>
            {
                return Err(SpillSetupError::NoRenamingWithoutReplacing {
                    spill_directory: spill_directory.to_path_buf(),
                    reason: unsupported,
                });
            }
            Err(reason) => return Err(SpillSetupError::MakeDirectory { path, reason }),
        }
        let published = is_named_by(spill, &name, directory)
            .and_then(|named| Ok(named && holds_its_lock(directory, lock)?))
            .map_err(|reason| SpillSetupError::Lock {
                path: path.join(LOCK_FILE),
                reason,
            })?;
        return Ok(published.then_some(name));
    }
    Err(SpillSetupError::NoUnusedName {
        spill_directory: spill_directory.to_path_buf(),
    })
}

fn take_the_lock(
    spill: &DirectoryDescriptor,
    being_made_name: &OsStr,
) -> io::Result<Option<(DirectoryDescriptor, File)>> {
    let place = match spill.open_child_place(being_made_name) {
        Ok(place) => place,
        Err(reason) if was_put_in_its_place(&reason) => return Ok(None),
        Err(reason) => return Err(reason),
    };
    if !is_this_users_directory(&place.metadata()?) {
        return Ok(None);
    }
    place.set_mode(ONLY_THIS_USER)?;
    let directory = place.opened_for_reading()?;
    let mode = directory.metadata()?.mode() & PERMISSION_BITS;
    if mode != ONLY_THIS_USER {
        return Err(io::Error::other(format!(
            "its mode is {mode:o} after it was set to {ONLY_THIS_USER:o}"
        )));
    }
    let lock = match directory.open_child_file(OsStr::new(LOCK_FILE), ChildFile::CreatedHere) {
        Ok(lock) => lock,
        Err(swept_or_claimed)
            if matches!(
                swept_or_claimed.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
            ) =>
        {
            return Ok(None);
        }
        Err(reason) => return Err(reason),
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(reason)) => return Err(reason),
    }
    if holds_its_lock(&directory, &lock)? {
        Ok(Some((directory, lock)))
    } else {
        Ok(None)
    }
}

fn was_put_in_its_place(opening: &io::Error) -> bool {
    matches!(
        opening.raw_os_error(),
        Some(libc::ENOENT | libc::ELOOP | libc::ENOTDIR)
    )
}

fn is_this_users_directory(found: &Metadata) -> bool {
    found.is_dir() && EffectiveUser::of_this_process().is(found.uid())
}

fn holds_its_lock(directory: &DirectoryDescriptor, lock: &File) -> io::Result<bool> {
    let locked = lock.metadata()?;
    match directory.child_identity(OsStr::new(LOCK_FILE)) {
        Ok(named) => Ok(is_the_same(&named, &locked)),
        Err(swept) if swept.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(reason) => Err(reason),
    }
}

fn is_named_by(
    spill: &DirectoryDescriptor,
    name: &OsStr,
    directory: &DirectoryDescriptor,
) -> io::Result<bool> {
    let held = directory.metadata()?;
    match spill.child_identity(name) {
        Ok(named) => Ok(is_the_same(&named, &held)),
        Err(gone) if gone.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(reason) => Err(reason),
    }
}

fn is_the_same(one: &Metadata, other: &Metadata) -> bool {
    one.dev() == other.dev() && one.ino() == other.ino()
}

fn is_a_spill_directory_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| {
            name.strip_prefix(BEING_MADE_PREFIX)
                .or_else(|| name.strip_prefix(NAME_PREFIX))
        })
        .is_some_and(|random| {
            random.len() == RANDOM_NAME_BYTES * 2
                && random
                    .bytes()
                    .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        })
}

enum Checked {
    NotOurs,
    InUse,
    CouldNotCheck,
    Left {
        directory: DirectoryDescriptor,
        _lock: File,
    },
}

enum Removal {
    Removed,
    Gone,
    Refilled,
    Failed(io::Error),
}

fn left_by_an_ended_process(spill: &DirectoryDescriptor, name: &OsStr) -> Checked {
    match spill.open_child_directory(name) {
        Ok(directory) => check_the_candidate(directory),
        Err(_) => Checked::CouldNotCheck,
    }
}

fn check_the_candidate(directory: DirectoryDescriptor) -> Checked {
    let Ok(found) = directory.metadata() else {
        return Checked::CouldNotCheck;
    };
    if !found.is_dir()
        || !EffectiveUser::of_this_process().is(found.uid())
        || found.mode() & PERMISSION_BITS != ONLY_THIS_USER
    {
        return Checked::NotOurs;
    }
    match open_or_claim_the_lock(&directory) {
        Ok(Some(lock)) => lock_it_if_still_the_directorys(directory, lock),
        Ok(None) => Checked::InUse,
        Err(_) => Checked::CouldNotCheck,
    }
}

fn open_or_claim_the_lock(directory: &DirectoryDescriptor) -> io::Result<Option<File>> {
    let lock_name = OsString::from(LOCK_FILE);
    let lock = match directory.open_child_file(&lock_name, ChildFile::Existing) {
        Ok(lock) => lock,
        Err(no_lock) if no_lock.kind() == io::ErrorKind::NotFound => {
            match directory.open_child_file(&lock_name, ChildFile::CreatedHere) {
                Ok(claimed) => claimed,
                Err(claimed_first) if claimed_first.kind() == io::ErrorKind::AlreadyExists => {
                    return Ok(None);
                }
                Err(reason) => return Err(reason),
            }
        }
        Err(reason) => return Err(reason),
    };
    if lock.metadata()?.is_file() {
        Ok(Some(lock))
    } else {
        Err(io::Error::from(io::ErrorKind::InvalidData))
    }
}

fn lock_it_if_still_the_directorys(directory: DirectoryDescriptor, lock: File) -> Checked {
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Checked::InUse,
        Err(TryLockError::Error(_)) => return Checked::CouldNotCheck,
    }
    let Ok(locked) = lock.metadata() else {
        return Checked::CouldNotCheck;
    };
    match directory.child_identity(OsStr::new(LOCK_FILE)) {
        Ok(named) if is_the_same(&named, &locked) => Checked::Left {
            directory,
            _lock: lock,
        },
        Ok(_) => Checked::InUse,
        Err(gone) if gone.kind() == io::ErrorKind::NotFound => Checked::InUse,
        Err(_) => Checked::CouldNotCheck,
    }
}

fn remove_the_left(
    spill: &DirectoryDescriptor,
    name: &OsStr,
    directory: &DirectoryDescriptor,
) -> Removal {
    match remove_everything_in(directory, 0) {
        Ok(()) => finish_removing(spill, name),
        Err(reason) => Removal::Failed(reason),
    }
}

fn finish_removing(spill: &DirectoryDescriptor, name: &OsStr) -> Removal {
    match spill.remove_child(name, true) {
        Ok(()) => Removal::Removed,
        Err(gone) if gone.kind() == io::ErrorKind::NotFound => Removal::Gone,
        Err(refilled) if refilled.kind() == io::ErrorKind::DirectoryNotEmpty => Removal::Refilled,
        Err(reason) => Removal::Failed(reason),
    }
}

fn remove_everything_in(directory: &DirectoryDescriptor, level: usize) -> io::Result<()> {
    for name in directory.names()? {
        match directory.remove_child(&name, false) {
            Ok(()) => {}
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
            Err(is_a_directory) if is_a_directory.raw_os_error() == Some(libc::EISDIR) => {
                if level >= DEEPEST_LEVEL_SWEPT {
                    return Err(io::Error::other(format!(
                        "it nests directories deeper than the {DEEPEST_LEVEL_SWEPT} levels the sweep removes"
                    )));
                }
                let child = directory.open_child_directory(&name)?;
                remove_everything_in(&child, level.saturating_add(1))?;
                match directory.remove_child(&name, true) {
                    Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
                    removed => removed?,
                }
            }
            Err(reason) => return Err(reason),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    fn a_left_directory(test: &str) -> (PathBuf, DirectoryDescriptor) {
        let spill = std::env::temp_dir()
            .join(format!(
                "debar-private-directory-tests-{}",
                std::process::id()
            ))
            .join(test);
        let _ = std::fs::remove_dir_all(&spill);
        std::fs::create_dir_all(&spill).unwrap();
        let left = spill.join(format!(
            "{NAME_PREFIX}{}",
            "7".repeat(RANDOM_NAME_BYTES * 2)
        ));
        std::fs::create_dir(&left).unwrap();
        std::fs::set_permissions(&left, Permissions::from_mode(ONLY_THIS_USER)).unwrap();
        std::fs::write(left.join(LOCK_FILE), b"").unwrap();
        let opened = DirectoryDescriptor::open_without_links(&left).unwrap();
        (left, opened)
    }

    fn spill_of(left: &Path) -> (DirectoryDescriptor, OsString) {
        let spill = DirectoryDescriptor::open_without_links(left.parent().unwrap()).unwrap();
        (spill, left.file_name().unwrap().to_os_string())
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_candidate_removed_before_its_lock_is_looked_up_is_not_checked_and_fails_nothing() {
        let (left, _) = a_left_directory("vanished");
        let (spill, name) = spill_of(&left);
        let candidate = spill.open_child_directory(&name).unwrap();
        std::fs::remove_dir_all(&left).unwrap();

        assert!(matches!(
            check_the_candidate(candidate),
            Checked::CouldNotCheck
        ));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_left_directory_a_maker_refills_while_it_is_removed_is_kept() {
        let (left, _) = a_left_directory("refilled");
        let (spill, name) = spill_of(&left);
        let Checked::Left { directory, _lock } = left_by_an_ended_process(&spill, &name) else {
            panic!("the directory is not taken for left");
        };
        remove_everything_in(&directory, 0).unwrap();
        let makers_lock = File::create_new(left.join(LOCK_FILE)).unwrap();
        makers_lock.lock().unwrap();

        assert!(matches!(finish_removing(&spill, &name), Removal::Refilled));
        assert!(left.join(LOCK_FILE).exists());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_left_directory_renamed_away_while_it_is_removed_is_gone() {
        let (left, _) = a_left_directory("renamed-away");
        let (spill, name) = spill_of(&left);
        let Checked::Left { directory, _lock } = left_by_an_ended_process(&spill, &name) else {
            panic!("the directory is not taken for left");
        };
        remove_everything_in(&directory, 0).unwrap();
        let elsewhere = left.with_file_name("renamed-by-a-maker");
        std::fs::rename(&left, &elsewhere).unwrap();

        assert!(matches!(finish_removing(&spill, &name), Removal::Gone));
        assert!(elsewhere.exists());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_lock_whose_name_now_holds_another_lock_does_not_make_its_directory_left() {
        let (left, directory) = a_left_directory("stale-lock");
        let opened_by_the_first_sweeper = open_or_claim_the_lock(&directory).unwrap().unwrap();

        let second_sweeper = File::options()
            .write(true)
            .open(left.join(LOCK_FILE))
            .unwrap();
        second_sweeper.lock().unwrap();
        std::fs::remove_file(left.join(LOCK_FILE)).unwrap();
        drop(second_sweeper);
        let makers_lock = File::create_new(left.join(LOCK_FILE)).unwrap();
        makers_lock.lock().unwrap();

        assert!(matches!(
            lock_it_if_still_the_directorys(directory, opened_by_the_first_sweeper),
            Checked::InUse
        ));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_lock_still_named_by_its_directory_and_free_makes_it_left() {
        let (_, directory) = a_left_directory("free-lock");
        let lock = open_or_claim_the_lock(&directory).unwrap().unwrap();

        assert!(matches!(
            lock_it_if_still_the_directorys(directory, lock),
            Checked::Left { .. }
        ));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_lock_whose_name_is_gone_does_not_make_its_directory_left() {
        let (left, directory) = a_left_directory("gone-lock");
        let (spill, name) = spill_of(&left);
        let lock = open_or_claim_the_lock(&directory).unwrap().unwrap();
        std::fs::remove_file(left.join(LOCK_FILE)).unwrap();
        let checked = lock_it_if_still_the_directorys(directory, lock);
        assert!(matches!(checked, Checked::InUse));

        let mut outcome = SweepOutcome::default();
        tally(&mut outcome, &spill, left.parent().unwrap(), &name, checked);
        assert_eq!(outcome, SweepOutcome::default());
        assert!(left.exists());
    }

    const ANOTHER_USER: u32 = 54_321;

    fn a_spill_directory(test: &str) -> (PathBuf, DirectoryDescriptor) {
        let (left, _) = a_left_directory(test);
        std::fs::remove_dir_all(&left).unwrap();
        let spill_directory = left.parent().unwrap().to_path_buf();
        let spill = DirectoryDescriptor::open_without_links(&spill_directory).unwrap();
        (spill_directory, spill)
    }

    fn being_made_name() -> OsString {
        OsString::from(format!(
            "{BEING_MADE_PREFIX}{}",
            "5".repeat(RANDOM_NAME_BYTES * 2)
        ))
    }

    fn put_in_place_of_what_was_made(
        spill_directory: &Path,
        spill: &DirectoryDescriptor,
        put: impl FnOnce(&Path),
    ) -> OsString {
        let name = being_made_name();
        spill.make_child_directory(&name, ONLY_THIS_USER).unwrap();
        let being_made = spill_directory.join(&name);
        std::fs::remove_dir(&being_made).unwrap();
        put(&being_made);
        name
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn another_users_directory_put_where_one_was_made_is_left_as_it_is_and_takes_no_lock() {
        let (spill_directory, spill) = a_spill_directory("another-users-put");
        let name = put_in_place_of_what_was_made(&spill_directory, &spill, |at| {
            std::fs::create_dir(at).unwrap();
            std::fs::set_permissions(at, Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::chown(at, Some(ANOTHER_USER), None).unwrap();
        });

        assert!(take_the_lock(&spill, &name).unwrap().is_none());

        let put = std::fs::symlink_metadata(spill_directory.join(&name)).unwrap();
        assert_eq!(put.uid(), ANOTHER_USER);
        assert_eq!(put.mode() & PERMISSION_BITS, 0o755);
        assert_eq!(
            std::fs::read_dir(spill_directory.join(&name))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_link_or_file_put_where_a_directory_was_made_is_left_as_it_is_and_takes_no_lock() {
        let (spill_directory, spill) = a_spill_directory("link-or-file-put");
        let elsewhere = spill_directory.with_file_name("link-or-file-put-elsewhere");
        let _ = std::fs::remove_dir_all(&elsewhere);
        std::fs::create_dir(&elsewhere).unwrap();
        let linked = put_in_place_of_what_was_made(&spill_directory, &spill, |at| {
            std::os::unix::fs::symlink(&elsewhere, at).unwrap();
        });
        assert!(take_the_lock(&spill, &linked).unwrap().is_none());
        assert!(
            std::fs::symlink_metadata(spill_directory.join(&linked))
                .unwrap()
                .is_symlink()
        );
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

        std::fs::remove_file(spill_directory.join(&linked)).unwrap();
        let filed = put_in_place_of_what_was_made(&spill_directory, &spill, |at| {
            std::fs::write(at, b"put").unwrap();
        });
        assert!(take_the_lock(&spill, &filed).unwrap().is_none());
        assert_eq!(std::fs::read(spill_directory.join(&filed)).unwrap(), b"put");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_directory_it_made_is_taken_private_and_locked() {
        let (spill_directory, spill) = a_spill_directory("made-and-locked");
        let name = being_made_name();
        spill.make_child_directory(&name, 0o755).unwrap();

        let (directory, lock) = take_the_lock(&spill, &name).unwrap().unwrap();

        assert_eq!(
            directory.metadata().unwrap().mode() & PERMISSION_BITS,
            ONLY_THIS_USER
        );
        assert!(holds_its_lock(&directory, &lock).unwrap());
        assert!(spill_directory.join(&name).join(LOCK_FILE).is_file());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_directory_made_with_no_permissions_by_the_umask_is_taken_private_and_locked() {
        let (spill_directory, spill) = a_spill_directory("umask-took-everything");
        let name = being_made_name();
        spill.make_child_directory(&name, 0).unwrap();

        let (directory, lock) = take_the_lock(&spill, &name).unwrap().unwrap();

        assert_eq!(
            directory.metadata().unwrap().mode() & PERMISSION_BITS,
            ONLY_THIS_USER
        );
        assert!(holds_its_lock(&directory, &lock).unwrap());
        assert_eq!(
            std::fs::read_dir(&spill_directory).unwrap().count(),
            1,
            "nothing but the directory it made"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_random_name_already_taken_draws_another_and_removes_nothing() {
        let (spill_directory, spill) = a_spill_directory("name-taken");
        let name = being_made_name();
        spill.make_child_directory(&name, ONLY_THIS_USER).unwrap();
        let (directory, lock) = take_the_lock(&spill, &name).unwrap().unwrap();
        let taken = OsString::from(format!(
            "{NAME_PREFIX}{}",
            "1".repeat(RANDOM_NAME_BYTES * 2)
        ));
        let free = OsString::from(format!(
            "{NAME_PREFIX}{}",
            "2".repeat(RANDOM_NAME_BYTES * 2)
        ));
        std::fs::create_dir(spill_directory.join(&taken)).unwrap();
        let mut drawn = [taken.clone(), free.clone()].into_iter();

        let published = publish(&spill, &spill_directory, &name, (&directory, &lock), || {
            Ok(drawn.next().unwrap())
        })
        .unwrap();

        assert_eq!(published, Some(free.clone()));
        assert!(is_named_by(&spill, &free, &directory).unwrap());
        assert!(
            spill_directory.join(&taken).is_dir(),
            "the taken name is kept"
        );
        assert!(!spill_directory.join(&name).exists());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_name_put_at_after_publishing_is_not_taken_for_its_own_and_is_kept() {
        let (spill_directory, spill) = a_spill_directory("put-after-publishing");
        let name = being_made_name();
        spill.make_child_directory(&name, ONLY_THIS_USER).unwrap();
        let (directory, lock) = take_the_lock(&spill, &name).unwrap().unwrap();
        let moved_away = spill_directory.join("moved-away");
        std::fs::rename(spill_directory.join(&name), &moved_away).unwrap();
        std::fs::create_dir(spill_directory.join(&name)).unwrap();
        let drawn = OsString::from(format!(
            "{NAME_PREFIX}{}",
            "3".repeat(RANDOM_NAME_BYTES * 2)
        ));

        let published = publish(&spill, &spill_directory, &name, (&directory, &lock), || {
            Ok(drawn.clone())
        })
        .unwrap();

        assert_eq!(published, None);
        assert!(
            spill_directory.join(&drawn).is_dir(),
            "the directory put there is kept"
        );
        assert!(moved_away.join(LOCK_FILE).is_file());
    }
}
