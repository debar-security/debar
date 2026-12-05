use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::SpillSetupError;
use crate::effective_user::EffectiveUser;
use crate::randomness::fill_with_random_bytes;

const NAME_PREFIX: &str = "debar-spill-";
const RANDOM_NAME_BYTES: usize = 16;
const LOCK_FILE: &str = "lock";
const ONLY_THIS_USER: u32 = 0o700;
const ONLY_THIS_USER_READS_AND_WRITES: u32 = 0o600;
const PERMISSION_BITS: u32 = 0o7777;
const MOST_NAMES_DRAWN: usize = 64;

pub(super) struct PrivateDirectory {
    path: PathBuf,
    _lock: File,
}

impl PrivateDirectory {
    pub(super) fn make_in(spill_directory: &Path) -> Result<Self, SpillSetupError> {
        for _ in 0..MOST_NAMES_DRAWN {
            let path = spill_directory.join(random_name(RANDOM_NAME_BYTES, NAME_PREFIX)?);
            match DirBuilder::new().mode(ONLY_THIS_USER).create(&path) {
                Ok(()) => {}
                Err(clash) if clash.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(reason) => return Err(SpillSetupError::MakeDirectory { path, reason }),
            }
            if let Some(lock) = take_the_lock(&path)? {
                return Ok(Self { path, _lock: lock });
            }
        }
        Err(SpillSetupError::NoUnusedName {
            spill_directory: spill_directory.to_path_buf(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn sweep_the_others(&self) -> Result<(), SpillSetupError> {
        let Some(spill_directory) = self.path.parent() else {
            return Ok(());
        };
        let failed = |path: &Path| {
            let path = path.to_path_buf();
            move |reason| SpillSetupError::Sweep { path, reason }
        };
        for entry in std::fs::read_dir(spill_directory).map_err(failed(spill_directory))? {
            let entry = entry.map_err(failed(spill_directory))?;
            let path = entry.path();
            if path != self.path
                && is_a_spill_directory_name(&entry.file_name())
                && is_left_by_an_ended_process(&path).map_err(failed(&path))?
            {
                match std::fs::remove_dir_all(&path) {
                    Err(reason) if reason.kind() != io::ErrorKind::NotFound => {
                        return Err(SpillSetupError::Sweep { path, reason });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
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

fn take_the_lock(directory: &Path) -> Result<Option<File>, SpillSetupError> {
    let failed = |reason| SpillSetupError::Lock {
        path: directory.join(LOCK_FILE),
        reason,
    };
    match open_directory(directory)
        .and_then(|opened| opened.set_permissions(Permissions::from_mode(ONLY_THIS_USER)))
    {
        Ok(()) => {}
        Err(swept) if swept.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(reason) => return Err(failed(reason)),
    }
    let lock = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(ONLY_THIS_USER_READS_AND_WRITES)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(LOCK_FILE))
    {
        Ok(lock) => lock,
        Err(swept) if swept.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(reason) => return Err(failed(reason)),
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(reason)) => return Err(failed(reason)),
    }
    if is_still_in_place(directory, &lock).map_err(failed)? {
        Ok(Some(lock))
    } else {
        Ok(None)
    }
}

fn is_still_in_place(directory: &Path, lock: &File) -> io::Result<bool> {
    let locked = lock.metadata()?;
    match std::fs::symlink_metadata(directory.join(LOCK_FILE)) {
        Ok(named) => Ok(named.dev() == locked.dev() && named.ino() == locked.ino()),
        Err(swept) if swept.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(reason) => Err(reason),
    }
}

fn is_a_spill_directory_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(NAME_PREFIX))
        .is_some_and(|random| {
            random.len() == RANDOM_NAME_BYTES * 2
                && random
                    .bytes()
                    .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        })
}

fn is_left_by_an_ended_process(directory: &Path) -> io::Result<bool> {
    let opened = match open_directory(directory) {
        Ok(opened) => opened,
        Err(not_ours) if is_not_a_directory_of_ours(&not_ours) => return Ok(false),
        Err(reason) => return Err(reason),
    };
    let found = opened.metadata()?;
    if !found.is_dir()
        || !EffectiveUser::of_this_process().is(found.uid())
        || found.mode() & PERMISSION_BITS != ONLY_THIS_USER
    {
        return Ok(false);
    }
    let lock = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(LOCK_FILE))
    {
        Ok(lock) => lock,
        Err(no_lock) if no_lock.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(reason) => return Err(reason),
    };
    if !lock.metadata()?.is_file() {
        return Ok(false);
    }
    match lock.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(reason)) => Err(reason),
    }
}

fn is_not_a_directory_of_ours(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::NotADirectory
    ) || error.raw_os_error() == Some(libc::ELOOP)
}

fn open_directory(directory: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)
}
