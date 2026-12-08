use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use super::{BoundedReadError, FilesystemError, Operation, failed};
use crate::effective_user::EffectiveUser;
use crate::threads::{ThreadsError, start_thread};

const WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o022;
const ONLY_THIS_USER: u32 = 0o700;
const LOCK_FILE_PERMISSIONS: u32 = 0o600;
const READ_ONLY_FILE: u32 = 0o444;
const READ_ONLY_FOLDER: u32 = 0o555;

pub struct FolderLock {
    _held: File,
}

#[derive(Debug)]
pub enum FolderLockError {
    Unopened(FilesystemError),
    HeldElsewhere { lock_file: PathBuf },
}

impl fmt::Display for FolderLockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopened(error) => write!(formatter, "{error}"),
            Self::HeldElsewhere { lock_file } => write!(
                formatter,
                "another updater holds the lock {}",
                lock_file.display()
            ),
        }
    }
}

impl std::error::Error for FolderLockError {}

impl FolderLock {
    pub fn take(lock_file: &Path) -> Result<Self, FolderLockError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(LOCK_FILE_PERMISSIONS)
            .open(lock_file)
            .map_err(|reason| {
                FolderLockError::Unopened(failed(Operation::Lock, lock_file)(reason))
            })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _held: file }),
            Err(TryLockError::WouldBlock) => Err(FolderLockError::HeldElsewhere {
                lock_file: lock_file.to_path_buf(),
            }),
            Err(TryLockError::Error(reason)) => {
                Err(FolderLockError::Unopened(failed(
                    Operation::Lock,
                    lock_file,
                )(reason)))
            }
        }
    }
}

#[derive(Debug)]
pub enum FolderRefusal {
    Unreadable(FilesystemError),
    NotAFolder { folder: PathBuf },
    OwnedByAnotherUser { folder: PathBuf, owner: u32 },
    WritableByOthers { folder: PathBuf, mode: u32 },
}

impl fmt::Display for FolderRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::NotAFolder { folder } => {
                write!(formatter, "{} is not a folder", folder.display())
            }
            Self::OwnedByAnotherUser { folder, owner } => write!(
                formatter,
                "{} is owned by user {owner}, not by this user",
                folder.display()
            ),
            Self::WritableByOthers { folder, mode } => write!(
                formatter,
                "{} has permissions {mode:o}, so other users could write in it",
                folder.display()
            ),
        }
    }
}

impl std::error::Error for FolderRefusal {}

pub fn refuse_unless_only_this_user_may_write(folder: &Path) -> Result<(), FolderRefusal> {
    let metadata = std::fs::metadata(folder)
        .map_err(|reason| FolderRefusal::Unreadable(failed(Operation::Inspect, folder)(reason)))?;
    if !metadata.is_dir() {
        return Err(FolderRefusal::NotAFolder {
            folder: folder.to_path_buf(),
        });
    }
    if !EffectiveUser::of_this_process().is(metadata.uid()) {
        return Err(FolderRefusal::OwnedByAnotherUser {
            folder: folder.to_path_buf(),
            owner: metadata.uid(),
        });
    }
    let mode = metadata.mode() & 0o7777;
    if mode & WRITABLE_BY_GROUP_OR_OTHERS != 0 {
        return Err(FolderRefusal::WritableByOthers {
            folder: folder.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    device: u64,
    file: u64,
}

pub fn identity_of(path: &Path) -> Result<Option<FileIdentity>, FilesystemError> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some(FileIdentity {
            device: metadata.dev(),
            file: metadata.ino(),
        })),
        Err(reason) if reason.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(reason) => Err(failed(Operation::Inspect, path)(reason)),
    }
}

pub fn on_the_same_filesystem(first: &Path, second: &Path) -> Result<bool, FilesystemError> {
    let device = |path: &Path| {
        std::fs::metadata(path)
            .map(|metadata| metadata.dev())
            .map_err(failed(Operation::Inspect, path))
    };
    Ok(device(first)? == device(second)?)
}

pub fn size_of(path: &Path) -> Result<u64, FilesystemError> {
    std::fs::metadata(path)
        .map(|metadata| metadata.len())
        .map_err(failed(Operation::Inspect, path))
}

pub fn names_in(folder: &Path) -> Result<Vec<OsString>, FilesystemError> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(failed(Operation::ListDirectory, folder))? {
        names.push(
            entry
                .map_err(failed(Operation::ListDirectory, folder))?
                .file_name(),
        );
    }
    names.sort();
    Ok(names)
}

#[derive(Debug)]
pub enum TimedReadError {
    Read(BoundedReadError),
    NotARegularFile { path: PathBuf },
    OutOfTime { path: PathBuf, time: Duration },
    ReaderNotStarted { path: PathBuf, reason: ThreadsError },
    ReaderLost { path: PathBuf },
    Filesystem(FilesystemError),
}

impl fmt::Display for TimedReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(formatter, "{error}"),
            Self::NotARegularFile { path } => {
                write!(formatter, "{} is not a regular file", path.display())
            }
            Self::OutOfTime { path, time } => write!(
                formatter,
                "reading {} did not finish within {} s",
                path.display(),
                time.as_secs()
            ),
            Self::ReaderNotStarted { path, reason } => {
                write!(formatter, "cannot read {}: {reason}", path.display())
            }
            Self::ReaderLost { path } => write!(
                formatter,
                "the thread reading {} ended without its result",
                path.display()
            ),
            Self::Filesystem(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for TimedReadError {}

pub fn read_regular_file_within(
    path: &Path,
    most_bytes: u64,
    time: Duration,
) -> Result<Vec<u8>, TimedReadError> {
    let reading = path.to_path_buf();
    finish_within(path, time, move || {
        read_regular_file_of_at_most(&reading, most_bytes)
    })
}

pub fn names_in_within(folder: &Path, time: Duration) -> Result<Vec<OsString>, TimedReadError> {
    let listing = folder.to_path_buf();
    finish_within(folder, time, move || {
        names_in(&listing).map_err(TimedReadError::Filesystem)
    })
}

pub fn size_of_within(path: &Path, time: Duration) -> Result<u64, TimedReadError> {
    let inspected = path.to_path_buf();
    finish_within(path, time, move || {
        size_of(&inspected).map_err(TimedReadError::Filesystem)
    })
}

fn finish_within<T: Send + 'static>(
    path: &Path,
    time: Duration,
    work: impl FnOnce() -> Result<T, TimedReadError> + Send + 'static,
) -> Result<T, TimedReadError> {
    let (finish, finished) = mpsc::channel();
    start_thread(move || {
        let _ = finish.send(work());
    })
    .map_err(|reason| TimedReadError::ReaderNotStarted {
        path: path.to_path_buf(),
        reason,
    })?;
    match finished.recv_timeout(time) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(TimedReadError::OutOfTime {
            path: path.to_path_buf(),
            time,
        }),
        Err(RecvTimeoutError::Disconnected) => Err(TimedReadError::ReaderLost {
            path: path.to_path_buf(),
        }),
    }
}

fn read_regular_file_of_at_most(path: &Path, most_bytes: u64) -> Result<Vec<u8>, TimedReadError> {
    let unreadable = |reason| {
        TimedReadError::Read(BoundedReadError::Unreadable(failed(Operation::Read, path)(
            reason,
        )))
    };
    let file = File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(TimedReadError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    let mut contents = Vec::new();
    file.take(most_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(unreadable)?;
    if u64::try_from(contents.len()).map_or(true, |length| length > most_bytes) {
        return Err(TimedReadError::Read(BoundedReadError::LargerThan {
            path: path.to_path_buf(),
            most_bytes,
        }));
    }
    Ok(contents)
}

pub fn make_private_folder(folder: &Path) -> Result<(), FilesystemError> {
    std::fs::DirBuilder::new()
        .mode(ONLY_THIS_USER)
        .create(folder)
        .map_err(failed(Operation::MakeFolder, folder))
}

pub fn write_new_read_only_file(path: &Path, contents: &[u8]) -> Result<(), FilesystemError> {
    use std::io::Write as _;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(READ_ONLY_FILE)
        .open(path)
        .map_err(failed(Operation::Write, path))?;
    file.write_all(contents)
        .map_err(failed(Operation::Write, path))?;
    file.sync_all().map_err(failed(Operation::Sync, path))
}

pub fn hard_link(existing: &Path, new: &Path) -> Result<(), FilesystemError> {
    std::fs::hard_link(existing, new).map_err(failed(Operation::Link, new))
}

pub fn remove_file(path: &Path) -> Result<(), FilesystemError> {
    std::fs::remove_file(path).map_err(failed(Operation::Remove, path))
}

pub fn rename(from: &Path, to: &Path) -> Result<(), FilesystemError> {
    std::fs::rename(from, to).map_err(failed(Operation::Rename, to))
}

pub fn make_folder_read_only(folder: &Path) -> Result<(), FilesystemError> {
    std::fs::set_permissions(folder, Permissions::from_mode(READ_ONLY_FOLDER))
        .map_err(failed(Operation::SetPermissions, folder))
}

pub fn sync_folder(folder: &Path) -> Result<(), FilesystemError> {
    File::open(folder)
        .and_then(|opened| opened.sync_all())
        .map_err(failed(Operation::Sync, folder))
}

pub fn remove_folder_and_contents(folder: &Path) -> Result<(), FilesystemError> {
    make_writable_beneath(folder)?;
    std::fs::remove_dir_all(folder).map_err(failed(Operation::Remove, folder))
}

fn make_writable_beneath(folder: &Path) -> Result<(), FilesystemError> {
    let metadata = std::fs::symlink_metadata(folder).map_err(failed(Operation::Inspect, folder))?;
    if !metadata.is_dir() {
        return Ok(());
    }
    std::fs::set_permissions(folder, Permissions::from_mode(ONLY_THIS_USER))
        .map_err(failed(Operation::SetPermissions, folder))?;
    for name in names_in(folder)? {
        make_writable_beneath(&folder.join(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{TimedReadError, finish_within};

    #[test]
    fn an_operation_that_does_not_return_fails_within_its_time() {
        let (never_sent, never_received) = mpsc::channel::<()>();
        let stalled = finish_within(
            Path::new("/stalled"),
            Duration::from_millis(50),
            move || {
                let _ = never_received.recv();
                Ok(())
            },
        );
        assert!(matches!(stalled, Err(TimedReadError::OutOfTime { .. })));
        drop(never_sent);
    }
}
