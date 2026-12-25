use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
    PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use super::{BoundedReadError, FilesystemError, Operation, failed};
use crate::directory_descriptor::DirectoryDescriptor;
use crate::effective_user::EffectiveUser;
use crate::threads::{ThreadsError, start_thread};

pub(super) const WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o022;
const OPEN_DESCRIPTORS: &str = "/proc/self/fd";
const ROOT: &str = "/";
const MOST_LINKS_FOLLOWED: usize = 40;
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
    ReachedThroughALinkOfAnotherUser {
        folder: PathBuf,
        link: PathBuf,
        owner: u32,
    },
    OwnedByAnotherUser {
        folder: PathBuf,
        owner: u32,
    },
    WritableByOthers {
        folder: PathBuf,
        mode: u32,
    },
}

impl fmt::Display for FolderRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::ReachedThroughALinkOfAnotherUser {
                folder,
                link,
                owner,
            } => write!(
                formatter,
                "{} is reached through {}, a symbolic link of user {owner}, who could lead it to another folder; give the setting the folder itself, or a link made by this user or the administrator",
                folder.display(),
                link.display()
            ),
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

pub struct HeldFolder {
    descriptor: DirectoryDescriptor,
}

impl HeldFolder {
    #[must_use]
    pub fn path_to_what_is_held(&self) -> PathBuf {
        self.descriptor.through_proc()
    }
}

pub fn hold_folder_only_this_user_may_write(folder: &Path) -> Result<HeldFolder, FolderRefusal> {
    let descriptor = open_following_only_trusted_links(folder)?;
    let metadata = descriptor.metadata().map_err(unreadable(folder))?;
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
    Ok(HeldFolder { descriptor })
}

fn open_following_only_trusted_links(folder: &Path) -> Result<DirectoryDescriptor, FolderRefusal> {
    let start = Path::new(if folder.is_absolute() { ROOT } else { "." });
    let mut directory = DirectoryDescriptor::open(start).map_err(unreadable(folder))?;
    let mut reached = PathBuf::new();
    let mut ahead = steps_last_first(folder);
    let mut links_followed = 0_usize;
    while let Some(step) = ahead.pop() {
        let next = match step.as_encoded_bytes() {
            b"." => continue,
            b"/" => DirectoryDescriptor::open(Path::new(ROOT)),
            b".." => directory.open_parent(),
            _ => directory.open_child_place(&step),
        };
        match next {
            Ok(next) => {
                directory = next;
                reached.push(&step);
            }
            Err(_) if links_followed < MOST_LINKS_FOLLOWED && directory.is_a_link(&step) => {
                links_followed = links_followed.saturating_add(1);
                let link = directory.pin_child(&step).map_err(unreadable(folder))?;
                let owner = link.metadata().map_err(unreadable(folder))?.uid();
                if !EffectiveUser::of_this_process().trusts_files_owned_by(owner) {
                    return Err(FolderRefusal::ReachedThroughALinkOfAnotherUser {
                        folder: folder.to_path_buf(),
                        link: reached.join(&step),
                        owner,
                    });
                }
                let target = link.target_of_this_link().map_err(unreadable(folder))?;
                ahead.extend(steps_last_first(&target));
            }
            Err(reason) => return Err(unreadable(folder)(reason)),
        }
    }
    Ok(directory)
}

fn steps_last_first(path: &Path) -> Vec<OsString> {
    let steps = path.components().rev();
    steps.map(|step| step.as_os_str().to_owned()).collect()
}

fn unreadable(folder: &Path) -> impl FnOnce(io::Error) -> FolderRefusal {
    |reason| FolderRefusal::Unreadable(failed(Operation::Inspect, folder)(reason))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FilesystemIdentity(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    device: u64,
    file: u64,
}

impl FileIdentity {
    pub(crate) fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            file: metadata.ino(),
        }
    }

    #[must_use]
    pub const fn filesystem(self) -> FilesystemIdentity {
        FilesystemIdentity(self.device)
    }
}

pub fn identity_of(path: &Path) -> Result<Option<FileIdentity>, FilesystemError> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some(FileIdentity::of(&metadata))),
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

pub fn folders_in(folder: &Path) -> Result<Vec<OsString>, FilesystemError> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(failed(Operation::ListDirectory, folder))? {
        let entry = entry.map_err(failed(Operation::ListDirectory, folder))?;
        let kind = entry
            .file_type()
            .map_err(failed(Operation::ListDirectory, folder))?;
        if kind.is_dir() {
            names.push(entry.file_name());
        }
    }
    names.sort();
    Ok(names)
}

pub fn real_path_of(path: &Path) -> Result<PathBuf, FilesystemError> {
    std::fs::canonicalize(path).map_err(failed(Operation::Inspect, path))
}

#[derive(Debug)]
pub enum TimedReadError {
    Read(BoundedReadError),
    NotAFileOrPipe { path: PathBuf },
    ListingLargerThan { folder: PathBuf, most_bytes: u64 },
    OutOfTime { path: PathBuf, time: Duration },
    ReaderNotStarted { path: PathBuf, reason: ThreadsError },
    ReaderLost { path: PathBuf },
    Filesystem(FilesystemError),
}

impl fmt::Display for TimedReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(formatter, "{error}"),
            Self::NotAFileOrPipe { path } => write!(
                formatter,
                "{} is not a regular file or a pipe, so it is not opened",
                path.display()
            ),
            Self::ListingLargerThan { folder, most_bytes } => write!(
                formatter,
                "the names in {} take more than {most_bytes} bytes, the room left in update.download-size",
                folder.display()
            ),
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

pub fn read_file_or_pipe_within(
    path: &Path,
    through: &Path,
    most_bytes: u64,
    time: Duration,
) -> Result<Vec<u8>, TimedReadError> {
    let (reading, through) = (path.to_path_buf(), through.to_path_buf());
    finish_within(path, time, move || {
        read_file_or_pipe_of_at_most(&reading, &through, most_bytes)
    })
}

pub fn names_in_within(
    folder: &Path,
    through: &Path,
    most_name_bytes: u64,
    time: Duration,
) -> Result<Vec<OsString>, TimedReadError> {
    let (listing, through) = (folder.to_path_buf(), through.to_path_buf());
    finish_within(folder, time, move || {
        names_of_at_most(&listing, &through, most_name_bytes)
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

fn read_file_or_pipe_of_at_most(
    path: &Path,
    through: &Path,
    most_bytes: u64,
) -> Result<Vec<u8>, TimedReadError> {
    let unreadable = |reason| {
        TimedReadError::Read(BoundedReadError::Unreadable(failed(Operation::Read, path)(
            reason,
        )))
    };
    let not_a_file_or_pipe = || TimedReadError::NotAFileOrPipe {
        path: path.to_path_buf(),
    };
    let located = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(through)
        .map_err(unreadable)?;
    let located_as = located.metadata().map_err(unreadable)?;
    if !(located_as.file_type().is_file() || located_as.file_type().is_fifo()) {
        return Err(not_a_file_or_pipe());
    }
    let file = File::open(Path::new(OPEN_DESCRIPTORS).join(located.as_raw_fd().to_string()))
        .map_err(unreadable)?;
    let opened_as = file.metadata().map_err(unreadable)?;
    if (opened_as.dev(), opened_as.ino()) != (located_as.dev(), located_as.ino()) {
        return Err(not_a_file_or_pipe());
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

fn names_of_at_most(
    folder: &Path,
    through: &Path,
    most_name_bytes: u64,
) -> Result<Vec<OsString>, TimedReadError> {
    let unlistable =
        |reason| TimedReadError::Filesystem(failed(Operation::ListDirectory, folder)(reason));
    let mut names = Vec::new();
    let mut name_bytes = 0u64;
    for entry in std::fs::read_dir(through).map_err(unlistable)? {
        let name = entry.map_err(unlistable)?.file_name();
        name_bytes = name_bytes
            .saturating_add(u64::try_from(name.len()).unwrap_or(u64::MAX))
            .saturating_add(1);
        if name_bytes > most_name_bytes {
            return Err(TimedReadError::ListingLargerThan {
                folder: folder.to_path_buf(),
                most_bytes: most_name_bytes,
            });
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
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
