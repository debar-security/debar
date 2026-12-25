use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod folders;
mod free_space;
mod memory_this_process_may_use;
mod private_file;

pub use folders::{
    FileIdentity, FilesystemIdentity, FolderLock, FolderLockError, FolderRefusal, TimedReadError,
    folders_in, hard_link, identity_of, make_folder_read_only, make_private_folder, names_in,
    names_in_within, on_the_same_filesystem, read_file_or_pipe_within, real_path_of,
    refuse_unless_only_this_user_may_write, remove_file, remove_folder_and_contents, rename,
    size_of, sync_folder, write_new_read_only_file,
};
pub use free_space::free_bytes_for_this_user;
pub use memory_this_process_may_use::{
    MemoryLimitSetBy, MemoryLimitUnread, MemoryThisProcessMayUse, memory_this_process_may_use,
};
pub use private_file::{PrivateFileRefused, read_private_file};

#[derive(Debug)]
pub struct FilesystemError {
    pub operation: Operation,
    pub path: PathBuf,
    pub reason: io::Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    ListDirectory,
    Read,
    Write,
    Sync,
    Rename,
    Lock,
    Inspect,
    MakeFolder,
    Link,
    SetPermissions,
    Remove,
}

const MOST_OTHERS_NAMED: usize = 10;

impl fmt::Display for FilesystemError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let action = match self.operation {
            Operation::ListDirectory => "list the directory",
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Sync => "flush to disk",
            Operation::Rename => "move into place",
            Operation::Lock => "lock",
            Operation::Inspect => "inspect",
            Operation::MakeFolder => "make the folder",
            Operation::Link => "link",
            Operation::SetPermissions => "set the permissions of",
            Operation::Remove => "remove",
        };
        write!(
            formatter,
            "cannot {action} {}: {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for FilesystemError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotARegularFile {
    SymbolicLink,
    Folder,
    Other,
}

#[derive(Debug)]
pub enum FolderOfFilesError {
    Unreadable(FilesystemError),
    HoldsMoreThanRegularFiles {
        folder: PathBuf,
        others: Vec<(PathBuf, NotARegularFile)>,
    },
}

impl fmt::Display for FolderOfFilesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::HoldsMoreThanRegularFiles { folder, others } => {
                let first: Vec<String> = others
                    .iter()
                    .take(MOST_OTHERS_NAMED)
                    .map(|(path, other)| {
                        let what = match other {
                            NotARegularFile::SymbolicLink => "a symbolic link",
                            NotARegularFile::Folder => "a folder",
                            NotARegularFile::Other => "neither a file nor a folder",
                        };
                        format!("{} ({what})", path.display())
                    })
                    .collect();
                write!(
                    formatter,
                    "{} holds more than regular files, and what is in the others would be left out: {}",
                    folder.display(),
                    first.join(", ")
                )?;
                match others.len().saturating_sub(first.len()) {
                    0 => Ok(()),
                    more => write!(formatter, " and {more} more"),
                }
            }
        }
    }
}

impl std::error::Error for FolderOfFilesError {}

pub fn regular_files_in(directory: &Path) -> Result<Vec<PathBuf>, FolderOfFilesError> {
    let failed = |reason| {
        FolderOfFilesError::Unreadable(FilesystemError {
            operation: Operation::ListDirectory,
            path: directory.to_path_buf(),
            reason,
        })
    };
    let mut files = Vec::new();
    let mut others = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let kind = entry.file_type().map_err(failed)?;
        if kind.is_file() {
            files.push(entry.path());
        } else {
            let other = if kind.is_symlink() {
                NotARegularFile::SymbolicLink
            } else if kind.is_dir() {
                NotARegularFile::Folder
            } else {
                NotARegularFile::Other
            };
            others.push((entry.path(), other));
        }
    }
    if !others.is_empty() {
        others.sort_by(|(one, _), (other, _)| one.cmp(other));
        return Err(FolderOfFilesError::HoldsMoreThanRegularFiles {
            folder: directory.to_path_buf(),
            others,
        });
    }
    files.sort();
    Ok(files)
}

pub fn regular_files_under(path: &Path) -> Result<Vec<PathBuf>, FilesystemError> {
    let failed = |path: &Path| {
        let path = path.to_path_buf();
        move |reason| FilesystemError {
            operation: Operation::ListDirectory,
            path,
            reason,
        }
    };
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let kind = std::fs::symlink_metadata(path)
        .map_err(failed(path))?
        .file_type();
    if kind.is_file() {
        files.push(path.to_path_buf());
    } else if kind.is_dir() {
        directories.push(path.to_path_buf());
    }
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).map_err(failed(&directory))? {
            let entry = entry.map_err(failed(&directory))?;
            let kind = entry.file_type().map_err(failed(&directory))?;
            if kind.is_file() {
                files.push(entry.path());
            } else if kind.is_dir() {
                directories.push(entry.path());
            }
        }
    }
    files.sort();
    Ok(files)
}

pub fn read_file(path: &Path) -> Result<Vec<u8>, FilesystemError> {
    std::fs::read(path).map_err(|reason| FilesystemError {
        operation: Operation::Read,
        path: path.to_path_buf(),
        reason,
    })
}

#[derive(Debug)]
pub enum BoundedReadError {
    Unreadable(FilesystemError),
    LargerThan { path: PathBuf, most_bytes: u64 },
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::LargerThan { path, most_bytes } => write!(
                formatter,
                "{} is larger than the {most_bytes} bytes it may hold",
                path.display()
            ),
        }
    }
}

impl std::error::Error for BoundedReadError {}

pub fn read_file_of_at_most(path: &Path, most_bytes: u64) -> Result<Vec<u8>, BoundedReadError> {
    let unreadable = |reason| {
        BoundedReadError::Unreadable(FilesystemError {
            operation: Operation::Read,
            path: path.to_path_buf(),
            reason,
        })
    };
    let file = File::open(path).map_err(unreadable)?;
    let mut contents = Vec::new();
    file.take(most_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(unreadable)?;
    if u64::try_from(contents.len()).map_or(true, |length| length > most_bytes) {
        return Err(BoundedReadError::LargerThan {
            path: path.to_path_buf(),
            most_bytes,
        });
    }
    Ok(contents)
}

pub fn read_regular_file_of_at_most(
    path: &Path,
    most_bytes: u64,
) -> Result<Vec<u8>, BoundedReadError> {
    let unreadable = |reason| {
        BoundedReadError::Unreadable(FilesystemError {
            operation: Operation::Read,
            path: path.to_path_buf(),
            reason,
        })
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(unreadable(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let mut contents = Vec::new();
    file.take(most_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(unreadable)?;
    if u64::try_from(contents.len()).map_or(true, |length| length > most_bytes) {
        return Err(BoundedReadError::LargerThan {
            path: path.to_path_buf(),
            most_bytes,
        });
    }
    Ok(contents)
}

const READABLE_AND_WRITABLE_BY_ALL_BEFORE_THE_UMASK: u32 = 0o666;
const READABLE_BY_ALL_AND_WRITABLE_BY_NONE: u32 = 0o444;

pub fn write_file_atomically(path: &Path, contents: &[u8]) -> Result<(), FilesystemError> {
    PreparedFile::to_write(path)?.publish(contents)
}

pub fn publish_read_only_file(path: &Path, contents: &[u8]) -> Result<(), FilesystemError> {
    PreparedFile::read_only(path)?.publish(contents)
}

pub fn make_file_read_only_by_all(path: &Path) -> Result<u64, FilesystemError> {
    use std::os::unix::fs::PermissionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(failed(Operation::Inspect, path))?;
    let metadata = file.metadata().map_err(failed(Operation::Inspect, path))?;
    if !metadata.is_file() {
        return Err(failed(Operation::Inspect, path)(io::Error::new(
            io::ErrorKind::InvalidData,
            "it is not a regular file",
        )));
    }
    file.set_permissions(std::fs::Permissions::from_mode(
        READABLE_BY_ALL_AND_WRITABLE_BY_NONE,
    ))
    .map_err(failed(Operation::SetPermissions, path))?;
    Ok(metadata.len())
}

pub fn replace_file(from: &Path, to: &Path) -> Result<(), FilesystemError> {
    refuse_unless_replaceable_by(Operation::Rename, to)?;
    std::fs::rename(from, to).map_err(failed(Operation::Rename, to))
}

pub fn refuse_unless_replaceable(path: &Path) -> Result<(), FilesystemError> {
    refuse_unless_replaceable_by(Operation::Write, path)
}

fn refuse_unless_replaceable_by(operation: Operation, path: &Path) -> Result<(), FilesystemError> {
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found.file_type(),
        Err(reason) if reason.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(reason) => return Err(failed(operation, path)(reason)),
    };
    if found.is_file() {
        return Ok(());
    }
    let why = if found.is_symlink() {
        "it is a symbolic link, so it is left as it is; name the file itself"
    } else {
        "it exists and is not a regular file, so it is left as it is"
    };
    Err(failed(operation, path)(io::Error::new(
        io::ErrorKind::InvalidInput,
        why,
    )))
}

pub struct PreparedFile {
    file: File,
    partial: PathBuf,
    path: PathBuf,
}

impl PreparedFile {
    pub fn to_write(path: &Path) -> Result<Self, FilesystemError> {
        Self::made(path, READABLE_AND_WRITABLE_BY_ALL_BEFORE_THE_UMASK)
    }

    pub fn read_only(path: &Path) -> Result<Self, FilesystemError> {
        Self::made(path, READABLE_BY_ALL_AND_WRITABLE_BY_NONE)
    }

    fn made(path: &Path, permissions: u32) -> Result<Self, FilesystemError> {
        refuse_unless_replaceable(path)?;
        let partial = partial_path(path);
        match std::fs::remove_file(&partial) {
            Err(reason) if reason.kind() != io::ErrorKind::NotFound => {
                return Err(failed(Operation::Write, &partial)(reason));
            }
            _ => {}
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(permissions)
            .open(&partial)
            .map_err(failed(Operation::Write, &partial))?;
        Ok(Self {
            file,
            partial,
            path: path.to_path_buf(),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn unfinished(&self) -> &Path {
        &self.partial
    }

    pub fn refuse_unless_still_replaceable(&self) -> Result<(), FilesystemError> {
        refuse_unless_replaceable_by(Operation::Rename, &self.path)
    }

    pub fn abandon(self) -> Result<(), FilesystemError> {
        std::fs::remove_file(&self.partial).map_err(failed(Operation::Remove, &self.partial))
    }

    pub fn publish(mut self, contents: &[u8]) -> Result<(), FilesystemError> {
        self.move_into_place(contents)?;
        self.sync_its_folder()
    }

    pub fn move_into_place(&mut self, contents: &[u8]) -> Result<(), FilesystemError> {
        self.file
            .write_all(contents)
            .map_err(failed(Operation::Write, &self.partial))?;
        self.file
            .sync_all()
            .map_err(failed(Operation::Sync, &self.partial))?;
        replace_file(&self.partial, &self.path)
    }

    pub fn sync_its_folder(&self) -> Result<(), FilesystemError> {
        let directory = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(failed(Operation::Sync, directory))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainFileName(String);

impl PlainFileName {
    pub fn new(name: &str) -> Result<Self, InvalidFileName> {
        let characters_allowed = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if name.is_empty() || name.starts_with('.') || !characters_allowed {
            return Err(InvalidFileName(name.to_owned()));
        }
        Ok(Self(name.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidFileName(String);

impl fmt::Display for InvalidFileName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} is not a plain file name (letters, digits, '-', '_' and '.', not starting with '.')",
            self.0
        )
    }
}

impl std::error::Error for InvalidFileName {}

static FILES_NAMED_WHEN_WRITTEN_CREATED: AtomicU64 = AtomicU64::new(0);

pub struct FileNamedWhenWritten {
    file: File,
    partial: PathBuf,
    named: bool,
}

impl FileNamedWhenWritten {
    pub fn create_in(directory: &Path) -> Result<Self, FilesystemError> {
        let created_before = FILES_NAMED_WHEN_WRITTEN_CREATED.fetch_add(1, Ordering::Relaxed);
        let partial = directory.join(format!(".partial-{}-{created_before}", std::process::id()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(READABLE_AND_WRITABLE_BY_ALL_BEFORE_THE_UMASK)
            .open(&partial)
            .map_err(failed(Operation::Write, &partial))?;
        Ok(Self {
            file,
            partial,
            named: false,
        })
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<(), FilesystemError> {
        self.file
            .write_all(bytes)
            .map_err(failed(Operation::Write, &self.partial))
    }

    pub fn name(mut self, file_name: &PlainFileName) -> Result<(), FilesystemError> {
        self.file
            .sync_all()
            .map_err(failed(Operation::Sync, &self.partial))?;
        let named = self.partial.with_file_name(&file_name.0);
        replace_file(&self.partial, &named)?;
        self.named = true;
        Ok(())
    }
}

impl Drop for FileNamedWhenWritten {
    fn drop(&mut self) {
        if !self.named {
            let _ = std::fs::remove_file(&self.partial);
        }
    }
}

fn partial_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".partial-{}", std::process::id()));
    path.with_file_name(name)
}

fn failed(operation: Operation, at: &Path) -> impl FnOnce(io::Error) -> FilesystemError {
    let path = at.to_path_buf();
    move |reason| FilesystemError {
        operation,
        path,
        reason,
    }
}
