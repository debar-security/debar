use std::fmt;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{FilesystemError, Operation, failed};
use crate::effective_user::{EffectiveUser, RefusedOwner, UserShown};

const READABLE_OR_WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o066;

#[derive(Debug)]
pub enum PrivateFileRefused {
    Unreadable(FilesystemError),
    NotAFile { path: PathBuf },
    OwnedByAnotherUser { path: PathBuf, owner: u32 },
    OpenToOthers { path: PathBuf, mode: u32 },
    MoreThanOneName { path: PathBuf, links: u64 },
    LargerThan { path: PathBuf, most_bytes: u64 },
}

impl fmt::Display for PrivateFileRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::NotAFile { path } => {
                write!(formatter, "{} is not a regular file", path.display())
            }
            Self::OwnedByAnotherUser { path, owner } => write!(
                formatter,
                "{} is owned by {}, not by this user",
                path.display(),
                RefusedOwner(*owner)
            ),
            Self::OpenToOthers { path, mode } => write!(
                formatter,
                "{} has permissions {mode:o}, so other users could read or write it",
                path.display()
            ),
            Self::MoreThanOneName { path, links } => write!(
                formatter,
                "{} has {links} names, so it may be another file linked here",
                path.display()
            ),
            Self::LargerThan { path, most_bytes } => write!(
                formatter,
                "{} is larger than the {most_bytes} bytes it may hold",
                path.display()
            ),
        }
    }
}

impl std::error::Error for PrivateFileRefused {}

pub fn read_private_file(
    path: &Path,
    most_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, PrivateFileRefused> {
    let unreadable =
        |operation| move |reason| PrivateFileRefused::Unreadable(failed(operation, path)(reason));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(unreadable(Operation::Read))?;
    let metadata = file.metadata().map_err(unreadable(Operation::Inspect))?;
    if !metadata.is_file() {
        return Err(PrivateFileRefused::NotAFile {
            path: path.to_path_buf(),
        });
    }
    let owner = UserShown::owning(&file).map_err(unreadable(Operation::Inspect))?;
    if !EffectiveUser::of_this_process().is(owner) {
        return Err(PrivateFileRefused::OwnedByAnotherUser {
            path: path.to_path_buf(),
            owner: owner.number(),
        });
    }
    if metadata.nlink() != 1 {
        return Err(PrivateFileRefused::MoreThanOneName {
            path: path.to_path_buf(),
            links: metadata.nlink(),
        });
    }
    let mode = metadata.mode() & 0o7777;
    if mode & READABLE_OR_WRITABLE_BY_GROUP_OR_OTHERS != 0 {
        return Err(PrivateFileRefused::OpenToOthers {
            path: path.to_path_buf(),
            mode,
        });
    }
    let mut contents = Zeroizing::new(Vec::new());
    file.take(most_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(unreadable(Operation::Read))?;
    if u64::try_from(contents.len()).map_or(true, |length| length > most_bytes) {
        return Err(PrivateFileRefused::LargerThan {
            path: path.to_path_buf(),
            most_bytes,
        });
    }
    Ok(contents)
}
