use std::fmt;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use super::folders::WRITABLE_BY_GROUP_OR_OTHERS;
use super::{BoundedReadError, FilesystemError, Operation, contents_of_at_most, failed};
use crate::directory_descriptor::NOT_WAITING_ON_A_PIPE;
use crate::effective_user::EffectiveUser;

const PERMISSION_BITS: u32 = 0o7777;

#[derive(Debug)]
pub enum FileNotTrusted {
    Unread(BoundedReadError),
    NotARegularFile { path: PathBuf },
    OwnedByAnotherUser { path: PathBuf, owner: u32 },
    WritableByOthers { path: PathBuf, mode: u32 },
}

impl fmt::Display for FileNotTrusted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unread(error) => write!(formatter, "{error}"),
            Self::NotARegularFile { path } => {
                write!(formatter, "{} is not a regular file", path.display())
            }
            Self::OwnedByAnotherUser { path, owner } => write!(
                formatter,
                "{} is owned by user {owner}, who could change it; only a file owned by this user or the administrator is read, so give it to one of them with chown",
                path.display()
            ),
            Self::WritableByOthers { path, mode } => write!(
                formatter,
                "{} has permissions {mode:o}, so users other than its owner could change it; only a file its owner alone may write is read, so take the others' permission away with chmod go-w",
                path.display()
            ),
        }
    }
}

impl std::error::Error for FileNotTrusted {}

pub fn read_file_no_other_user_may_write(
    path: &Path,
    most_bytes: u64,
) -> Result<Vec<u8>, FileNotTrusted> {
    let unread =
        |error: FilesystemError| FileNotTrusted::Unread(BoundedReadError::Unreadable(error));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | NOT_WAITING_ON_A_PIPE)
        .open(path)
        .map_err(|reason| unread(failed(Operation::Read, path)(reason)))?;
    let metadata = file
        .metadata()
        .map_err(|reason| unread(failed(Operation::Inspect, path)(reason)))?;
    if !metadata.is_file() {
        return Err(FileNotTrusted::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    if !EffectiveUser::of_this_process().trusts_files_owned_by(metadata.uid()) {
        return Err(FileNotTrusted::OwnedByAnotherUser {
            path: path.to_path_buf(),
            owner: metadata.uid(),
        });
    }
    let mode = metadata.mode() & PERMISSION_BITS;
    if mode & WRITABLE_BY_GROUP_OR_OTHERS != 0 {
        return Err(FileNotTrusted::WritableByOthers {
            path: path.to_path_buf(),
            mode,
        });
    }
    contents_of_at_most(file, path, most_bytes).map_err(FileNotTrusted::Unread)
}
