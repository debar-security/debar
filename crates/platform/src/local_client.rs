use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::descriptor_passing;
use crate::directory_descriptor::DirectoryDescriptor;
use crate::directory_trust::only_this_user_makes_names_in;
use crate::effective_user::{EffectiveUser, RefusedOwner, UserShown};
use crate::listener::note_a_socket_made;
use crate::listener::peer_credentials;

#[derive(Debug)]
pub enum LocalClientError {
    CannotConnect(io::Error),
    CannotLearnWhoAnswered(io::Error),
    AnsweredByAnotherUser { user: u32 },
}

impl fmt::Display for LocalClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CannotConnect(error) => write!(formatter, "cannot connect: {error}"),
            Self::CannotLearnWhoAnswered(error) => {
                write!(formatter, "cannot learn who answered: {error}")
            }
            Self::AnsweredByAnotherUser { user } => write!(
                formatter,
                "the socket is answered by {}, not this user or the administrator",
                RefusedOwner(*user)
            ),
        }
    }
}

impl std::error::Error for LocalClientError {}

pub struct LocalClient(UnixStream);

impl LocalClient {
    pub fn connect(path: &Path) -> Result<Self, LocalClientError> {
        note_a_socket_made();
        let (folder, name) = folder_and_name_of(path).map_err(LocalClientError::CannotConnect)?;
        let stream = UnixStream::connect(folder.through_proc().join(name))
            .map_err(LocalClientError::CannotConnect)?;
        let answered_by = peer_credentials::of_connected(stream.as_fd())
            .map(|credentials| UserShown::answering(&credentials))
            .map_err(LocalClientError::CannotLearnWhoAnswered)?;
        let this_user = EffectiveUser::of_this_process();
        let trusted = this_user.trusts_files_owned_by(answered_by)
            || (this_user.looks_like(answered_by)
                && only_this_user_makes_names_in(&folder)
                    .map_err(LocalClientError::CannotLearnWhoAnswered)?);
        if !trusted {
            return Err(LocalClientError::AnsweredByAnotherUser {
                user: answered_by.number(),
            });
        }
        Ok(Self(stream))
    }

    pub fn send_with_one_byte(&self, descriptors: &[BorrowedFd<'_>]) -> io::Result<()> {
        descriptor_passing::send_with_one_byte(self.0.as_fd(), descriptors)
    }
}

fn folder_and_name_of(path: &Path) -> io::Result<(DirectoryDescriptor, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let folder = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((DirectoryDescriptor::open(folder)?, name))
}
