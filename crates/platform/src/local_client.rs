use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::descriptor_passing;
use crate::effective_user::EffectiveUser;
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
                "the socket is answered by user {user}, not this user or the administrator"
            ),
        }
    }
}

impl std::error::Error for LocalClientError {}

pub struct LocalClient(UnixStream);

impl LocalClient {
    pub fn connect(path: &Path) -> Result<Self, LocalClientError> {
        note_a_socket_made();
        let stream = UnixStream::connect(path).map_err(LocalClientError::CannotConnect)?;
        let answered_by = peer_credentials::of_connected(stream.as_fd())
            .map_err(LocalClientError::CannotLearnWhoAnswered)?;
        if !EffectiveUser::of_this_process().trusts_files_owned_by(answered_by.uid) {
            return Err(LocalClientError::AnsweredByAnotherUser {
                user: answered_by.uid,
            });
        }
        Ok(Self(stream))
    }

    pub fn send_with_one_byte(&self, descriptors: &[BorrowedFd<'_>]) -> io::Result<()> {
        descriptor_passing::send_with_one_byte(self.0.as_fd(), descriptors)
    }
}
