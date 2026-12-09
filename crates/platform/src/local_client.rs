use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::descriptor_passing;

pub struct LocalClient(UnixStream);

impl LocalClient {
    pub fn connect(path: &Path) -> io::Result<Self> {
        UnixStream::connect(path).map(Self)
    }

    pub fn send_with_one_byte(&self, descriptors: &[BorrowedFd<'_>]) -> io::Result<()> {
        descriptor_passing::send_with_one_byte(self.0.as_fd(), descriptors)
    }
}
