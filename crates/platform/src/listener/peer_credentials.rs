use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd as _, BorrowedFd};

pub(crate) fn of_connected(socket: BorrowedFd<'_>) -> io::Result<libc::ucred> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = libc::socklen_t::try_from(size_of::<libc::ucred>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: getsockopt writes at most `length` bytes into `credentials` and the length
    // into `length`, both alive for the call, and the descriptor is borrowed open for it.
    let outcome = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    if outcome == 0 {
        Ok(credentials)
    } else {
        Err(io::Error::last_os_error())
    }
}
