use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use super::socket_address::SocketAddress;

static ON: libc::c_int = 1;

pub(super) fn new_stream_socket(family: libc::c_int) -> io::Result<OwnedFd> {
    super::note_a_socket_made();
    // SAFETY: socket reads no memory; it returns a new descriptor or -1.
    let made = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if made < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket just made this descriptor for this process, and nothing else holds it.
    Ok(unsafe { OwnedFd::from_raw_fd(made) })
}

pub(super) fn turn_on(
    socket: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
) -> io::Result<()> {
    let length = socket_length(size_of::<libc::c_int>())?;
    // SAFETY: setsockopt reads `length` bytes from `ON`, a static c_int, and the descriptor is
    // borrowed open for the whole call.
    let outcome = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const ON).cast(),
            length,
        )
    };
    succeeded(outcome)
}

pub(super) fn whole_number_option(
    descriptor: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = socket_length(size_of::<libc::c_int>())?;
    // SAFETY: getsockopt writes at most `length` bytes into `value` and the length into
    // `length`, both alive for the call; a descriptor number that is not an open socket
    // only makes it fail.
    let outcome = unsafe {
        libc::getsockopt(
            descriptor,
            level,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    succeeded(outcome)?;
    Ok(value)
}

pub(super) fn bind_to(socket: BorrowedFd<'_>, address: &SocketAddress) -> io::Result<()> {
    let (raw, size) = address.as_raw();
    let length = socket_length(size)?;
    // SAFETY: bind reads `length` bytes from the address, which `address` holds whole for
    // the call, and the descriptor is borrowed open for the whole call.
    let outcome = unsafe { libc::bind(socket.as_raw_fd(), raw, length) };
    succeeded(outcome)
}

pub(super) fn start_listening(socket: BorrowedFd<'_>, backlog: libc::c_int) -> io::Result<()> {
    // SAFETY: listen reads no memory, and the descriptor is borrowed open for the call.
    let outcome = unsafe { libc::listen(socket.as_raw_fd(), backlog) };
    succeeded(outcome)
}

fn socket_length(size: usize) -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(size).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn succeeded(outcome: libc::c_int) -> io::Result<()> {
    if outcome == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
