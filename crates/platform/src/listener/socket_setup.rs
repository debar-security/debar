use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::Duration;

use super::socket_address::SocketAddress;

static ON: libc::c_int = 1;
const WAIT_WITHOUT_END: libc::c_int = -1;
const MICROSECONDS_PER_MILLISECOND: u128 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Waiting {
    Blocks,
    Never,
}

pub(super) fn new_stream_socket(family: libc::c_int, waiting: Waiting) -> io::Result<OwnedFd> {
    super::note_a_socket_made();
    let waiting_flag = match waiting {
        Waiting::Blocks => 0,
        Waiting::Never => libc::SOCK_NONBLOCK,
    };
    // SAFETY: socket reads no memory; it returns a new descriptor or -1.
    let made = unsafe {
        libc::socket(
            family,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | waiting_flag,
            0,
        )
    };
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

pub(super) fn connect_to(socket: BorrowedFd<'_>, address: &SocketAddress) -> io::Result<()> {
    let (raw, size) = address.as_raw();
    let length = socket_length(size)?;
    // SAFETY: connect reads `length` bytes from the address, which `address` holds whole for
    // the call, and the descriptor is borrowed open for the whole call.
    let outcome = unsafe { libc::connect(socket.as_raw_fd(), raw, length) };
    succeeded(outcome)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Readiness {
    Ready,
    TimedOut,
}

pub(super) fn wait_until(
    socket: BorrowedFd<'_>,
    events: libc::c_short,
    at_most: Option<Duration>,
) -> io::Result<Readiness> {
    let mut watched = libc::pollfd {
        fd: socket.as_raw_fd(),
        events,
        revents: 0,
    };
    let milliseconds = at_most.map_or(WAIT_WITHOUT_END, |wait| {
        let rounded_up = wait.as_micros().div_ceil(MICROSECONDS_PER_MILLISECOND);
        libc::c_int::try_from(rounded_up).unwrap_or(libc::c_int::MAX)
    });
    // SAFETY: poll reads and writes the one pollfd it is handed, which lives for the whole
    // call, and the descriptor in it is borrowed open for the call.
    let ready = unsafe { libc::poll(&raw mut watched, 1, milliseconds) };
    match ready {
        0 => Ok(Readiness::TimedOut),
        1.. => Ok(Readiness::Ready),
        _ => {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                Ok(Readiness::Ready)
            } else {
                Err(error)
            }
        }
    }
}

pub(super) fn send_without_waiting(socket: BorrowedFd<'_>, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: send reads at most `bytes.len()` bytes from `bytes`, alive for the call, and the
    // descriptor is borrowed open for it.
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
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
