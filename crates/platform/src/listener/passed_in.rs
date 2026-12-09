use std::ffi::OsStr;
use std::io;
use std::ops::Range;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicU8, Ordering};

use super::ListenerError;

pub(super) const LISTENING_PROCESS_VARIABLE: &str = "LISTEN_PID";
pub(super) const PASSED_COUNT_VARIABLE: &str = "LISTEN_FDS";
const FIRST_PASSED_DESCRIPTOR: libc::c_int = 3;
const MOST_PASSED_DESCRIPTORS: libc::c_int = 1024;

const NOTHING_YET: u8 = 0;
const PASSED_TAKEN: u8 = 1;
const SOCKET_MADE_FIRST: u8 = 2;
const PASSED_REFUSED: u8 = 3;

static FIRST_SOCKET_EVENT: AtomicU8 = AtomicU8::new(NOTHING_YET);

pub(crate) enum PassedDescriptors {
    Taken(Result<Vec<OwnedFd>, ListenerError>),
    AlreadyTaken,
    RefusedBefore,
    ASocketWasMadeFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MalformedVariable(pub(super) &'static str);

pub(super) fn passed_descriptor_numbers(
    listening_process: Option<&OsStr>,
    passed_count: Option<&OsStr>,
    this_process: u32,
) -> Result<Range<libc::c_int>, MalformedVariable> {
    let nothing_passed = FIRST_PASSED_DESCRIPTOR..FIRST_PASSED_DESCRIPTOR;
    let Some(listening_process) = listening_process else {
        return Ok(nothing_passed);
    };
    let listening_process: u32 =
        whole_number(listening_process).ok_or(MalformedVariable(LISTENING_PROCESS_VARIABLE))?;
    if listening_process != this_process {
        return Ok(nothing_passed);
    }
    let count: libc::c_int = passed_count
        .and_then(whole_number)
        .filter(|count| *count <= MOST_PASSED_DESCRIPTORS)
        .ok_or(MalformedVariable(PASSED_COUNT_VARIABLE))?;
    Ok(FIRST_PASSED_DESCRIPTOR..FIRST_PASSED_DESCRIPTOR.saturating_add(count))
}

fn whole_number<T: std::str::FromStr>(text: &OsStr) -> Option<T> {
    let text = text.to_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub(crate) fn note_a_socket_made() {
    let _ = FIRST_SOCKET_EVENT.compare_exchange(
        NOTHING_YET,
        SOCKET_MADE_FIRST,
        Ordering::SeqCst,
        Ordering::SeqCst,
    );
}

pub(super) fn note_refused() {
    let _ = FIRST_SOCKET_EVENT.compare_exchange(
        PASSED_TAKEN,
        PASSED_REFUSED,
        Ordering::SeqCst,
        Ordering::SeqCst,
    );
}

pub(super) fn take_every_passed(
    numbers: Range<libc::c_int>,
    is_a_listening_stream_socket: impl Fn(libc::c_int) -> bool,
) -> PassedDescriptors {
    match FIRST_SOCKET_EVENT.compare_exchange(
        NOTHING_YET,
        PASSED_TAKEN,
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        Ok(_) => {}
        Err(PASSED_TAKEN) => return PassedDescriptors::AlreadyTaken,
        Err(PASSED_REFUSED) => return PassedDescriptors::RefusedBefore,
        Err(_) => return PassedDescriptors::ASocketWasMadeFirst,
    }
    let (listening, refused): (Vec<libc::c_int>, Vec<libc::c_int>) =
        numbers.partition(|descriptor| is_a_listening_stream_socket(*descriptor));
    let mut taken = Vec::with_capacity(listening.len());
    for descriptor in listening {
        match take_listening(descriptor) {
            Ok(owned) => taken.push(owned),
            Err(error) => {
                return PassedDescriptors::Taken(Err(ListenerError::PassedNotTaken {
                    descriptor,
                    error,
                }));
            }
        }
    }
    PassedDescriptors::Taken(match refused.first() {
        None => Ok(taken),
        Some(&descriptor) => Err(ListenerError::PassedNotAListeningStreamSocket { descriptor }),
    })
}

fn take_listening(descriptor: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: F_SETFD reads no memory; it sets the close-on-exec flag of the descriptor,
    // which the caller found to be an open listening stream socket.
    let outcome = unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
    if outcome < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is a listening stream socket the service manager passed to this
    // process, as LISTEN_PID names it. Only the platform layer makes sockets (Constitution
    // §9), FIRST_SOCKET_EVENT lets the passed descriptors be taken only once and only before
    // the platform made a socket of its own, and a descriptor that is not a listening socket
    // is never taken, so no other owner holds it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

#[cfg(test)]
mod tests {
    use super::{MalformedVariable, passed_descriptor_numbers};
    use std::ffi::OsStr;

    const THIS_PROCESS: u32 = 4242;

    fn numbers(
        listening_process: Option<&str>,
        passed_count: Option<&str>,
    ) -> Result<std::ops::Range<libc::c_int>, MalformedVariable> {
        passed_descriptor_numbers(
            listening_process.map(OsStr::new),
            passed_count.map(OsStr::new),
            THIS_PROCESS,
        )
    }

    #[test]
    fn descriptors_passed_to_this_process_start_at_three() {
        assert_eq!(numbers(Some("4242"), Some("2")), Ok(3..5));
    }

    #[test]
    fn nothing_is_passed_without_a_listening_process_or_to_another() {
        assert_eq!(numbers(None, Some("2")), Ok(3..3));
        assert_eq!(numbers(Some("1"), Some("2")), Ok(3..3));
    }

    #[test]
    fn a_count_or_process_that_is_not_a_plain_number_is_malformed() {
        assert_eq!(
            numbers(Some("4242"), None),
            Err(MalformedVariable("LISTEN_FDS"))
        );
        assert_eq!(
            numbers(Some("4242"), Some("-1")),
            Err(MalformedVariable("LISTEN_FDS"))
        );
        assert_eq!(
            numbers(Some("4242"), Some("100000")),
            Err(MalformedVariable("LISTEN_FDS"))
        );
        assert_eq!(
            numbers(Some("+4242"), Some("1")),
            Err(MalformedVariable("LISTEN_PID"))
        );
    }
}
