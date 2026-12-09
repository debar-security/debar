use std::ffi::OsStr;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const LISTENING_PROCESS_VARIABLE: &str = "LISTEN_PID";
pub(super) const PASSED_COUNT_VARIABLE: &str = "LISTEN_FDS";
const FIRST_PASSED_DESCRIPTOR: libc::c_int = 3;
const MOST_PASSED_DESCRIPTORS: libc::c_int = 1024;

static PASSED_DESCRIPTORS_TAKEN: AtomicBool = AtomicBool::new(false);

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

pub(super) fn first_time_taken() -> bool {
    !PASSED_DESCRIPTORS_TAKEN.swap(true, Ordering::SeqCst)
}

pub(super) fn take_passed(descriptor: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: the service manager passed this descriptor to this process, as LISTEN_PID
    // names it, and first_time_taken lets the passed descriptors be taken only once, so no
    // other owner holds it.
    let owned = unsafe { OwnedFd::from_raw_fd(descriptor) };
    // SAFETY: F_SETFD reads no memory; it sets the close-on-start flag of an open
    // descriptor this process owns.
    let outcome = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    if outcome < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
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
