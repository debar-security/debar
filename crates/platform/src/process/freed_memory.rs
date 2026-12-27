use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use crate::threads::ThreadCount;

const PAGES_HELD: &str = "/proc/self/statm";
const LONGEST_PAGES_HELD: usize = 256;
const MOST_AN_ARENA_KEEPS_AT_ITS_TOP: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct FreedMemory {
    most_private_bytes: u64,
    pages_held: Option<File>,
    bytes_in_a_page: u64,
}

impl FreedMemory {
    pub fn kept_within(
        most_kept: u64,
        ready_process: u64,
        scan_threads: ThreadCount,
    ) -> io::Result<Self> {
        let threads = u64::try_from(scan_threads.get()).unwrap_or(u64::MAX);
        let share = most_kept.checked_div(threads).unwrap_or(0);
        if share < MOST_AN_ARENA_KEEPS_AT_ITS_TOP {
            allocator::keep_at_most_at_an_arenas_top(share)?;
        }
        Ok(Self {
            most_private_bytes: ready_process.saturating_add(most_kept),
            pages_held: File::open(PAGES_HELD).ok(),
            bytes_in_a_page: allocator::bytes_in_a_page(),
        })
    }

    pub fn give_back_what_is_kept_past_the_bound(&self) {
        let within = self
            .private_bytes()
            .is_some_and(|private| private <= self.most_private_bytes);
        if !within {
            allocator::give_back_every_free_page();
        }
    }

    fn private_bytes(&self) -> Option<u64> {
        let mut text = [0; LONGEST_PAGES_HELD];
        let length = self.pages_held.as_ref()?.read_at(&mut text, 0).ok()?;
        private_pages(text.get(..length)?)?.checked_mul(self.bytes_in_a_page)
    }
}

fn private_pages(pages_held: &[u8]) -> Option<u64> {
    let mut counts = std::str::from_utf8(pages_held)
        .ok()?
        .split_ascii_whitespace()
        .skip(1)
        .map(str::parse::<u64>);
    let resident = counts.next()?.ok()?;
    let shared = counts.next()?.ok()?;
    resident.checked_sub(shared)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod allocator {
    use std::io;

    const THREADS_OF_THIS_PROCESS: &str = "/proc/self/task";
    const LARGEST_MAPPING_THRESHOLD: u64 = 32 * 1024 * 1024;
    const TRIMMED_TO_THE_LAST_PAGE: usize = 0;
    const REFUSED: libc::c_int = 0;

    pub(super) fn keep_at_most_at_an_arenas_top(bytes: u64) -> io::Result<()> {
        let threads = std::fs::read_dir(THREADS_OF_THIS_PROCESS)?.count();
        if threads != 1 {
            return Err(io::Error::other(format!(
                "the allocator's thresholds are set before a second thread starts, and {threads} run"
            )));
        }
        set(libc::M_MMAP_THRESHOLD, bytes.min(LARGEST_MAPPING_THRESHOLD))?;
        set(libc::M_TRIM_THRESHOLD, bytes)
    }

    fn set(parameter: libc::c_int, bytes: u64) -> io::Result<()> {
        let bytes = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
        // SAFETY: mallopt takes two integers and no pointer. It writes the allocator's own
        // parameters, which other threads would read without a lock; this module's one
        // caller of `set` has just seen that this process has no other thread.
        let taken = unsafe { libc::mallopt(parameter, bytes) };
        if taken == REFUSED {
            Err(io::Error::other(format!(
                "the allocator refused {bytes} bytes as the value of its parameter {parameter}"
            )))
        } else {
            Ok(())
        }
    }

    pub(super) fn give_back_every_free_page() {
        // SAFETY: malloc_trim takes one integer, may be called from any thread at any time,
        // and gives back only pages of memory already freed, each arena under its own lock.
        let _whether_any_was_given_back = unsafe { libc::malloc_trim(TRIMMED_TO_THE_LAST_PAGE) };
    }

    pub(super) fn bytes_in_a_page() -> u64 {
        // SAFETY: sysconf takes one integer and only reads what the system says of itself.
        let bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod allocator {
    use std::io;

    pub(super) fn keep_at_most_at_an_arenas_top(_bytes: u64) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn give_back_every_free_page() {}

    pub(super) fn bytes_in_a_page() -> u64 {
        u64::MAX
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::private_pages;

    #[test]
    fn private_pages_are_the_resident_ones_no_file_or_other_process_shares() {
        assert_eq!(private_pages(b"900 500 120 3 0 700 0\n"), Some(380));
    }

    #[test]
    fn pages_that_cannot_be_read_are_not_taken_for_none() {
        for unreadable in [
            &b""[..],
            b"900",
            b"900 500",
            b"900 x 1",
            b"900 5 6",
            b"\xff",
        ] {
            assert_eq!(private_pages(unreadable), None, "{unreadable:?}");
        }
    }
}
