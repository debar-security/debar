use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::iter::FusedIterator;
use std::ops::Range;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

const RECORDS_BUFFER_BYTES: usize = 32 * 1024;
const RECORD_LENGTH_AT: Range<usize> = 16..18;
const NAME_AT: usize = 19;

pub(crate) struct DirectoryListing {
    reading: Option<RecordReader>,
}

struct RecordReader {
    directory: OwnedFd,
    records: Box<[u8]>,
    unread: Range<usize>,
}

impl DirectoryListing {
    pub(crate) fn of(opened_for_reading: OwnedFd) -> Self {
        Self {
            reading: Some(RecordReader {
                directory: opened_for_reading,
                records: vec![0; RECORDS_BUFFER_BYTES].into_boxed_slice(),
                unread: 0..0,
            }),
        }
    }
}

impl Iterator for DirectoryListing {
    type Item = io::Result<OsString>;

    fn next(&mut self) -> Option<Self::Item> {
        let read = self.reading.as_mut()?.next_name().transpose();
        if !matches!(read, Some(Ok(_))) {
            self.reading = None;
        }
        read
    }
}

impl FusedIterator for DirectoryListing {}

impl RecordReader {
    fn next_name(&mut self) -> io::Result<Option<OsString>> {
        loop {
            if self.unread.is_empty() {
                let filled = self.fill()?;
                if filled == 0 {
                    return Ok(None);
                }
                self.unread = 0..filled;
            }
            let (name, record_length) = self
                .records
                .get(self.unread.clone())
                .and_then(first_record)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            self.unread.start = self.unread.start.saturating_add(record_length);
            if name != "." && name != ".." {
                return Ok(Some(name.to_os_string()));
            }
        }
    }

    fn fill(&mut self) -> io::Result<usize> {
        // SAFETY: getdents64 writes at most the length passed, and that is the
        // length of the buffer passed with it, which self owns and borrows
        // mutably for the whole call; every byte it may write is a plain u8.
        let filled = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                self.directory.as_raw_fd(),
                self.records.as_mut_ptr(),
                self.records.len(),
            )
        };
        usize::try_from(filled).or_else(|_| {
            let reason = io::Error::last_os_error();
            if reason.raw_os_error() == Some(libc::ENOENT) {
                Ok(0)
            } else {
                Err(reason)
            }
        })
    }
}

fn first_record(unread: &[u8]) -> Option<(&OsStr, usize)> {
    let length = unread.get(RECORD_LENGTH_AT)?.try_into().ok()?;
    let length = usize::from(u16::from_ne_bytes(length));
    let name = unread.get(..length)?.get(NAME_AT..)?;
    let name = CStr::from_bytes_until_nul(name).ok()?;
    Some((OsStr::from_bytes(name.to_bytes()), length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("debar-listing-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn listing_of(path: &std::path::Path) -> DirectoryListing {
        DirectoryListing::of(OwnedFd::from(File::open(path).unwrap()))
    }

    fn record(name: &[u8]) -> Vec<u8> {
        let length = u16::try_from(name.len().checked_add(NAME_AT + 1).unwrap()).unwrap();
        let mut record = vec![0; 16];
        record.extend(length.to_ne_bytes());
        record.push(0);
        record.extend(name);
        record.push(0);
        record
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not run getdents64")]
    fn every_name_but_the_directory_and_its_parent_is_listed_once_across_buffers() {
        let directory = scratch("many");
        let mut expected: Vec<OsString> = (0..1000)
            .map(|index| OsString::from(format!("{index:0>200}")))
            .collect();
        expected.push(OsStr::from_bytes(b"not-\xff-utf-8").to_os_string());
        for name in &expected {
            std::fs::write(directory.join(name), b"").unwrap();
        }

        let mut names: Vec<OsString> = listing_of(&directory).collect::<io::Result<_>>().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();

        names.sort();
        expected.sort();
        assert!(expected.len().saturating_mul(200) > RECORDS_BUFFER_BYTES);
        assert_eq!(names, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not run getdents64")]
    fn a_listing_whose_reads_keep_failing_ends_after_its_first_error() {
        let directory = scratch("failing");
        let file = directory.join("file");
        std::fs::write(&file, b"").unwrap();
        let mut listing = listing_of(&file);
        std::fs::remove_dir_all(&directory).unwrap();

        let first = listing.next().unwrap().unwrap_err();

        assert_eq!(first.raw_os_error(), Some(libc::ENOTDIR));
        assert!(listing.next().is_none());
        assert!(listing.next().is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not run getdents64")]
    fn a_directory_removed_while_it_is_listed_ends_the_listing() {
        let directory = scratch("removed");
        let mut listing = listing_of(&directory);
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(listing.next().is_none());
    }

    #[test]
    fn a_record_is_read_only_within_its_own_length() {
        let mut records = record(b"first");
        let first_length = records.len();
        records.extend(record(b"second"));

        assert_eq!(
            first_record(&records),
            Some((OsStr::new("first"), first_length))
        );
        assert_eq!(
            first_record(records.get(first_length..).unwrap()).map(|(name, _)| name),
            Some(OsStr::new("second"))
        );
    }

    #[test]
    fn a_record_cut_short_empty_or_without_an_end_to_its_name_is_refused() {
        let whole = record(b"name");
        for cut in 0..whole.len() {
            assert_eq!(first_record(whole.get(..cut).unwrap()), None, "{cut}");
        }
        let mut empty = whole.clone();
        empty
            .get_mut(RECORD_LENGTH_AT)
            .unwrap()
            .copy_from_slice(&0_u16.to_ne_bytes());
        assert_eq!(first_record(&empty), None);
        let mut endless = whole;
        *endless.last_mut().unwrap() = b'!';
        assert_eq!(first_record(&endless), None);
    }
}
