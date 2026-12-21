use std::ffi::{CStr, OsString};
use std::io;
use std::os::fd::{FromRawFd as _, IntoRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::ptr::NonNull;

pub(crate) struct DirectoryListing {
    open: Option<OpenStream>,
}

struct OpenStream(NonNull<libc::DIR>);

// SAFETY: the stream is owned by this value alone, and the C library lets a
// directory stream be read and closed from a thread other than the one that
// opened it; Sync is not claimed, so it is never used from two threads at once.
unsafe impl Send for OpenStream {}

impl DirectoryListing {
    pub(crate) fn of(opened_for_reading: OwnedFd) -> io::Result<Self> {
        let descriptor = opened_for_reading.into_raw_fd();
        // SAFETY: descriptor is an open directory descriptor this function owns;
        // on success the stream takes it over, and on failure it stays ours.
        let stream = unsafe { libc::fdopendir(descriptor) };
        if let Some(stream) = NonNull::new(stream) {
            return Ok(Self {
                open: Some(OpenStream(stream)),
            });
        }
        let reason = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the descriptor is still open and
        // owned by nothing else; this OwnedFd closes it once.
        drop(unsafe { OwnedFd::from_raw_fd(descriptor) });
        Err(reason)
    }

    pub(crate) fn next_name(&mut self) -> Option<io::Result<OsString>> {
        let read = self.open.as_mut()?.next_name();
        if !matches!(read, Some(Ok(_))) {
            self.open = None;
        }
        read
    }
}

impl OpenStream {
    fn next_name(&mut self) -> Option<io::Result<OsString>> {
        loop {
            // SAFETY: __errno_location only returns where this thread's errno lives.
            let errno = unsafe { libc::__errno_location() };
            // SAFETY: errno is this thread's own, valid to write for its whole life.
            unsafe { *errno = 0 };
            // SAFETY: the stream is open for as long as self and used by no one else.
            let entry = unsafe { libc::readdir(self.0.as_ptr()) };
            let Some(entry) = NonNull::new(entry) else {
                let reason = io::Error::last_os_error();
                return match reason.raw_os_error() {
                    Some(0) | None => None,
                    Some(_) => Some(Err(reason)),
                };
            };
            // SAFETY: readdir returned an entry that stays valid until the next
            // call on this stream; only the address of its name is taken.
            let name_at = unsafe { std::ptr::addr_of!((*entry.as_ptr()).d_name) };
            // SAFETY: the entry's d_name is a NUL-terminated name inside the
            // entry, valid until the next call on this stream, which comes
            // only after the name is copied out below.
            let name = unsafe { CStr::from_ptr(name_at.cast()) };
            let name = std::ffi::OsStr::from_bytes(name.to_bytes());
            if name != "." && name != ".." {
                return Some(Ok(name.to_os_string()));
            }
        }
    }
}

impl Iterator for DirectoryListing {
    type Item = io::Result<OsString>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_name()
    }
}

impl std::iter::FusedIterator for DirectoryListing {}

impl Drop for OpenStream {
    fn drop(&mut self) {
        // SAFETY: the stream was opened by fdopendir, is closed only here, once,
        // and nothing uses it after.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt as _;

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not list directories through a descriptor")]
    fn every_name_but_the_directory_and_its_parent_is_listed_once() {
        let directory = std::env::temp_dir().join(format!("debar-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("inner")).unwrap();
        for index in 0..300 {
            std::fs::write(directory.join(format!("file-{index}")), b"").unwrap();
        }
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(&directory)
            .unwrap();

        let mut names: Vec<OsString> = DirectoryListing::of(OwnedFd::from(opened))
            .unwrap()
            .collect::<io::Result<_>>()
            .unwrap();
        std::fs::remove_dir_all(&directory).unwrap();

        names.sort();
        let mut expected: Vec<OsString> = (0..300)
            .map(|index| OsString::from(format!("file-{index}")))
            .chain([OsString::from("inner")])
            .collect();
        expected.sort();
        assert_eq!(names, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not list directories through a descriptor")]
    fn a_descriptor_that_is_not_a_directory_is_refused() {
        let file = std::env::temp_dir().join(format!("debar-listing-file-{}", std::process::id()));
        std::fs::write(&file, b"").unwrap();
        let opened = std::fs::File::open(&file).unwrap();

        let refused = DirectoryListing::of(OwnedFd::from(opened)).map(drop);
        std::fs::remove_file(&file).unwrap();

        assert_eq!(
            refused.map_err(|error| error.raw_os_error()),
            Err(Some(libc::ENOTDIR))
        );
    }
}
