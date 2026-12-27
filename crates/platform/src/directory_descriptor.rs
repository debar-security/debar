use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::directory_listing::DirectoryListing;
use crate::filesystem::FileIdentity;

const ONLY_THIS_USER_READS_AND_WRITES: libc::mode_t = 0o600;

#[cfg(not(miri))]
pub(crate) const NOT_WAITING_ON_A_PIPE: libc::c_int = libc::O_NONBLOCK;
#[cfg(miri)]
pub(crate) const NOT_WAITING_ON_A_PIPE: libc::c_int = 0;

#[cfg(not(miri))]
const NOT_WAITING_FOR_THE_FILESYSTEM: libc::c_int = libc::AT_STATX_DONT_SYNC;
#[cfg(miri)]
const NOT_WAITING_FOR_THE_FILESYSTEM: libc::c_int = 0;

pub(crate) struct DirectoryDescriptor {
    opened: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KindAndIdentity {
    kind: libc::mode_t,
    identity: FileIdentity,
}

impl KindAndIdentity {
    fn of(metadata: &Metadata) -> Self {
        Self {
            kind: metadata.mode() & libc::S_IFMT,
            identity: FileIdentity::of(metadata),
        }
    }

    pub(crate) const fn is_link(self) -> bool {
        self.kind == libc::S_IFLNK
    }

    pub(crate) const fn is_file(self) -> bool {
        self.kind == libc::S_IFREG
    }

    pub(crate) const fn is_directory(self) -> bool {
        self.kind == libc::S_IFDIR
    }

    pub(crate) const fn identity(self) -> FileIdentity {
        self.identity
    }
}

#[derive(Debug)]
pub(crate) enum PrivateFileFault {
    Failed(io::Error),
    StillLinked { links: u64 },
}

#[derive(Clone, Copy)]
pub(crate) enum ChildFile {
    Existing,
    CreatedHere,
}

impl DirectoryDescriptor {
    fn start(at: &Path) -> io::Result<Self> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(at)?;
        Ok(Self { opened })
    }

    pub(crate) fn is_a_link(&self, name: &OsStr) -> bool {
        self.child_identity(name)
            .is_ok_and(|found| found.file_type().is_symlink())
    }

    pub(crate) fn held(&self) -> &File {
        &self.opened
    }

    pub(crate) fn held_again(&self) -> io::Result<File> {
        self.opened.try_clone()
    }

    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        self.opened.metadata()
    }

    pub(crate) fn kind_and_identity_without_waiting_for_its_filesystem(
        &self,
    ) -> io::Result<KindAndIdentity> {
        const NEEDED: libc::c_uint = libc::STATX_TYPE | libc::STATX_INO;
        let mut known = MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: the descriptor is open for as long as self, the path is a
        // NUL-terminated constant the call only reads, and known is writable room
        // for the one statx the call writes.
        let outcome = unsafe {
            libc::statx(
                self.opened.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | NOT_WAITING_FOR_THE_FILESYSTEM,
                NEEDED,
                known.as_mut_ptr(),
            )
        };
        if outcome != 0 {
            let reason = io::Error::last_os_error();
            return match reason.raw_os_error() {
                Some(libc::ENOSYS | libc::EPERM) => self.kind_and_identity_answered(),
                _ => Err(reason),
            };
        }
        // SAFETY: known was zeroed before the call wrote to it, and a statx is only
        // integers, for which every byte pattern, zeroes included, is a value.
        let known = unsafe { known.assume_init() };
        if known.stx_mask & NEEDED != NEEDED {
            return self.kind_and_identity_answered();
        }
        Ok(KindAndIdentity {
            kind: libc::mode_t::from(known.stx_mode) & libc::S_IFMT,
            identity: FileIdentity::new(
                libc::makedev(known.stx_dev_major, known.stx_dev_minor),
                known.stx_ino,
            ),
        })
    }

    fn kind_and_identity_answered(&self) -> io::Result<KindAndIdentity> {
        self.metadata()
            .map(|metadata| KindAndIdentity::of(&metadata))
    }

    pub(crate) fn set_mode(&self, mode: libc::mode_t) -> io::Result<()> {
        let through_the_descriptor = format!("/proc/self/fd/{}", self.opened.as_raw_fd());
        std::fs::set_permissions(through_the_descriptor, Permissions::from_mode(mode))
    }

    pub(crate) fn open_child_place(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn pin_child(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_PATH | libc::O_NOFOLLOW)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn opened_for_reading(&self) -> io::Result<Self> {
        let opened = self.open_relative(c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn listing(&self) -> io::Result<DirectoryListing> {
        self.open_relative(c".", libc::O_RDONLY | libc::O_DIRECTORY)
            .map(DirectoryListing::of)
    }

    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        self.listing()?.collect()
    }

    pub(crate) fn first_names(&self, most: usize) -> io::Result<Vec<OsString>> {
        self.listing()?.take(most).collect()
    }

    pub(crate) fn pin(path: &Path) -> io::Result<Self> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        Ok(Self { opened })
    }

    pub(crate) fn pin_child_following(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_PATH)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn into_held(self) -> File {
        self.opened
    }

    pub(crate) fn open_child_directory(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn open_child_file(&self, name: &OsStr, how: ChildFile) -> io::Result<File> {
        let creation = match how {
            ChildFile::Existing => 0,
            ChildFile::CreatedHere => libc::O_CREAT | libc::O_EXCL,
        };
        self.open_at(name, libc::O_RDWR | libc::O_NOFOLLOW | creation)
            .map(File::from)
    }

    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::start(path)
    }

    pub(crate) fn open_private_file<E>(
        &self,
        fallback_name: impl FnOnce() -> Result<OsString, E>,
        failed: impl Fn(PrivateFileFault) -> E,
    ) -> Result<File, E> {
        match self.open_unnamed_file() {
            Ok(file) => Ok(file),
            Err(unsupported) if has_no_unnamed_files(&unsupported) => {
                self.open_unlinked_file(fallback_name, failed)
            }
            Err(reason) => Err(failed(PrivateFileFault::Failed(reason))),
        }
    }

    pub(crate) fn open_unlinked_file<E>(
        &self,
        fallback_name: impl FnOnce() -> Result<OsString, E>,
        failed: impl Fn(PrivateFileFault) -> E,
    ) -> Result<File, E> {
        let named = fallback_name()?;
        let file = self
            .open_child_file(&named, ChildFile::CreatedHere)
            .map_err(|reason| failed(PrivateFileFault::Failed(reason)))?;
        match self.remove_child(&named, false) {
            Ok(()) => {}
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
            Err(reason) => return Err(failed(PrivateFileFault::Failed(reason))),
        }
        without_links(file).map_err(failed)
    }

    fn open_unnamed_file(&self) -> io::Result<File> {
        self.open_relative(c".", libc::O_TMPFILE | libc::O_EXCL | libc::O_RDWR)
            .map(File::from)
    }

    pub(crate) fn make_child_directory(&self, name: &OsStr, mode: libc::mode_t) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: the descriptor is open for as long as self, and name is a
        // NUL-terminated string that outlives the call, which only reads it.
        let outcome = unsafe { libc::mkdirat(self.opened.as_raw_fd(), name.as_ptr(), mode) };
        if outcome == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn open_child_node(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(name, libc::O_PATH | libc::O_NOFOLLOW)
            .map(File::from)
    }

    pub(crate) fn through_proc(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.opened.as_raw_fd()))
    }

    pub(crate) fn reach_child(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(name, libc::O_PATH).map(File::from)
    }

    pub(crate) fn identity_of_child_reached(&self, name: &OsStr) -> io::Result<Metadata> {
        self.reach_child(name)?.metadata()
    }

    pub(crate) fn child_identity(&self, name: &OsStr) -> io::Result<Metadata> {
        File::from(self.open_at(name, libc::O_PATH | libc::O_NOFOLLOW)?).metadata()
    }

    pub(crate) fn remove_child(&self, name: &OsStr, is_a_directory: bool) -> io::Result<()> {
        let name = c_name(name)?;
        let flags = if is_a_directory {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // SAFETY: the descriptor is open for as long as self, and name is a
        // NUL-terminated string that outlives the call, which only reads it.
        let outcome = unsafe { libc::unlinkat(self.opened.as_raw_fd(), name.as_ptr(), flags) };
        if outcome == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn rename_child_without_replacing(
        &self,
        from: &OsStr,
        to: &OsStr,
    ) -> io::Result<()> {
        let from = c_name(from)?;
        let to = c_name(to)?;
        let directory = self.opened.as_raw_fd();
        // SAFETY: the descriptor is open for as long as self, and both names are
        // NUL-terminated strings that outlive the call, which only reads them.
        let outcome = unsafe {
            libc::renameat2(
                directory,
                from.as_ptr(),
                directory,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if outcome == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn open_at(&self, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
        self.open_relative(&c_name(name)?, flags)
    }

    fn open_relative(&self, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: the descriptor is open for as long as self, and name is a
        // NUL-terminated string that outlives the call, which only reads it.
        let opened = unsafe {
            libc::openat(
                self.opened.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                libc::c_uint::from(ONLY_THIS_USER_READS_AND_WRITES),
            )
        };
        if opened < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor that nothing else owns, so the
        // OwnedFd made here is its only owner and closes it once.
        Ok(unsafe { OwnedFd::from_raw_fd(opened) })
    }
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    let reaches_elsewhere = matches!(name.as_bytes(), b"" | b"." | b"..");
    if reaches_elsewhere || name.as_bytes().contains(&b'/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn without_links(file: File) -> Result<File, PrivateFileFault> {
    let links = file.metadata().map_err(PrivateFileFault::Failed)?.nlink();
    if links == 0 {
        Ok(file)
    } else {
        Err(PrivateFileFault::StillLinked { links })
    }
}

fn has_no_unnamed_files(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL)
    )
}

pub(crate) fn reopened_for_reading(reached: &File) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | NOT_WAITING_ON_A_PIPE)
        .open(path_of_the_open(reached))
}

pub(crate) fn path_of_the_open(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_inside_the_directory_is_reached() {
        let directory = DirectoryDescriptor {
            opened: OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open("/")
                .unwrap(),
        };
        for elsewhere in ["", ".", "..", "a/b", "/etc", "../a"] {
            let name = OsStr::new(elsewhere);
            for outcome in [
                directory.open_child_directory(name).map(drop),
                directory
                    .open_child_file(name, ChildFile::Existing)
                    .map(drop),
                directory.remove_child(name, true),
                directory.make_child_directory(name, 0o700),
                directory.child_identity(name).map(drop),
                directory.open_child_place(name).map(drop),
                directory.rename_child_without_replacing(name, OsStr::new("x")),
                directory.rename_child_without_replacing(OsStr::new("x"), name),
            ] {
                assert_eq!(
                    outcome.map_err(|error| error.kind()),
                    Err(io::ErrorKind::InvalidInput),
                    "{elsewhere:?}"
                );
            }
        }
    }

    #[test]
    fn what_is_known_without_waiting_is_what_the_filesystem_answers() {
        let scratch = std::env::temp_dir().join(format!(
            "debar-known-without-waiting-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(scratch.join("file"), b"contents").unwrap();
        std::os::unix::fs::symlink("file", scratch.join("link")).unwrap();
        let mut pinned = vec![DirectoryDescriptor {
            opened: File::open(&scratch).unwrap(),
        }];
        if cfg!(not(miri)) {
            for name in ["file", "link"] {
                pinned.push(pinned[0].pin_child(OsStr::new(name)).unwrap());
            }
            for elsewhere in [
                "/",
                "/dev",
                "/dev/null",
                "/dev/shm",
                "/proc",
                "/proc/self/stat",
            ] {
                pinned.push(DirectoryDescriptor::pin(Path::new(elsewhere)).unwrap());
            }
        }

        for entry in &pinned {
            let known = entry
                .kind_and_identity_without_waiting_for_its_filesystem()
                .unwrap();
            let answered = entry.metadata().unwrap();
            assert_eq!(known, KindAndIdentity::of(&answered), "{answered:?}");
            assert_eq!(known.is_link(), answered.is_symlink());
            assert_eq!(known.is_file(), answered.is_file());
            assert_eq!(known.is_directory(), answered.is_dir());
        }
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not report a file's link count")]
    fn a_private_file_that_still_has_a_name_is_refused() {
        let directory =
            std::env::temp_dir().join(format!("debar-still-linked-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let named = File::create(directory.join("still-named")).unwrap();

        let refused = without_links(named);
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(
            matches!(refused, Err(PrivateFileFault::StillLinked { links: 1 })),
            "{refused:?}"
        );
    }
}
