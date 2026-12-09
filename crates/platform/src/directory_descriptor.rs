use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const ONLY_THIS_USER_READS_AND_WRITES: libc::mode_t = 0o600;

#[cfg(not(miri))]
pub(crate) const NOT_WAITING_ON_A_PIPE: libc::c_int = libc::O_NONBLOCK;
#[cfg(miri)]
pub(crate) const NOT_WAITING_ON_A_PIPE: libc::c_int = 0;

pub(crate) struct DirectoryDescriptor {
    opened: File,
}

#[derive(Debug)]
pub(crate) enum NotOpenedWithoutLinks {
    ALinkInItsPath(PathBuf),
    AParentStepInItsPath,
    Failed(io::Error),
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
    pub(crate) fn open_without_links(path: &Path) -> Result<Self, NotOpenedWithoutLinks> {
        let mut reached = PathBuf::new();
        let mut directory = Self::start(Path::new(".")).map_err(NotOpenedWithoutLinks::Failed)?;
        for component in path.components() {
            match component {
                Component::RootDir | Component::Prefix(_) => {
                    directory =
                        Self::start(Path::new("/")).map_err(NotOpenedWithoutLinks::Failed)?;
                    reached.push(component);
                }
                Component::CurDir => {}
                Component::ParentDir => return Err(NotOpenedWithoutLinks::AParentStepInItsPath),
                Component::Normal(name) => {
                    reached.push(name);
                    directory = match directory.open_child_place(name) {
                        Ok(child) => child,
                        Err(_) if directory.is_a_link(name) => {
                            return Err(NotOpenedWithoutLinks::ALinkInItsPath(reached));
                        }
                        Err(reason) => return Err(NotOpenedWithoutLinks::Failed(reason)),
                    };
                }
            }
        }
        directory
            .opened_for_reading()
            .map_err(NotOpenedWithoutLinks::Failed)
    }

    fn start(at: &Path) -> io::Result<Self> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(at)?;
        Ok(Self { opened })
    }

    fn is_a_link(&self, name: &OsStr) -> bool {
        self.child_identity(name)
            .is_ok_and(|found| found.file_type().is_symlink())
    }

    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        self.opened.metadata()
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

    pub(crate) fn opened_for_reading(&self) -> io::Result<Self> {
        let opened = self.open_relative(c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        let through_the_descriptor = format!("/proc/self/fd/{}", self.opened.as_raw_fd());
        std::fs::read_dir(through_the_descriptor)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    pub(crate) fn first_names(&self, most: usize) -> io::Result<Vec<OsString>> {
        let through_the_descriptor = format!("/proc/self/fd/{}", self.opened.as_raw_fd());
        std::fs::read_dir(through_the_descriptor)?
            .take(most)
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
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

    pub(crate) fn open_child_without_waiting(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(name, libc::O_RDONLY | NOT_WAITING_ON_A_PIPE)
            .map(File::from)
    }

    pub(crate) fn identity_of_child_reached(&self, name: &OsStr) -> io::Result<Metadata> {
        File::from(self.open_at(name, libc::O_PATH)?).metadata()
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
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_path_is_opened_only_if_no_component_is_a_link_or_a_parent_step() {
        let base =
            std::env::temp_dir().join(format!("debar-descriptor-tests-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real/inner")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();

        assert!(DirectoryDescriptor::open_without_links(&base.join("real/inner")).is_ok());
        for through_a_link in [base.join("link"), base.join("link/inner")] {
            assert!(matches!(
                DirectoryDescriptor::open_without_links(&through_a_link),
                Err(NotOpenedWithoutLinks::ALinkInItsPath(link)) if link == base.join("link")
            ));
        }
        assert!(matches!(
            DirectoryDescriptor::open_without_links(&base.join("real/..")),
            Err(NotOpenedWithoutLinks::AParentStepInItsPath)
        ));
    }

    const ANOTHER_USER: u32 = 54_321;
    const PATH_TO_OPEN: &str = "DEBAR_TEST_PATH_TO_OPEN_WITHOUT_LINKS";
    const OPENED_AS_ANOTHER_USER: &str =
        "directory_descriptor::tests::opens_the_path_it_is_handed_as_another_user";

    #[test]
    #[ignore = "run only by a_path_through_an_ancestor_another_user_may_only_search_is_opened"]
    fn opens_the_path_it_is_handed_as_another_user() {
        let path = std::env::var_os(PATH_TO_OPEN).unwrap();
        DirectoryDescriptor::open_without_links(Path::new(&path)).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process or open with O_PATH")]
    fn a_path_through_an_ancestor_another_user_may_only_search_is_opened() {
        use std::os::unix::process::CommandExt;

        let base = std::env::temp_dir().join(format!("debar-search-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let test_binary = base.join("tests");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &test_binary).unwrap();
        std::fs::set_permissions(&test_binary, Permissions::from_mode(0o755)).unwrap();
        for (ancestor_mode, case) in [(0o711, "search only"), (0o755, "readable")] {
            let ancestor = base.join(format!("ancestor-{ancestor_mode:o}"));
            let spill = ancestor.join("spill");
            std::fs::create_dir_all(&spill).unwrap();
            std::fs::set_permissions(&ancestor, Permissions::from_mode(ancestor_mode)).unwrap();
            std::os::unix::fs::chown(&spill, Some(ANOTHER_USER), Some(ANOTHER_USER)).unwrap();

            let opened = std::process::Command::new(&test_binary)
                .args(["--exact", OPENED_AS_ANOTHER_USER, "--ignored"])
                .env(PATH_TO_OPEN, &spill)
                .uid(ANOTHER_USER)
                .gid(ANOTHER_USER)
                .output()
                .unwrap();

            let report = String::from_utf8_lossy(&opened.stdout);
            assert!(opened.status.success(), "{case}: {report}");
            assert!(
                report.contains("test result: ok. 1 passed;"),
                "{case}: the child ran exactly one test: {report}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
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
