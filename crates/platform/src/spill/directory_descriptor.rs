use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const ONLY_THIS_USER_READS_AND_WRITES: libc::mode_t = 0o600;

pub(super) struct DirectoryDescriptor {
    opened: File,
}

#[derive(Debug)]
pub(super) enum NotOpenedWithoutLinks {
    ALinkInItsPath(PathBuf),
    AParentStepInItsPath,
    Failed(io::Error),
}

#[derive(Clone, Copy)]
pub(super) enum ChildFile {
    Existing,
    CreatedHere,
}

impl DirectoryDescriptor {
    pub(super) fn open_without_links(path: &Path) -> Result<Self, NotOpenedWithoutLinks> {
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
                    directory = match directory.open_child_directory(name) {
                        Ok(child) => child,
                        Err(_) if directory.is_a_link(name) => {
                            return Err(NotOpenedWithoutLinks::ALinkInItsPath(reached));
                        }
                        Err(reason) => return Err(NotOpenedWithoutLinks::Failed(reason)),
                    };
                }
            }
        }
        Ok(directory)
    }

    fn start(at: &Path) -> io::Result<Self> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(at)?;
        Ok(Self { opened })
    }

    fn is_a_link(&self, name: &OsStr) -> bool {
        self.child_identity(name)
            .is_ok_and(|found| found.file_type().is_symlink())
    }

    pub(super) fn metadata(&self) -> io::Result<Metadata> {
        self.opened.metadata()
    }

    pub(super) fn set_mode(&self, mode: libc::mode_t) -> io::Result<()> {
        let through_the_descriptor = format!("/proc/self/fd/{}", self.opened.as_raw_fd());
        std::fs::set_permissions(through_the_descriptor, Permissions::from_mode(mode))
    }

    pub(super) fn open_child_place(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(super) fn opened_for_reading(&self) -> io::Result<Self> {
        let opened = self.open_relative(c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        let through_the_descriptor = format!("/proc/self/fd/{}", self.opened.as_raw_fd());
        std::fs::read_dir(through_the_descriptor)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    pub(super) fn open_child_directory(&self, name: &OsStr) -> io::Result<Self> {
        let opened = self.open_at(name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
        Ok(Self {
            opened: File::from(opened),
        })
    }

    pub(super) fn open_child_file(&self, name: &OsStr, how: ChildFile) -> io::Result<File> {
        let creation = match how {
            ChildFile::Existing => 0,
            ChildFile::CreatedHere => libc::O_CREAT | libc::O_EXCL,
        };
        self.open_at(name, libc::O_RDWR | libc::O_NOFOLLOW | creation)
            .map(File::from)
    }

    pub(super) fn open_unnamed_file(&self) -> io::Result<File> {
        self.open_relative(c".", libc::O_TMPFILE | libc::O_RDWR)
            .map(File::from)
    }

    pub(super) fn make_child_directory(&self, name: &OsStr, mode: libc::mode_t) -> io::Result<()> {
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

    pub(super) fn child_identity(&self, name: &OsStr) -> io::Result<Metadata> {
        File::from(self.open_at(name, libc::O_PATH | libc::O_NOFOLLOW)?).metadata()
    }

    pub(super) fn remove_child(&self, name: &OsStr, is_a_directory: bool) -> io::Result<()> {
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

    pub(super) fn rename_child_without_replacing(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_inside_the_directory_is_reached() {
        let directory = DirectoryDescriptor::open_without_links(Path::new("/")).unwrap();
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
}
