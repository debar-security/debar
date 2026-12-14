use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_REG: u64 = 1 << 8;
const EVERY_FILESYSTEM_ACCESS_OF_THE_FIRST_VERSION: u64 = (1 << 13) - 1;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const BIND_TCP: u64 = 1 << 0;
const CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

const FIRST_VERSION_WITH_REFER: i64 = 2;
const FIRST_VERSION_WITH_TRUNCATE: i64 = 3;
const FIRST_VERSION_WITH_NETWORK: i64 = 4;
const FIRST_VERSION_WITH_IOCTL_DEV: i64 = 5;
const FIRST_VERSION_WITH_SCOPES: i64 = 6;

const READING: u64 = READ_FILE | READ_DIR;
const WRITING: u64 = READ_FILE | READ_DIR | WRITE_FILE | MAKE_REG | REMOVE_FILE | TRUNCATE;
const SPILLING: u64 = READ_FILE | READ_DIR | WRITE_FILE | MAKE_REG | REMOVE_FILE;

#[repr(C)]
struct RulesetAttributes {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttributes {
    allowed_access: u64,
    parent_fd: i32,
}

pub(super) struct LandlockRuleset {
    descriptor: OwnedFd,
    handled_filesystem_access: u64,
    version: i64,
}

impl LandlockRuleset {
    pub(super) fn handling_every_access() -> io::Result<Option<Self>> {
        let Some(version) = version_of_this_kernel()? else {
            return Ok(None);
        };
        let attributes = attributes_for(version);
        let size = attributes_size_for(version);
        // SAFETY: the kernel reads at most `size` bytes of `attributes`, which is no larger
        // than the struct and lives for the whole call; it returns a new descriptor or -1.
        let created = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attributes,
                size,
                0u32,
            )
        };
        let raw = libc::c_int::try_from(created)
            .ok()
            .filter(|raw| *raw >= 0)
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `raw` was just returned by landlock_create_ruleset as a new descriptor
        // that nothing else in this process owns or will close.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Some(Self {
            descriptor,
            handled_filesystem_access: attributes.handled_access_fs,
            version,
        }))
    }

    pub(super) fn version(&self) -> i64 {
        self.version
    }

    pub(super) fn allow_reading_beneath(&mut self, folder: &Path) -> io::Result<()> {
        self.allow_beneath(folder, READING)
    }

    pub(super) fn allow_reading_beneath_the_held(&mut self, folder: &File) -> io::Result<()> {
        self.allow_on(folder, READING)
    }

    pub(super) fn allow_writing_beneath(&mut self, folder: &Path) -> io::Result<()> {
        self.allow_beneath(folder, WRITING)
    }

    pub(super) fn allow_spilling_beneath_the_held(&mut self, folder: &File) -> io::Result<()> {
        self.allow_on(folder, SPILLING)
    }

    pub(super) fn allow_reading_what_is_at(&mut self, path: &Path) -> io::Result<()> {
        let Ok(opened) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(path)
        else {
            return Ok(());
        };
        let Ok(found) = opened.metadata() else {
            return Ok(());
        };
        let kind = found.file_type();
        if kind.is_dir() {
            self.allow_on(&opened, READING)
        } else if kind.is_file() {
            self.allow_on(&opened, READ_FILE)
        } else {
            Ok(())
        }
    }

    fn allow_beneath(&mut self, folder: &Path, access: u64) -> io::Result<()> {
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(folder)?;
        self.allow_on(&parent, access)
    }

    fn allow_on(&mut self, parent: &File, access: u64) -> io::Result<()> {
        let rule = PathBeneathAttributes {
            allowed_access: access & self.handled_filesystem_access,
            parent_fd: parent.as_raw_fd(),
        };
        // SAFETY: the kernel reads one path-beneath rule from `rule`, which lives for the
        // whole call, and the descriptors named in it are open for the whole call.
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.descriptor.as_raw_fd(),
                RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            )
        };
        if added == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn restrict_this_process(self) -> io::Result<()> {
        // SAFETY: landlock_restrict_self reads no memory; it applies the ruleset the open
        // descriptor names to the calling thread only, and to every thread and process that
        // thread starts afterwards.
        let restricted = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.descriptor.as_raw_fd(),
                0u32,
            )
        };
        if restricted == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

fn version_of_this_kernel() -> io::Result<Option<i64>> {
    // SAFETY: with a null attribute pointer, a size of 0 and the version flag, the kernel
    // reads no memory and returns the highest ruleset version it supports, or -1.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttributes>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if version >= 1 {
        return Ok(Some(version));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM) => Ok(None),
        _ => Err(error),
    }
}

fn attributes_for(version: i64) -> RulesetAttributes {
    let mut filesystem = EVERY_FILESYSTEM_ACCESS_OF_THE_FIRST_VERSION;
    let mut network = 0;
    let mut scoped = 0;
    if version >= FIRST_VERSION_WITH_REFER {
        filesystem |= REFER;
    }
    if version >= FIRST_VERSION_WITH_TRUNCATE {
        filesystem |= TRUNCATE;
    }
    if version >= FIRST_VERSION_WITH_NETWORK {
        network = BIND_TCP | CONNECT_TCP;
    }
    if version >= FIRST_VERSION_WITH_IOCTL_DEV {
        filesystem |= IOCTL_DEV;
    }
    if version >= FIRST_VERSION_WITH_SCOPES {
        scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
    }
    RulesetAttributes {
        handled_access_fs: filesystem,
        handled_access_net: network,
        scoped,
    }
}

fn attributes_size_for(version: i64) -> usize {
    let fields = if version >= FIRST_VERSION_WITH_SCOPES {
        3
    } else if version >= FIRST_VERSION_WITH_NETWORK {
        2
    } else {
        1
    };
    std::mem::size_of::<u64>().saturating_mul(fields)
}
