use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, Metadata, OpenOptions, ReadDir};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use crate::directory_descriptor::DirectoryDescriptor;
use crate::filesystem::FileIdentity;

pub struct Directory {
    descriptor: DirectoryDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: OsString,
    pub kind: EntryKind,
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Link,
    Other,
}

#[derive(Debug)]
pub enum OpenFileError {
    Unopenable(io::Error),
    NotARegularFile { kind: EntryKind },
}

impl fmt::Display for OpenFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopenable(reason) => write!(formatter, "cannot open it: {reason}"),
            Self::NotARegularFile { kind } => write!(
                formatter,
                "it is not a regular file but {}, so it is not opened for reading",
                kind.described()
            ),
        }
    }
}

impl std::error::Error for OpenFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unopenable(reason) => Some(reason),
            Self::NotARegularFile { .. } => None,
        }
    }
}

impl EntryKind {
    const fn described(self) -> &'static str {
        match self {
            Self::File => "a regular file",
            Self::Directory => "a directory",
            Self::Link => "a link",
            Self::Other => "a device, a pipe or a socket",
        }
    }
}

pub struct Entries<'directory> {
    directory: &'directory Directory,
    names: ReadDir,
}

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        let descriptor = DirectoryDescriptor::open(path)?.opened_for_reading()?;
        Ok(Self { descriptor })
    }

    pub fn identity(&self) -> io::Result<FileIdentity> {
        self.descriptor
            .metadata()
            .map(|metadata| FileIdentity::of(&metadata))
    }

    pub fn entries(&self) -> io::Result<Entries<'_>> {
        let names = std::fs::read_dir(self.descriptor.through_proc())?;
        Ok(Entries {
            directory: self,
            names,
        })
    }

    pub fn open_directory(&self, name: &OsStr) -> io::Result<Self> {
        let descriptor = self.descriptor.open_child_directory(name)?;
        Ok(Self { descriptor })
    }

    pub fn open_file(&self, name: &OsStr) -> Result<OwnedFd, OpenFileError> {
        let place = self
            .descriptor
            .open_child_node(name)
            .map_err(OpenFileError::Unopenable)?;
        let metadata = place.metadata().map_err(OpenFileError::Unopenable)?;
        if !metadata.is_file() {
            return Err(OpenFileError::NotARegularFile {
                kind: kind_of(&metadata),
            });
        }
        reopened_for_reading(&place)
            .map(OwnedFd::from)
            .map_err(OpenFileError::Unopenable)
    }

    fn entry_named(&self, name: OsString) -> io::Result<Entry> {
        let metadata = self.descriptor.child_identity(&name)?;
        Ok(Entry {
            kind: kind_of(&metadata),
            identity: FileIdentity::of(&metadata),
            name,
        })
    }
}

impl Iterator for Entries<'_> {
    type Item = io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        let name = match self.names.next()? {
            Ok(entry) => entry.file_name(),
            Err(reason) => return Some(Err(reason)),
        };
        Some(self.directory.entry_named(name))
    }
}

fn reopened_for_reading(place: &File) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY)
        .open(format!("/proc/self/fd/{}", place.as_raw_fd()))
}

fn kind_of(metadata: &Metadata) -> EntryKind {
    let kind = metadata.file_type();
    if kind.is_symlink() {
        EntryKind::Link
    } else if kind.is_dir() {
        EntryKind::Directory
    } else if kind.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}
