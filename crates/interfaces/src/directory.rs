use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use debar_platform::directory as gate;
use debar_platform::filesystem as filesystem_gate;

pub struct Directory(gate::Directory);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry(gate::Entry);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Link,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity(filesystem_gate::FileIdentity);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FilesystemIdentity(filesystem_gate::FilesystemIdentity);

impl FileIdentity {
    #[must_use]
    pub const fn filesystem(self) -> FilesystemIdentity {
        FilesystemIdentity(self.0.filesystem())
    }
}

#[derive(Debug)]
pub enum OpenEntryError {
    Unopenable(io::Error),
    NotARegularFile { kind: EntryKind },
    NotADirectory { kind: EntryKind },
    NotTheEntryListed,
}

pub struct Entries<'directory>(gate::Entries<'directory>);

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        gate::Directory::open(path).map(Self)
    }

    pub fn identity(&self) -> io::Result<FileIdentity> {
        self.0.identity().map(FileIdentity)
    }

    pub fn entries(&self) -> io::Result<Entries<'_>> {
        self.0.entries().map(Entries)
    }

    pub fn open_directory(&self, listed: &Entry) -> Result<Self, OpenEntryError> {
        self.0
            .open_directory(&listed.0)
            .map(Self)
            .map_err(OpenEntryError::from_the_gate)
    }

    pub fn open_file(&self, listed: &Entry) -> Result<OwnedFd, OpenEntryError> {
        self.0
            .open_file(&listed.0)
            .map_err(OpenEntryError::from_the_gate)
    }
}

impl Iterator for Entries<'_> {
    type Item = io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|listed| listed.map(Entry))
    }
}

impl Entry {
    #[must_use]
    pub fn name(&self) -> &OsStr {
        self.0.name()
    }

    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        EntryKind::from_the_gate(self.0.kind())
    }

    #[must_use]
    pub const fn identity(&self) -> FileIdentity {
        FileIdentity(self.0.identity())
    }
}

impl EntryKind {
    const fn from_the_gate(kind: gate::EntryKind) -> Self {
        match kind {
            gate::EntryKind::File => Self::File,
            gate::EntryKind::Directory => Self::Directory,
            gate::EntryKind::Link => Self::Link,
            gate::EntryKind::Other => Self::Other,
        }
    }
}

impl OpenEntryError {
    fn from_the_gate(error: gate::OpenEntryError) -> Self {
        match error {
            gate::OpenEntryError::Unopenable(reason) => Self::Unopenable(reason),
            gate::OpenEntryError::NotARegularFile { kind } => Self::NotARegularFile {
                kind: EntryKind::from_the_gate(kind),
            },
            gate::OpenEntryError::NotADirectory { kind } => Self::NotADirectory {
                kind: EntryKind::from_the_gate(kind),
            },
            gate::OpenEntryError::NotTheEntryListed => Self::NotTheEntryListed,
        }
    }
}

impl fmt::Display for OpenEntryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopenable(reason) => write!(formatter, "cannot open it: {reason}"),
            Self::NotARegularFile { kind } => write!(
                formatter,
                "it is not a regular file but {}, so it is not opened for reading",
                kind.described()
            ),
            Self::NotADirectory { kind } => write!(
                formatter,
                "it is not a directory but {}, so it is not opened for reading",
                kind.described()
            ),
            Self::NotTheEntryListed => write!(
                formatter,
                "what has its name now is not the entry listed, so it is not opened"
            ),
        }
    }
}

impl std::error::Error for OpenEntryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unopenable(reason) => Some(reason),
            Self::NotARegularFile { .. } | Self::NotADirectory { .. } | Self::NotTheEntryListed => {
                None
            }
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
