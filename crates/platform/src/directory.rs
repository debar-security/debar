use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use crate::directory_descriptor::DirectoryDescriptor;
use crate::directory_listing::DirectoryListing;
use crate::filesystem::FileIdentity;

pub struct Directory {
    descriptor: DirectoryDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    name: OsString,
    kind: EntryKind,
    identity: FileIdentity,
}

impl Entry {
    #[must_use]
    pub fn name(&self) -> &OsStr {
        &self.name
    }

    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    #[must_use]
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Link,
    Other,
}

#[derive(Debug)]
pub enum OpenEntryError {
    Unopenable(io::Error),
    NotARegularFile { kind: EntryKind },
    NotADirectory { kind: EntryKind },
    NotTheEntryListed,
}

pub struct Entries<'directory> {
    directory: &'directory Directory,
    names: DirectoryListing,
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
        let names = self.descriptor.listing()?;
        Ok(Entries {
            directory: self,
            names,
        })
    }

    pub fn open_directory(&self, listed: &Entry) -> Result<Self, OpenEntryError> {
        let pinned = self
            .descriptor
            .pin_child(&listed.name)
            .map_err(OpenEntryError::Unopenable)?;
        let metadata = pinned.metadata().map_err(OpenEntryError::Unopenable)?;
        if FileIdentity::of(&metadata) != listed.identity {
            return Err(OpenEntryError::NotTheEntryListed);
        }
        if !metadata.is_dir() {
            return Err(OpenEntryError::NotADirectory {
                kind: kind_of(&metadata),
            });
        }
        let descriptor = pinned
            .opened_for_reading()
            .map_err(OpenEntryError::Unopenable)?;
        Ok(Self { descriptor })
    }

    pub fn open_file(&self, listed: &Entry) -> Result<OwnedFd, OpenEntryError> {
        let place = self
            .descriptor
            .open_child_node(&listed.name)
            .map_err(OpenEntryError::Unopenable)?;
        let metadata = place.metadata().map_err(OpenEntryError::Unopenable)?;
        if FileIdentity::of(&metadata) != listed.identity {
            return Err(OpenEntryError::NotTheEntryListed);
        }
        if !metadata.is_file() {
            return Err(OpenEntryError::NotARegularFile {
                kind: kind_of(&metadata),
            });
        }
        reopened_for_reading(&place)
            .map(OwnedFd::from)
            .map_err(OpenEntryError::Unopenable)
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
            Ok(name) => name,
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
