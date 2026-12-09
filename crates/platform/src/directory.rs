use std::ffi::{OsStr, OsString};
use std::fs::{Metadata, ReadDir};
use std::io;
use std::os::fd::OwnedFd;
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

    pub fn open_file(&self, name: &OsStr) -> io::Result<OwnedFd> {
        self.descriptor
            .open_child_file_for_reading(name)
            .map(OwnedFd::from)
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
