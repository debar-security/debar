use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use memmap2::{Advice, Mmap};

use crate::directory_descriptor::DirectoryDescriptor;
use crate::effective_user::EffectiveUser;
use crate::randomness::{RandomnessUnavailable, random_name};

const ANY_WRITE_PERMISSION: u32 = 0o222;
const PERMISSION_BITS: u32 = 0o7777;
const COPY_NAME_PREFIX: &str = "debar-image-copy-";
const COPY_NAME_RANDOM_BYTES: usize = 16;

const MAPPED_IN_PLACE_FROM: [(FilesystemType, &str); 6] = [
    (FilesystemType(0xEF53), "ext2, ext3 or ext4"),
    (FilesystemType(0x5846_5342), "XFS"),
    (FilesystemType(0x9123_683E), "Btrfs"),
    (FilesystemType(0xF2F5_2010), "F2FS"),
    (FilesystemType(0x2FC1_2FC1), "ZFS"),
    (FilesystemType(0x0102_1994), "tmpfs"),
];

const OVERLAY: (FilesystemType, &str) = (FilesystemType(0x794C_7630), "overlay");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesystemType(pub i64);

pub const DEFAULT_COPY_DIRECTORY: &str = "/var/tmp";
pub const DEFAULT_LARGEST_COPIED: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct DeclaredLength {
    pub prefix_bytes: usize,
    pub of: fn(&[u8]) -> Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct MappingRules<'d> {
    pub copy_directory: &'d Path,
    pub largest_copied: u64,
    pub declared_length: DeclaredLength,
}

struct FilesystemFacts {
    kind: FilesystemType,
    available_bytes: u64,
}

impl FilesystemFacts {
    fn of(file: &File) -> io::Result<Self> {
        let mut found = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the descriptor is open for as long as file, and found is room for
        // one statfs, which fstatfs only writes.
        let outcome = unsafe { libc::fstatfs(file.as_raw_fd(), found.as_mut_ptr()) };
        if outcome != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatfs returned 0, so it filled every field of found.
        let found = unsafe { found.assume_init() };
        let block_bytes = u64::try_from(found.f_bsize).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the filesystem reports a block size of {}", found.f_bsize),
            )
        })?;
        Ok(Self {
            kind: FilesystemType(found.f_type),
            available_bytes: found.f_bavail.saturating_mul(block_bytes),
        })
    }
}

impl FilesystemType {
    #[must_use]
    pub fn is_mapped_in_place(self) -> bool {
        MAPPED_IN_PLACE_FROM
            .iter()
            .any(|(listed, _)| *listed == self)
    }

    #[must_use]
    pub fn can_hold_a_private_copy(self) -> bool {
        self.is_mapped_in_place() || self == OVERLAY.0
    }
}

fn able_to_hold_a_private_copy() -> impl Iterator<Item = &'static (FilesystemType, &'static str)> {
    MAPPED_IN_PLACE_FROM.iter().chain(std::iter::once(&OVERLAY))
}

impl fmt::Display for FilesystemType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match able_to_hold_a_private_copy().find(|(listed, _)| listed == self) {
            Some((_, name)) => write!(formatter, "{name}"),
            None => write!(formatter, "a filesystem of type {:#x}", self.0),
        }
    }
}

pub struct MappedFile {
    contents: Contents,
    placement: Placement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    InPlace,
    PrivateCopy { copied_from: FilesystemType },
}

enum Contents {
    Empty,
    Mapped(Mmap),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedAccess {
    Random,
    Sequential,
    SoonNeeded,
}

#[derive(Debug)]
pub enum MappingError {
    Open {
        path: PathBuf,
        reason: io::Error,
    },
    NotARegularFile {
        path: PathBuf,
    },
    Writable {
        path: PathBuf,
        mode: u32,
    },
    OwnedByAnotherUser {
        path: PathBuf,
        owner: u32,
    },
    Map {
        path: PathBuf,
        reason: io::Error,
    },
    Filesystem {
        path: PathBuf,
        reason: io::Error,
    },
    CopyDirectoryNotListed {
        copy_directory: PathBuf,
        filesystem: FilesystemType,
    },
    Copy {
        path: PathBuf,
        copy_directory: PathBuf,
        reason: io::Error,
    },
    ShortenedWhileCopied {
        path: PathBuf,
        expected: u64,
        copied: u64,
    },
    TooLargeToCopy {
        path: PathBuf,
        length: u64,
        largest: u64,
    },
    DeclaresNoLength {
        path: PathBuf,
    },
    ReadingTheHeader {
        path: PathBuf,
        reason: io::Error,
    },
    DeclaredLengthDisagrees {
        path: PathBuf,
        declared: u64,
        length: u64,
    },
    NoRoomForTheCopy {
        copy_directory: PathBuf,
        needed: u64,
        available: u64,
    },
    CopyNameNotDrawn {
        reason: RandomnessUnavailable,
    },
    RangeOutsideTheFile {
        range: Range<usize>,
        length: usize,
    },
    Advise {
        reason: io::Error,
    },
}

impl fmt::Display for MappingError {
    #[expect(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { path, reason } => {
                write!(formatter, "cannot open {}: {reason}", path.display())
            }
            Self::NotARegularFile { path } => {
                write!(formatter, "{} is not a regular file", path.display())
            }
            Self::Writable { path, mode } => write!(
                formatter,
                "{} has permissions {mode:o}, so it could change while in use; only a file no one may write is mapped",
                path.display()
            ),
            Self::OwnedByAnotherUser { path, owner } => write!(
                formatter,
                "{} is owned by user {owner}, who could make it writable while in use; only a file owned by this user or the administrator is mapped",
                path.display()
            ),
            Self::Map { path, reason } => {
                write!(
                    formatter,
                    "cannot map {} into memory: {reason}",
                    path.display()
                )
            }
            Self::Filesystem { path, reason } => write!(
                formatter,
                "cannot tell which filesystem holds {}: {reason}",
                path.display()
            ),
            Self::CopyDirectoryNotListed {
                copy_directory,
                filesystem,
            } => write!(
                formatter,
                "the image must be copied before it is mapped, but the copy directory {} is on {filesystem}, where another party could change the copy; choose an image.copy-directory on {}",
                copy_directory.display(),
                listed_filesystems()
            ),
            Self::Copy {
                path,
                copy_directory,
                reason,
            } => write!(
                formatter,
                "cannot copy {} into {} before mapping it: {reason}",
                path.display(),
                copy_directory.display()
            ),
            Self::ShortenedWhileCopied {
                path,
                expected,
                copied,
            } => write!(
                formatter,
                "{} held {copied} bytes when copied, not the {expected} it held when opened",
                path.display()
            ),
            Self::TooLargeToCopy {
                path,
                length,
                largest,
            } => write!(
                formatter,
                "{} is {length} bytes, more than the {largest} bytes image.largest-copied lets Debar copy before mapping it",
                path.display()
            ),
            Self::DeclaresNoLength { path } => write!(
                formatter,
                "{} does not begin with an image header declaring its length, so it is not copied",
                path.display()
            ),
            Self::ReadingTheHeader { path, reason } => write!(
                formatter,
                "cannot read the image header of {} before copying it: {reason}",
                path.display()
            ),
            Self::DeclaredLengthDisagrees {
                path,
                declared,
                length,
            } => write!(
                formatter,
                "{} declares {declared} bytes but is {length} bytes long, so it is not copied",
                path.display()
            ),
            Self::NoRoomForTheCopy {
                copy_directory,
                needed,
                available,
            } => write!(
                formatter,
                "copying the image needs {needed} bytes in {}, which has {available} bytes available",
                copy_directory.display()
            ),
            Self::CopyNameNotDrawn { reason } => write!(
                formatter,
                "cannot draw a name for the private copy of the image: {reason}"
            ),
            Self::RangeOutsideTheFile { range, length } => write!(
                formatter,
                "the range {range:?} is outside a mapped file of {length} bytes"
            ),
            Self::Advise { reason } => {
                write!(
                    formatter,
                    "the kernel refused advice on a mapping: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for MappingError {}

impl MappedFile {
    pub fn open(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        Self::map(&Mappable::in_place_or_copied(path, rules)?, path)
    }

    pub fn open_copied(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        Self::map(&Mappable::copied(path, rules)?, path)
    }

    #[must_use]
    pub fn placement(&self) -> Placement {
        self.placement
    }

    fn map(mappable: &Mappable, path: &Path) -> Result<Self, MappingError> {
        let placement = mappable.placement;
        if mappable.length == 0 {
            return Ok(Self {
                contents: Contents::Empty,
                placement,
            });
        }
        // SAFETY: a Mappable is either a regular file opened read-only, whose mode gave no
        // one write permission when it was opened and whose owner is this process's user
        // or root, on a filesystem whose type is on MAPPED_IN_PLACE_FROM; or an unnamed
        // O_TMPFILE copy only this process holds, on such a filesystem or in an overlay's
        // own upper layer. Only that owner or root, the operator Debar trusts, can make it
        // writable and change or shorten it while it is mapped.
        let mapping = unsafe { Mmap::map(&mappable.file) }.map_err(|reason| MappingError::Map {
            path: path.to_path_buf(),
            reason,
        })?;
        Ok(Self {
            contents: Contents::Mapped(mapping),
            placement,
        })
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match &self.contents {
            Contents::Empty => &[],
            Contents::Mapped(mapping) => mapping,
        }
    }

    pub fn advise(&self, range: Range<usize>, access: ExpectedAccess) -> Result<(), MappingError> {
        let length = self.bytes().len();
        if range.start > range.end || range.end > length {
            return Err(MappingError::RangeOutsideTheFile { range, length });
        }
        let Contents::Mapped(mapping) = &self.contents else {
            return Ok(());
        };
        if range.is_empty() {
            return Ok(());
        }
        let advice = match access {
            ExpectedAccess::Random => Advice::Random,
            ExpectedAccess::Sequential => Advice::Sequential,
            ExpectedAccess::SoonNeeded => Advice::WillNeed,
        };
        mapping
            .advise_range(advice, range.start, range.len())
            .map_err(|reason| MappingError::Advise { reason })
    }
}

struct UnchangeableFile {
    file: File,
    length: u64,
}

impl UnchangeableFile {
    fn open(path: &Path) -> Result<Self, MappingError> {
        let failed = |reason| MappingError::Open {
            path: path.to_path_buf(),
            reason,
        };
        let file = File::open(path).map_err(failed)?;
        let metadata = file.metadata().map_err(failed)?;
        if !metadata.file_type().is_file() {
            return Err(MappingError::NotARegularFile {
                path: path.to_path_buf(),
            });
        }
        let mode = metadata.mode() & PERMISSION_BITS;
        if mode & ANY_WRITE_PERMISSION != 0 {
            return Err(MappingError::Writable {
                path: path.to_path_buf(),
                mode,
            });
        }
        if !EffectiveUser::of_this_process().trusts_files_owned_by(metadata.uid()) {
            return Err(MappingError::OwnedByAnotherUser {
                path: path.to_path_buf(),
                owner: metadata.uid(),
            });
        }
        Ok(Self {
            file,
            length: metadata.len(),
        })
    }
}

struct Mappable {
    file: File,
    length: u64,
    placement: Placement,
}

impl Mappable {
    fn in_place_or_copied(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        let source = UnchangeableFile::open(path)?;
        if source.length == 0 {
            return Ok(Self {
                file: source.file,
                length: 0,
                placement: Placement::InPlace,
            });
        }
        let filesystem = filesystem_holding(&source.file, path)?;
        if filesystem.is_mapped_in_place() {
            Ok(Self {
                file: source.file,
                length: source.length,
                placement: Placement::InPlace,
            })
        } else {
            Self::copy(&source, filesystem, path, rules, open_private_copy)
        }
    }

    fn copied(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        let source = UnchangeableFile::open(path)?;
        let filesystem = filesystem_holding(&source.file, path)?;
        Self::copy(&source, filesystem, path, rules, open_private_copy)
    }

    fn copy(
        source: &UnchangeableFile,
        copied_from: FilesystemType,
        path: &Path,
        rules: &MappingRules<'_>,
        open_copy: OpenCopy,
    ) -> Result<Self, MappingError> {
        if source.length > rules.largest_copied {
            return Err(MappingError::TooLargeToCopy {
                path: path.to_path_buf(),
                length: source.length,
                largest: rules.largest_copied,
            });
        }
        let declared = declared_length_of(&source.file, path, rules.declared_length)?;
        if declared != source.length {
            return Err(MappingError::DeclaredLengthDisagrees {
                path: path.to_path_buf(),
                declared,
                length: source.length,
            });
        }
        let copy_directory = rules.copy_directory;
        let failed = |reason| MappingError::Copy {
            path: path.to_path_buf(),
            copy_directory: copy_directory.to_path_buf(),
            reason,
        };
        let directory = DirectoryDescriptor::open(copy_directory).map_err(failed)?;
        let mut copy = open_copy(&directory, &failed)?;
        let room = FilesystemFacts::of(&copy).map_err(failed)?;
        if !room.kind.can_hold_a_private_copy() {
            return Err(MappingError::CopyDirectoryNotListed {
                copy_directory: copy_directory.to_path_buf(),
                filesystem: room.kind,
            });
        }
        if room.available_bytes < declared {
            return Err(MappingError::NoRoomForTheCopy {
                copy_directory: copy_directory.to_path_buf(),
                needed: declared,
                available: room.available_bytes,
            });
        }
        let copied = io::copy(&mut (&source.file).take(declared), &mut copy).map_err(failed)?;
        if copied != declared {
            return Err(MappingError::ShortenedWhileCopied {
                path: path.to_path_buf(),
                expected: declared,
                copied,
            });
        }
        Ok(Self {
            file: copy,
            length: copied,
            placement: Placement::PrivateCopy { copied_from },
        })
    }
}

type OpenCopy =
    fn(&DirectoryDescriptor, &dyn Fn(io::Error) -> MappingError) -> Result<File, MappingError>;

fn open_private_copy(
    directory: &DirectoryDescriptor,
    failed: &dyn Fn(io::Error) -> MappingError,
) -> Result<File, MappingError> {
    directory.open_private_file(copy_name, failed)
}

fn copy_name() -> Result<OsString, MappingError> {
    random_name(COPY_NAME_RANDOM_BYTES, COPY_NAME_PREFIX)
        .map(OsString::from)
        .map_err(|reason| MappingError::CopyNameNotDrawn { reason })
}

fn declared_length_of(
    file: &File,
    path: &Path,
    declared_length: DeclaredLength,
) -> Result<u64, MappingError> {
    let declares_no_length = || MappingError::DeclaresNoLength {
        path: path.to_path_buf(),
    };
    let mut prefix = vec![0; declared_length.prefix_bytes];
    match file.read_exact_at(&mut prefix, 0) {
        Ok(()) => (declared_length.of)(&prefix).ok_or_else(declares_no_length),
        Err(reason) if reason.kind() == io::ErrorKind::UnexpectedEof => Err(declares_no_length()),
        Err(reason) => Err(MappingError::ReadingTheHeader {
            path: path.to_path_buf(),
            reason,
        }),
    }
}

fn filesystem_holding(file: &File, path: &Path) -> Result<FilesystemType, MappingError> {
    FilesystemFacts::of(file)
        .map(|facts| facts.kind)
        .map_err(|reason| MappingError::Filesystem {
            path: path.to_path_buf(),
            reason,
        })
}

fn listed_filesystems() -> String {
    able_to_hold_a_private_copy()
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn any_eight_bytes(prefix: &[u8]) -> Option<u64> {
        Some(u64::from_le_bytes(prefix.try_into().ok()?))
    }

    const EIGHT_BYTES: DeclaredLength = DeclaredLength {
        prefix_bytes: 8,
        of: any_eight_bytes,
    };

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a directory as a file")]
    fn a_header_that_cannot_be_read_is_reported_with_its_reason() {
        let directory = std::env::temp_dir();
        let unreadable = File::open(&directory).unwrap();

        let refused = declared_length_of(&unreadable, &directory, EIGHT_BYTES);

        assert!(
            matches!(
                &refused,
                Err(MappingError::ReadingTheHeader { reason, .. })
                    if reason.raw_os_error() == Some(libc::EISDIR)
            ),
            "{refused:?}"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri does not support fstatfs or file-backed memory mappings"
    )]
    fn a_copy_where_no_unnamed_file_can_be_made_is_a_file_made_and_unlinked_at_once() {
        let scratch =
            std::env::temp_dir().join(format!("debar-copy-unlinked-{}", std::process::id()));
        let copy_directory = scratch.join("copies");
        std::fs::create_dir_all(&copy_directory).unwrap();
        let image = scratch.join("image");
        let contents: Vec<u8> = 4096u64
            .to_le_bytes()
            .into_iter()
            .chain((0..=255u8).cycle().take(4088))
            .collect();
        std::fs::write(&image, &contents).unwrap();
        std::fs::set_permissions(&image, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .unwrap();
        let rules = MappingRules {
            copy_directory: &copy_directory,
            largest_copied: u64::MAX,
            declared_length: EIGHT_BYTES,
        };

        let source = UnchangeableFile::open(&image).unwrap();
        let copied = Mappable::copy(
            &source,
            FilesystemType(0),
            &image,
            &rules,
            |directory, failed| directory.open_unlinked_file(copy_name, failed),
        )
        .unwrap();
        let mapped = MappedFile::map(&copied, &image).unwrap();
        let names_left = std::fs::read_dir(&copy_directory).unwrap().count();
        let bytes = mapped.bytes().to_vec();
        drop(mapped);
        std::fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(bytes, contents);
        assert_eq!(names_left, 0, "the copy leaves no name");
    }
}
