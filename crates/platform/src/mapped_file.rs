use std::ffi::OsString;
use std::fmt;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use memmap2::{Advice, Mmap};

use crate::directory_descriptor::{
    DirectoryDescriptor, NOT_WAITING_ON_A_PIPE, PrivateFileFault, reopened_for_reading,
};
use crate::effective_user::{ADMINISTRATOR, EffectiveUser, ask_the_kernel_whether_this_user_owns};
use crate::filesystem::{FileIdentity, FilesystemError, Operation};
use crate::process::{ConfinementInForce, confinement_in_force};
use crate::randomness::{RandomnessUnavailable, random_name};

const ANY_WRITE_PERMISSION: u32 = 0o222;
const WRITE_PERMISSION_FOR_GROUP_OR_OTHERS: u32 = 0o022;
const PERMISSION_BITS: u32 = 0o7777;
const COPY_NAME_PREFIX: &str = "debar-image-copy-";
const COPY_NAME_RANDOM_BYTES: usize = 16;
const MOST_ENTRIES_EXAMINED_BY_A_SWEEP: usize = 4096;

const MAPPED_IN_PLACE_FROM: [(FilesystemType, &str); 6] = [
    (FilesystemType(0xEF53), "ext2, ext3 or ext4"),
    (FilesystemType(0x5846_5342), "XFS"),
    (FilesystemType(0x9123_683E), "Btrfs"),
    (FilesystemType(0xF2F5_2010), "F2FS"),
    (FilesystemType(0x2FC1_2FC1), "ZFS"),
    (FilesystemType(0x0102_1994), "tmpfs"),
];

const OVERLAY: (FilesystemType, &str) = (FilesystemType(0x794C_7630), "overlay");

const NETWORK_FILESYSTEMS: [(FilesystemType, &str); 3] = [
    (FilesystemType(0x6969), "NFS"),
    (FilesystemType(0x00C3_6400), "CephFS"),
    (FilesystemType(0x0BD0_0BD0), "Lustre"),
];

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
    pub overlay: Overlay,
    pub shared_folder: SharedFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overlay {
    Copied,
    MappedInPlace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedFolder {
    NotDeclared,
    WrittenOnlyByItsPublisher,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HowMapped {
    InPlace,
    InPlaceFromAVouchedOverlay,
    InPlaceFromASharedFolder,
    Copied,
}

impl HowMapped {
    #[must_use]
    pub fn checks_the_owner(self) -> bool {
        match self {
            Self::InPlace | Self::InPlaceFromAVouchedOverlay | Self::Copied => true,
            Self::InPlaceFromASharedFolder => false,
        }
    }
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
    pub fn how_mapped(self, overlay: Overlay, shared_folder: SharedFolder) -> HowMapped {
        if self.is_mapped_in_place() {
            return HowMapped::InPlace;
        }
        if self == OVERLAY.0 {
            return match overlay {
                Overlay::MappedInPlace => HowMapped::InPlaceFromAVouchedOverlay,
                Overlay::Copied => HowMapped::Copied,
            };
        }
        match shared_folder {
            SharedFolder::WrittenOnlyByItsPublisher if self.is_a_network_filesystem() => {
                HowMapped::InPlaceFromASharedFolder
            }
            SharedFolder::WrittenOnlyByItsPublisher | SharedFolder::NotDeclared => {
                HowMapped::Copied
            }
        }
    }

    fn is_a_network_filesystem(self) -> bool {
        NETWORK_FILESYSTEMS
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
        match able_to_hold_a_private_copy()
            .chain(NETWORK_FILESYSTEMS.iter())
            .find(|(listed, _)| listed == self)
        {
            Some((_, name)) => write!(formatter, "{name}"),
            None => write!(formatter, "a filesystem of type {:#x}", self.0),
        }
    }
}

pub struct MappedFile {
    contents: Contents,
    placement: Placement,
    source: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedFolderRefusal {
    OwnedByAnotherUser { folder_owner: u32, image_owner: u32 },
    WritableByOthers { mode: u32 },
}

pub fn vouch_for_a_shared_folder(
    image_owner: u32,
    folder: &Metadata,
) -> Result<(), SharedFolderRefusal> {
    if folder.uid() != image_owner {
        return Err(SharedFolderRefusal::OwnedByAnotherUser {
            folder_owner: folder.uid(),
            image_owner,
        });
    }
    let mode = folder.mode() & PERMISSION_BITS;
    if mode & WRITE_PERMISSION_FOR_GROUP_OR_OTHERS != 0 {
        return Err(SharedFolderRefusal::WritableByOthers { mode });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    InPlace,
    InPlaceFromASharedFolder { filesystem: FilesystemType },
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
    OwnerNotConfirmed {
        path: PathBuf,
        owner: u32,
        reason: io::Error,
    },
    Map {
        path: PathBuf,
        reason: io::Error,
    },
    Filesystem {
        path: PathBuf,
        reason: io::Error,
    },
    SourceUninspectable {
        path: PathBuf,
        reason: io::Error,
    },
    NotCopied {
        path: PathBuf,
        copy_directory: PathBuf,
        refusal: CopyRefusal,
    },
    SharedFolderRefused {
        path: PathBuf,
        refusal: SharedFolderRefusal,
    },
    RangeOutsideTheFile {
        range: Range<usize>,
        length: usize,
    },
    Advise {
        reason: io::Error,
    },
}

#[derive(Debug)]
pub enum CopyRefusal {
    WhileConfined,
    TooLarge { length: u64, largest: u64 },
    DeclaresNoLength,
    ReadingTheHeader { reason: io::Error },
    DeclaredLengthDisagrees { declared: u64, length: u64 },
    DirectoryNotListed { filesystem: FilesystemType },
    NoRoom { needed: u64, available: u64 },
    NameNotDrawn { reason: RandomnessUnavailable },
    StillNamed { links: u64 },
    ShortenedWhileCopied { expected: u64, copied: u64 },
    Failed { reason: io::Error },
}

impl CopyRefusal {
    fn describe(
        &self,
        path: &Path,
        copy_directory: &Path,
        formatter: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        let path = path.display();
        let copy_directory = copy_directory.display();
        match self {
            Self::WhileConfined => write!(
                formatter,
                "{path} must be copied into {copy_directory} before it is mapped, which this process may not do once confined; the image already in use stays in use until it starts again"
            ),
            Self::TooLarge { length, largest } => write!(
                formatter,
                "{path} is {length} bytes, more than the {largest} bytes image.largest-copied lets Debar copy before mapping it"
            ),
            Self::DeclaresNoLength => write!(
                formatter,
                "{path} does not begin with an image header declaring its length, so it is not copied"
            ),
            Self::ReadingTheHeader { reason } => write!(
                formatter,
                "cannot read the image header of {path} before copying it: {reason}"
            ),
            Self::DeclaredLengthDisagrees { declared, length } => write!(
                formatter,
                "{path} declares {declared} bytes but is {length} bytes long, so it is not copied"
            ),
            Self::DirectoryNotListed { filesystem } => write!(
                formatter,
                "{path} must be copied before it is mapped, but the copy directory {copy_directory} is on {filesystem}, where another party could change the copy; choose an image.copy-directory on {}",
                listed_filesystems()
            ),
            Self::NoRoom { needed, available } => write!(
                formatter,
                "copying {path} needs {needed} bytes in {copy_directory}, which has {available} bytes available"
            ),
            Self::NameNotDrawn { reason } => write!(
                formatter,
                "cannot draw a name for the private copy of {path} in {copy_directory}: {reason}"
            ),
            Self::StillNamed { links } => write!(
                formatter,
                "the private copy of {path} made in {copy_directory} still has {links} names after it was unlinked, so another party could reach it; it is not used"
            ),
            Self::ShortenedWhileCopied { expected, copied } => write!(
                formatter,
                "{path} held {copied} bytes when copied, not the {expected} it held when opened"
            ),
            Self::Failed { reason } => write!(
                formatter,
                "cannot copy {path} into {copy_directory} before mapping it: {reason}"
            ),
        }
    }
}

impl fmt::Display for MappingError {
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
            Self::OwnerNotConfirmed {
                path,
                owner,
                reason,
            } => write!(
                formatter,
                "{} is shown as owned by user {owner}, whom Debar runs as, but the kernel does not confirm it ({reason}): where users are mapped, as in a container, {owner} can stand for every user without a number there; make root there the owner of the image, or run Debar as the user who owns it, under a number of its own",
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
            Self::SourceUninspectable { path, reason } => write!(
                formatter,
                "cannot read the identity of the file {} was copied from: {reason}",
                path.display()
            ),
            Self::NotCopied {
                path,
                copy_directory,
                refusal,
            } => refusal.describe(path, copy_directory, formatter),
            Self::SharedFolderRefused { path, refusal } => match refusal {
                SharedFolderRefusal::OwnedByAnotherUser {
                    folder_owner,
                    image_owner,
                } => write!(
                    formatter,
                    "{} is owned by user {image_owner} but its folder by user {folder_owner}; in a shared folder written only by the updater, the image and its folder must have one owner",
                    path.display()
                ),
                SharedFolderRefusal::WritableByOthers { mode } => write!(
                    formatter,
                    "the folder of {} has permissions {mode:o}, so users other than its owner could change what is published there; a shared folder written only by the updater must be writable by its owner alone",
                    path.display()
                ),
            },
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
        let source = UnchangeableFile::open(path)?;
        let folder = || DirectoryDescriptor::open(folder_of(path))?.metadata();
        Self::map(Mappable::placed(source, path, rules, &folder)?, path)
    }

    pub fn open_in(place: &MappingPlace, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        let source = UnchangeableFile::open_in(place)?;
        let folder = || place.folder.metadata();
        Self::map(
            Mappable::placed(source, &place.path, rules, &folder)?,
            &place.path,
        )
    }

    pub fn private_copy(
        &self,
        path: &Path,
        rules: &MappingRules<'_>,
    ) -> Result<Self, MappingError> {
        let source = UnchangeableFile::checked(self.source.try_clone(), path)?;
        let filesystem = filesystem_holding(&source.file, path)?;
        Self::map(
            Mappable::copy(
                source,
                CopiedBytes::Mapped(self.bytes()),
                filesystem,
                path,
                rules,
                open_private_copy,
            )?,
            path,
        )
    }

    pub fn open_copied(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        Self::map(Mappable::copied(path, rules)?, path)
    }

    #[must_use]
    pub fn placement(&self) -> Placement {
        self.placement
    }

    pub fn source_identity(&self, path: &Path) -> Result<FileIdentity, MappingError> {
        self.source
            .metadata()
            .map(|metadata| FileIdentity::of(&metadata))
            .map_err(|reason| MappingError::SourceUninspectable {
                path: path.to_path_buf(),
                reason,
            })
    }

    fn map(mappable: Mappable, path: &Path) -> Result<Self, MappingError> {
        let placement = mappable.placement;
        if mappable.length == 0 {
            return Ok(Self {
                contents: Contents::Empty,
                placement,
                source: mappable.file.into_source(),
            });
        }
        // SAFETY: a Mappable is one of four. A regular file opened read-only, whose mode gave no
        // one write permission when it was opened and whose owner is root or, by the
        // kernel's own word, this process's user, on a filesystem whose type is on
        // MAPPED_IN_PLACE_FROM: only that owner or root,
        // the operator Debar trusts, can make it writable and change or shorten it while it is
        // mapped. A copy only this process holds, on such a filesystem or in an overlay's own
        // upper layer: made unnamed with O_TMPFILE, or, where the directory refuses that with
        // EOPNOTSUPP, EISDIR or EINVAL, created exclusively with mode 0600 under a random name,
        // unlinked, and used only once fstat counts zero links left. Or one of Constitution 18's
        // two named exceptions, each resting on the operator's declaration. First, a file opened
        // and checked as the first, but on overlay, mapped in place only because the rules carry
        // Overlay::MappedInPlace: the operator vouched that every lower layer holding it is on
        // local storage, which cannot be seen from inside the overlay. Second, a regular file
        // opened read-only, whose mode gave no one write permission, on a filesystem in
        // NETWORK_FILESYSTEMS, whose permission bits are the server's, mapped in place only
        // because the rules carry SharedFolder::WrittenOnlyByItsPublisher, and only when its
        // folder has the file's owner and gives no one else write permission. The operator
        // declared that folder written only by the updater, which never changes a file it has
        // written and removes one only after update.keep-replaced-images-for, longer than any
        // scanner here may hold it.
        let mapping =
            unsafe { Mmap::map(mappable.file.to_map()) }.map_err(|reason| MappingError::Map {
                path: path.to_path_buf(),
                reason,
            })?;
        Ok(Self {
            contents: Contents::Mapped(mapping),
            placement,
            source: mappable.file.into_source(),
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

pub struct MappingPlace {
    folder: DirectoryDescriptor,
    name: OsString,
    path: PathBuf,
    link_target_in_another_folder: Option<PathBuf>,
}

fn link_target_in_another_folder(path: &Path) -> Option<PathBuf> {
    if !std::fs::symlink_metadata(path).ok()?.is_symlink() {
        return None;
    }
    let target = std::fs::canonicalize(path).ok()?;
    let folder = std::fs::canonicalize(folder_of(path)).ok()?;
    (target.parent() != Some(folder.as_path())).then_some(target)
}

impl fmt::Debug for MappingPlace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MappingPlace")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl MappingPlace {
    pub fn hold(path: &Path) -> Result<Self, MappingError> {
        let failed = |reason| MappingError::Open {
            path: path.to_path_buf(),
            reason,
        };
        let name = path
            .file_name()
            .ok_or_else(|| failed(io::Error::from(io::ErrorKind::InvalidInput)))?;
        Ok(Self {
            folder: DirectoryDescriptor::open(folder_of(path)).map_err(failed)?,
            name: name.to_os_string(),
            path: path.to_path_buf(),
            link_target_in_another_folder: link_target_in_another_folder(path),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn link_target_in_another_folder(&self) -> Option<&Path> {
        self.link_target_in_another_folder.as_deref()
    }

    pub(crate) fn held_folder(&self) -> &File {
        self.folder.held()
    }

    pub fn identity(&self) -> Result<Option<FileIdentity>, FilesystemError> {
        match self.folder.identity_of_child_reached(&self.name) {
            Ok(metadata) => Ok(Some(FileIdentity::of(&metadata))),
            Err(reason) if reason.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(reason) => Err(FilesystemError {
                operation: Operation::Inspect,
                path: self.path.clone(),
                reason,
            }),
        }
    }
}

struct UnchangeableFile {
    file: File,
    length: u64,
    owner: u32,
}

impl UnchangeableFile {
    fn open(path: &Path) -> Result<Self, MappingError> {
        Self::checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(NOT_WAITING_ON_A_PIPE)
                .open(path),
            path,
        )
    }

    fn open_in(place: &MappingPlace) -> Result<Self, MappingError> {
        let failed = |reason| MappingError::Open {
            path: place.path.clone(),
            reason,
        };
        let reached = place.folder.reach_child(&place.name).map_err(failed)?;
        if !reached.metadata().map_err(failed)?.is_file() {
            return Err(MappingError::NotARegularFile {
                path: place.path.clone(),
            });
        }
        Self::checked(reopened_for_reading(&reached), &place.path)
    }

    fn checked(opened: io::Result<File>, path: &Path) -> Result<Self, MappingError> {
        let failed = |reason| MappingError::Open {
            path: path.to_path_buf(),
            reason,
        };
        let file = opened.map_err(failed)?;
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
        Ok(Self {
            file,
            length: metadata.len(),
            owner: metadata.uid(),
        })
    }

    fn alone_in_its_folder(
        self,
        path: &Path,
        folder: &dyn Fn() -> io::Result<Metadata>,
    ) -> Result<Self, MappingError> {
        let folder = folder().map_err(|reason| MappingError::Open {
            path: folder_of(path).to_path_buf(),
            reason,
        })?;
        match vouch_for_a_shared_folder(self.owner, &folder) {
            Ok(()) => Ok(self),
            Err(refusal) => Err(MappingError::SharedFolderRefused {
                path: path.to_path_buf(),
                refusal,
            }),
        }
    }

    fn owned_by_a_trusted_user(self, path: &Path) -> Result<Self, MappingError> {
        let owner = self.owner;
        if owner == ADMINISTRATOR {
            return Ok(self);
        }
        if !EffectiveUser::of_this_process().is(owner) {
            return Err(MappingError::OwnedByAnotherUser {
                path: path.to_path_buf(),
                owner,
            });
        }
        match ask_the_kernel_whether_this_user_owns(&self.file) {
            Ok(()) => Ok(self),
            Err(reason) => Err(MappingError::OwnerNotConfirmed {
                path: path.to_path_buf(),
                owner,
                reason,
            }),
        }
    }
}

struct Mappable {
    file: MappedFrom,
    length: u64,
    placement: Placement,
}

enum MappedFrom {
    InPlace(File),
    Copy { copy: File, source: File },
}

impl MappedFrom {
    fn to_map(&self) -> &File {
        match self {
            Self::InPlace(file) | Self::Copy { copy: file, .. } => file,
        }
    }

    fn into_source(self) -> File {
        match self {
            Self::InPlace(file) | Self::Copy { source: file, .. } => file,
        }
    }
}

impl Mappable {
    fn placed(
        source: UnchangeableFile,
        path: &Path,
        rules: &MappingRules<'_>,
        folder: &dyn Fn() -> io::Result<Metadata>,
    ) -> Result<Self, MappingError> {
        if source.length == 0 {
            let source = source.owned_by_a_trusted_user(path)?;
            return Ok(Self::in_place(source, Placement::InPlace));
        }
        let filesystem = filesystem_holding(&source.file, path)?;
        let how_mapped = filesystem.how_mapped(rules.overlay, rules.shared_folder);
        let source = if how_mapped.checks_the_owner() {
            source.owned_by_a_trusted_user(path)?
        } else {
            source.alone_in_its_folder(path, folder)?
        };
        match how_mapped {
            HowMapped::InPlace | HowMapped::InPlaceFromAVouchedOverlay => {
                Ok(Self::in_place(source, Placement::InPlace))
            }
            HowMapped::InPlaceFromASharedFolder => Ok(Self::in_place(
                source,
                Placement::InPlaceFromASharedFolder { filesystem },
            )),
            HowMapped::Copied => Self::copy(
                source,
                CopiedBytes::FreshlyOpenedFile,
                filesystem,
                path,
                rules,
                open_private_copy,
            ),
        }
    }

    fn in_place(source: UnchangeableFile, placement: Placement) -> Self {
        Self {
            file: MappedFrom::InPlace(source.file),
            length: source.length,
            placement,
        }
    }

    fn copied(path: &Path, rules: &MappingRules<'_>) -> Result<Self, MappingError> {
        let source = UnchangeableFile::open(path)?.owned_by_a_trusted_user(path)?;
        let filesystem = filesystem_holding(&source.file, path)?;
        Self::copy(
            source,
            CopiedBytes::FreshlyOpenedFile,
            filesystem,
            path,
            rules,
            open_private_copy,
        )
    }

    fn copy(
        source: UnchangeableFile,
        bytes: CopiedBytes<'_>,
        copied_from: FilesystemType,
        path: &Path,
        rules: &MappingRules<'_>,
        open_copy: OpenCopy,
    ) -> Result<Self, MappingError> {
        let (file, length) =
            Self::copy_or_refuse(&source, bytes, rules, open_copy).map_err(|refusal| {
                MappingError::NotCopied {
                    path: path.to_path_buf(),
                    copy_directory: rules.copy_directory.to_path_buf(),
                    refusal,
                }
            })?;
        Ok(Self {
            file: MappedFrom::Copy {
                copy: file,
                source: source.file,
            },
            length,
            placement: Placement::PrivateCopy { copied_from },
        })
    }

    fn copy_or_refuse(
        source: &UnchangeableFile,
        bytes: CopiedBytes<'_>,
        rules: &MappingRules<'_>,
        open_copy: OpenCopy,
    ) -> Result<(File, u64), CopyRefusal> {
        if confinement_in_force() == ConfinementInForce::Confined {
            return Err(CopyRefusal::WhileConfined);
        }
        if source.length > rules.largest_copied {
            return Err(CopyRefusal::TooLarge {
                length: source.length,
                largest: rules.largest_copied,
            });
        }
        let declared = declared_length_of(&source.file, rules.declared_length)?;
        if declared != source.length {
            return Err(CopyRefusal::DeclaredLengthDisagrees {
                declared,
                length: source.length,
            });
        }
        let failed = |reason| CopyRefusal::Failed { reason };
        let directory = DirectoryDescriptor::open(rules.copy_directory).map_err(failed)?;
        let mut copy = open_copy(&directory)?;
        let room = FilesystemFacts::of(&copy).map_err(failed)?;
        if !room.kind.can_hold_a_private_copy() {
            return Err(CopyRefusal::DirectoryNotListed {
                filesystem: room.kind,
            });
        }
        if room.available_bytes < declared {
            return Err(CopyRefusal::NoRoom {
                needed: declared,
                available: room.available_bytes,
            });
        }
        let copied = match bytes {
            CopiedBytes::FreshlyOpenedFile => {
                io::copy(&mut (&source.file).take(declared), &mut copy).map_err(failed)?
            }
            CopiedBytes::Mapped(mapped) => {
                let held = usize::try_from(declared)
                    .ok()
                    .and_then(|declared| mapped.get(..declared))
                    .unwrap_or(mapped);
                copy.write_all(held).map_err(failed)?;
                u64::try_from(held.len()).map_err(|reason| failed(io::Error::other(reason)))?
            }
        };
        if copied != declared {
            return Err(CopyRefusal::ShortenedWhileCopied {
                expected: declared,
                copied,
            });
        }
        Ok((copy, copied))
    }
}

#[derive(Clone, Copy)]
enum CopiedBytes<'m> {
    FreshlyOpenedFile,
    Mapped(&'m [u8]),
}

type OpenCopy = fn(&DirectoryDescriptor) -> Result<File, CopyRefusal>;

fn open_private_copy(directory: &DirectoryDescriptor) -> Result<File, CopyRefusal> {
    directory.open_private_file(|| swept_then_named(directory), refusal_of)
}

fn swept_then_named(directory: &DirectoryDescriptor) -> Result<OsString, CopyRefusal> {
    sweep_leftover_copies(directory).map_err(|reason| CopyRefusal::Failed { reason })?;
    copy_name()
}

fn refusal_of(fault: PrivateFileFault) -> CopyRefusal {
    match fault {
        PrivateFileFault::Failed(reason) => CopyRefusal::Failed { reason },
        PrivateFileFault::StillLinked { links } => CopyRefusal::StillNamed { links },
    }
}

fn copy_name() -> Result<OsString, CopyRefusal> {
    random_name(COPY_NAME_RANDOM_BYTES, COPY_NAME_PREFIX)
        .map(OsString::from)
        .map_err(|reason| CopyRefusal::NameNotDrawn { reason })
}

fn names_to_sweep(listing: io::Result<Vec<OsString>>) -> io::Result<Vec<OsString>> {
    match listing {
        Err(refused) if refused.kind() == io::ErrorKind::PermissionDenied => Ok(Vec::new()),
        listed => listed,
    }
}

fn sweep_leftover_copies(directory: &DirectoryDescriptor) -> io::Result<()> {
    sweep_leftover_copies_among_the_first(directory, MOST_ENTRIES_EXAMINED_BY_A_SWEEP)
}

fn sweep_leftover_copies_among_the_first(
    directory: &DirectoryDescriptor,
    most_entries: usize,
) -> io::Result<()> {
    let this_user = EffectiveUser::of_this_process();
    for name in names_to_sweep(directory.first_names(most_entries))? {
        if !name.as_bytes().starts_with(COPY_NAME_PREFIX.as_bytes()) {
            continue;
        }
        let found = match directory.child_identity(&name) {
            Ok(found) => found,
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => continue,
            Err(reason) => return Err(reason),
        };
        let left_by_a_crash =
            found.file_type().is_file() && found.len() == 0 && this_user.is(found.uid());
        if left_by_a_crash {
            match directory.remove_child(&name, false) {
                Ok(()) => {}
                Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
                Err(reason) => return Err(reason),
            }
        }
    }
    Ok(())
}

fn declared_length_of(file: &File, declared_length: DeclaredLength) -> Result<u64, CopyRefusal> {
    let mut prefix = vec![0; declared_length.prefix_bytes];
    match file.read_exact_at(&mut prefix, 0) {
        Ok(()) => (declared_length.of)(&prefix).ok_or(CopyRefusal::DeclaresNoLength),
        Err(reason) if reason.kind() == io::ErrorKind::UnexpectedEof => {
            Err(CopyRefusal::DeclaresNoLength)
        }
        Err(reason) => Err(CopyRefusal::ReadingTheHeader { reason }),
    }
}

fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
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

    const ANOTHER_USER: u32 = 54_321;
    const IMAGE_TO_COPY: &str = "DEBAR_TEST_IMAGE_TO_COPY";
    const COPY_DIRECTORY_TO_USE: &str = "DEBAR_TEST_COPY_DIRECTORY";
    const COPIED_AS_ANOTHER_USER: &str =
        "mapped_file::tests::copies_into_the_directory_it_is_handed_as_another_user";
    const IMAGES_SHOWN_AS_OWN: &str = "DEBAR_TEST_IMAGES_SHOWN_AS_OWN";
    const JUDGED_AS_ANOTHER_USER: &str =
        "mapped_file::tests::judges_the_images_it_is_handed_as_if_shown_as_its_own";

    fn open_unlinked_copy(directory: &DirectoryDescriptor) -> Result<File, CopyRefusal> {
        directory.open_unlinked_file(|| swept_then_named(directory), refusal_of)
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a directory")]
    fn a_place_knows_when_its_path_links_into_another_folder() {
        let directory =
            std::env::temp_dir().join(format!("debar-mapping-place-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("published")).unwrap();
        std::fs::create_dir_all(directory.join("elsewhere")).unwrap();
        std::fs::write(directory.join("published/image-1"), b"image").unwrap();
        std::fs::write(directory.join("elsewhere/image"), b"image").unwrap();
        std::os::unix::fs::symlink("image-1", directory.join("published/beside")).unwrap();
        std::os::unix::fs::symlink(
            directory.join("elsewhere/image"),
            directory.join("published/away"),
        )
        .unwrap();
        let held = |name: &str| MappingPlace::hold(&directory.join("published").join(name));

        let away = held("away").unwrap();
        assert_eq!(
            away.link_target_in_another_folder(),
            Some(
                std::fs::canonicalize(directory.join("elsewhere/image"))
                    .unwrap()
                    .as_path()
            )
        );
        assert_eq!(
            held("beside").unwrap().link_target_in_another_folder(),
            None
        );
        assert_eq!(
            held("image-1").unwrap().link_target_in_another_folder(),
            None
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn declaring_its_length(length: u64) -> Vec<u8> {
        length
            .to_le_bytes()
            .into_iter()
            .chain((0..=255u8).cycle())
            .take(usize::try_from(length).unwrap())
            .collect()
    }

    #[test]
    #[ignore = "run only by a_directory_this_user_may_not_list_still_holds_a_copy"]
    fn copies_into_the_directory_it_is_handed_as_another_user() {
        let image = PathBuf::from(std::env::var_os(IMAGE_TO_COPY).unwrap());
        let copy_directory = PathBuf::from(std::env::var_os(COPY_DIRECTORY_TO_USE).unwrap());
        let rules = MappingRules {
            copy_directory: &copy_directory,
            largest_copied: u64::MAX,
            declared_length: EIGHT_BYTES,
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::NotDeclared,
        };
        let both_ways: [OpenCopy; 2] = [open_private_copy, open_unlinked_copy];
        for open_copy in both_ways {
            let source = UnchangeableFile::open(&image).unwrap();
            let copied = Mappable::copy(
                source,
                CopiedBytes::FreshlyOpenedFile,
                FilesystemType(0),
                &image,
                &rules,
                open_copy,
            )
            .unwrap();
            let mapped = MappedFile::map(copied, &image).unwrap();
            assert_eq!(mapped.bytes(), declaring_its_length(4096).as_slice());
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process or tell the filesystem")]
    fn a_directory_this_user_may_not_list_still_holds_a_copy() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        let base = std::env::temp_dir().join(format!("debar-unlisted-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let test_binary = base.join("tests");
        std::fs::copy(std::env::current_exe().unwrap(), &test_binary).unwrap();
        std::fs::set_permissions(&test_binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let image = base.join("image");
        std::fs::write(&image, declaring_its_length(4096)).unwrap();
        std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o444)).unwrap();
        let copy_directory = base.join("copies");
        std::fs::create_dir(&copy_directory).unwrap();
        std::os::unix::fs::chown(&copy_directory, Some(ANOTHER_USER), Some(ANOTHER_USER)).unwrap();
        std::fs::set_permissions(&copy_directory, std::fs::Permissions::from_mode(0o333)).unwrap();

        let copied = std::process::Command::new(&test_binary)
            .args(["--exact", COPIED_AS_ANOTHER_USER, "--ignored"])
            .env(IMAGE_TO_COPY, &image)
            .env(COPY_DIRECTORY_TO_USE, &copy_directory)
            .uid(ANOTHER_USER)
            .gid(ANOTHER_USER)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&base).unwrap();

        let report = String::from_utf8_lossy(&copied.stdout);
        assert!(
            copied.status.success(),
            "{report}{}",
            String::from_utf8_lossy(&copied.stderr)
        );
        assert!(
            report.contains("test result: ok. 1 passed;"),
            "the child ran exactly one test: {report}"
        );
    }

    #[test]
    #[ignore = "run only by an_image_shown_as_this_user_s_is_refused_unless_the_kernel_confirms_it"]
    fn judges_the_images_it_is_handed_as_if_shown_as_its_own() {
        let folder = PathBuf::from(std::env::var_os(IMAGES_SHOWN_AS_OWN).unwrap());
        let judged = |name: &str, flags, owner| {
            let path = folder.join(name);
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&path)
                .unwrap();
            UnchangeableFile {
                file,
                length: 0,
                owner,
            }
            .owned_by_a_trusted_user(&path)
            .map(drop)
        };
        for flags in [0, libc::O_PATH] {
            assert!(judged("own", flags, ANOTHER_USER).is_ok(), "{flags:#o}");
            assert!(judged("third", flags, ADMINISTRATOR).is_ok(), "{flags:#o}");
        }
        for (name, flags, expected) in [
            ("third", 0, libc::EPERM),
            ("third", libc::O_PATH, libc::EPERM),
            ("unreadable", libc::O_PATH, libc::EACCES),
        ] {
            let refused = judged(name, flags, ANOTHER_USER).unwrap_err();
            let MappingError::OwnerNotConfirmed { reason, .. } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(reason.raw_os_error(), Some(expected), "{name}");
            assert!(refused.to_string().ends_with("54321 can stand for every user without a number there; make root there the owner of the image, or run Debar as the user who owns it, under a number of its own"), "{refused}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn an_image_shown_as_this_user_s_is_refused_unless_the_kernel_confirms_it() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        let folder =
            std::env::temp_dir().join(format!("debar-images-shown-as-own-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        for (name, owner, mode) in [
            ("own", ANOTHER_USER, 0o444),
            ("third", ANOTHER_USER + 1, 0o444),
            ("unreadable", ANOTHER_USER + 1, 0),
        ] {
            let image = folder.join(name);
            std::fs::write(&image, b"an image").unwrap();
            std::fs::set_permissions(&image, std::fs::Permissions::from_mode(mode)).unwrap();
            std::os::unix::fs::chown(&image, Some(owner), None).unwrap();
        }
        let judged = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", JUDGED_AS_ANOTHER_USER, "--ignored"])
            .env(IMAGES_SHOWN_AS_OWN, &folder)
            .uid(ANOTHER_USER)
            .gid(ANOTHER_USER)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&folder).unwrap();

        let report = String::from_utf8_lossy(&judged.stdout);
        assert!(
            report.contains("test result: ok. 1 passed;"),
            "the child ran exactly one test: {report}"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri does not support fstatfs or file-backed memory mappings"
    )]
    fn an_image_mapped_from_a_shared_folder_moves_to_a_private_copy_that_outlives_its_removal() {
        let scratch =
            std::env::temp_dir().join(format!("debar-shared-to-private-{}", std::process::id()));
        let copy_directory = scratch.join("copies");
        std::fs::create_dir_all(&copy_directory).unwrap();
        let image = scratch.join("image");
        let contents = declaring_its_length(4096);
        std::fs::write(&image, &contents).unwrap();
        std::fs::set_permissions(&image, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .unwrap();
        let rules = MappingRules {
            copy_directory: &copy_directory,
            largest_copied: u64::MAX,
            declared_length: EIGHT_BYTES,
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::WrittenOnlyByItsPublisher,
        };
        let shared = MappedFile::map(
            Mappable::in_place(
                UnchangeableFile::open(&image).unwrap(),
                Placement::InPlaceFromASharedFolder {
                    filesystem: FilesystemType(0x6969),
                },
            ),
            &image,
        )
        .unwrap();

        let copied = shared.private_copy(&image, &rules).unwrap();
        let identity_of_the_shared_image = shared.source_identity(&image).unwrap();
        drop(shared);
        std::fs::remove_file(&image).unwrap();
        let bytes = copied.bytes().to_vec();
        let placement = copied.placement();
        let identity = copied.source_identity(&image).unwrap();
        let names_left = std::fs::read_dir(&copy_directory).unwrap().count();
        drop(copied);
        std::fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(bytes, contents);
        assert!(
            matches!(placement, Placement::PrivateCopy { .. }),
            "{placement:?}"
        );
        assert_eq!(identity, identity_of_the_shared_image);
        assert_eq!(names_left, 0, "the copy leaves no name");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri does not support fstatfs or file-backed memory mappings"
    )]
    fn a_private_copy_takes_every_byte_whatever_was_read_from_the_mapped_file_before() {
        let scratch =
            std::env::temp_dir().join(format!("debar-copy-from-the-start-{}", std::process::id()));
        let copy_directory = scratch.join("copies");
        std::fs::create_dir_all(&copy_directory).unwrap();
        let image = scratch.join("image");
        let contents = declaring_its_length(4096);
        std::fs::write(&image, &contents).unwrap();
        std::fs::set_permissions(&image, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .unwrap();
        let rules = MappingRules {
            copy_directory: &copy_directory,
            largest_copied: u64::MAX,
            declared_length: EIGHT_BYTES,
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::WrittenOnlyByItsPublisher,
        };
        let shared = MappedFile::map(
            Mappable::in_place(
                UnchangeableFile::open(&image).unwrap(),
                Placement::InPlaceFromASharedFolder {
                    filesystem: FilesystemType(0x6969),
                },
            ),
            &image,
        )
        .unwrap();
        let mut read_by_an_earlier_attempt = [0; 1000];
        (&shared.source)
            .read_exact(&mut read_by_an_earlier_attempt)
            .unwrap();

        let copied = shared
            .private_copy(&image, &rules)
            .map(|copy| copy.bytes().to_vec());
        drop(shared);
        std::fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(copied.unwrap(), contents);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a directory as a file")]
    fn a_header_that_cannot_be_read_is_reported_with_its_reason() {
        let directory = std::env::temp_dir();
        let unreadable = File::open(&directory).unwrap();

        let refused = declared_length_of(&unreadable, EIGHT_BYTES);

        assert!(
            matches!(
                &refused,
                Err(CopyRefusal::ReadingTheHeader { reason })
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
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::NotDeclared,
        };

        let source = UnchangeableFile::open(&image).unwrap();
        let copied = Mappable::copy(
            source,
            CopiedBytes::FreshlyOpenedFile,
            FilesystemType(0),
            &image,
            &rules,
            open_unlinked_copy,
        )
        .unwrap();
        let mapped = MappedFile::map(copied, &image).unwrap();
        let names_left = std::fs::read_dir(&copy_directory).unwrap().count();
        let bytes = mapped.bytes().to_vec();
        let source_identity = crate::filesystem::identity_of(&image).unwrap();
        assert_eq!(
            Some(mapped.source_identity(&image).unwrap()),
            source_identity
        );
        drop(mapped);
        std::fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(bytes, contents);
        assert_eq!(names_left, 0, "the copy leaves no name");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH or list a descriptor through /proc"
    )]
    fn a_copy_sweeps_only_empty_leftover_copies_this_user_owns() {
        let copy_directory =
            std::env::temp_dir().join(format!("debar-copy-sweep-{}", std::process::id()));
        std::fs::create_dir_all(&copy_directory).unwrap();
        let leftover = copy_directory.join(format!("{COPY_NAME_PREFIX}left-by-a-crash"));
        let holding_bytes = copy_directory.join(format!("{COPY_NAME_PREFIX}holding-bytes"));
        let a_link = copy_directory.join(format!("{COPY_NAME_PREFIX}a-link"));
        let unrelated = copy_directory.join("unrelated");
        std::fs::write(&leftover, b"").unwrap();
        std::fs::write(&holding_bytes, b"bytes").unwrap();
        std::fs::write(&unrelated, b"").unwrap();
        std::os::unix::fs::symlink(&unrelated, &a_link).unwrap();

        sweep_leftover_copies(&DirectoryDescriptor::open(&copy_directory).unwrap()).unwrap();
        let kept = [&leftover, &holding_bytes, &unrelated]
            .map(|path| std::fs::symlink_metadata(path).is_ok());
        let link_kept = std::fs::symlink_metadata(&a_link).is_ok();
        std::fs::remove_dir_all(&copy_directory).unwrap();

        assert_eq!(kept, [false, true, true]);
        assert!(link_kept, "a link is never followed or removed");
    }

    #[test]
    fn only_a_refusal_to_list_the_copy_directory_skips_the_sweep() {
        let refused = io::Error::from_raw_os_error(libc::EACCES);
        let failed = io::Error::from_raw_os_error(libc::EIO);

        assert_eq!(
            names_to_sweep(Err(refused)).unwrap(),
            Vec::<OsString>::new()
        );
        assert_eq!(
            names_to_sweep(Err(failed)).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH or list a descriptor through /proc"
    )]
    fn a_sweep_examines_no_more_entries_than_its_bound() {
        let copy_directory =
            std::env::temp_dir().join(format!("debar-copy-sweep-bound-{}", std::process::id()));
        std::fs::create_dir_all(&copy_directory).unwrap();
        for leftover in 0..10 {
            std::fs::write(
                copy_directory.join(format!("{COPY_NAME_PREFIX}{leftover}")),
                b"",
            )
            .unwrap();
        }

        sweep_leftover_copies_among_the_first(
            &DirectoryDescriptor::open(&copy_directory).unwrap(),
            3,
        )
        .unwrap();
        let left = std::fs::read_dir(&copy_directory).unwrap().count();
        std::fs::remove_dir_all(&copy_directory).unwrap();

        assert_eq!(
            left, 7,
            "three entries examined, the rest left for the next load"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open with O_PATH or bind a socket")]
    fn a_file_at_the_image_path_that_is_not_a_regular_file_is_refused_before_it_is_opened() {
        let folder =
            std::env::temp_dir().join(format!("debar-unopened-socket-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let at = folder.join("served.image");
        let socket = std::os::unix::net::UnixListener::bind(&at).unwrap();
        let place = MappingPlace::hold(&at).unwrap();

        let refused = UnchangeableFile::open_in(&place).err();

        drop(socket);
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(
            matches!(refused, Some(MappingError::NotARegularFile { .. })),
            "a socket refuses to be opened, so a refusal after opening names the open: {refused:?}"
        );
    }
}
