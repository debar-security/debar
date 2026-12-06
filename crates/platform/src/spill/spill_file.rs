use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use super::SpillSetupError;
use super::directory_descriptor::ChildFile;
use super::private_directory::{PrivateDirectory, random_name};
use super::sealing::{
    CHUNK_BYTES, ChunkPlace, OpeningError, PageInChunk, SLOT_BYTES, ScanKey, Seal, SealedSlot,
    SealingError, ciphertext_offset_in_slot, tag_offset_in_slot,
};

const NAMED_FILE_PREFIX: &str = "spill-";
const RANDOM_NAME_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot(pub u64);

#[derive(Debug)]
pub enum SpillWriteError {
    DiskFull { reason: io::Error },
    Failed { reason: io::Error },
    NotSealed(SealingError),
    SlotBeyondReach { slot: Slot },
}

impl SpillWriteError {
    fn from_io(reason: io::Error) -> Self {
        if is_a_shortage_of_disk(&reason) {
            Self::DiskFull { reason }
        } else {
            Self::Failed { reason }
        }
    }
}

impl fmt::Display for SpillWriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiskFull { reason } => {
                write!(formatter, "the disk has no room for the spill: {reason}")
            }
            Self::Failed { reason } => write!(formatter, "cannot write the spill: {reason}"),
            Self::NotSealed(error) => write!(formatter, "{error}"),
            Self::SlotBeyondReach { slot } => write!(
                formatter,
                "spill slot {} lies beyond the largest file offset",
                slot.0
            ),
        }
    }
}

impl std::error::Error for SpillWriteError {}

#[derive(Debug)]
pub enum SpillReadError {
    Unreadable { reason: io::Error },
    NotOpened(OpeningError),
    SlotBeyondReach { slot: Slot },
}

impl fmt::Display for SpillReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { reason } => write!(formatter, "cannot read the spill: {reason}"),
            Self::NotOpened(error) => write!(formatter, "{error}"),
            Self::SlotBeyondReach { slot } => write!(
                formatter,
                "spill slot {} lies beyond the largest file offset",
                slot.0
            ),
        }
    }
}

impl std::error::Error for SpillReadError {}

pub struct SpillFile {
    file: File,
    key: ScanKey,
    sealed: SealedSlot,
}

impl SpillFile {
    pub(super) fn create_in(
        directory: &PrivateDirectory,
        key: ScanKey,
    ) -> Result<Self, SpillSetupError> {
        Ok(Self {
            file: unnamed_file_in(directory)?,
            key,
            sealed: SealedSlot::new(),
        })
    }

    pub fn seal_chunk(
        &mut self,
        slot: Slot,
        place: ChunkPlace,
        chunk: &[u8],
    ) -> Result<Seal, SpillWriteError> {
        let start = slot_start(slot).ok_or(SpillWriteError::SlotBeyondReach { slot })?;
        let tags_start =
            offset_in_slot(start, CHUNK_BYTES).ok_or(SpillWriteError::SlotBeyondReach { slot })?;
        let seal = self
            .key
            .seal_chunk(place, chunk, &mut self.sealed)
            .map_err(SpillWriteError::NotSealed)?;
        self.file
            .write_all_at(self.sealed.ciphertext(), start)
            .and_then(|()| self.file.write_all_at(self.sealed.tags(), tags_start))
            .map_err(SpillWriteError::from_io)?;
        Ok(seal)
    }

    pub fn open_page(
        &mut self,
        slot: Slot,
        place: ChunkPlace,
        seal: Seal,
        page: PageInChunk,
        into: &mut [u8],
    ) -> Result<(), SpillReadError> {
        let start = slot_start(slot).ok_or(SpillReadError::SlotBeyondReach { slot })?;
        let ciphertext_at = offset_in_slot(start, ciphertext_offset_in_slot(page))
            .ok_or(SpillReadError::SlotBeyondReach { slot })?;
        let tag_at = offset_in_slot(start, tag_offset_in_slot(page))
            .ok_or(SpillReadError::SlotBeyondReach { slot })?;
        let (ciphertext, tag) = self.sealed.page_mut(page).ok_or(SpillReadError::NotOpened(
            OpeningError::DoesNotOpen { page },
        ))?;
        let page_bytes = ciphertext
            .get_mut(..into.len())
            .ok_or(SpillReadError::NotOpened(OpeningError::NotAPage {
                length: into.len(),
            }))?;
        self.file
            .read_exact_at(page_bytes, ciphertext_at)
            .and_then(|()| self.file.read_exact_at(tag, tag_at))
            .map_err(|reason| SpillReadError::Unreadable { reason })?;
        self.key
            .open_page(&self.sealed, place, seal, page, into)
            .map_err(SpillReadError::NotOpened)
    }

    pub fn open_chunk(
        &mut self,
        slot: Slot,
        place: ChunkPlace,
        seal: Seal,
        into: &mut [u8],
    ) -> Result<(), SpillReadError> {
        let start = slot_start(slot).ok_or(SpillReadError::SlotBeyondReach { slot })?;
        let tags_start =
            offset_in_slot(start, CHUNK_BYTES).ok_or(SpillReadError::SlotBeyondReach { slot })?;
        self.file
            .read_exact_at(self.sealed.ciphertext_mut(), start)
            .and_then(|()| self.file.read_exact_at(self.sealed.tags_mut(), tags_start))
            .map_err(|reason| SpillReadError::Unreadable { reason })?;
        self.key
            .open_chunk(&self.sealed, place, seal, into)
            .map_err(SpillReadError::NotOpened)
    }
}

fn slot_start(slot: Slot) -> Option<u64> {
    slot.0.checked_mul(u64::try_from(SLOT_BYTES).ok()?)
}

fn offset_in_slot(start: u64, offset: impl Into<Option<usize>>) -> Option<u64> {
    start.checked_add(u64::try_from(offset.into()?).ok()?)
}

pub(super) fn is_a_shortage_of_disk(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

fn unnamed_file_in(private: &PrivateDirectory) -> Result<File, SpillSetupError> {
    let failed = |reason| SpillSetupError::SpillFile {
        path: private.path().to_path_buf(),
        reason,
    };
    if !private.still_holds_its_lock().map_err(failed)? {
        return Err(failed(io::Error::from(io::ErrorKind::NotFound)));
    }
    let directory = private.descriptor();
    match directory.open_unnamed_file() {
        Ok(file) => return Ok(file),
        Err(unsupported) if has_no_unnamed_files(&unsupported) => {}
        Err(reason) => return Err(failed(reason)),
    }
    let named = OsString::from(random_name(RANDOM_NAME_BYTES, NAMED_FILE_PREFIX)?);
    let file = directory
        .open_child_file(&named, ChildFile::CreatedHere)
        .map_err(failed)?;
    directory.remove_child(&named, false).map_err(failed)?;
    Ok(file)
}

fn has_no_unnamed_files(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL)
    )
}
