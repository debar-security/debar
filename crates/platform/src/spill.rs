mod key_pages;
mod private_directory;
mod sealing;
mod spill_file;

use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use key_pages::{KeyPages, KeyPagesError};
pub use sealing::{
    CHUNK_BYTES, ChunkPlace, OpeningError, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, SLOT_BYTES,
    ScanKey, Seal, SealedSlot, SealingError, SpilledContent,
};
pub use spill_file::{Slot, SpillFile, SpillReadError, SpillWriteError};

use private_directory::PrivateDirectory;
use spill_file::is_a_shortage_of_disk;

use crate::randomness::{RandomnessUnavailable, fill_with_random_bytes};

pub const SLOTS_PER_STEP: u64 = 128;
pub const STEP_BYTES: u64 = 16_842_752;

const PROBE_PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 0,
};

pub struct Spill {
    directory: PrivateDirectory,
    keys: Arc<KeyPages>,
}

impl Spill {
    pub fn set_up(
        spill_directory: &Path,
        scans_at_once: NonZeroUsize,
    ) -> Result<Self, SpillSetupError> {
        let directory = PrivateDirectory::make_in(spill_directory)?;
        directory.sweep_the_others()?;
        let keys = KeyPages::lock(scans_at_once).map_err(SpillSetupError::KeyPages)?;
        let spill = Self { directory, keys };
        spill.probe()?;
        Ok(spill)
    }

    pub fn file_for_a_scan(&self) -> Result<SpillFile, SpillSetupError> {
        let key = self
            .keys
            .key_for_a_scan()
            .map_err(SpillSetupError::KeyPages)?;
        SpillFile::create_in(self.directory.path(), key)
    }

    #[must_use]
    pub fn private_directory(&self) -> &Path {
        self.directory.path()
    }

    fn probe(&self) -> Result<(), SpillSetupError> {
        let mut file = self.file_for_a_scan()?;
        let mut chunk = vec![0; CHUNK_BYTES];
        fill_with_random_bytes(&mut chunk).map_err(SpillSetupError::Randomness)?;
        let seal = file
            .seal_chunk(Slot(0), PROBE_PLACE, &chunk)
            .map_err(SpillSetupError::ProbeWrite)?;
        file.open_chunk(Slot(0), PROBE_PLACE, seal, &mut chunk)
            .map_err(SpillSetupError::ProbeRead)
    }
}

#[derive(Debug)]
pub enum SpillSetupError {
    MakeDirectory { path: PathBuf, reason: io::Error },
    NoUnusedName { spill_directory: PathBuf },
    Lock { path: PathBuf, reason: io::Error },
    Sweep { path: PathBuf, reason: io::Error },
    SpillFile { path: PathBuf, reason: io::Error },
    KeyPages(KeyPagesError),
    Randomness(RandomnessUnavailable),
    ProbeWrite(SpillWriteError),
    ProbeRead(SpillReadError),
}

impl SpillSetupError {
    #[must_use]
    pub fn is_a_shortage_of_disk(&self) -> bool {
        match self {
            Self::MakeDirectory { reason, .. }
            | Self::Lock { reason, .. }
            | Self::SpillFile { reason, .. } => is_a_shortage_of_disk(reason),
            Self::ProbeWrite(SpillWriteError::DiskFull { .. }) => true,
            Self::ProbeWrite(
                SpillWriteError::Failed { .. }
                | SpillWriteError::NotSealed(_)
                | SpillWriteError::SlotBeyondReach { .. },
            )
            | Self::NoUnusedName { .. }
            | Self::Sweep { .. }
            | Self::KeyPages(_)
            | Self::Randomness(_)
            | Self::ProbeRead(_) => false,
        }
    }
}

impl fmt::Display for SpillSetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MakeDirectory { path, reason } => write!(
                formatter,
                "cannot make the private spill directory {}: {reason}",
                path.display()
            ),
            Self::NoUnusedName { spill_directory } => write!(
                formatter,
                "every name drawn for a private spill directory in {} was taken",
                spill_directory.display()
            ),
            Self::Lock { path, reason } => write!(
                formatter,
                "cannot lock the private spill directory with {}: {reason}",
                path.display()
            ),
            Self::Sweep { path, reason } => write!(
                formatter,
                "cannot remove {}, a spill directory left by a process that has ended: {reason}",
                path.display()
            ),
            Self::SpillFile { path, reason } => write!(
                formatter,
                "cannot make a spill file in {}: {reason}",
                path.display()
            ),
            Self::KeyPages(error) => write!(formatter, "{error}"),
            Self::Randomness(error) => write!(formatter, "{error}"),
            Self::ProbeWrite(error) => {
                write!(
                    formatter,
                    "the spill's probe could not write a chunk: {error}"
                )
            }
            Self::ProbeRead(error) => write!(
                formatter,
                "the spill's probe could not read back the chunk it wrote: {error}"
            ),
        }
    }
}

impl std::error::Error for SpillSetupError {}
