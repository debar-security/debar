mod directory_descriptor;
mod held_on_page;
mod key_pages;
mod private_directory;
mod sealing;
mod spill_file;

use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use key_pages::{KeyPages, KeyPagesError};
pub use private_directory::{KeptBecause, NotRemoved, SweepOutcome};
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

const MOST_SET_UPS: usize = 8;
const PROBE_PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 0,
};

pub struct Spill {
    made_in: PathBuf,
    scans_at_once: NonZeroUsize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    keys: Option<Arc<KeyPages>>,
    set_up: Option<SetUp>,
}

struct SetUp {
    directory: PrivateDirectory,
    swept: SweepOutcome,
}

impl Spill {
    #[must_use]
    pub fn in_directory(spill_directory: &Path, scans_at_once: NonZeroUsize) -> Self {
        Self {
            made_in: spill_directory.to_path_buf(),
            scans_at_once,
            state: Mutex::new(State::default()),
        }
    }

    pub fn set_up(&self) -> Result<(), SpillSetupError> {
        self.file_for_a_scan().map(drop)
    }

    pub fn file_for_a_scan(&self) -> Result<SpillFile, SpillSetupError> {
        let mut state = self.state();
        for _ in 0..MOST_SET_UPS {
            if state.set_up.is_none() {
                let directory = PrivateDirectory::make_in(&self.made_in)?;
                let swept = directory.sweep_the_others()?;
                let keys = match &state.keys {
                    Some(keys) => Arc::clone(keys),
                    None => {
                        KeyPages::lock(self.scans_at_once).map_err(SpillSetupError::KeyPages)?
                    }
                };
                match probe(&directory, &keys) {
                    Ok(()) => state.set_up = Some(SetUp { directory, swept }),
                    Err(gone) if gone.is_the_private_directory_gone() => {}
                    Err(error) => return Err(error),
                }
                state.keys = Some(keys);
            }
            let (Some(set_up), Some(keys)) = (&state.set_up, &state.keys) else {
                continue;
            };
            let key = keys.key_for_a_scan().map_err(SpillSetupError::KeyPages)?;
            match SpillFile::create_in(&set_up.directory, key) {
                Err(gone) if gone.is_the_private_directory_gone() => state.set_up = None,
                made => return made,
            }
        }
        Err(SpillSetupError::PrivateDirectoryKeptVanishing {
            spill_directory: self.made_in.clone(),
        })
    }

    #[must_use]
    pub fn private_directory(&self) -> Option<PathBuf> {
        self.state()
            .set_up
            .as_ref()
            .map(|set_up| set_up.directory.path().to_path_buf())
    }

    #[must_use]
    pub fn sweep(&self) -> Option<SweepOutcome> {
        self.state()
            .set_up
            .as_ref()
            .map(|set_up| set_up.swept.clone())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn probe(
    private_directory: &PrivateDirectory,
    keys: &Arc<KeyPages>,
) -> Result<(), SpillSetupError> {
    let key = keys.key_for_a_scan().map_err(SpillSetupError::KeyPages)?;
    let mut file = SpillFile::create_in(private_directory, key)?;
    let mut chunk = vec![0; CHUNK_BYTES];
    fill_with_random_bytes(&mut chunk).map_err(SpillSetupError::Randomness)?;
    let seal = file
        .seal_chunk(Slot(0), PROBE_PLACE, &chunk)
        .map_err(SpillSetupError::ProbeWrite)?;
    file.open_chunk(Slot(0), PROBE_PLACE, seal, &mut chunk)
        .map_err(SpillSetupError::ProbeRead)
}

#[derive(Debug)]
pub enum SpillSetupError {
    MakeDirectory {
        path: PathBuf,
        reason: io::Error,
    },
    NoUnusedName {
        spill_directory: PathBuf,
    },
    Lock {
        path: PathBuf,
        reason: io::Error,
    },
    Sweep {
        path: PathBuf,
        reason: io::Error,
    },
    SpillFile {
        path: PathBuf,
        reason: io::Error,
    },
    KeyPages(KeyPagesError),
    Randomness(RandomnessUnavailable),
    ProbeWrite(SpillWriteError),
    ProbeRead(SpillReadError),
    PrivateDirectoryKeptVanishing {
        spill_directory: PathBuf,
    },
    NoRenamingWithoutReplacing {
        spill_directory: PathBuf,
        reason: io::Error,
    },
}

impl SpillSetupError {
    fn is_the_private_directory_gone(&self) -> bool {
        matches!(self, Self::SpillFile { reason, .. } if reason.kind() == io::ErrorKind::NotFound)
    }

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
            | Self::ProbeRead(_)
            | Self::PrivateDirectoryKeptVanishing { .. }
            | Self::NoRenamingWithoutReplacing { .. } => false,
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
            Self::NoRenamingWithoutReplacing {
                spill_directory,
                reason,
            } => write!(
                formatter,
                "the filesystem holding {} does not support renaming without replacing (RENAME_NOREPLACE), which the private spill directory is made with: {reason}; choose a spill.directory on another filesystem",
                spill_directory.display()
            ),
            Self::PrivateDirectoryKeptVanishing { spill_directory } => write!(
                formatter,
                "the private spill directory made in {} was removed each of the {MOST_SET_UPS} times it was made",
                spill_directory.display()
            ),
        }
    }
}

impl std::error::Error for SpillSetupError {}
