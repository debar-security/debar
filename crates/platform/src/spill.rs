mod held_on_page;
mod key_pages;
mod private_directory;
mod sealing;
mod spill_file;

use std::fmt;
use std::fs::File;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use key_pages::{KeyPages, KeyPagesError};
pub use private_directory::{KeptBecause, NotRemoved, NotTrustedBecause, SweepOutcome};
pub use sealing::{
    CHUNK_BYTES, ChunkPlace, OpeningError, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, SLOT_BYTES,
    ScanKey, Seal, SealedSlot, SealingError, SpilledContent,
};
pub use spill_file::{Slot, SpillFile, SpillReadError, SpillWriteError};

use private_directory::PrivateDirectory;
use spill_file::is_a_shortage_of_disk;

use crate::effective_user::RefusedOwner;
use crate::process::making_directories_refused;
use crate::randomness::{RandomnessUnavailable, fill_with_random_bytes};
use crate::walk::ScansOwnDirectory;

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
    made_ahead: Option<SetUp>,
    only_made_ahead: Option<NotMadeAhead>,
}

#[derive(Debug)]
pub struct PrivateSpillDirectory {
    path: PathBuf,
    held: File,
}

impl PrivateSpillDirectory {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn held(&self) -> &File {
        &self.held
    }

    fn of(directory: &PrivateDirectory) -> Result<Self, SpillSetupError> {
        let path = directory.path().to_path_buf();
        match directory.descriptor().held_again() {
            Ok(held) => Ok(Self { path, held }),
            Err(reason) => Err(SpillSetupError::HoldDirectory { path, reason }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotMadeAhead {
    shortage: Option<Shortage>,
    reason: String,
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

    pub fn make_the_private_directory(&self) -> Result<PrivateSpillDirectory, SpillSetupError> {
        let mut state = self.state();
        if let Some(set_up) = state.set_up.as_ref().or(state.made_ahead.as_ref()) {
            return PrivateSpillDirectory::of(&set_up.directory);
        }
        let made = PrivateDirectory::make_in(&self.made_in).and_then(|directory| {
            let swept = directory.sweep_the_others()?;
            let held = PrivateSpillDirectory::of(&directory)?;
            Ok((SetUp { directory, swept }, held))
        });
        match made {
            Ok((made, held)) => {
                let path = made.directory.path().to_path_buf();
                state.made_ahead = Some(made);
                state.only_made_ahead = Some(NotMadeAhead {
                    shortage: None,
                    reason: format!(
                        "the private spill directory {} is gone, and this process makes no other once confined",
                        path.display()
                    ),
                });
                Ok(held)
            }
            Err(error) => {
                state.only_made_ahead = Some(NotMadeAhead {
                    shortage: error.shortage(),
                    reason: error.to_string(),
                });
                Err(error)
            }
        }
    }

    pub fn file_for_a_scan(&self) -> Result<SpillFile, SpillSetupError> {
        self.file_for_a_scan_probed_by(&mut probe)
    }

    fn file_for_a_scan_probed_by(
        &self,
        probe: &mut impl FnMut(&PrivateDirectory, &Arc<KeyPages>) -> Result<(), SpillSetupError>,
    ) -> Result<SpillFile, SpillSetupError> {
        let mut state = self.state();
        let mut keys_not_yet_proved = None;
        for _ in 0..MOST_SET_UPS {
            if state.set_up.is_none() {
                let SetUp { directory, swept } = if let Some(made_ahead) = state.made_ahead.take() {
                    made_ahead
                } else if let Some(not_made) = &state.only_made_ahead
                    && making_directories_refused()
                {
                    return Err(SpillSetupError::NotMadeAhead(not_made.clone()));
                } else {
                    let directory = PrivateDirectory::make_in(&self.made_in)?;
                    let swept = directory.sweep_the_others()?;
                    SetUp { directory, swept }
                };
                let keys = match state.keys.as_ref().or(keys_not_yet_proved.as_ref()) {
                    Some(keys) => Arc::clone(keys),
                    None => match KeyPages::up_to(self.scans_at_once) {
                        Ok(keys) => keys,
                        Err(short) => {
                            state.made_ahead = Some(SetUp { directory, swept });
                            return Err(SpillSetupError::KeyPages(short));
                        }
                    },
                };
                match probe(&directory, &keys) {
                    Ok(()) => {
                        state.set_up = Some(SetUp { directory, swept });
                        state.keys = Some(keys);
                    }
                    Err(gone) if gone.is_the_private_directory_gone() => {
                        if state.keys.is_none() {
                            keys_not_yet_proved = Some(keys);
                        }
                        continue;
                    }
                    Err(error) => {
                        state.made_ahead = Some(SetUp { directory, swept });
                        return Err(error);
                    }
                }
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
        let state = self.state();
        state
            .set_up
            .as_ref()
            .or(state.made_ahead.as_ref())
            .map(|set_up| set_up.directory.path().to_path_buf())
    }

    #[must_use]
    pub fn private_directory_for_the_walk(&self) -> Option<ScansOwnDirectory> {
        let state = self.state();
        state
            .set_up
            .as_ref()
            .or(state.made_ahead.as_ref())
            .and_then(|set_up| set_up.directory.descriptor().held_again().ok())
            .and_then(|held| ScansOwnDirectory::held(held).ok())
    }

    #[must_use]
    pub fn sweep(&self) -> Option<SweepOutcome> {
        let state = self.state();
        state
            .set_up
            .as_ref()
            .or(state.made_ahead.as_ref())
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortage {
    Disk,
    FileDescriptors,
    LockedMemory,
    SpillKeys,
}

fn shortage_behind(reason: &io::Error) -> Option<Shortage> {
    if is_a_shortage_of_disk(reason) {
        Some(Shortage::Disk)
    } else if matches!(reason.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        Some(Shortage::FileDescriptors)
    } else {
        None
    }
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
    SpillFileStillNamed {
        path: PathBuf,
        links: u64,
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
    SpillDirectoryNotTrusted {
        spill_directory: PathBuf,
        because: NotTrustedBecause,
    },
    NotMadeAhead(NotMadeAhead),
    HoldDirectory {
        path: PathBuf,
        reason: io::Error,
    },
}

impl SpillSetupError {
    fn is_the_private_directory_gone(&self) -> bool {
        matches!(self, Self::SpillFile { reason, .. } if reason.kind() == io::ErrorKind::NotFound)
    }

    #[must_use]
    pub fn shortage(&self) -> Option<Shortage> {
        match self {
            Self::MakeDirectory { reason, .. }
            | Self::HoldDirectory { reason, .. }
            | Self::Lock { reason, .. }
            | Self::Sweep { reason, .. }
            | Self::SpillFile { reason, .. }
            | Self::NoRenamingWithoutReplacing { reason, .. } => shortage_behind(reason),
            Self::ProbeWrite(SpillWriteError::DiskFull { .. }) => Some(Shortage::Disk),
            Self::KeyPages(KeyPagesError::Lock { reason })
                if matches!(reason.raw_os_error(), Some(libc::EAGAIN | libc::ENOMEM)) =>
            {
                Some(Shortage::LockedMemory)
            }
            Self::KeyPages(KeyPagesError::EveryKeyTaken { .. }) => Some(Shortage::SpillKeys),
            Self::NotMadeAhead(not_made) => not_made.shortage,
            Self::ProbeWrite(
                SpillWriteError::Failed { .. }
                | SpillWriteError::NotSealed(_)
                | SpillWriteError::SlotBeyondReach { .. },
            )
            | Self::NoUnusedName { .. }
            | Self::KeyPages(_)
            | Self::Randomness(_)
            | Self::ProbeRead(_)
            | Self::PrivateDirectoryKeptVanishing { .. }
            | Self::SpillDirectoryNotTrusted { .. }
            | Self::SpillFileStillNamed { .. } => None,
        }
    }
}

impl fmt::Display for SpillSetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotMadeAhead(not_made) => formatter.write_str(&not_made.reason),
            Self::MakeDirectory { path, reason } => write!(
                formatter,
                "cannot make the private spill directory {}: {reason}",
                path.display()
            ),
            Self::HoldDirectory { path, reason } => write!(
                formatter,
                "cannot hold the private spill directory {} open for the confinement's rules: {reason}",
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
            Self::SpillFileStillNamed { path, links } => write!(
                formatter,
                "a spill file made in {} still has {links} names after it was unlinked, so another party could reach it; it is not used",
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
            Self::SpillDirectoryNotTrusted {
                spill_directory,
                because,
            } => {
                write!(
                    formatter,
                    "the spill directory {} ",
                    spill_directory.display()
                )?;
                match because {
                    NotTrustedBecause::OwnedBy(owner) => write!(
                        formatter,
                        "is owned by {}, who could rename or remove what Debar makes in it; choose a spill.directory owned by the user Debar runs as or by the administrator",
                        RefusedOwner(*owner)
                    ),
                    NotTrustedBecause::WritableByOthersWithoutStickyBit => write!(
                        formatter,
                        "may be written by other users and has no sticky bit, so they could rename or remove what Debar makes in it; set its sticky bit or choose another spill.directory"
                    ),
                    NotTrustedBecause::WritableByOthers => write!(
                        formatter,
                        "may be written by other users; choose a directory only this user writes"
                    ),
                    NotTrustedBecause::ALinkInItsPath(link) => write!(
                        formatter,
                        "is reached through the symbolic link {}, which could be pointed elsewhere; name the directory itself, with no link in its path",
                        link.display()
                    ),
                    NotTrustedBecause::AParentStepInItsPath => write!(
                        formatter,
                        "names a parent step (..); name the directory itself, with no .. in its path"
                    ),
                }
            }
            Self::PrivateDirectoryKeptVanishing { spill_directory } => write!(
                formatter,
                "the private spill directory made in {} was removed each of the {MOST_SET_UPS} times it was made",
                spill_directory.display()
            ),
        }
    }
}

impl std::error::Error for SpillSetupError {}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;

    fn spill_in(test: &str, scans_at_once: NonZeroUsize) -> (PathBuf, Spill) {
        let directory = std::env::temp_dir()
            .join(format!("debar-spill-unit-tests-{}", std::process::id()))
            .join(test);
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let spill = Spill::in_directory(&directory, scans_at_once);
        (directory, spill)
    }

    fn always_gone(
        locked: &mut Vec<Weak<KeyPages>>,
    ) -> impl FnMut(&PrivateDirectory, &Arc<KeyPages>) -> Result<(), SpillSetupError> {
        |directory, keys| {
            locked.push(Arc::downgrade(keys));
            Err(SpillSetupError::SpillFile {
                path: directory.path().to_path_buf(),
                reason: io::Error::from(io::ErrorKind::NotFound),
            })
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot lock memory")]
    fn an_unconfined_spill_tries_again_after_its_directory_could_not_be_made_ahead() {
        let (directory, _) = spill_in("made-ahead-then-tried-again", NonZeroUsize::MIN);
        let missing = directory.join("not-yet");
        let spill = Spill::in_directory(&missing, NonZeroUsize::MIN);
        assert!(spill.make_the_private_directory().is_err());
        std::fs::create_dir(&missing).unwrap();
        assert!(spill.file_for_a_scan().is_ok());
        assert!(spill.private_directory().is_some());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot lock memory")]
    fn an_unconfined_spill_makes_another_directory_after_the_one_made_ahead_vanishes() {
        let (_, spill) = spill_in("made-ahead-then-vanished", NonZeroUsize::MIN);
        let made_ahead = spill.make_the_private_directory().unwrap();
        std::fs::remove_dir_all(made_ahead.path()).unwrap();
        assert!(spill.file_for_a_scan().is_ok());
        let made_again = spill.private_directory().unwrap();
        assert_ne!(made_again, made_ahead.path());
        assert!(made_again.is_dir());
    }

    fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        (metadata.dev(), metadata.ino())
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a directory by its descriptor")]
    fn the_private_directory_handed_to_confinement_is_the_one_made_and_locked_whatever_its_path_now_names()
     {
        let (directory, spill) = spill_in("held-for-confinement", NonZeroUsize::MIN);
        let handed = spill.make_the_private_directory().unwrap();
        let made = identity(
            &spill
                .state()
                .made_ahead
                .as_ref()
                .unwrap()
                .directory
                .descriptor()
                .metadata()
                .unwrap(),
        );
        assert_eq!(identity(&handed.held().metadata().unwrap()), made);

        std::fs::rename(handed.path(), directory.join("moved-aside")).unwrap();
        std::fs::create_dir(handed.path()).unwrap();
        let put_in_its_place = identity(&std::fs::metadata(handed.path()).unwrap());

        assert_ne!(put_in_its_place, made);
        assert_eq!(identity(&handed.held().metadata().unwrap()), made);
        let handed_again = spill.make_the_private_directory().unwrap();
        assert_eq!(identity(&handed_again.held().metadata().unwrap()), made);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot lock memory")]
    fn key_pages_locked_by_a_setup_that_never_succeeds_are_released_with_its_error() {
        let (_, spill) = spill_in("never-set-up", NonZeroUsize::MIN);
        let mut locked = Vec::new();

        let outcome = spill.file_for_a_scan_probed_by(&mut always_gone(&mut locked));

        assert!(matches!(
            outcome,
            Err(SpillSetupError::PrivateDirectoryKeptVanishing { .. })
        ));
        assert_eq!(locked.len(), MOST_SET_UPS);
        assert!(locked.iter().all(|pool| pool.ptr_eq(&locked[0])));
        assert!(locked[0].upgrade().is_none());
        assert!(spill.state().keys.is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot lock memory")]
    fn key_pages_that_live_scans_use_are_kept_when_setting_up_again_fails() {
        let (_, spill) = spill_in("set-up-again", NonZeroUsize::new(2).unwrap());
        let live_scan = spill.file_for_a_scan().unwrap();
        let in_use = Arc::downgrade(spill.state().keys.as_ref().unwrap());
        std::fs::remove_dir_all(spill.private_directory().unwrap()).unwrap();
        let mut locked = Vec::new();

        let outcome = spill.file_for_a_scan_probed_by(&mut always_gone(&mut locked));

        assert!(matches!(
            outcome,
            Err(SpillSetupError::PrivateDirectoryKeptVanishing { .. })
        ));
        assert!(locked.iter().all(|pool| pool.ptr_eq(&in_use)));
        assert!(spill.state().keys.is_some());
        drop(live_scan);
    }
}
