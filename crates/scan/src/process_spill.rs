use std::path::Path;
use std::sync::{Arc, OnceLock};

use debar_formats::StoreFault;
use debar_platform::spill::{PrivateSpillDirectory, Spill, SpillFile, SpillSetupError};
use debar_platform::threads::{ThreadCount, cores_available};
use debar_platform::walk::ScansOwnDirectory;

pub const DEFAULT_SPILL_DIRECTORY: &str = "/var/tmp";

pub struct ProcessSpill {
    spill: Spill,
    pages_opened: PagesOpened,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PagesOpened {
    Charged,
    #[cfg(debug_assertions)]
    UnchargedToCompareScans,
}

impl ProcessSpill {
    #[must_use]
    pub fn in_directory(spill_directory: &Path, scans_at_once: ThreadCount) -> Arc<Self> {
        Arc::new(Self {
            spill: Spill::in_directory(spill_directory, scans_at_once.non_zero()),
            pages_opened: PagesOpened::Charged,
        })
    }

    #[cfg(debug_assertions)]
    #[must_use]
    pub fn opening_pages_uncharged_to_compare_scans(
        spill_directory: &Path,
        scans_at_once: ThreadCount,
    ) -> Arc<Self> {
        Arc::new(Self {
            spill: Spill::in_directory(spill_directory, scans_at_once.non_zero()),
            pages_opened: PagesOpened::UnchargedToCompareScans,
        })
    }

    #[must_use]
    pub fn in_the_default_directory() -> &'static Arc<Self> {
        static IN_THE_DEFAULT_DIRECTORY: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
        IN_THE_DEFAULT_DIRECTORY.get_or_init(|| {
            Self::in_directory(Path::new(DEFAULT_SPILL_DIRECTORY), cores_available())
        })
    }

    pub fn make_the_private_directory(&self) -> Result<PrivateSpillDirectory, SpillSetupError> {
        self.spill.make_the_private_directory()
    }

    #[must_use]
    pub fn private_directory_for_the_walk(&self) -> Option<ScansOwnDirectory> {
        self.spill.private_directory_for_the_walk()
    }

    pub(crate) const fn pages_opened(&self) -> PagesOpened {
        self.pages_opened
    }

    pub(crate) fn file_for_a_scan(&self) -> Result<SpillFile, StoreFault> {
        self.spill
            .file_for_a_scan()
            .map_err(StoreFault::SpillNotSetUp)
    }
}
