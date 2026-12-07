use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use debar_platform::spill::{Spill, SpillFile, SpillSetupError};

pub const DEFAULT_SPILL_DIRECTORY: &str = "/var/tmp";

pub struct ProcessSpill {
    spill: Spill,
    a_scan_spills: Mutex<bool>,
    turn_ended: Condvar,
}

impl ProcessSpill {
    #[must_use]
    pub fn in_directory(spill_directory: &Path) -> Arc<Self> {
        Arc::new(Self {
            spill: Spill::in_directory(spill_directory, NonZeroUsize::MIN),
            a_scan_spills: Mutex::new(false),
            turn_ended: Condvar::new(),
        })
    }

    #[must_use]
    pub fn in_the_default_directory() -> &'static Arc<Self> {
        static IN_THE_DEFAULT_DIRECTORY: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
        IN_THE_DEFAULT_DIRECTORY
            .get_or_init(|| Self::in_directory(Path::new(DEFAULT_SPILL_DIRECTORY)))
    }

    pub(crate) fn turn_to_spill(self: &Arc<Self>) -> Result<SpillTurn, SpillSetupError> {
        let mut a_scan_spills = self
            .turn_ended
            .wait_while(self.spilling(), |a_scan_spills| *a_scan_spills)
            .unwrap_or_else(PoisonError::into_inner);
        *a_scan_spills = true;
        drop(a_scan_spills);
        let mut turn = SpillTurn {
            process: Arc::clone(self),
            file: None,
        };
        turn.file = Some(self.spill.file_for_a_scan()?);
        Ok(turn)
    }

    fn spilling(&self) -> MutexGuard<'_, bool> {
        self.a_scan_spills
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct SpillTurn {
    process: Arc<ProcessSpill>,
    file: Option<SpillFile>,
}

impl SpillTurn {
    pub(crate) fn file(&mut self) -> Option<&mut SpillFile> {
        self.file.as_mut()
    }
}

impl Drop for SpillTurn {
    fn drop(&mut self) {
        drop(self.file.take());
        *self.process.spilling() = false;
        self.process.turn_ended.notify_one();
    }
}
