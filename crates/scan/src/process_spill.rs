use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, ThreadId};

use debar_formats::StoreFault;
use debar_platform::spill::{Spill, SpillFile};

pub const DEFAULT_SPILL_DIRECTORY: &str = "/var/tmp";

pub struct ProcessSpill {
    spill: Spill,
    spilling_on: Mutex<Option<ThreadId>>,
    turn_ended: Condvar,
}

impl ProcessSpill {
    #[must_use]
    pub fn in_directory(spill_directory: &Path) -> Arc<Self> {
        Arc::new(Self {
            spill: Spill::in_directory(spill_directory, NonZeroUsize::MIN),
            spilling_on: Mutex::new(None),
            turn_ended: Condvar::new(),
        })
    }

    #[must_use]
    pub fn in_the_default_directory() -> &'static Arc<Self> {
        static IN_THE_DEFAULT_DIRECTORY: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
        IN_THE_DEFAULT_DIRECTORY
            .get_or_init(|| Self::in_directory(Path::new(DEFAULT_SPILL_DIRECTORY)))
    }

    pub(crate) fn turn_to_spill(self: &Arc<Self>) -> Result<SpillTurn, StoreFault> {
        let this_thread = thread::current().id();
        let spilling_on = self.spilling_on();
        if *spilling_on == Some(this_thread) {
            return Err(StoreFault::SpillHeldByAnOuterScan);
        }
        let mut spilling_on = self
            .turn_ended
            .wait_while(spilling_on, |spilling_on| spilling_on.is_some())
            .unwrap_or_else(PoisonError::into_inner);
        *spilling_on = Some(this_thread);
        drop(spilling_on);
        let mut turn = SpillTurn {
            process: Arc::clone(self),
            file: None,
        };
        turn.file = Some(
            self.spill
                .file_for_a_scan()
                .map_err(StoreFault::SpillNotSetUp)?,
        );
        Ok(turn)
    }

    fn spilling_on(&self) -> MutexGuard<'_, Option<ThreadId>> {
        self.spilling_on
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
        *self.process.spilling_on() = None;
        self.process.turn_ended.notify_one();
    }
}
