use std::io;

use debar_platform::process::FreedMemory;
use debar_platform::threads::ThreadCount;

use crate::auto_from_the_environment::READY_PROCESS_BYTES;
use crate::effective_settings::EffectiveSettings;
use crate::image_handle::Image;
use crate::scanner::{Scanner, ScannerRefusal};

const PARTS_OF_THE_BUDGET_ONE_IS_KEPT_BESIDE: u64 = 8;

#[derive(Debug)]
pub struct MemoryEndedScansKeep(Option<FreedMemory>);

impl MemoryEndedScansKeep {
    pub fn bounded_in_this_program(settings: &EffectiveSettings) -> io::Result<Self> {
        let Some(budget) = settings.command_settings().memory_budget else {
            return Ok(Self(None));
        };
        let scan_threads =
            ThreadCount::new(settings.most_scans_at_once().scans).unwrap_or(ThreadCount::ONE);
        let most_kept = budget
            .checked_div(PARTS_OF_THE_BUDGET_ONE_IS_KEPT_BESIDE)
            .unwrap_or(0);
        FreedMemory::kept_within(most_kept, READY_PROCESS_BYTES, scan_threads)
            .map(|freed_memory| Self(Some(freed_memory)))
    }

    pub fn scanner(
        self,
        image: &Image,
        settings: EffectiveSettings,
    ) -> Result<Scanner, ScannerRefusal> {
        Scanner::giving_freed_memory_back(image, settings, self.0)
    }
}
