use std::fmt;
use std::path::PathBuf;

use debar_platform::filesystem::{MemoryLimitSetBy, memory_this_process_may_use};

use crate::confinement::SpillSetupError;
use crate::effective_settings::{PeakMemory, SettingsWarning};
use crate::scanner::Scanner;

pub const SERVERLESS_RECIPE: &str = "docs/serverless.md";

#[derive(Debug)]
pub enum StartRefusal {
    SpillNotMade(SpillSetupError),
    MemoryUnread {
        reason: String,
    },
    MemoryBelowOneScansPeak {
        may_use: u64,
        set_by: MemorySetBy,
        peak: PeakMemory,
    },
    SpillDirectoryShort(SettingsWarning),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemorySetBy {
    ControlGroup(PathBuf),
    MachineMemory,
}

impl Scanner {
    pub fn refuse_unless_this_machine_holds_one_scan(&self) -> Result<(), StartRefusal> {
        if !self.settings().command_settings().spill_check_at_start {
            return Ok(());
        }
        self.make_the_private_spill_directory()
            .map_err(StartRefusal::SpillNotMade)?;
        self.refuse_memory_below_one_scans_peak()?;
        match self.settings().spill_directory_short_of_space() {
            Some(short) => Err(StartRefusal::SpillDirectoryShort(short)),
            None => Ok(()),
        }
    }

    fn refuse_memory_below_one_scans_peak(&self) -> Result<(), StartRefusal> {
        let may_use =
            memory_this_process_may_use().map_err(|unread| StartRefusal::MemoryUnread {
                reason: unread.to_string(),
            })?;
        let peak = self.settings().one_scans_peak_memory();
        let fits = match peak {
            PeakMemory::Bounded(bytes) => bytes <= may_use.bytes,
            PeakMemory::Unbounded => false,
        };
        if fits {
            return Ok(());
        }
        Err(StartRefusal::MemoryBelowOneScansPeak {
            may_use: may_use.bytes,
            set_by: match may_use.set_by {
                MemoryLimitSetBy::ControlGroup(limit_file) => MemorySetBy::ControlGroup(limit_file),
                MemoryLimitSetBy::MachineMemory => MemorySetBy::MachineMemory,
            },
            peak,
        })
    }
}

impl fmt::Display for StartRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "spill.check-at-start: ")?;
        match self {
            Self::SpillNotMade(error) => write!(
                formatter,
                "the private spill directory cannot be made in spill.directory: {error}"
            )?,
            Self::MemoryUnread { reason } => write!(
                formatter,
                "the memory this process may use cannot be read: {reason}"
            )?,
            Self::MemoryBelowOneScansPeak {
                may_use,
                set_by,
                peak,
            } => {
                let set_by = match set_by {
                    MemorySetBy::ControlGroup(limit_file) => {
                        format!("its control group's limit in {}", limit_file.display())
                    }
                    MemorySetBy::MachineMemory => "the machine's memory".to_owned(),
                };
                match peak {
                    PeakMemory::Bounded(peak) => write!(
                        formatter,
                        "this process may use {may_use} bytes of memory ({set_by}), less than one scan's peak at these settings, {peak} bytes"
                    )?,
                    PeakMemory::Unbounded => write!(
                        formatter,
                        "one scan's peak at these settings is unbounded, more than the {may_use} bytes of memory this process may use ({set_by})"
                    )?,
                }
            }
            Self::SpillDirectoryShort(short) => write!(formatter, "{short}")?,
        }
        write!(
            formatter,
            "; nothing is scanned. The serverless recipe, {SERVERLESS_RECIPE}, sizes a function's memory and temporary space for one scan"
        )
    }
}

impl std::error::Error for StartRefusal {}
