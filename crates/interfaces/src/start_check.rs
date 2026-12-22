use std::fmt;
use std::path::PathBuf;

use debar_platform::filesystem::{
    MemoryLimitSetBy, free_bytes_for_this_user, memory_this_process_may_use,
};
use debar_platform::spill::STEP_BYTES;

use crate::auto_from_the_environment::SpillShareBelowOneStep;
use crate::confinement::SpillSetupError;
use crate::effective_settings::{PeakMemory, control_characters_escaped};
use crate::scanner::Scanner;

pub const SERVERLESS_RECIPE: &str = "docs/serverless.md";

#[derive(Debug)]
#[non_exhaustive]
pub enum StartRefusal {
    SpillNotMade(SpillSetupError),
    MemoryUnread {
        reason: String,
    },
    MemoryBelowWhatTheScansNeed {
        may_use: u64,
        set_by: MemorySetBy,
        need: MemoryNeeded,
    },
    SpillSpaceUnread {
        spill_directory: PathBuf,
        reason: String,
    },
    SpillSpaceBelowWhatTheScansNeed {
        spill_directory: PathBuf,
        free_bytes: u64,
        need: SpillNeeded,
    },
    SpillDirectoryBelowOneStepForEachScan(SpillShareBelowOneStep),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemorySetBy {
    ControlGroup(PathBuf),
    MachineMemory,
}

impl MemorySetBy {
    pub(crate) fn from_the_platform(set_by: MemoryLimitSetBy) -> Self {
        match set_by {
            MemoryLimitSetBy::ControlGroup(limit_file) => Self::ControlGroup(limit_file),
            MemoryLimitSetBy::MachineMemory => Self::MachineMemory,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryNeeded {
    pub one_scans_peak: PeakMemory,
    pub scans_at_once: usize,
    pub memory_budget: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpillNeeded {
    pub one_scans_spill: u64,
    pub scans_at_once: usize,
}

impl MemoryNeeded {
    #[must_use]
    pub fn bytes(self) -> Option<u64> {
        let every_scan = match self.one_scans_peak {
            PeakMemory::Bounded(peak) => {
                peak.checked_mul(u64::try_from(self.scans_at_once).unwrap_or(u64::MAX))
            }
            PeakMemory::Unbounded => None,
        };
        match (every_scan, self.memory_budget) {
            (Some(every_scan), Some(budget)) => Some(every_scan.min(budget)),
            (Some(every_scan), None) => Some(every_scan),
            (None, Some(budget)) if self.one_scans_peak != PeakMemory::Unbounded => Some(budget),
            (None, _) => None,
        }
    }
}

impl SpillNeeded {
    #[must_use]
    pub fn bytes(self) -> u64 {
        self.one_scans_spill
            .saturating_mul(u64::try_from(self.scans_at_once).unwrap_or(u64::MAX))
    }
}

impl Scanner {
    pub fn refuse_unless_this_machine_holds_one_scan(&self) -> Result<(), StartRefusal> {
        let process = self.settings().command_settings();
        if !process.spill_check_at_start {
            return Ok(());
        }
        self.make_the_private_spill_directory()
            .map_err(StartRefusal::SpillNotMade)?;
        let scans_at_once = process.scans_at_once().get();
        refuse_memory_below_what_the_scans_need(MemoryNeeded {
            one_scans_peak: self.settings().one_scans_peak_memory(),
            scans_at_once,
            memory_budget: process.memory_budget,
        })?;
        if let Some(below) = self.settings().spill_share_below_one_step() {
            return Err(StartRefusal::SpillDirectoryBelowOneStepForEachScan(below));
        }
        let Some(one_scans_spill) = self.settings().disk_one_scans_spill_may_take() else {
            return Ok(());
        };
        refuse_spill_space_below_what_the_scans_need(
            process.spill_directory,
            SpillNeeded {
                one_scans_spill,
                scans_at_once,
            },
        )
    }
}

fn refuse_memory_below_what_the_scans_need(need: MemoryNeeded) -> Result<(), StartRefusal> {
    let may_use = memory_this_process_may_use().map_err(|unread| StartRefusal::MemoryUnread {
        reason: unread.to_string(),
    })?;
    if need.bytes().is_some_and(|bytes| bytes <= may_use.bytes) {
        return Ok(());
    }
    Err(StartRefusal::MemoryBelowWhatTheScansNeed {
        may_use: may_use.bytes,
        set_by: MemorySetBy::from_the_platform(may_use.set_by),
        need,
    })
}

fn refuse_spill_space_below_what_the_scans_need(
    spill_directory: PathBuf,
    need: SpillNeeded,
) -> Result<(), StartRefusal> {
    match free_bytes_for_this_user(&spill_directory) {
        Ok(free_bytes) if free_bytes >= need.bytes() => Ok(()),
        Ok(free_bytes) => Err(StartRefusal::SpillSpaceBelowWhatTheScansNeed {
            spill_directory,
            free_bytes,
            need,
        }),
        Err(unread) => Err(StartRefusal::SpillSpaceUnread {
            spill_directory,
            reason: unread.reason.to_string(),
        }),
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
            Self::MemoryBelowWhatTheScansNeed {
                may_use,
                set_by,
                need,
            } => {
                let set_by = match set_by {
                    MemorySetBy::ControlGroup(limit_file) => {
                        format!("its control group's limit in {}", limit_file.display())
                    }
                    MemorySetBy::MachineMemory => "the machine's memory".to_owned(),
                };
                let peak = match need.one_scans_peak {
                    PeakMemory::Bounded(peak) => format!("{peak} bytes"),
                    PeakMemory::Unbounded => "unbounded".to_owned(),
                };
                let need_bytes = need
                    .bytes()
                    .map_or_else(|| "unbounded".to_owned(), |bytes| format!("{bytes} bytes"));
                write!(
                    formatter,
                    "this process may use {may_use} bytes of memory ({set_by}), less than the {need_bytes} its scans need: one scan's peak at these settings, {peak}, for each of the {} scans threads.scans runs at once, at most memory.budget",
                    need.scans_at_once
                )?;
            }
            Self::SpillDirectoryBelowOneStepForEachScan(below) => write!(
                formatter,
                "spill.space is auto, and 7/8 of the {} bytes free for this user in spill.directory {}, shared by the {} scans threads.scans runs at once, gives each scan less than one spill step of {STEP_BYTES} bytes",
                below.free_bytes,
                control_characters_escaped(&below.spill_directory.display().to_string()),
                below.scans_at_once
            )?,
            Self::SpillSpaceUnread {
                spill_directory,
                reason,
            } => write!(
                formatter,
                "the free space of spill.directory {} cannot be read: {reason}",
                spill_directory.display()
            )?,
            Self::SpillSpaceBelowWhatTheScansNeed {
                spill_directory,
                free_bytes,
                need,
            } => write!(
                formatter,
                "spill.directory {} has {free_bytes} bytes free for this user, less than the {} bytes its scans' spills may take: the {} bytes spill.space lets one scan's spill take, for each of the {} scans threads.scans runs at once",
                spill_directory.display(),
                need.bytes(),
                need.one_scans_spill,
                need.scans_at_once
            )?,
        }
        write!(
            formatter,
            "; nothing is scanned. The serverless recipe, {SERVERLESS_RECIPE}, sizes a function's memory and temporary space for one scan"
        )
    }
}

impl std::error::Error for StartRefusal {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scans_at_once_need_one_scans_peak_each_at_most_the_memory_budget() {
        let need = |scans_at_once, memory_budget| MemoryNeeded {
            one_scans_peak: PeakMemory::Bounded(1_000),
            scans_at_once,
            memory_budget,
        };
        assert_eq!(need(1, None).bytes(), Some(1_000));
        assert_eq!(need(4, None).bytes(), Some(4_000));
        assert_eq!(need(4, Some(2_500)).bytes(), Some(2_500));
        assert_eq!(need(1, Some(5_000)).bytes(), Some(1_000));
        assert_eq!(
            MemoryNeeded {
                one_scans_peak: PeakMemory::Unbounded,
                scans_at_once: 1,
                memory_budget: Some(5_000),
            }
            .bytes(),
            None
        );
    }

    #[test]
    fn the_scans_at_once_need_one_scans_spill_each() {
        let need = |scans_at_once| SpillNeeded {
            one_scans_spill: 1_000,
            scans_at_once,
        };
        assert_eq!(need(1).bytes(), 1_000);
        assert_eq!(need(3).bytes(), 3_000);
    }
}
