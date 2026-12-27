use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use debar_platform::filesystem::{free_bytes_for_this_user, memory_this_process_may_use};
use debar_platform::spill::STEP_BYTES;

use crate::effective_settings::{EffectiveSettings, PeakMemory, control_characters_escaped};
use crate::most_scans_at_once::MostScansAtOnce;
use crate::setting_values::{MemoryBudget, SpillSpace, Value};
use crate::settings_table::SettingId;
use crate::start_check::MemorySetBy;

pub const READY_PROCESS_BYTES: u64 = 64 * 1024 * 1024;
const EIGHTHS: u64 = 8;

pub trait Environment {
    fn memory_this_process_may_use(&self) -> Result<MemoryThisProcessMayUse, String>;
    fn free_bytes_for_this_user(&self, directory: &Path) -> Result<u64, FreeSpaceUnread>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreeSpaceUnread {
    NoSuchDirectory,
    Unreadable(String),
}

impl fmt::Display for FreeSpaceUnread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchDirectory => write!(formatter, "no such directory"),
            Self::Unreadable(reason) => write!(formatter, "{reason}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryThisProcessMayUse {
    pub bytes: u64,
    pub set_by: MemorySetBy,
}

pub struct ThisProcess;

impl Environment for ThisProcess {
    fn memory_this_process_may_use(&self) -> Result<MemoryThisProcessMayUse, String> {
        memory_this_process_may_use()
            .map(|may_use| MemoryThisProcessMayUse {
                bytes: may_use.bytes,
                set_by: MemorySetBy::from_the_platform(may_use.set_by),
            })
            .map_err(|unread| unread.to_string())
    }

    fn free_bytes_for_this_user(&self, directory: &Path) -> Result<u64, FreeSpaceUnread> {
        free_bytes_for_this_user(directory).map_err(|unread| {
            if unread.reason.kind() == io::ErrorKind::NotFound {
                FreeSpaceUnread::NoSuchDirectory
            } else {
                FreeSpaceUnread::Unreadable(unread.reason.to_string())
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenUnreadable {
    Refused,
    ListedUnresolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoFromTheEnvironment {
    Resolved(ResolvedFromTheEnvironment),
    Unresolved(AutoUnresolved),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedFromTheEnvironment {
    SpillSpace {
        spill_directory: PathBuf,
        measured_in: PathBuf,
        free_bytes: u64,
        scans_at_once: MostScansAtOnce,
        share: SpillShare,
    },
    NothingSpills,
    MemoryBudget {
        may_use: MemoryThisProcessMayUse,
        budget: BudgetTaken,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpillShare {
    HoldsOneScansWorstCase,
    Steps(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetTaken {
    SevenEighthsBeyondTheReadyProcess,
    OneScansPeak,
    UnboundedWithOneScansPeak,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoUnresolved {
    SpillDirectoryFreeSpace {
        spill_directory: PathBuf,
        reason: String,
    },
    MemoryThisProcessMayUse {
        reason: String,
    },
}

impl EffectiveSettings {
    pub(crate) fn resolve_auto_in(
        &mut self,
        environment: &impl Environment,
        when_unreadable: WhenUnreadable,
    ) -> Result<(), AutoUnresolved> {
        let may_use = match self.memory_an_auto_budget_is_taken_from(environment) {
            Ok(may_use) => may_use,
            Err(unresolved) => {
                self.settle_unresolved(SettingId::MemoryBudget, unresolved, when_unreadable)?;
                None
            }
        };
        if let Err(unresolved) = self.resolve_spill_space_in(environment, may_use.as_ref()) {
            self.settle_unresolved(SettingId::SpillSpace, unresolved, when_unreadable)?;
        }
        if let Some(may_use) = may_use {
            self.resolve_memory_budget_from(may_use);
        }
        Ok(())
    }

    fn settle_unresolved(
        &mut self,
        id: SettingId,
        unresolved: AutoUnresolved,
        when_unreadable: WhenUnreadable,
    ) -> Result<(), AutoUnresolved> {
        match when_unreadable {
            WhenUnreadable::Refused => Err(unresolved),
            WhenUnreadable::ListedUnresolved => {
                self.mark_unresolved(id, unresolved);
                Ok(())
            }
        }
    }

    fn resolve_spill_space_in(
        &mut self,
        environment: &impl Environment,
        may_use: Option<&MemoryThisProcessMayUse>,
    ) -> Result<(), AutoUnresolved> {
        if self.value_of(SettingId::SpillSpace)
            != Some(&Value::SpillSpace(SpillSpace::OneScansWorstCase))
        {
            return Ok(());
        }
        let worst_case = self
            .scan_settings()
            .disk_the_spill_space_lets_one_scan_take();
        if worst_case == Some(0) {
            self.resolve(
                SettingId::SpillSpace,
                Value::SpillSpace(SpillSpace::Bounded(0)),
                AutoFromTheEnvironment::Resolved(ResolvedFromTheEnvironment::NothingSpills),
            );
            return Ok(());
        }
        let spill_directory = self.command_settings().spill_directory;
        let (measured_in, free_bytes) =
            free_space_where_the_spill_would_be(environment, &spill_directory).map_err(
                |reason| AutoUnresolved::SpillDirectoryFreeSpace {
                    spill_directory: spill_directory.clone(),
                    reason: reason.to_string(),
                },
            )?;
        let memory_budget = may_use.map_or_else(
            || self.command_settings().memory_budget,
            |may_use| Some(seven_eighths_beyond_the_ready_process(may_use.bytes)),
        );
        let SharedSpill {
            bytes,
            share,
            scans_at_once,
        } = self.spill_shared_by_the_scans_at_once(free_bytes, worst_case, memory_budget);
        self.resolve(
            SettingId::SpillSpace,
            Value::SpillSpace(SpillSpace::Bounded(bytes)),
            AutoFromTheEnvironment::Resolved(ResolvedFromTheEnvironment::SpillSpace {
                spill_directory,
                measured_in,
                free_bytes,
                scans_at_once,
                share,
            }),
        );
        Ok(())
    }

    fn spill_shared_by_the_scans_at_once(
        &self,
        free_bytes: u64,
        worst_case: Option<u64>,
        memory_budget: Option<u64>,
    ) -> SharedSpill {
        let mut sharing = 1;
        loop {
            let (bytes, share) = one_scans_spill(free_bytes, worst_case, sharing);
            let scans_at_once =
                self.most_scans_at_once_each_at(self.peak_with_a_spill_of(bytes), memory_budget);
            if scans_at_once.scans <= sharing {
                return SharedSpill {
                    bytes,
                    share,
                    scans_at_once,
                };
            }
            sharing = scans_at_once.scans;
        }
    }

    fn peak_with_a_spill_of(&self, bytes: u64) -> PeakMemory {
        let mut scan = self.scan_settings();
        scan.limits.spill_space = SpillSpace::Bounded(bytes).for_the_scan();
        PeakMemory::from_the_scan(scan.peak_memory())
    }

    fn memory_an_auto_budget_is_taken_from(
        &self,
        environment: &impl Environment,
    ) -> Result<Option<MemoryThisProcessMayUse>, AutoUnresolved> {
        if self.value_of(SettingId::MemoryBudget)
            != Some(&Value::MemoryBudget(MemoryBudget::FromTheEnvironment))
        {
            return Ok(None);
        }
        environment
            .memory_this_process_may_use()
            .map(Some)
            .map_err(|reason| AutoUnresolved::MemoryThisProcessMayUse { reason })
    }

    fn resolve_memory_budget_from(&mut self, may_use: MemoryThisProcessMayUse) {
        let taken = seven_eighths_beyond_the_ready_process(may_use.bytes);
        let (value, budget) = match self.one_scans_peak_memory() {
            PeakMemory::Unbounded => (
                MemoryBudget::Unbounded,
                BudgetTaken::UnboundedWithOneScansPeak,
            ),
            PeakMemory::Bounded(peak) if peak > taken => {
                (MemoryBudget::Bounded(peak), BudgetTaken::OneScansPeak)
            }
            PeakMemory::Bounded(_) => (
                MemoryBudget::Bounded(taken),
                BudgetTaken::SevenEighthsBeyondTheReadyProcess,
            ),
        };
        self.resolve(
            SettingId::MemoryBudget,
            Value::MemoryBudget(value),
            AutoFromTheEnvironment::Resolved(ResolvedFromTheEnvironment::MemoryBudget {
                may_use,
                budget,
            }),
        );
    }
}

struct SharedSpill {
    bytes: u64,
    share: SpillShare,
    scans_at_once: MostScansAtOnce,
}

fn one_scans_spill(free_bytes: u64, worst_case: Option<u64>, sharing: usize) -> (u64, SpillShare) {
    let share_steps = seven_eighths(free_bytes)
        .checked_div(u64::try_from(sharing).unwrap_or(u64::MAX))
        .and_then(|share| share.checked_div(STEP_BYTES))
        .unwrap_or(0);
    let share_bytes = share_steps.saturating_mul(STEP_BYTES);
    match worst_case {
        Some(worst_case) if worst_case <= share_bytes => {
            (worst_case, SpillShare::HoldsOneScansWorstCase)
        }
        Some(_) | None => (share_bytes, SpillShare::Steps(share_steps)),
    }
}

pub(crate) fn seven_eighths_beyond_the_ready_process(may_use: u64) -> u64 {
    seven_eighths(may_use.saturating_sub(READY_PROCESS_BYTES))
}

fn free_space_where_the_spill_would_be(
    environment: &impl Environment,
    spill_directory: &Path,
) -> Result<(PathBuf, u64), FreeSpaceUnread> {
    for directory in spill_directory.ancestors() {
        match environment.free_bytes_for_this_user(directory) {
            Ok(free_bytes) => return Ok((directory.to_path_buf(), free_bytes)),
            Err(FreeSpaceUnread::NoSuchDirectory) => {}
            Err(unreadable @ FreeSpaceUnread::Unreadable(_)) => return Err(unreadable),
        }
    }
    Err(FreeSpaceUnread::NoSuchDirectory)
}

fn seven_eighths(bytes: u64) -> u64 {
    bytes.saturating_sub(bytes / EIGHTHS)
}

impl fmt::Display for AutoFromTheEnvironment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolved(resolved) => resolved.fmt(formatter),
            Self::Unresolved(unresolved) => write!(formatter, "auto, unresolved: {unresolved}"),
        }
    }
}

impl fmt::Display for ResolvedFromTheEnvironment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingSpills => write!(
                formatter,
                "auto: no spill, since one scan spills nothing at these settings, so the free space of spill.directory is not read"
            ),
            Self::SpillSpace {
                spill_directory,
                measured_in,
                free_bytes,
                scans_at_once,
                share,
            } => {
                let directory = control_characters_escaped(&measured_in.display().to_string());
                let measured = if measured_in == spill_directory {
                    directory
                } else {
                    format!(
                        "{directory}, the nearest directory above spill.directory {}, which does not exist",
                        control_characters_escaped(&spill_directory.display().to_string())
                    )
                };
                let share_of = format!(
                    "of 7/8 of the {free_bytes} bytes free for this user in {measured}, shared by {scans_at_once}"
                );
                match share {
                    SpillShare::HoldsOneScansWorstCase => write!(
                        formatter,
                        "auto: one scan's worst case, which fits its share {share_of}"
                    ),
                    SpillShare::Steps(steps) => write!(
                        formatter,
                        "auto: {steps} steps, its share {share_of}, below one scan's worst case"
                    ),
                }
            }
            Self::MemoryBudget { may_use, budget } => {
                let may_use_bytes = may_use.bytes;
                let set_by = match &may_use.set_by {
                    MemorySetBy::ControlGroup(limit_file) => {
                        format!(
                            "its control group's limit in {}",
                            control_characters_escaped(&limit_file.display().to_string())
                        )
                    }
                    MemorySetBy::MachineMemory => "the machine's memory".to_owned(),
                };
                let seven_eighths = format!(
                    "7/8 of the {may_use_bytes} bytes this process may use ({set_by}) beyond {READY_PROCESS_BYTES} bytes for the ready process"
                );
                match budget {
                    BudgetTaken::SevenEighthsBeyondTheReadyProcess => {
                        write!(formatter, "auto: {seven_eighths}")
                    }
                    BudgetTaken::OneScansPeak => write!(
                        formatter,
                        "auto: one scan's peak, since {seven_eighths} is less, so scans run one at a time"
                    ),
                    BudgetTaken::UnboundedWithOneScansPeak => write!(
                        formatter,
                        "auto: unbounded, since one scan's peak is unbounded at these settings"
                    ),
                }
            }
        }
    }
}

impl fmt::Display for AutoUnresolved {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpillDirectoryFreeSpace {
                spill_directory,
                reason,
            } => write!(
                formatter,
                "spill.space is auto, but the free space of spill.directory {} cannot be read: {reason}; set spill.space to a size or unbounded to start without reading it",
                control_characters_escaped(&spill_directory.display().to_string())
            ),
            Self::MemoryThisProcessMayUse { reason } => write!(
                formatter,
                "memory.budget is auto, but the memory this process may use cannot be read: {reason}; set memory.budget to a size or unbounded to start without reading it"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillShareBelowOneStep {
    pub spill_directory: PathBuf,
    pub free_bytes: u64,
    pub scans_at_once: MostScansAtOnce,
}

impl EffectiveSettings {
    pub(crate) fn scans_sharing_the_spill_directory(&self) -> Option<MostScansAtOnce> {
        self.settings()
            .iter()
            .find_map(|entry| match entry.resolved() {
                Some(AutoFromTheEnvironment::Resolved(
                    ResolvedFromTheEnvironment::SpillSpace { scans_at_once, .. },
                )) => Some(*scans_at_once),
                Some(_) | None => None,
            })
    }

    #[must_use]
    pub fn most_scans_the_shared_spill_directory_holds(&self) -> Option<usize> {
        self.settings()
            .iter()
            .find_map(|entry| match (entry.value(), entry.resolved()) {
                (
                    Value::SpillSpace(SpillSpace::Bounded(one_scans)),
                    Some(AutoFromTheEnvironment::Resolved(
                        ResolvedFromTheEnvironment::SpillSpace { free_bytes, .. },
                    )),
                ) => seven_eighths(*free_bytes).checked_div(*one_scans),
                _ => None,
            })
            .map(|scans| usize::try_from(scans).unwrap_or(usize::MAX))
    }

    #[must_use]
    pub fn spill_share_below_one_step(&self) -> Option<SpillShareBelowOneStep> {
        self.settings()
            .iter()
            .find_map(|entry| match entry.resolved() {
                Some(AutoFromTheEnvironment::Resolved(
                    ResolvedFromTheEnvironment::SpillSpace {
                        spill_directory,
                        free_bytes,
                        scans_at_once,
                        share: SpillShare::Steps(0),
                        ..
                    },
                )) => Some(SpillShareBelowOneStep {
                    spill_directory: spill_directory.clone(),
                    free_bytes: *free_bytes,
                    scans_at_once: *scans_at_once,
                }),
                Some(_) | None => None,
            })
    }
}
