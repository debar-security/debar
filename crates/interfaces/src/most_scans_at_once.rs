use std::fmt;

use crate::effective_settings::{EffectiveSettings, PeakMemory};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MostScansAtOnce {
    pub scans: usize,
    pub set_by: ScansAtOnceSetBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScansAtOnceSetBy {
    ThreadsScans,
    MemoryBudget { one_scans_peak: u64, permits: usize },
}

impl MostScansAtOnce {
    fn within(permits: usize, one_scans_peak: PeakMemory, memory_budget: Option<u64>) -> Self {
        let by_threads = Self {
            scans: permits,
            set_by: ScansAtOnceSetBy::ThreadsScans,
        };
        let (PeakMemory::Bounded(one_scans_peak), Some(budget)) = (one_scans_peak, memory_budget)
        else {
            return by_threads;
        };
        let Some(peaks_held) = budget.checked_div(one_scans_peak) else {
            return by_threads;
        };
        let scans = usize::try_from(peaks_held).unwrap_or(usize::MAX).max(1);
        if scans >= permits {
            return by_threads;
        }
        Self {
            scans,
            set_by: ScansAtOnceSetBy::MemoryBudget {
                one_scans_peak,
                permits,
            },
        }
    }
}

impl EffectiveSettings {
    #[must_use]
    pub fn most_scans_at_once(&self) -> MostScansAtOnce {
        self.most_scans_at_once_each_at(
            self.one_scans_peak_memory(),
            self.command_settings().memory_budget,
        )
    }

    pub(crate) fn most_scans_at_once_each_at(
        &self,
        one_scans_peak: PeakMemory,
        memory_budget: Option<u64>,
    ) -> MostScansAtOnce {
        let permits = self.command_settings().scans_at_once().get();
        MostScansAtOnce::within(permits, one_scans_peak, memory_budget)
    }
}

impl fmt::Display for MostScansAtOnce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scans = match self.scans {
            1 => "the 1 scan at once".to_owned(),
            scans => format!("the {scans} scans at once"),
        };
        match self.set_by {
            ScansAtOnceSetBy::ThreadsScans => {
                write!(formatter, "{scans} threads.scans allows")
            }
            ScansAtOnceSetBy::MemoryBudget {
                one_scans_peak,
                permits,
            } => write!(
                formatter,
                "{scans} memory.budget holds, each at one scan's peak of {one_scans_peak} bytes, of the {permits} threads.scans allows"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEAK: PeakMemory = PeakMemory::Bounded(1_000);

    #[test]
    fn the_scans_at_once_are_the_fewer_of_the_permits_and_the_peaks_the_budget_holds() {
        let by_the_budget = |scans, permits| MostScansAtOnce {
            scans,
            set_by: ScansAtOnceSetBy::MemoryBudget {
                one_scans_peak: 1_000,
                permits,
            },
        };
        let by_threads = |scans| MostScansAtOnce {
            scans,
            set_by: ScansAtOnceSetBy::ThreadsScans,
        };
        for (permits, budget, expected) in [
            (4, Some(2_999), by_the_budget(2, 4)),
            (4, Some(1_000), by_the_budget(1, 4)),
            (4, Some(999), by_the_budget(1, 4)),
            (2, Some(2_000), by_threads(2)),
            (1, Some(9_000), by_threads(1)),
            (4, None, by_threads(4)),
        ] {
            assert_eq!(MostScansAtOnce::within(permits, PEAK, budget), expected);
        }
        assert_eq!(
            MostScansAtOnce::within(4, PeakMemory::Unbounded, Some(1_000)),
            by_threads(4)
        );
    }
}
