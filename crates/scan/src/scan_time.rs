use debar_matching::{ScanStop, WorkMeter};

const WORK_PER_MILLISECOND: u64 = 31_590;
const SCAN_TIMES_ONE_FOR_THE_ACCOUNTS: u64 = 16;
const SCAN_TIMES_ONE_FOR_MACROS: u64 = 16;
pub const SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK: u64 = 2;
pub const DEFAULT_LONGEST_SCAN: ScanTime = ScanTime::from_milliseconds(300_000);
pub const DEFAULT_LONGEST_PROGRAM_TIME: ScanTime = ScanTime::from_milliseconds(160_000);
pub const DEFAULT_LONGEST_CERTIFICATE_TRUST: ScanTime = ScanTime::from_milliseconds(50_000);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanTime {
    milliseconds: u64,
}

impl ScanTime {
    #[must_use]
    pub const fn from_milliseconds(milliseconds: u64) -> Self {
        Self { milliseconds }
    }

    #[must_use]
    pub const fn milliseconds(self) -> u64 {
        self.milliseconds
    }

    #[must_use]
    pub(crate) const fn share_for_the_accounts(self) -> Self {
        Self::from_milliseconds(self.milliseconds / SCAN_TIMES_ONE_FOR_THE_ACCOUNTS)
    }

    #[must_use]
    pub(crate) const fn share_for_macros(self) -> Self {
        Self::from_milliseconds(self.milliseconds / SCAN_TIMES_ONE_FOR_MACROS)
    }

    #[must_use]
    pub(crate) fn left_after(self, work_spent: u64) -> Option<Self> {
        let milliseconds = self
            .milliseconds
            .checked_sub(work_spent.div_ceil(WORK_PER_MILLISECOND))?;
        (milliseconds > 0).then_some(Self { milliseconds })
    }

    #[must_use]
    pub const fn work_allowed(self) -> u64 {
        self.milliseconds.saturating_mul(WORK_PER_MILLISECOND)
    }
}

pub(crate) fn work_meter_for(longest_scan: Option<ScanTime>, stop: Option<&ScanStop>) -> WorkMeter {
    WorkMeter::stopped_by(longest_scan.map(ScanTime::work_allowed), stop.cloned())
}
