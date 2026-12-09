use debar_matching::{ScanStop, WorkMeter};
use debar_platform::spill::PAGE_BYTES;

const WORK_PER_MILLISECOND: u64 = 31_590;
const TOUCH_MODEL_PAGE_BYTES: usize = 4096;
const _: () = assert!(TOUCH_MODEL_PAGE_BYTES == PAGE_BYTES);
#[expect(
    dead_code,
    reason = "the charge by the plan, the next slice, is the first to charge by the touch model"
)]
const TOUCH_MODEL_PAGES: u64 = 1024;
#[expect(
    dead_code,
    reason = "the charge by the plan, the next slice, is the first to charge by the touch model"
)]
const WORK_A_TOUCH_MODEL_MISS_COSTS: u64 = 6;
pub const DEFAULT_LONGEST_SCAN: ScanTime = ScanTime::from_milliseconds(120_000);
pub const DEFAULT_LONGEST_CERTIFICATE_TRUST: ScanTime = ScanTime::from_milliseconds(10_000);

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
    pub const fn work_allowed(self) -> u64 {
        self.milliseconds.saturating_mul(WORK_PER_MILLISECOND)
    }
}

pub(crate) fn work_meter_for(longest_scan: Option<ScanTime>, stop: Option<&ScanStop>) -> WorkMeter {
    WorkMeter::stopped_by(longest_scan.map(ScanTime::work_allowed), stop.cloned())
}
