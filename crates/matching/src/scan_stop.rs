use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

const NOT_REQUESTED: u8 = 0;
const SHUTTING_DOWN: u8 = 1;
const SCAN_WALL_TIME: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    ShuttingDown,
    ScanWallTime,
}

impl StopReason {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ShuttingDown => "shutting-down",
            Self::ScanWallTime => "scan-wall-time",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::ShuttingDown => SHUTTING_DOWN,
            Self::ScanWallTime => SCAN_WALL_TIME,
        }
    }

    const fn of_code(code: u8) -> Option<Self> {
        match code {
            SHUTTING_DOWN => Some(Self::ShuttingDown),
            SCAN_WALL_TIME => Some(Self::ScanWallTime),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct SharedStop {
    requested: AtomicU8,
    work_at_the_last_check: AtomicU64,
    work_checked_before_the_request: AtomicU64,
}

#[derive(Debug, Clone, Default)]
pub struct ScanStop {
    shared: Arc<SharedStop>,
}

impl ScanStop {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(&self, reason: StopReason) {
        let first = self.shared.requested.compare_exchange(
            NOT_REQUESTED,
            reason.code(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        if first.is_ok() {
            let checked = self.shared.work_at_the_last_check.load(Ordering::Relaxed);
            self.shared
                .work_checked_before_the_request
                .store(checked, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn requested(&self) -> Option<StopReason> {
        StopReason::of_code(self.shared.requested.load(Ordering::Relaxed))
    }

    #[must_use]
    pub fn work_checked_before_the_request(&self) -> Option<u64> {
        self.requested()?;
        Some(
            self.shared
                .work_checked_before_the_request
                .load(Ordering::Relaxed),
        )
    }

    pub(crate) fn checked_at_work(&self, units: u64) -> Option<StopReason> {
        self.shared
            .work_at_the_last_check
            .store(units, Ordering::Relaxed);
        self.requested()
    }
}

#[cfg(test)]
mod tests {
    use super::{ScanStop, StopReason};

    #[test]
    fn a_stop_keeps_the_reason_it_was_first_asked_for() {
        let stop = ScanStop::new();
        let asked_from_another_thread = stop.clone();

        assert_eq!(stop.requested(), None);
        asked_from_another_thread.request(StopReason::ScanWallTime);
        stop.request(StopReason::ShuttingDown);

        assert_eq!(stop.requested(), Some(StopReason::ScanWallTime));
    }

    #[test]
    fn a_stop_keeps_the_work_checked_before_it_was_first_asked_for() {
        let stop = ScanStop::new();
        assert_eq!(stop.checked_at_work(10), None);
        assert_eq!(stop.work_checked_before_the_request(), None);

        stop.request(StopReason::ShuttingDown);
        assert_eq!(stop.checked_at_work(30), Some(StopReason::ShuttingDown));
        stop.request(StopReason::ScanWallTime);

        assert_eq!(stop.work_checked_before_the_request(), Some(10));
    }
}
