use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const NOT_REQUESTED: u64 = 0;
const SHUTTING_DOWN: u64 = 1;
const SCAN_WALL_TIME: u64 = 2;
const REASON_SHIFT: u32 = 62;
const MOST_WORK_RECORDED_WITH_A_REASON: u64 = (1 << REASON_SHIFT) - 1;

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

    const fn code(self) -> u64 {
        match self {
            Self::ShuttingDown => SHUTTING_DOWN,
            Self::ScanWallTime => SCAN_WALL_TIME,
        }
    }

    const fn of_code(code: u64) -> Option<Self> {
        match code {
            SHUTTING_DOWN => Some(Self::ShuttingDown),
            SCAN_WALL_TIME => Some(Self::ScanWallTime),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Request {
    reason: StopReason,
    work_checked_before_it: u64,
}

impl Request {
    const fn packed(self) -> u64 {
        (self.reason.code() << REASON_SHIFT)
            | if self.work_checked_before_it < MOST_WORK_RECORDED_WITH_A_REASON {
                self.work_checked_before_it
            } else {
                MOST_WORK_RECORDED_WITH_A_REASON
            }
    }

    const fn unpacked(packed: u64) -> Option<Self> {
        match StopReason::of_code(packed >> REASON_SHIFT) {
            Some(reason) => Some(Self {
                reason,
                work_checked_before_it: packed & MOST_WORK_RECORDED_WITH_A_REASON,
            }),
            None => None,
        }
    }
}

#[derive(Debug, Default)]
struct SharedStop {
    request: AtomicU64,
    work_at_the_last_check: AtomicU64,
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
        let request = Request {
            reason,
            work_checked_before_it: self.shared.work_at_the_last_check.load(Ordering::Relaxed),
        };
        let _ = self.shared.request.compare_exchange(
            NOT_REQUESTED,
            request.packed(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    #[must_use]
    pub fn requested(&self) -> Option<StopReason> {
        self.request_made().map(|request| request.reason)
    }

    #[must_use]
    pub fn work_checked_before_the_request(&self) -> Option<u64> {
        self.request_made()
            .map(|request| request.work_checked_before_it)
    }

    pub(crate) fn checked_at_work(&self, units: u64) -> Option<StopReason> {
        self.shared
            .work_at_the_last_check
            .store(units, Ordering::Relaxed);
        self.requested()
    }

    fn request_made(&self) -> Option<Request> {
        Request::unpacked(self.shared.request.load(Ordering::Relaxed))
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
        assert_eq!(stop.requested(), Some(StopReason::ShuttingDown));
    }

    #[test]
    fn a_stop_keeps_its_reason_whatever_work_was_checked_before_it() {
        for (work, kept) in [(0, 0), (u64::MAX, (1 << 62) - 1)] {
            let stop = ScanStop::new();
            assert_eq!(stop.checked_at_work(work), None);
            stop.request(StopReason::ScanWallTime);

            assert_eq!(stop.requested(), Some(StopReason::ScanWallTime));
            assert_eq!(stop.work_checked_before_the_request(), Some(kept));
        }
    }
}
