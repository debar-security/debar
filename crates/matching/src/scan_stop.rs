use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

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

#[derive(Debug, Clone, Default)]
pub struct ScanStop {
    requested: Arc<AtomicU8>,
}

impl ScanStop {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(&self, reason: StopReason) {
        let _ = self.requested.compare_exchange(
            NOT_REQUESTED,
            reason.code(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    #[must_use]
    pub fn requested(&self) -> Option<StopReason> {
        StopReason::of_code(self.requested.load(Ordering::Relaxed))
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
}
