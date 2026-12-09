use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockBeforeTheEpoch;

impl fmt::Display for ClockBeforeTheEpoch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "this machine's clock is set before 1970")
    }
}

impl std::error::Error for ClockBeforeTheEpoch {}

pub fn time_since_the_epoch() -> Result<Duration, ClockBeforeTheEpoch> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| ClockBeforeTheEpoch)
}

#[must_use]
pub fn seconds_since_the_epoch_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_secs())
            .ok()
            .and_then(i64::checked_neg)
            .unwrap_or(i64::MIN),
    }
}
