use std::fmt;
use std::time::{Duration, SystemTime};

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
