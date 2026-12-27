use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_platform::filesystem::{BoundedReadError, read_file_of_at_most, write_file_atomically};

use crate::update_error::UpdateError;

pub(crate) const RETRY_LATER_FILE: &str = "retry-later";
pub(crate) const WAIT_WITHOUT_A_TIME: Duration = Duration::from_hours(1);
pub(crate) const LONGEST_WAIT: Duration = Duration::from_hours(24);
const LARGEST_RECORD: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorWait {
    pub mirror: String,
    pub until_seconds_since_the_epoch: u64,
}

pub(crate) struct RetryLaterTimes {
    path: PathBuf,
    waits: Vec<MirrorWait>,
}

impl RetryLaterTimes {
    pub(crate) fn read(directory: &Path) -> Result<Self, UpdateError> {
        let path = directory.join(RETRY_LATER_FILE);
        let text = match read_file_of_at_most(&path, LARGEST_RECORD) {
            Ok(text) => text,
            Err(BoundedReadError::Unreadable(error))
                if error.reason.kind() == io::ErrorKind::NotFound =>
            {
                Vec::new()
            }
            Err(error) => return Err(UpdateError::RetryLaterUnreadable(error)),
        };
        let malformed = || UpdateError::RetryLaterRecordMalformed { path: path.clone() };
        let text = String::from_utf8(text).map_err(|_| malformed())?;
        let waits = text
            .lines()
            .map(|line| {
                let (until, mirror) = line.split_once(' ').ok_or_else(malformed)?;
                Ok(MirrorWait {
                    mirror: mirror.to_owned(),
                    until_seconds_since_the_epoch: until.parse().map_err(|_| malformed())?,
                })
            })
            .collect::<Result<_, UpdateError>>()?;
        Ok(Self { path, waits })
    }

    pub(crate) fn waiting_for(&self, mirror: &str, now: Duration) -> Option<MirrorWait> {
        self.waits
            .iter()
            .find(|wait| wait.mirror == mirror)
            .filter(|wait| {
                Duration::from_secs(wait.until_seconds_since_the_epoch)
                    .checked_sub(now)
                    .is_some_and(|left| !left.is_zero() && left <= LONGEST_WAIT)
            })
            .cloned()
    }

    pub(crate) fn wait(
        &mut self,
        mirror: &str,
        after: Option<Duration>,
        now: Duration,
    ) -> MirrorWait {
        let wait = MirrorWait {
            mirror: mirror.to_owned(),
            until_seconds_since_the_epoch: retry_time(after, now),
        };
        self.forget(mirror);
        self.waits.push(wait.clone());
        wait
    }

    pub(crate) fn forget(&mut self, mirror: &str) {
        self.waits.retain(|wait| wait.mirror != mirror);
    }

    pub(crate) fn save(&self) -> Result<(), UpdateError> {
        let mut text = String::new();
        for wait in &self.waits {
            let _ = writeln!(
                text,
                "{} {}",
                wait.until_seconds_since_the_epoch, wait.mirror
            );
        }
        write_file_atomically(&self.path, text.as_bytes()).map_err(UpdateError::Filesystem)
    }
}

fn retry_time(after: Option<Duration>, now: Duration) -> u64 {
    let wait = after.unwrap_or(WAIT_WITHOUT_A_TIME).min(LONGEST_WAIT);
    now.saturating_add(wait).as_secs()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn times_waiting_until(until_seconds_since_the_epoch: u64) -> RetryLaterTimes {
        RetryLaterTimes {
            path: PathBuf::from("/nowhere/retry-later"),
            waits: vec![MirrorWait {
                mirror: "http://mirror/".to_owned(),
                until_seconds_since_the_epoch,
            }],
        }
    }

    #[test]
    fn a_kept_wait_holds_for_its_mirror_until_its_time() {
        let times = times_waiting_until(1_086_400);
        assert_eq!(
            times.waiting_for("http://mirror/", NOW),
            Some(times.waits[0].clone())
        );
        assert_eq!(times.waiting_for("http://other/", NOW), None);
        for from_its_time_on in [1_086_400, 1_086_401] {
            assert_eq!(
                times.waiting_for("http://mirror/", Duration::from_secs(from_its_time_on)),
                None
            );
        }
    }

    #[test]
    fn a_kept_time_more_than_a_day_ahead_is_no_wait() {
        for until in [1_086_401, 9_000_000, u64::MAX] {
            assert_eq!(
                times_waiting_until(until).waiting_for("http://mirror/", NOW),
                None
            );
        }
    }

    const NOW: Duration = Duration::from_secs(1_000_000);

    #[test]
    fn a_retry_later_time_is_the_one_the_mirror_names_within_a_day() {
        assert_eq!(retry_time(Some(Duration::from_secs(120)), NOW), 1_000_120);
        assert_eq!(retry_time(Some(Duration::ZERO), NOW), 1_000_000);
        assert_eq!(retry_time(None, NOW), 1_003_600);
        assert_eq!(retry_time(Some(Duration::MAX), NOW), 1_086_400);
    }
}
