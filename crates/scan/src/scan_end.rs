use debar_matching::StopReason;

use crate::report::{Completion, ScanFailure};

pub(crate) fn completion_of(
    ended: Result<(), ScanFailure>,
    stopped_for: Option<StopReason>,
    limit_reached: bool,
) -> Completion {
    match (ended, stopped_for) {
        (Err(failure), _) if !failure.is_work_spent() => Completion::Incomplete(failure),
        (_, Some(reason)) => Completion::Incomplete(ScanFailure::Stopped(reason)),
        (Ok(()), None) if limit_reached => Completion::LimitReached,
        (Ok(()), None) => Completion::Complete,
        (Err(failure), None) => Completion::Incomplete(failure),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use debar_matching::StopReason;
    use debar_platform::input::InputError;

    use super::completion_of;
    use crate::report::{Completion, ScanFailure};

    fn unreadable() -> ScanFailure {
        ScanFailure::Input(InputError::Unreadable {
            offset: 0,
            reason: io::Error::other("the device holding the file was removed"),
        })
    }

    #[test]
    fn a_fault_names_the_scan_end_over_a_stop_seen_after_it() {
        let completion = completion_of(Err(unreadable()), Some(StopReason::ShuttingDown), false);

        assert!(matches!(
            completion,
            Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
        ));
    }

    #[test]
    fn a_stop_names_the_scan_end_when_it_refused_the_work_or_the_scan_ran_to_its_end() {
        for ended in [Ok(()), Err(ScanFailure::Input(InputError::WorkSpent))] {
            for limit_reached in [false, true] {
                let completion = completion_of(
                    ended_alike(&ended),
                    Some(StopReason::ScanWallTime),
                    limit_reached,
                );

                assert!(matches!(
                    completion,
                    Completion::Incomplete(ScanFailure::Stopped(StopReason::ScanWallTime))
                ));
            }
        }
    }

    #[test]
    fn a_scan_never_stopped_ends_as_its_work_ended() {
        assert!(matches!(
            completion_of(Ok(()), None, false),
            Completion::Complete
        ));
        assert!(matches!(
            completion_of(Ok(()), None, true),
            Completion::LimitReached
        ));
        assert!(matches!(
            completion_of(Err(unreadable()), None, true),
            Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
        ));
    }

    fn ended_alike(ended: &Result<(), ScanFailure>) -> Result<(), ScanFailure> {
        match ended {
            Ok(()) => Ok(()),
            Err(_) => Err(ScanFailure::Input(InputError::WorkSpent)),
        }
    }
}
