use debar::Outcome;
use debar::for_the_debar_program::RESULTS_UNWRITABLE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEnd {
    Finished,
    NoFileLeftToScan,
    ScanFailed,
    ResultsUnwritable,
}

const SCANNED_ALL_CLEAN: u8 = 0;
const SCANNED_DETECTED: u8 = 1;
const SCANNED_INCOMPLETE: u8 = 2;
const SCANNED_WITH_ERRORS: u8 = 3;

#[must_use]
pub const fn scan_exit_code(worst: Outcome, end: ScanEnd) -> u8 {
    match (worst, end) {
        (Outcome::Detected, _) => SCANNED_DETECTED,
        (_, ScanEnd::ResultsUnwritable) => RESULTS_UNWRITABLE,
        (_, ScanEnd::ScanFailed)
        | (Outcome::Error, ScanEnd::Finished | ScanEnd::NoFileLeftToScan) => SCANNED_WITH_ERRORS,
        (_, ScanEnd::NoFileLeftToScan) | (Outcome::Incomplete, ScanEnd::Finished) => {
            SCANNED_INCOMPLETE
        }
        (Outcome::Clean | Outcome::Skipped, ScanEnd::Finished) => SCANNED_ALL_CLEAN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detection_exits_one_however_the_scan_ends() {
        for end in [
            ScanEnd::Finished,
            ScanEnd::NoFileLeftToScan,
            ScanEnd::ScanFailed,
            ScanEnd::ResultsUnwritable,
        ] {
            assert_eq!(scan_exit_code(Outcome::Detected, end), SCANNED_DETECTED);
        }
        assert_eq!(
            scan_exit_code(Outcome::Clean, ScanEnd::ScanFailed),
            SCANNED_WITH_ERRORS
        );
        assert_eq!(
            scan_exit_code(Outcome::Incomplete, ScanEnd::ResultsUnwritable),
            RESULTS_UNWRITABLE
        );
        assert_eq!(
            scan_exit_code(Outcome::Error, ScanEnd::Finished),
            SCANNED_WITH_ERRORS
        );
        assert_eq!(
            scan_exit_code(Outcome::Error, ScanEnd::NoFileLeftToScan),
            SCANNED_WITH_ERRORS
        );
        assert_eq!(
            scan_exit_code(Outcome::Skipped, ScanEnd::NoFileLeftToScan),
            SCANNED_INCOMPLETE
        );
        assert_eq!(
            scan_exit_code(Outcome::Skipped, ScanEnd::Finished),
            SCANNED_ALL_CLEAN
        );
    }
}
