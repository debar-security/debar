#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/stopping_scans.rs"]
#[allow(dead_code)]
mod stopping_scans;

use debar_image::Image;
use debar_scan::{Completion, ScanFailure, ScanStop, StopReason};
use stopping_scans::{
    AT_THE_END, EARLY, NEVER, Scanned, WORK_AFTER_A_STOP, clean_file, compressed_file,
    detected_file, image, stopped_at, unstopped,
};

const SPILLED: [(&str, &str); 1] = [("memory.produced-bytes", "0B")];
const CUT_BY_THE_SCAN_TIME: [(&str, &str); 1] = [("limits.scan-time", "1ms")];
const REASONS: [StopReason; 2] = [StopReason::ShuttingDown, StopReason::ScanWallTime];

fn stopped_for(scanned: &Scanned) -> Option<StopReason> {
    match scanned.report.completion {
        Completion::Incomplete(ScanFailure::Stopped(reason)) => Some(reason),
        Completion::Complete | Completion::LimitReached | Completion::Incomplete(_) => None,
    }
}

fn the_native_line_names(requirement: &str, scanned: Scanned, reason: StopReason) -> bool {
    let detected = !scanned.names().is_empty();
    let line = scanned.native_line();
    assert_eq!(
        line["error"]["kind"],
        reason.name(),
        "{requirement}: {line}"
    );
    match reason {
        StopReason::ShuttingDown => {
            assert_eq!(line["error"]["retryable"], true, "{requirement}: {line}");
            assert!(line.get("verdict").is_none(), "{requirement}: {line}");
            assert_eq!(line["partial"], true, "{requirement}: {line}");
        }
        StopReason::ScanWallTime => {
            assert_eq!(line["error"]["retryable"], false, "{requirement}: {line}");
            let verdict = line.get("verdict").and_then(|verdict| verdict.as_str());
            assert_eq!(
                verdict,
                detected.then_some("detected"),
                "{requirement}: {line}"
            );
        }
    }
    detected
}

#[test]
fn a_scan_asked_to_stop_ends_with_a_result_naming_why_and_is_never_clean() {
    const REQUIREMENT: &str =
        "A Scan Asked To Stop Ends With A Result Naming Why, And Is Never Clean";
    let image = image();
    let image = Image::open(&image).unwrap();
    let file = detected_file();
    let whole = unstopped(&image, &file, &[]);
    assert_eq!(whole.names(), [AT_THE_END, EARLY], "{REQUIREMENT}");
    for reason in REASONS {
        let mut detected_before_a_stop = false;
        for at_read in 1..=whole.reads {
            let stopped = stopped_at(&image, &file, &[], &ScanStop::new(), (at_read, reason));
            assert!(
                !stopped.names_the_scan_time(),
                "{REQUIREMENT}: {reason:?} at read {at_read}: {}",
                stopped.summary()
            );
            match stopped_for(&stopped) {
                Some(named) => {
                    assert_eq!(named, reason, "{REQUIREMENT}: at read {at_read}");
                    detected_before_a_stop |= the_native_line_names(REQUIREMENT, stopped, reason);
                }
                None => assert_eq!(
                    stopped.summary(),
                    whole.summary(),
                    "{REQUIREMENT}: a scan that finished before it next checked, at read {at_read}"
                ),
            }
        }
        assert!(
            detected_before_a_stop,
            "{REQUIREMENT}: {reason:?}: no stop came after a detection"
        );
    }

    let asked_twice = ScanStop::new();
    asked_twice.request(StopReason::ScanWallTime);
    asked_twice.request(StopReason::ShuttingDown);
    let stopped = stopped_at(
        &image,
        &file,
        &[],
        &asked_twice,
        (NEVER, StopReason::ShuttingDown),
    );
    assert_eq!(
        stopped_for(&stopped),
        Some(StopReason::ScanWallTime),
        "{REQUIREMENT}: asked twice"
    );
}

#[test]
fn a_scan_asked_to_stop_ends_within_a_bounded_amount_of_work() {
    const REQUIREMENT: &str = "A Scan Asked To Stop Ends Within A Bounded Amount Of Work";
    let image = image();
    let image = Image::open(&image).unwrap();
    for file in [detected_file(), compressed_file()] {
        let whole = unstopped(&image, &file, &[]);
        assert!(
            whole.report.work_spent > 10 * WORK_AFTER_A_STOP,
            "{REQUIREMENT}: the whole file takes only {} units",
            whole.report.work_spent
        );
        for at_read in 1..=whole.reads {
            let reason = REASONS[usize::try_from(at_read % 2).unwrap()];
            let stopped = stopped_at(&image, &file, &[], &ScanStop::new(), (at_read, reason));
            let most = if at_read == 1 {
                WORK_AFTER_A_STOP
            } else {
                whole.report.work_spent + WORK_AFTER_A_STOP
            };
            assert!(
                stopped.report.work_spent <= most,
                "{REQUIREMENT}: stopped at read {at_read}, {} units against {most}",
                stopped.report.work_spent
            );
        }
    }
}

#[test]
fn a_stopped_scan_releases_the_spill_and_the_store_it_held() {
    const REQUIREMENT: &str = "A Stopped Scan Releases The Spill And The Store It Held";
    let image = image();
    let image = Image::open(&image).unwrap();
    let file = compressed_file();
    let whole = unstopped(&image, &file, &SPILLED);
    assert!(
        matches!(whole.report.completion, Completion::Complete),
        "{REQUIREMENT}: {}",
        whole.summary()
    );
    let midway = (whole.reads / 2).max(1);
    for time in 0..10 {
        let reason = REASONS[time % 2];
        let stopped = stopped_at(&image, &file, &SPILLED, &ScanStop::new(), (midway, reason));
        assert_eq!(
            stopped_for(&stopped),
            Some(reason),
            "{REQUIREMENT}: stop {time}: {}",
            stopped.summary()
        );
    }
    let after_the_stops = unstopped(&image, &file, &SPILLED);
    assert!(
        matches!(after_the_stops.report.completion, Completion::Complete),
        "{REQUIREMENT}: {}",
        after_the_stops.summary()
    );
    assert_eq!(after_the_stops.names(), [AT_THE_END], "{REQUIREMENT}");
    assert_eq!(after_the_stops.summary(), whole.summary(), "{REQUIREMENT}");
}

#[test]
fn a_scan_never_asked_to_stop_gives_the_same_result_as_one_that_cannot_be_stopped() {
    const REQUIREMENT: &str =
        "A Scan Never Asked To Stop Gives The Same Result As One That Cannot Be Stopped";
    let image = image();
    let image = Image::open(&image).unwrap();
    let compressed = compressed_file();
    let detected = detected_file();
    for (name, file, given) in [
        ("clean", clean_file(), &[][..]),
        ("detected", detected.clone(), &[][..]),
        ("spilled", compressed, &SPILLED[..]),
        ("cut by the scan time", detected, &CUT_BY_THE_SCAN_TIME[..]),
    ] {
        let cannot_be_stopped = unstopped(&image, &file, given);
        let never_asked = stopped_at(
            &image,
            &file,
            given,
            &ScanStop::new(),
            (NEVER, StopReason::ShuttingDown),
        );
        assert_eq!(
            never_asked.summary(),
            cannot_be_stopped.summary(),
            "{REQUIREMENT}: {name}"
        );
    }
}
