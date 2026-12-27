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
use debar_platform::input::InputError;
use debar_scan::{Completion, ScanFailure, ScanStop, StopReason};
use stopping_scans::{
    AT_THE_END, EARLY, NEVER, Scanned, Scanning, WHOLE_OBJECT_BYTES_HOLDING_IT,
    WHOLE_OBJECT_BYTES_HOLDING_MOST_PAGES, WORK_AFTER_A_STOP, clean_file, compressed_file,
    detected_file, file_running_an_endless_program,
    file_searched_whole_by_an_expression_found_everywhere,
    file_searched_whole_by_an_expression_found_long,
    file_searched_whole_by_an_expression_never_found, image,
};

const SPILLED: [(&str, &str); 1] = [("memory.produced-bytes", "0B")];
const CUT_BY_THE_SCAN_TIME: [(&str, &str); 1] = [("limits.scan-work", "1ms")];
const REASONS: [StopReason; 2] = [StopReason::ShuttingDown, StopReason::ScanWallTime];
const PROGRAM_WORK_OF_A_LONG_RUN: [(&str, &str); 1] = [("limits.program-work", "100000000")];
const HELD_WHOLE_WITHIN_A_SCAN_TIME: [(&str, &str); 2] = [
    WHOLE_OBJECT_BYTES_HOLDING_IT[0],
    ("limits.scan-work", "12ms"),
];
const PAGED_WITHIN_A_SCAN_TIME: [(&str, &str); 1] = [("limits.scan-work", "12ms")];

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
    let scanning = Scanning::with_room_for_one_scans_spill(&image);
    let file = detected_file();
    let whole = scanning.unstopped(&file, &[]);
    assert_eq!(whole.names(), [AT_THE_END, EARLY], "{REQUIREMENT}");
    for reason in REASONS {
        let mut detected_before_a_stop = false;
        for at_read in 1..=whole.reads {
            let stopped = scanning.stopped_at(&file, &[], &ScanStop::new(), (at_read, reason));
            assert!(
                !stopped.names_the_scan_time(),
                "{REQUIREMENT}: {reason:?} at read {at_read}: {}",
                stopped.summary()
            );
            assert_eq!(
                stopped.cacheable_once_asked_to_stop, 0,
                "{REQUIREMENT}: {reason:?} at read {at_read}"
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

    let compressed = compressed_file();
    for (name, late_file, given) in [
        ("finished", &file, &[][..]),
        ("finished compressed", &compressed, &[][..]),
        ("cut by the scan time", &file, &CUT_BY_THE_SCAN_TIME[..]),
        (
            "compressed, cut by the scan time",
            &compressed,
            &CUT_BY_THE_SCAN_TIME[..],
        ),
    ] {
        let unstopped = scanning.unstopped(late_file, given);
        assert_eq!(
            unstopped.names_the_scan_time(),
            !given.is_empty(),
            "{REQUIREMENT}: {name}: {}",
            unstopped.summary()
        );
        let finished_as = unstopped.top_level_finished_as.unwrap();
        for at_finish in 1..=unstopped.finished {
            for reason in REASONS {
                let late =
                    scanning.stopped_as_an_object_finishes(late_file, given, (at_finish, reason));
                let ignored = late.summary() == unstopped.summary();
                assert!(
                    ignored || (stopped_for(&late) == Some(reason) && !late.names_the_scan_time()),
                    "{REQUIREMENT}: {name}, stopped as object {at_finish} finished: {}",
                    late.summary()
                );
                assert!(
                    ignored || at_finish != finished_as,
                    "{REQUIREMENT}: {name}, stopped once the scan finished: {}",
                    late.summary()
                );
            }
        }
    }

    for at_read in 1..=whole.reads {
        for reason in REASONS {
            let faulted = scanning.unreadable_and_stopped_from(&file, (at_read, reason));
            assert!(
                matches!(
                    faulted.report.completion,
                    Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
                ),
                "{REQUIREMENT}: unreadable from read {at_read}, stopped then: {}",
                faulted.summary()
            );
        }
    }

    let asked_twice = ScanStop::new();
    asked_twice.request(StopReason::ScanWallTime);
    asked_twice.request(StopReason::ShuttingDown);
    let stopped = scanning.stopped_at(&file, &[], &asked_twice, (NEVER, StopReason::ShuttingDown));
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
    let scanning = Scanning::with_room_for_one_scans_spill(&image);
    for file in [detected_file(), compressed_file()] {
        let whole = scanning.unstopped(&file, &[]);
        assert!(
            whole.report.work_spent > 10 * WORK_AFTER_A_STOP,
            "{REQUIREMENT}: the whole file takes only {} units",
            whole.report.work_spent
        );
        assert_eq!(whole.work_after_the_request, None, "{REQUIREMENT}");
        for at_read in 1..=whole.reads {
            let reason = REASONS[usize::try_from(at_read % 2).unwrap()];
            let stopped = scanning.stopped_at(&file, &[], &ScanStop::new(), (at_read, reason));
            let after = stopped.work_after_the_request.unwrap();
            assert!(
                after <= WORK_AFTER_A_STOP,
                "{REQUIREMENT}: stopped at read {at_read}, {after} units after the request"
            );
        }
    }
    let file = file_running_an_endless_program();
    let whole = scanning.unstopped(&file, &PROGRAM_WORK_OF_A_LONG_RUN);
    assert!(
        whole.report.work_spent > 100 * WORK_AFTER_A_STOP,
        "{REQUIREMENT}: the program's run takes only {} units",
        whole.report.work_spent
    );
    for reason in REASONS {
        let stopped = (1..=whole.reads)
            .rev()
            .map(|at_read| {
                let stopped = scanning.stopped_at(
                    &file,
                    &PROGRAM_WORK_OF_A_LONG_RUN,
                    &ScanStop::new(),
                    (at_read, reason),
                );
                let after = stopped.work_after_the_request.unwrap();
                assert!(
                    after <= WORK_AFTER_A_STOP,
                    "{REQUIREMENT}: stopped at read {at_read} beside a program's run, {after} units after the request"
                );
                stopped
            })
            .find(|stopped| stopped_for(stopped) == Some(reason))
            .unwrap();
        assert!(
            whole.report.work_spent - stopped.report.work_spent > 100 * WORK_AFTER_A_STOP,
            "{REQUIREMENT}: the last stop heeded comes before the program's run: {}",
            stopped.summary()
        );
        assert!(stopped.names().is_empty(), "{REQUIREMENT}");
    }

    ends_within_the_bound_matching_an_object_whole(REQUIREMENT, &scanning);
}

fn ends_within_the_bound_matching_an_object_whole(requirement: &str, scanning: &Scanning<'_>) {
    let never_found = file_searched_whole_by_an_expression_never_found();
    let found_everywhere = file_searched_whole_by_an_expression_found_everywhere();
    let found_long = file_searched_whole_by_an_expression_found_long();
    for (name, given) in [
        ("held whole", &WHOLE_OBJECT_BYTES_HOLDING_IT[..]),
        (
            "held whole, within a scan time",
            &HELD_WHOLE_WITHIN_A_SCAN_TIME[..],
        ),
        ("read in pages", &[][..]),
        (
            "read in pages, most of them held",
            &WHOLE_OBJECT_BYTES_HOLDING_MOST_PAGES[..],
        ),
        (
            "read in pages, within a scan time",
            &PAGED_WITHIN_A_SCAN_TIME[..],
        ),
    ] {
        let within_a_scan_time = given
            .iter()
            .any(|(setting, _)| *setting == "limits.scan-work");
        let whole = scanning.unstopped(&never_found, given);
        assert_eq!(
            whole.names_the_scan_time(),
            within_a_scan_time,
            "{requirement}: {name}, unstopped: {}",
            whole.summary()
        );
        assert!(
            whole.report.work_spent > WORK_AFTER_A_STOP,
            "{requirement}: {name}: matching the object takes only {} units",
            whole.report.work_spent
        );
        let quarter = (whole.reads / 4).max(1);
        let after_the_largest = (whole.largest_read + 1).min(whole.reads);
        let stopped_at_reads = [
            whole.largest_read,
            after_the_largest,
            whole.last_read_reaching_the_end,
            (whole.last_read_reaching_the_end + 1).min(whole.reads),
            quarter,
            2 * quarter,
            3 * quarter,
        ];
        let mut searched = vec![("an expression never found", &never_found)];
        if !within_a_scan_time {
            searched.push(("an expression found everywhere", &found_everywhere));
            searched.push(("an expression found once, spanning the object", &found_long));
        }
        for (searching, file) in searched {
            for at_read in stopped_at_reads {
                let reason = REASONS[usize::try_from(at_read % 2).unwrap()];
                let stopped = scanning.stopped_at(file, given, &ScanStop::new(), (at_read, reason));
                let named =
                    format!("{requirement}: {name}, {searching}, stopped at read {at_read}");
                assert!(
                    stopped.work_after_the_request.is_some(),
                    "{named}: the scan ended before that read: {}",
                    stopped.summary()
                );
                let after = stopped.work_after_the_request.unwrap();
                assert!(
                    after <= WORK_AFTER_A_STOP,
                    "{named}, {after} units after the request"
                );
                let finished_before_it_checked = stopped_for(&stopped).is_none()
                    && matches!(stopped.report.completion, Completion::Complete);
                assert!(
                    stopped_for(&stopped) == Some(reason) || finished_before_it_checked,
                    "{named}: {}",
                    stopped.summary()
                );
                assert!(
                    !stopped.names_the_scan_time(),
                    "{named}: {}",
                    stopped.summary()
                );
            }
        }
    }
}

#[test]
fn a_stopped_scan_releases_the_spill_and_the_store_it_held() {
    const REQUIREMENT: &str = "A Stopped Scan Releases The Spill And The Store It Held";
    let image = image();
    let image = Image::open(&image).unwrap();
    let scanning = Scanning::with_room_for_one_scans_spill(&image);
    let file = compressed_file();
    let whole = scanning.unstopped(&file, &SPILLED);
    assert!(
        matches!(whole.report.completion, Completion::Complete),
        "{REQUIREMENT}: {}",
        whole.summary()
    );
    let midway = (whole.reads / 2).max(1);
    for time in 0..10 {
        let reason = REASONS[time % 2];
        let stopped = scanning.stopped_at(&file, &SPILLED, &ScanStop::new(), (midway, reason));
        assert_eq!(
            stopped_for(&stopped),
            Some(reason),
            "{REQUIREMENT}: stop {time}: {}",
            stopped.summary()
        );
    }
    let after_the_stops = scanning.unstopped(&file, &SPILLED);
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
    let scanning = Scanning::with_room_for_one_scans_spill(&image);
    let compressed = compressed_file();
    let detected = detected_file();
    for (name, file, given) in [
        ("clean", clean_file(), &[][..]),
        ("detected", detected.clone(), &[][..]),
        ("spilled", compressed, &SPILLED[..]),
        ("cut by the scan time", detected, &CUT_BY_THE_SCAN_TIME[..]),
    ] {
        let cannot_be_stopped = scanning.unstopped(&file, given);
        let never_asked = scanning.stopped_at(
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
