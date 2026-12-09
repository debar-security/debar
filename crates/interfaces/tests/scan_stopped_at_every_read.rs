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
    WORK_AFTER_A_STOP, clean_file, compressed_file, detected_file, image, stopped_at, unstopped,
};

type GivenSettings<'s> = [(&'s str, &'s str)];

#[test]
fn a_stop_at_any_read_ends_the_scan_for_its_reason_or_leaves_it_unchanged_holding_nothing() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let detected = detected_file();
    let compressed = compressed_file();
    let cases: [(&str, &[u8], &GivenSettings); 5] = [
        ("clean", &clean_file(), &[]),
        ("detected", &detected, &[]),
        ("compressed", &compressed, &[]),
        ("spilled", &compressed, &[("memory.produced-bytes", "0B")]),
        (
            "cut by the scan time",
            &detected,
            &[("limits.scan-time", "2ms")],
        ),
    ];
    for (name, file, given) in cases {
        let whole = unstopped(&image, file, given);
        for at_read in 1..=whole.reads {
            for reason in [StopReason::ShuttingDown, StopReason::ScanWallTime] {
                let stopped = stopped_at(&image, file, given, &ScanStop::new(), (at_read, reason));
                match stopped.report.completion {
                    Completion::Incomplete(ScanFailure::Stopped(named)) => {
                        assert_eq!(named, reason, "{name} at read {at_read}");
                        assert!(!stopped.names_the_scan_time(), "{name} at read {at_read}");
                    }
                    Completion::Complete | Completion::LimitReached | Completion::Incomplete(_) => {
                        assert_eq!(
                            stopped.summary(),
                            whole.summary(),
                            "{name} at read {at_read}"
                        );
                    }
                }
                assert!(
                    stopped.report.work_spent <= whole.report.work_spent + WORK_AFTER_A_STOP,
                    "{name} at read {at_read}: {} units against {}",
                    stopped.report.work_spent,
                    whole.report.work_spent
                );
            }
        }
        let after_every_stop = unstopped(&image, file, given);
        assert_eq!(
            after_every_stop.summary(),
            whole.summary(),
            "{name}: after every stop"
        );
    }
}
