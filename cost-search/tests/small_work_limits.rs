#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::Path;

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder};
use debar_platform::filesystem::{read_file, regular_files_under};
use debar_scan::{Limit, Limits, Matching, ScanReport, ScanSettings, ScanTime, Unobserved, scan};

const STEPS_OF_A_SEED: u64 = 24;

fn files_in(name: &str) -> Vec<(String, Vec<u8>)> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    regular_files_under(&directory)
        .unwrap()
        .into_iter()
        .map(|path| {
            let within = path.strip_prefix(&directory).unwrap();
            (
                within.to_str().unwrap().to_owned(),
                read_file(&path).unwrap(),
            )
        })
        .collect()
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    files_in("seeds")
        .into_iter()
        .filter(|(path, _)| path.contains('/'))
        .collect()
}

fn image() -> Vec<u8> {
    let files = files_in("one-signature-of-each-kind");
    let databases: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    compile(&databases, &mut builder).unwrap();
    builder.finish().unwrap()
}

struct Scanned {
    report: ScanReport,
}

impl Scanned {
    fn within(image: &Image<'_>, file: &[u8], limits: &Limits) -> Self {
        let report = scan(
            image,
            &file,
            &ScanSettings {
                matching: Matching::EveryMatch,
                limits: *limits,
                ..ScanSettings::default()
            },
            &mut Unobserved,
        );
        Self { report }
    }

    fn required_work(&self) -> u64 {
        self.report
            .work_spent
            .saturating_sub(self.report.work_spent_on_extra_content)
    }

    fn names_the_work_of_extra_content(&self) -> bool {
        self.report
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime)
    }
}

fn holding_produced_bytes() -> [Limits; 2] {
    [
        Limits::default(),
        Limits {
            most_produced_bytes_held: Some(0),
            ..Limits::default()
        },
    ]
}

fn steps_up_to(whole: u64) -> impl Iterator<Item = u64> {
    (0..STEPS_OF_A_SEED).map(move |step| whole.saturating_mul(step) / STEPS_OF_A_SEED)
}

#[test]
fn work_done_for_extra_content_alone_is_never_named_while_it_has_work_left() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for (name, file) in seeds() {
        for limits in holding_produced_bytes() {
            let required = Scanned::within(&image, &file, &limits).required_work();
            for work in steps_up_to(required) {
                let scanned = Scanned::within(
                    &image,
                    &file,
                    &Limits {
                        longest_scan: Some(ScanTime::of_work(work)),
                        ..limits
                    },
                );
                assert!(
                    !scanned.names_the_work_of_extra_content(),
                    "{name} at {work} of {required}: {:?}",
                    scanned.report.limits
                );
            }
        }
    }
}
