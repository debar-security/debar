#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::cell::Cell;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    FormatModules, ScanReport, ScanSettings, SignaturePrograms, Unobserved, scan_with_modules,
};
use test_container::{
    TEST_CONTAINER_MODULE, add_program_reading_every_byte, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const PROGRAM_NAME: &str = "Test.Program.ReadEveryByte";
const TRIGGER: &[u8] = b"PROG";
const FILE_LENGTH: usize = 64 * 1024;
const WINDOW_LENGTH: u64 = 4096;

struct CountedReads<'b> {
    bytes: &'b [u8],
    reads: Cell<u64>,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.reads.set(self.reads.get() + 1);
        self.bytes.read_at(offset, into)
    }
}

fn file() -> Vec<u8> {
    let mut file = vec![b' '; FILE_LENGTH];
    file[100..104].copy_from_slice(TRIGGER);
    file
}

fn scanned(programs: SignaturePrograms) -> (ScanReport, u64) {
    let mut builder = test_container_image_builder().unwrap();
    add_program_reading_every_byte(&mut builder, PROGRAM_NAME, TRIGGER).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let file = file();
    let object = CountedReads {
        bytes: &file,
        reads: Cell::new(0),
    };
    let report = scan_with_modules(
        &image,
        &object,
        &ScanSettings {
            programs,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    );
    (report, object.reads.get())
}

#[test]
fn a_program_reading_every_byte_of_an_object_not_in_memory_reads_it_a_window_at_a_time() {
    let (with_the_run, reads_with_the_run) = scanned(SignaturePrograms::Run);
    let (without, reads_without) = scanned(SignaturePrograms::NotRun);
    let names: Vec<&str> = with_the_run
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    assert_eq!(names, [PROGRAM_NAME]);
    let windows = u64::try_from(FILE_LENGTH).unwrap() / WINDOW_LENGTH;
    assert_eq!(reads_with_the_run - reads_without, windows);
    let program_work = u64::try_from(FILE_LENGTH).unwrap() * 6;
    assert!(
        with_the_run.work_spent - without.work_spent >= program_work / 5,
        "{} units more",
        with_the_run.work_spent - without.work_spent
    );
}
