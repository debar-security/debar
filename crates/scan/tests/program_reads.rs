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
use std::sync::atomic::Ordering;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    FormatModules, ScanReport, ScanSettings, SignaturePrograms, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, READS_OF_REGENERATED_PARTS, TEST_CONTAINER_MODULE,
    add_program_reading_every_byte, add_program_reading_every_byte_backward_from,
    test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const FORWARD_NAME: &str = "Test.Program.ReadEveryByte";
const BACKWARD_NAME: &str = "Test.Program.ReadEveryByteBackward";
const FORWARD: &[u8] = b"PROG";
const BACKWARD: &[u8] = b"BACK";
const FILE_LENGTH: usize = 64 * 1024;
const BLOCKS: u64 = 16;
const BLOCKS_READ_AGAIN_WITHOUT_THE_RUN: u64 = 3;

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

fn file_triggering(trigger: &[u8]) -> Vec<u8> {
    let mut file = vec![b' '; FILE_LENGTH];
    file[100..104].copy_from_slice(trigger);
    file
}

fn image() -> Vec<u8> {
    let mut builder = test_container_image_builder().unwrap();
    add_program_reading_every_byte(&mut builder, FORWARD_NAME, FORWARD).unwrap();
    add_program_reading_every_byte_backward_from(
        &mut builder,
        BACKWARD_NAME,
        BACKWARD,
        u32::try_from(FILE_LENGTH - 1).unwrap(),
    )
    .unwrap();
    builder.finish().unwrap()
}

fn settings(programs: SignaturePrograms) -> ScanSettings<'static> {
    ScanSettings {
        programs,
        ..ScanSettings::default()
    }
}

fn scanned_from_a_file(file: &[u8], programs: SignaturePrograms) -> (ScanReport, u64) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let object = CountedReads {
        bytes: file,
        reads: Cell::new(0),
    };
    let report = scan_with_modules(
        &image,
        &object,
        &settings(programs),
        FormatModules::new(MODULES),
        &mut Unobserved,
    );
    (report, object.reads.get())
}

fn scanned_in_memory(file: &[u8], programs: SignaturePrograms) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &file,
        &settings(programs),
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

fn names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect()
}

#[test]
fn a_program_reading_every_byte_of_an_object_not_in_memory_reads_each_block_once() {
    let file = file_triggering(FORWARD);
    let (with_the_run, reads_with_the_run) = scanned_from_a_file(&file, SignaturePrograms::Run);
    let (without, reads_without) = scanned_from_a_file(&file, SignaturePrograms::NotRun);
    assert_eq!(names(&with_the_run), [FORWARD_NAME]);
    assert_eq!(
        reads_with_the_run - reads_without,
        BLOCKS - BLOCKS_READ_AGAIN_WITHOUT_THE_RUN
    );
    let program_work = u64::try_from(FILE_LENGTH).unwrap() * 6;
    assert!(
        with_the_run.work_spent - without.work_spent >= program_work / 3,
        "{} units more",
        with_the_run.work_spent - without.work_spent
    );
}

#[test]
fn a_program_walking_backward_over_an_object_not_in_memory_reads_each_block_once() {
    let file = file_triggering(BACKWARD);
    let (with_the_run, reads_with_the_run) = scanned_from_a_file(&file, SignaturePrograms::Run);
    let (_, reads_without) = scanned_from_a_file(&file, SignaturePrograms::NotRun);
    assert_eq!(names(&with_the_run), [BACKWARD_NAME]);
    assert_eq!(
        reads_with_the_run - reads_without,
        BLOCKS - BLOCKS_READ_AGAIN_WITHOUT_THE_RUN
    );
}

#[test]
fn a_programs_reads_cost_the_same_scan_time_whether_or_not_its_object_is_in_memory() {
    for trigger in [FORWARD, BACKWARD] {
        let file = file_triggering(trigger);
        let from_a_file = scanned_from_a_file(&file, SignaturePrograms::Run)
            .0
            .work_spent
            - scanned_from_a_file(&file, SignaturePrograms::NotRun)
                .0
                .work_spent;
        let in_memory = scanned_in_memory(&file, SignaturePrograms::Run).work_spent
            - scanned_in_memory(&file, SignaturePrograms::NotRun).work_spent;
        assert_eq!(in_memory, from_a_file);
    }
}

#[test]
fn a_program_walking_backward_over_a_regenerated_part_reads_each_block_once() {
    let part = file_triggering(BACKWARD);
    let container = ContainerWriter::new().regenerated(&part).end().finish();
    let image = image();
    let image = Image::open(&image).unwrap();
    let reads_under = |programs| {
        READS_OF_REGENERATED_PARTS.store(0, Ordering::Relaxed);
        let report = scan_with_modules(
            &image,
            &container.as_slice(),
            &settings(programs),
            FormatModules::new(MODULES),
            &mut Unobserved,
        );
        (report, READS_OF_REGENERATED_PARTS.load(Ordering::Relaxed))
    };
    let (with_the_run, reads_with_the_run) = reads_under(SignaturePrograms::Run);
    let (_, reads_without) = reads_under(SignaturePrograms::NotRun);
    assert_eq!(names(&with_the_run), [BACKWARD_NAME]);
    assert_eq!(
        reads_with_the_run - reads_without,
        BLOCKS - BLOCKS_READ_AGAIN_WITHOUT_THE_RUN
    );
}
