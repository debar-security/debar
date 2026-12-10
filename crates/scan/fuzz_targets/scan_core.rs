#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_formats::FormatModule;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_fuzz::test_container::{
    MAGIC, TEST_CONTAINER_MODULE, add_body, add_program_reading_every_byte,
    test_container_image_builder,
};
use debar_image::{FoundBy, Image};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectObserver,
    ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 32 * 1024;
const SCAN_SIZE_STEP: u64 = 128 * 1024;
const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const SETTINGS_BYTES: usize = 4;

#[expect(clippy::unwrap_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let mut builder = test_container_image_builder().unwrap();
        add_body(&mut builder, "Test.Body", b"BODY").unwrap();
        add_program_reading_every_byte(&mut builder, "Test.Program", b"PROG").unwrap();
        builder.finish().unwrap()
    })
}

struct Bounds {
    deepest_level: u32,
    required: Count,
    extra: Count,
}

struct Count {
    most: u64,
    finished: u64,
}

impl Count {
    const fn allowing(most: u64) -> Self {
        Self { most, finished: 0 }
    }

    fn one_more_finished(&mut self, content: &str) {
        self.finished = self.finished.saturating_add(1);
        assert!(
            self.finished <= self.most,
            "{} {content} objects finished where {} are allowed",
            self.finished,
            self.most
        );
    }
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        match object.found_by {
            FoundBy::TheReference => self.required.one_more_finished("required"),
            FoundBy::DebarAlone => self.extra.one_more_finished("extra"),
        }
    }
}

#[expect(clippy::unwrap_used)]
fn deepest_level(level: u32) -> DeepestLevel {
    DeepestLevel::new(level).unwrap()
}

#[expect(clippy::unwrap_used)]
fn opened_image() -> Image<'static> {
    Image::open(compiled_image()).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [flags, file_steps, scan_steps, files] = *chosen;
    let object = if flags & 1 == 1 {
        let mut container = MAGIC.to_vec();
        container.extend_from_slice(&[0; 4]);
        container.extend_from_slice(rest);
        container
    } else {
        rest.to_vec()
    };
    let most_files = u64::from(files % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(u64::from(files))),
        largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
        largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
        most_files: Some(most_files),
        deepest_level: deepest_level(u32::from(flags >> 3)),
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 2 == 2 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        alert_on_limits: flags & 4 == 4,
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    };
    let image = opened_image();
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
        required: Count::allowing(most_files),
        extra: Count::allowing(limits.extra_content.most_files),
    };

    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &object.as_slice(),
        &settings,
        FormatModules::new(MODULES),
        &mut bounds,
    );
    drop(report);
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &object.as_slice(),
            settings,
            FormatModules::new(MODULES),
            observer,
        )
    });
    set_memory_limit(usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
