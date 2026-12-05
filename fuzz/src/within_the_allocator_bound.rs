#[cfg(test)]
mod tests {
    use std::alloc::System;

    use cap::Cap;
    use debar_formats::FormatModule;
    use debar_image::Image;
    use debar_scan::{
        DeepestLevel, Facts, FormatModules, Limits, Matching, ScanSettings, ScanTime,
        scan_with_modules,
    };

    use crate::seen_alike_however_many_produced_bytes_are_held;
    use crate::test_container::{
        MAGIC, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
    };

    #[global_allocator]
    static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

    const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
    const FILE_SIZE_STEP: u64 = 32 * 1024;
    const SCAN_SIZE_STEP: u64 = 128 * 1024;
    const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    const REPEATED_PAST_THE_ROOM_TO_DECODE: &[u8] = &[
        0x01, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x01, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x3d, 0x57, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57,
        0x31, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0xa6, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x47, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57,
        0x57, 0x57, 0x57, 0x50, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x57, 0x00, 0x57, 0x57, 0x00,
        0x79, 0x52, 0x01, 0x00, 0x00, 0x79, 0x52, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe1, 0x00, 0x00,
        0xff, 0xff, 0x79, 0x52, 0x01, 0x00, 0x00, 0x02, 0xff,
    ];

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    fn steps_of(step: u64, steps: u8) -> Option<u64> {
        step.checked_mul(u64::from(steps).checked_add(1)?)
    }

    #[test]
    fn the_unbounded_baseline_holds_no_part_beyond_what_the_limits_admit_within_the_fuzz_allocator_bound()
    -> Outcome {
        let mut builder = test_container_image_builder()?;
        add_body(&mut builder, "Test.Body", b"BODY")?;
        let image = builder.finish()?;
        let image = Image::open(&image)?;
        let (&[flags, file_steps, scan_steps, files], rest) = REPEATED_PAST_THE_ROOM_TO_DECODE
            .split_first_chunk::<4>()
            .ok_or("the crash input holds its four setting bytes")?;
        let mut container = MAGIC.to_vec();
        container.extend_from_slice(&[0; 4]);
        container.extend_from_slice(rest);
        let settings = ScanSettings {
            matching: Matching::FirstMatch,
            facts: Facts::Gathered,
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(u64::from(files))),
                largest_file: steps_of(FILE_SIZE_STEP, file_steps),
                largest_scan: steps_of(SCAN_SIZE_STEP, scan_steps),
                most_files: Some(u64::from(files % 64).saturating_add(1)),
                deepest_level: DeepestLevel::new(u32::from(flags >> 3))
                    .ok_or("the crash input chooses a depth Debar accepts")?,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };

        ALLOCATOR
            .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
            .map_err(|()| "the allocator takes the memory bound")?;
        seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
            scan_with_modules(
                &image,
                &container.as_slice(),
                settings,
                FormatModules::new(MODULES),
                observer,
            )
        });
        ALLOCATOR
            .set_limit(usize::MAX)
            .map_err(|()| "the allocator lifts the memory bound")?;
        Ok(())
    }
}
