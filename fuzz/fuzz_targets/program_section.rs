#![forbid(unsafe_code)]
#![no_main]

use debar_image::{ArgumentRange, ProgramsMalformed, SignaturePrograms};

fn every_part_of(bytes: &[u8]) -> Result<(), ProgramsMalformed> {
    let programs = SignaturePrograms::read(bytes)?;
    let _ = programs.rules().name_classes.class_of(bytes);
    for program in programs.programs() {
        let Some(body) = program?.body else {
            continue;
        };
        for span in body.globals.spans() {
            span?;
        }
        for function in body.functions() {
            let Ok(function) = function else {
                continue;
            };
            let _ = function.constants().count();
            let count = u32::try_from(function.instruction_count()).unwrap_or(u32::MAX);
            for index in 0..count {
                if let Some(record) = function.record(index) {
                    let _ = (record.instruction(), record.fits_its_frame());
                }
                let _ = function.argument(index);
            }
            if let Some(arguments) = function.arguments(ArgumentRange {
                first: 0,
                count: function.argument_count(),
            }) {
                let _ = arguments.each().count();
            }
        }
        let _ = body.function(body.function_count());
    }
    Ok(())
}

fn fuzzed(data: &[u8]) {
    let _ = every_part_of(data);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
