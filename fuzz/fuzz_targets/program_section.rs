#![forbid(unsafe_code)]
#![no_main]

use debar_image::{ProgramsMalformed, SignaturePrograms};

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
                let _ = function.instruction(index);
                let _ = function.argument(index);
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
