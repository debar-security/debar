#![forbid(unsafe_code)]
#![no_main]

#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{LONGEST_INSTRUCTION, instruction_record};
use x86_instruction_form::form;

fn fuzzed(code: &[u8]) {
    let form = form();
    let shown = code.get(..LONGEST_INSTRUCTION).unwrap_or(code);
    let Some(record) = instruction_record(shown, &form) else {
        return;
    };
    assert!(record.instruction_length > 0);
    assert!(record.instruction_length <= shown.len());
    let alone = shown.get(..record.instruction_length);
    assert!(alone.is_some_and(|alone| instruction_record(alone, &form) == Some(record)));
    let cut = shown.get(..record.instruction_length.saturating_sub(1));
    assert!(cut.is_some_and(|cut| instruction_record(cut, &form).is_none()));
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
