#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::executable_layout;
use debar_image::ObjectKind;
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const MOST_SECTIONS: usize = 65_535;

fuzz_target!(|input: &[u8]| {
    let Some((chosen, object)) = input.split_first() else {
        return;
    };
    let kind = if chosen & 1 == 0 {
        ObjectKind::WindowsExecutable
    } else {
        ObjectKind::Elf
    };
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .unwrap();
    let layout = executable_layout(kind, &object).unwrap();
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    if let Some(layout) = layout {
        assert!(layout.sections.len() <= MOST_SECTIONS);
    }
});
