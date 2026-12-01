#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{
    ContextOfTheObject, FormatModule, ModuleContext, ModuleOutput, Object, Room,
    WINDOWS_EXECUTABLE_SECTIONS, executable_layout,
};
use debar_image::ObjectKind;
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const MOST_SECTIONS: usize = 65_535;

fn context() -> ModuleContext {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            found_inside_another: false,
            facts_wanted: false,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
    )
}

fn hashed_sections_stay_inside(object: &[u8]) {
    let mut context = context();
    let mut sections = WINDOWS_EXECUTABLE_SECTIONS
        .open(Object::borrowed(&object), &mut context)
        .unwrap();
    let mut count = 0usize;
    while let Some(output) = sections.next(&mut context).unwrap() {
        let ModuleOutput::ExecutableSection(section) = output else {
            panic!("only sections are given");
        };
        count += 1;
        assert!(count <= MOST_SECTIONS);
        assert!(section.length != 0);
        let end = u64::from(section.start) + u64::from(section.length);
        assert!(end <= object.len() as u64);
    }
}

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
    if kind == ObjectKind::WindowsExecutable {
        hashed_sections_stay_inside(object);
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    if let Some(layout) = layout {
        assert!(layout.sections.len() <= MOST_SECTIONS);
    }
});
