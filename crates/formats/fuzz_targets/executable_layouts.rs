#![forbid(unsafe_code)]
#![no_main]

use debar_platform::input::ObjectBytes;
use std::alloc::System;

use cap::Cap;
use debar_formats::{
    ContextOfTheObject, FormatModule, ModuleContext, ModuleOutput, Object, Room,
    WINDOWS_EXECUTABLE_SECTIONS, executable_layout,
};
use debar_image::ObjectKind;
use debar_matching::{ExecutableLayout, WorkMeter};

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
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            found_inside_another: false,
            facts_wanted: false,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
    )
}

#[expect(clippy::panic, clippy::unwrap_used)]
fn hashed_sections_stay_inside(object: &[u8]) {
    let mut context = context();
    let mut sections = WINDOWS_EXECUTABLE_SECTIONS
        .open(
            Object::borrowed(&object, WorkMeter::unlimited()),
            &mut context,
        )
        .unwrap();
    let Some(output) = sections.next(&mut context).unwrap() else {
        panic!("the section table is given");
    };
    let ModuleOutput::ExecutableSections(table) = output else {
        panic!("only sections are given");
    };
    assert!(table.len() <= MOST_SECTIONS);
    for section in table {
        assert!(section.length != 0);
        let end = u64::from(section.start).saturating_add(u64::from(section.length));
        assert!(end <= ObjectBytes::length(object));
    }
    assert!(sections.next(&mut context).unwrap().is_none());
}

#[expect(clippy::unwrap_used)]
fn layout_of(kind: ObjectKind, object: &[u8]) -> Option<ExecutableLayout> {
    executable_layout(kind, &object).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, object)) = input.split_first() else {
        return;
    };
    let kind = if chosen & 1 == 0 {
        ObjectKind::WindowsExecutable
    } else {
        ObjectKind::Elf
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let layout = layout_of(kind, object);
    if kind == ObjectKind::WindowsExecutable {
        hashed_sections_stay_inside(object);
    }
    set_memory_limit(usize::MAX);
    if let Some(layout) = layout {
        assert!(layout.sections.len() <= MOST_SECTIONS);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
