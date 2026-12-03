#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::cell::Cell;

use cap::Cap;
use debar_formats::{
    ContextOfTheObject, FormatModule, ModuleContext, ModuleOutput, Object, ProducedBytesHeld, Room,
    WINDOWS_EXECUTABLE_SECTIONS, executable_layout,
};
use debar_image::ObjectKind;
use debar_matching::{VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const MOST_SECTIONS: usize = 65_535;
const HEADER_READ_ALLOWANCE: u64 = 64 * 1024;
const DECODED_BYTES_PER_WORK_UNIT: u64 = 256;

struct CountedReads<'b> {
    bytes: &'b [u8],
    read: Cell<u64>,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read.set(self.read.get() + into.len() as u64);
        self.bytes.read_at(offset, into)
    }
}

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
            largest_decoder_history: 0,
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
        &ProducedBytesHeld::default(),
    )
}

fn hashed_sections_stay_inside(object: &[u8]) {
    let mut context = context();
    let mut sections = WINDOWS_EXECUTABLE_SECTIONS
        .open(Object::borrowed(&object, WorkMeter::unlimited()), &mut context)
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
        let end = u64::from(section.start) + u64::from(section.length);
        assert!(end <= object.len() as u64);
    }
    assert!(sections.next(&mut context).unwrap().is_none());
}

fn version_keys_lie_inside(object: &[u8], keys: &[u64]) {
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    for key in keys {
        assert!(*key + 2 <= object.len() as u64);
    }
}

const RESOURCES_AT: usize = 0x400;
const RESOURCES_ADDRESS: u32 = 0x2000;

fn with_resources(resources: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; RESOURCES_AT];
    let mut put = |at: usize, field: &[u8]| bytes[at..at + field.len()].copy_from_slice(field);
    let resources_length = resources.len() as u32;
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x86, &2u16.to_le_bytes());
    put(0x94, &0xe0u16.to_le_bytes());
    put(0x98, &0x10bu16.to_le_bytes());
    put(0x98 + 16, &0x1000u32.to_le_bytes());
    put(0x98 + 32, &0x1000u32.to_le_bytes());
    put(0x98 + 36, &0x200u32.to_le_bytes());
    put(0x98 + 60, &0x200u32.to_le_bytes());
    put(0x98 + 92, &16u32.to_le_bytes());
    put(0x98 + 112, &RESOURCES_ADDRESS.to_le_bytes());
    put(0x98 + 116, &resources_length.to_le_bytes());
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (RESOURCES_ADDRESS, RESOURCES_AT as u32, resources_length),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x98 + 0xe0 + index * 40;
        put(at + 8, &raw_size.to_le_bytes());
        put(at + 12, &address.to_le_bytes());
        put(at + 16, &raw_size.to_le_bytes());
        put(at + 20, &raw_pointer.to_le_bytes());
    }
    bytes.extend_from_slice(resources);
    bytes
}

fuzz_target!(|input: &[u8]| {
    let Some((chosen, rest)) = input.split_first() else {
        return;
    };
    let built;
    let object = if chosen & 2 == 0 {
        rest
    } else {
        built = with_resources(rest);
        built.as_slice()
    };
    let kind = if chosen & 1 == 0 {
        ObjectKind::WindowsExecutable
    } else {
        ObjectKind::Elf
    };
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .unwrap();
    let counted = CountedReads {
        bytes: object,
        read: Cell::new(0),
    };
    let work = WorkMeter::unlimited();
    let layout = executable_layout(kind, &counted, &work, VersionInformationNeed::Wanted).unwrap();
    let length = object.len() as u64;
    assert!(counted.read.get() <= 2 * length + HEADER_READ_ALLOWANCE);
    assert!(work.spent() <= length + HEADER_READ_ALLOWANCE / DECODED_BYTES_PER_WORK_UNIT);
    if kind == ObjectKind::WindowsExecutable {
        hashed_sections_stay_inside(object);
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    if let Some(layout) = layout {
        assert!(layout.sections.len() <= MOST_SECTIONS);
        version_keys_lie_inside(object, &layout.version_information);
    }
});
