#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::cell::Cell;

use cap::Cap;
use debar_formats::{
    ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, Fact, FormatModule,
    INSTALLER_PAYLOADS, ModuleContext, ModuleOutput, Object, ProducedBytesHeld, Room,
    WINDOWS_EXECUTABLE_SECTIONS, executable_layout,
};
use debar_image::ObjectKind;
use debar_matching::{ExecutableLayout, VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const MOST_SECTIONS: usize = 65_535;
const HEADER_READ_ALLOWANCE: u64 = 64 * 1024;
const DECODED_BYTES_PER_WORK_UNIT: u64 = 256;
const UNITS_A_BYTE_OF_A_PROGRAM_COSTS_READ_ONCE: u64 = 16;
const BYTES_THAT_RAISE_WHAT_EACH_COSTS_BY_A_UNIT: u64 = 512;
const LONGEST_RESOURCE: u64 = 64 * 1024;
const RESOURCES_AT: usize = 0x400;
const RESOURCES_POINTER: u32 = 0x400;
const RESOURCES_ADDRESS: u32 = 0x2000;

struct CountedReads<'b> {
    bytes: &'b [u8],
    read: Cell<u64>,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read
            .set(self.read.get().saturating_add(ObjectBytes::length(&*into)));
        self.bytes.read_at(offset, into)
    }
}

fn fresh_context() -> ModuleContext<'static> {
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
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: true,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
}

#[expect(clippy::panic, clippy::unwrap_used)]
fn hashed_sections_stay_inside(object: &[u8]) {
    let mut context = fresh_context();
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

#[expect(clippy::panic, clippy::unwrap_used)]
fn at_most_one_installer_is_named(object: &[u8]) {
    let mut context = fresh_context();
    let mut payloads = INSTALLER_PAYLOADS
        .open(
            Object::borrowed(&object, WorkMeter::unlimited()),
            &mut context,
        )
        .unwrap();
    match payloads.next(&mut context).unwrap() {
        None => {}
        Some(ModuleOutput::Fact(Fact::Unsupported(_))) => {
            assert!(payloads.next(&mut context).unwrap().is_none());
        }
        Some(_) => panic!("only an installer's name is given"),
    }
}

fn version_keys_lie_inside(object: &[u8], keys: &[u64]) {
    assert!(keys.is_sorted_by(|before, after| before < after));
    for key in keys {
        assert!(key.saturating_add(2) <= ObjectBytes::length(object));
    }
}

#[expect(clippy::expect_used)]
fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes
        .get_mut(at..at.saturating_add(field.len()))
        .expect("the field lies within the header")
        .copy_from_slice(field);
}

#[expect(clippy::unwrap_used)]
fn with_resources(resources: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; RESOURCES_AT];
    let resources_length = u32::try_from(resources.len()).unwrap();
    put(&mut bytes, 0, b"MZ");
    put(&mut bytes, 0x3c, &0x80u32.to_le_bytes());
    put(&mut bytes, 0x80, b"PE\0\0");
    put(&mut bytes, 0x86, &2u16.to_le_bytes());
    put(&mut bytes, 0x94, &0xe0u16.to_le_bytes());
    put(&mut bytes, 0x98, &0x10bu16.to_le_bytes());
    put(&mut bytes, 0x98 + 16, &0x1000u32.to_le_bytes());
    put(&mut bytes, 0x98 + 32, &0x1000u32.to_le_bytes());
    put(&mut bytes, 0x98 + 36, &0x200u32.to_le_bytes());
    put(&mut bytes, 0x98 + 60, &0x200u32.to_le_bytes());
    put(&mut bytes, 0x98 + 92, &16u32.to_le_bytes());
    put(&mut bytes, 0x98 + 112, &RESOURCES_ADDRESS.to_le_bytes());
    put(&mut bytes, 0x98 + 116, &resources_length.to_le_bytes());
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (RESOURCES_ADDRESS, RESOURCES_POINTER, resources_length),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x98usize
            .saturating_add(0xe0)
            .saturating_add(index.saturating_mul(40));
        put(&mut bytes, at.saturating_add(8), &raw_size.to_le_bytes());
        put(&mut bytes, at.saturating_add(12), &address.to_le_bytes());
        put(&mut bytes, at.saturating_add(16), &raw_size.to_le_bytes());
        put(
            &mut bytes,
            at.saturating_add(20),
            &raw_pointer.to_le_bytes(),
        );
    }
    bytes.extend_from_slice(resources);
    bytes
}

#[expect(clippy::unwrap_used)]
fn layout_of(
    kind: ObjectKind,
    object: &CountedReads<'_>,
    work: &WorkMeter,
) -> Option<ExecutableLayout> {
    executable_layout(kind, object, work, VersionInformationNeed::Wanted).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn most_units_a_byte_of_a_program_costs(length: u64) -> u64 {
    let read_again_from_every_resource =
        length.min(LONGEST_RESOURCE) / BYTES_THAT_RAISE_WHAT_EACH_COSTS_BY_A_UNIT;
    UNITS_A_BYTE_OF_A_PROGRAM_COSTS_READ_ONCE.saturating_add(read_again_from_every_resource)
}

fn fuzzed(input: &[u8]) {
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
    let kind = match (chosen & 1, chosen & 4) {
        (0, 0) => ObjectKind::WindowsExecutable,
        (_, 0) => ObjectKind::Elf,
        _ => ObjectKind::MachO,
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let counted = CountedReads {
        bytes: object,
        read: Cell::new(0),
    };
    let work = WorkMeter::unlimited();
    let layout = layout_of(kind, &counted, &work);
    let length = ObjectBytes::length(object);
    assert!(
        counted.read.get()
            <= length
                .saturating_mul(2)
                .saturating_add(HEADER_READ_ALLOWANCE)
    );
    let most_units_a_byte = if kind == ObjectKind::WindowsExecutable {
        most_units_a_byte_of_a_program_costs(length)
    } else {
        1
    };
    assert!(
        work.spent()
            <= length
                .saturating_mul(most_units_a_byte)
                .saturating_add(HEADER_READ_ALLOWANCE / DECODED_BYTES_PER_WORK_UNIT)
    );
    if kind == ObjectKind::WindowsExecutable {
        hashed_sections_stay_inside(object);
        at_most_one_installer_is_named(object);
    }
    set_memory_limit(usize::MAX);
    if let Some(layout) = layout {
        assert!(layout.sections.len() <= MOST_SECTIONS);
        version_keys_lie_inside(object, &layout.version_information);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
