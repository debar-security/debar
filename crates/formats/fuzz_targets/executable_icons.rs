#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{BoundedMemory, executable_icons};
use debar_matching::{MeasuredIcon, MeasuredPoint, WorkMeter};
use debar_platform::input::InputError;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const WORK_ALLOWED: u64 = 1 << 22;
const RESOURCES_AT: usize = 0x400;
const RESOURCES_POINTER: u32 = 0x400;
const RESOURCES_ADDRESS: u32 = 0x2000;
const MEASURED_SIDES: std::ops::RangeInclusive<u32> = 16..=32;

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
        let at = 0x178usize.saturating_add(index.saturating_mul(40));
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
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

#[expect(clippy::panic)]
fn icons_of(object: &[u8], work: &WorkMeter, most_entries: u64) -> Vec<MeasuredIcon> {
    match executable_icons(&object, work, most_entries, &BoundedMemory::default()) {
        Ok(measured) => measured.icons,
        Err(InputError::WorkSpent) if work.ran_out() => Vec::new(),
        Err(error) => panic!("{error}"),
    }
}

fn lies_inside(icon: &MeasuredIcon) -> bool {
    let inside = |point: &MeasuredPoint| point.x < icon.side && point.y < icon.side;
    MEASURED_SIDES.contains(&icon.side)
        && [
            &icon.colour,
            &icon.gray,
            &icon.bright,
            &icon.dark,
            &icon.edge,
            &icon.no_edge,
        ]
        .into_iter()
        .flatten()
        .all(inside)
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first() else {
        return;
    };
    let built;
    let object = if chosen & 1 == 0 {
        rest
    } else {
        built = with_resources(rest);
        built.as_slice()
    };
    let most_entries = u64::from(chosen >> 1);
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let work = WorkMeter::allowing(WORK_ALLOWED);
    let icons = icons_of(object, &work, most_entries);
    set_memory_limit(usize::MAX);
    assert!(icons.iter().all(lies_inside));
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
